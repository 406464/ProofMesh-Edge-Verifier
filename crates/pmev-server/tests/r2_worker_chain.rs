//! Two formal jobs on one real worker with the real server, Lean and official replay.
//! Only host identity and a private path-style S3 bucket are loopback fixtures.
//! Build pmev-worker alongside the server (or set PMEV_TEST_WORKER), then run
//! cargo test -p pmev-server --test r2_worker_chain -- --ignored --nocapture
//! as a non-root Linux user with delegated cgroups. Set PMEV_TEST_LEAN to the
//! Lean 4.36.0 root and PMEV_KPROOF_EXPORT / PMEV_REPLAY to the paired binaries.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

#[allow(dead_code)]
mod central_files;
mod common;
#[allow(dead_code)]
#[path = "../../../tests/pm_host_judge.rs"]
mod pm_host_judge;

// Same shims as full_chain for the unchanged Host judge.
mod pm_domain {
    #[derive(Debug, PartialEq)]
    pub enum DomainError {
        Internal(String),
    }
}

fn is_lean_l1_capability(capability: &str) -> bool {
    matches!(capability, "lean4:l1" | "lean4:l1-glue")
}

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use central_files::{install_official_only, setting, sha256};
use common::{
    edge_vars, identity_host, payload_for, Host, Process, ADMIN, RECEIPT, SECRETS, SUBMIT,
};
use ed25519_dalek::SigningKey;
use jiff::Timestamp;
use pm_host_judge::{verify_signed_status, TrustedJobStatus, VerifierRequestEnvelope};
use pmev_cas::packfile::{
    build_pack, sign_manifest, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec,
    BASE_WINDOW,
};
use pmev_cas::relocator::relocate_group;
use pmev_contract::edge_v2::KPROOF_UPLOAD_SHA256_HEADER;
use pmev_contract::kproof_meta::KPROOF_MAGIC;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const PACK: &str = "/private-test/packs/base.lcas";
const MANIFEST: &str = "/private-test/packs/base.ltoc";
const OUTBOARD: &str = "/private-test/packs/base.obao";
const CERTS: &str = "/private-test/certificates/";
// Public test values accepted only by this loopback fixture.
const ACCESS_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECRET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[derive(Clone, Copy, Default, Debug)]
struct Counts {
    manifest: usize,
    outboard: usize,
    ranges: usize,
    put: usize,
    readback: usize,
    rejected: usize,
    bytes: usize,
}

#[derive(Default)]
struct Bucket {
    files: HashMap<String, Bytes>,
    counts: Counts,
}

#[derive(Clone)]
struct Origin {
    base: String,
    bucket: Arc<Mutex<Bucket>>,
}

impl Origin {
    async fn serve(files: HashMap<String, Bytes>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            bucket: Arc::new(Mutex::new(Bucket {
                files,
                ..Default::default()
            })),
        };
        let app = axum::Router::new()
            .fallback(Self::object)
            .with_state(origin.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        origin
    }

    // Re-sign the actual method, host, key and PUT headers. Keep signed URLs
    // out of the fixture state, diagnostics and assertion failure messages.
    fn authorize(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Option<()> {
        use rusty_s3::Method as S3;
        if headers.contains_key(header::AUTHORIZATION)
            || headers.get(header::HOST)?.to_str().ok()? != self.base.strip_prefix("http://")?
        {
            return None;
        }
        let url = Url::parse(&format!("{}{uri}", self.base)).ok()?;
        let query: HashMap<_, _> = url.query_pairs().collect();
        let date = query.get("X-Amz-Date")?.strip_suffix('Z')?;
        let issued = Timestamp::strptime("%Y%m%dT%H%M%S%z", format!("{date}+0000")).ok()?;
        let ttl: u64 = query.get("X-Amz-Expires")?.parse().ok()?;
        let age = Timestamp::now().as_second() - issued.as_second();
        if !(1..=900).contains(&ttl) || !(0..ttl as i64).contains(&age) {
            return None;
        }
        let (method, signed) = match *method {
            Method::GET => (S3::Get, vec![]),
            Method::PUT if uri.path().starts_with(CERTS) => {
                let size = headers.get(header::CONTENT_LENGTH)?.to_str().ok()?;
                let digest = headers.get(KPROOF_UPLOAD_SHA256_HEADER)?.to_str().ok()?;
                if size != body.len().to_string()
                    || digest != hex::encode(Sha256::digest(body))
                    || !body.starts_with(KPROOF_MAGIC)
                {
                    return None;
                }
                (
                    S3::Put,
                    vec![
                        ("content-length", size),
                        (KPROOF_UPLOAD_SHA256_HEADER, digest),
                    ],
                )
            }
            _ => return None,
        };
        let unsigned = Url::parse(&format!("{}{}", self.base, uri.path())).ok()?;
        let expected = rusty_s3::signing::sign(
            &issued,
            method,
            unsigned,
            ACCESS_ID,
            SECRET,
            None,
            "auto",
            ttl,
            std::iter::empty(),
            signed.into_iter(),
        );
        (url == expected).then_some(())
    }

    async fn object(
        State(origin): State<Self>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        bytes: Bytes,
    ) -> Response {
        let authorized = origin.authorize(&method, &uri, &headers, &bytes).is_some();
        let mut bucket = origin.bucket.lock().unwrap();
        if authorized {
            if method == Method::PUT {
                bucket.counts.put += 1;
                bucket.counts.bytes += bytes.len();
                bucket.files.insert(uri.path().into(), bytes);
                return StatusCode::OK.into_response();
            }
            if let Some(response) = bucket.read(uri.path(), &headers) {
                return response;
            }
        }
        bucket.counts.rejected += 1;
        StatusCode::FORBIDDEN.into_response()
    }
}

impl Bucket {
    fn read(&mut self, path: &str, headers: &HeaderMap) -> Option<Response> {
        let body = self.files.get(path)?;
        if path == PACK {
            let range = headers
                .get(header::RANGE)?
                .to_str()
                .ok()?
                .strip_prefix("bytes=")?;
            let (from, to) = range.split_once('-')?;
            let (from, to) = (from.parse::<usize>().ok()?, to.parse::<usize>().ok()?);
            if from > to || to >= body.len() {
                return None;
            }
            self.counts.ranges += 1;
            return Some(
                (
                    StatusCode::PARTIAL_CONTENT,
                    [(
                        header::CONTENT_RANGE,
                        format!("bytes {from}-{to}/{}", body.len()),
                    )],
                    body.slice(from..=to),
                )
                    .into_response(),
            );
        }
        match path {
            MANIFEST => self.counts.manifest += 1,
            OUTBOARD => self.counts.outboard += 1,
            _ if path.starts_with(CERTS) => self.counts.readback += 1,
            _ => return None,
        }
        Some(body.clone().into_response())
    }
}

fn dependency() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("Chain/Base.lean");
    fs::create_dir(source.parent().unwrap()).unwrap();
    // Force at least two Bao blocks, so the outboard is needed for verification.
    let mut padding = vec![0; 32_768];
    blake3::Hasher::new().finalize_xof().fill(&mut padding);
    fs::write(
        &source,
        format!(
            "def Chain.two : Nat := 2\ndef Chain.padding : String := \"{}\"\n",
            hex::encode(padding)
        ),
    )
    .unwrap();
    let output = dir.path().join("out.olean");
    let status = Command::new(setting("PMEV_TEST_LEAN").join("bin/lean"))
        .current_dir(dir.path())
        .arg("-R")
        .arg(dir.path())
        .arg("-o")
        .arg(&output)
        .arg(source)
        .status()
        .unwrap();
    assert!(status.success());
    let (mut moved, _) = relocate_group(&[&fs::read(output).unwrap()], BASE_WINDOW.start).unwrap();
    moved.pop().unwrap()
}

fn scoped(program: &Path, home: &Path) -> Command {
    let mut command = Command::new("systemd-run");
    command.env_clear();
    for name in [
        "PATH",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "LANG",
        "USER",
        "LOGNAME",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(program);
    command
}

fn check_redacted(log: &str) {
    assert!(!log.to_ascii_lowercase().contains("x-amz-"));
    assert!(!log.contains("pmt_") && !log.contains(ACCESS_ID) && !log.contains(SECRET));
    assert!(SECRETS.iter().all(|secret| !log.contains(secret)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Lean 4.36, paired exporter/replay, pmev-worker, Linux sandbox and user scopes"]
async fn private_pack_to_signed_certificate_to_host_receipt() {
    let object = dependency();
    let key = SigningKey::from_bytes(&[1; 32]);
    let spec = PackSpec {
        pack_id: "chain-base",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    let module = ModuleInput {
        name: "Chain.Base",
        layout: ModuleLayout::Plain,
        files: vec![FileInput {
            kind: FileKind::Olean,
            data: &object,
        }],
    };
    let built = build_pack(&spec, &[module], None).unwrap();
    let manifest = sign_manifest(&built.manifest, std::slice::from_ref(&key)).unwrap();
    let root = json!({
        "version": 1,
        "base_keys": [hex::encode(key.verifying_key().to_bytes())], "base_threshold": 1,
        "extension_keys": [hex::encode(SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes())],
        "extension_threshold": 1,
    });
    let size = built.lcas.len();
    let manifest_size = manifest.len();
    assert!(size > 16_384);
    let origin = Origin::serve(HashMap::from([
        (PACK.into(), built.lcas.into()),
        (MANIFEST.into(), manifest.into()),
        (OUTBOARD.into(), built.outboard.encode().into()),
    ]))
    .await;
    let pack = json!({
        "pack_id": spec.pack_id, "bao_root": built.outboard.root().to_hex().to_string(),
        "size": size, "manifest_size": manifest_size, "p2p_peers": [],
        "r2_url": format!("{}{PACK}", origin.base),
        "manifest_url": format!("{}{MANIFEST}", origin.base),
        "outboard_url": format!("{}{OUTBOARD}", origin.base),
    });

    let state = tempfile::tempdir().unwrap();
    let central = tempfile::tempdir().unwrap();
    let review = install_official_only(
        central.path(),
        "env-v1",
        TOOLCHAIN,
        &[("Chain.Base", &object)],
        &key,
    );
    let trust = state.path().join("trust.json");
    fs::write(&trust, root.to_string()).unwrap();
    let mut vars = edge_vars(state.path(), &identity_host().await, &pack);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust.to_str().unwrap().into(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".into(),
        review.to_str().unwrap().into(),
    );
    for (key, value) in [
        ("ENDPOINT", origin.base.as_str()),
        ("BUCKET", "private-test"),
        ("PACK_PREFIX", "packs"),
        ("CERT_PREFIX", "certificates"),
        ("ACCESS_KEY_ID", ACCESS_ID),
        ("SECRET_ACCESS_KEY", SECRET),
        ("UPLOADS_ENABLED", "1"),
        ("PACK_IDS", spec.pack_id),
        ("TTL_SECS", "900"),
    ] {
        vars.insert(format!("PM_VERIFY_R2_{key}"), value.into());
    }
    let program = Path::new(env!("CARGO_BIN_EXE_pmev-server"));
    let mut command = scoped(program, state.path());
    command.envs(vars);
    let mut server = Process::spawn(command);
    let host = Host::new(server.address("L1"), SUBMIT);
    let admin = Host::new(server.address("admin"), ADMIN);

    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let text = json!({
        "server_url": format!("http://{}", server.address("edge")),
        "toolchains": { TOOLCHAIN: setting("PMEV_TEST_LEAN") },
        "pack_trust_root": root,
        "disk_reserve_gb": 1, "lean_threads": 2,
        "yield": { "when_active": false, "pause_on_battery": false, "min_battery_percent": 0 },
        "kproof_export": {
            "program": exporter, "sha256": sha256(&exporter), "lean_version": "4.36.0",
        },
    });
    fs::write(&config, text.to_string()).unwrap();
    let worker_binary = std::env::var_os("PMEV_TEST_WORKER")
        .map_or_else(|| program.with_file_name("pmev-worker"), PathBuf::from);
    let mut command = scoped(&worker_binary, home.path());
    command
        .args(["start", "--config"])
        .arg(config)
        .env("PMEV_WORKER_TOKEN", "pmt_r2loopback0123456789abcdef")
        .env("PMEV_R2_UPLOAD_ENDPOINT", &origin.base);
    let mut worker = Process::spawn(command);

    let mut first = None;
    for (index, (id, statement)) in [
        ("r2-cold", "theorem Demo.ok : Chain.two + Chain.two = 4"),
        ("r2-warm", "theorem Demo.next : Chain.two + 3 = 5"),
    ]
    .into_iter()
    .enumerate()
    {
        let source = format!("import Chain.Base\n{statement} := rfl\n");
        let mut job = payload_for(id, "lean4:l1", "env-v1", &source);
        job["signatures"] = json!([statement]);
        job["allowed_imports"] = json!(["Chain.Base"]);
        let request: VerifierRequestEnvelope =
            serde_json::from_value(job["request"].clone()).unwrap();
        assert_eq!(host.enqueue(&job).await.0, 200);

        let deadline = Instant::now() + Duration::from_secs(240);
        let receipt = loop {
            let (code, view) = host.status(id).await;
            assert_eq!(code, 200);
            check_redacted(&view.to_string());
            match verify_signed_status(&view, &request, &[RECEIPT], "*").unwrap() {
                TrustedJobStatus::Pending { .. } => {}
                TrustedJobStatus::Completed {
                    verified: true,
                    outcome,
                    receipt_json,
                    ..
                } if outcome == "passed" => break receipt_json,
                _ => panic!(
                    "{id} expected a verified formal pass, {:?}",
                    origin.bucket.lock().unwrap().counts
                ),
            }
            for process in [&mut worker, &mut server] {
                check_redacted(&process.log());
                assert!(
                    process.child.try_wait().unwrap().is_none(),
                    "process exited before formal verdict"
                );
            }
            assert!(
                Instant::now() < deadline,
                "{id} formal review timed out, {:?}",
                origin.bucket.lock().unwrap().counts
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        check_redacted(&worker.log());
        check_redacted(&server.log());
        let jobs = index + 1;
        let counts = {
            let bucket = origin.bucket.lock().unwrap();
            assert_eq!(
                bucket
                    .files
                    .keys()
                    .filter(|key| key.starts_with(CERTS))
                    .count(),
                jobs
            );
            bucket.counts
        };
        assert!(
            counts.manifest >= 2 && counts.outboard > 0 && counts.ranges > 0,
            "{counts:?}"
        );
        assert_eq!(
            (counts.put, counts.readback, counts.rejected),
            (jobs, jobs, 0)
        );
        if let Some((worker_id, lease_id, ranges)) = first.take() {
            assert!(receipt["worker_id"] == worker_id);
            assert!(receipt["lease_id"] != lease_id);
            assert_eq!(
                counts.ranges, ranges,
                "warm worker downloaded the pack again"
            );
        } else {
            first = Some((
                receipt["worker_id"].clone(),
                receipt["lease_id"].clone(),
                counts.ranges,
            ));
        }
        expect_metrics(&admin, jobs, counts.bytes).await;
        eprintln!("{id} host verified official central pass, private pack {size} bytes, cumulative {counts:?}");
    }
}

async fn expect_metrics(admin: &Host, jobs: usize, bytes: usize) {
    // A signed receipt can become visible just before the center increments its counter.
    let passed = format!("pmev_central_reviews_total{{result=\"passed\"}} {jobs}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let metrics = loop {
        let (code, metrics) = admin.get("/metrics").await;
        assert_eq!(code, 200);
        check_redacted(&metrics);
        if metrics.lines().any(|line| line == passed) {
            break metrics;
        }
        assert!(Instant::now() < deadline, "missing {passed}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    for (name, value) in [
        ("pack_grants", jobs),
        ("upload_tickets", jobs),
        ("uploads_staged", jobs),
        ("upload_errors", 0),
        ("upload_bytes", bytes),
    ] {
        let expected = format!("pmev_r2_{name}_total {value}");
        assert!(
            metrics.lines().any(|line| line == expected),
            "missing {expected}"
        );
    }
}
