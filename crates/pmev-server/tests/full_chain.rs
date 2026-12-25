//! From the submission by the Host to the answer it believes, with the real server
//! process, its real database and, in the ignored test, the real `pmev-worker` process
//! with sandbox and Lean and the real central review with its compiler and both kernels.
//! Answers go through the unmodified judge of the Host.

mod central_files;
mod common;
#[allow(dead_code)] // The judge is copied whole.
#[path = "../../../tests/pm_host_judge.rs"]
mod pm_host_judge;

/// Stand-in for the upstream error type; the judge only builds `Internal`.
mod pm_domain {
    #[derive(Debug, PartialEq)]
    pub enum DomainError {
        Internal(String),
    }
}

/// Copied from `pm-service/src/verifier/mod.rs`, same commit as the judge.
fn is_lean_l1_capability(capability: &str) -> bool {
    matches!(capability, "lean4:l1" | "lean4:l1-glue")
}

use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use central_files::{install, install_official_only, setting, sha256};
use common::*;
use ed25519_dalek::SigningKey;
use pm_host_judge::{verify_signed_status, TrustedJobStatus, VerifierRequestEnvelope};
use pmev_cas::packfile::{
    build_pack, sign_manifest, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec,
    BASE_WINDOW,
};
use pmev_cas::relocator::relocate_group;
use pmev_contract::edge_v2::*;
use pmev_contract::kproof_meta::KPROOF_MAGIC;
use pmev_contract::pm_v1::FailureClass;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const DRAFT: &str = "lean4:l1-draft";
const FORMAL: &str = "lean4:l1";
const WORKER_TOKEN: &str = "pmt_fullchain0123456789abcdef";
const OTHER_TOKEN: &str = "pmt_fullchain0123456789other";
const THIRD_TOKEN: &str = "pmt_fullchain0123456789third";
const DATABASE: &str = "pmev.sqlite3";

/// A submission of `body` as proof of `statement`.
fn job(id: &str, capability: &str, statement: &str, body: &str, imports: &[&str]) -> Value {
    let header: String = imports.iter().map(|m| format!("import {m}\n")).collect();
    let source = format!("{header}{statement} := {body}\n");
    let mut job = payload_for(id, capability, "env-v1", &source);
    job["signatures"] = json!([statement]);
    job["allowed_imports"] = json!(imports);
    job
}

/// What the Host makes of the current status of a job.
async fn judged(host: &Host, job: &Value) -> TrustedJobStatus {
    let (status, view) = host
        .status(job["request"]["request_id"].as_str().unwrap())
        .await;
    assert_eq!(status, 200, "{view}");
    let request: VerifierRequestEnvelope = serde_json::from_value(job["request"].clone()).unwrap();
    verify_signed_status(&view, &request, &[RECEIPT], "*").unwrap()
}

fn says_passed(status: &TrustedJobStatus) -> bool {
    matches!(
        status,
        TrustedJobStatus::Completed { outcome, .. } | TrustedJobStatus::DraftCompleted { outcome, .. }
            if outcome == "passed"
    )
}

// ---------------------------------------------------------------- a lying node

struct Node {
    edge: String,
    token: &'static str,
    worker_id: String,
}

impl Node {
    fn new(server: &Process, token: &'static str) -> Self {
        Self {
            edge: format!("http://{}", server.address("edge")),
            token,
            worker_id: edge_worker_id(token),
        }
    }

    async fn send(&self, path: &str, kind: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}{path}", self.edge))
            .bearer_auth(self.token)
            .header("content-type", kind)
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    async fn json<T: EdgeMessage>(&self, path: &str, message: &T) -> (u16, Vec<u8>) {
        let body = message.encode().unwrap();
        self.send(path, "application/json", body).await
    }

    async fn claim(&self, wait_secs: u8) -> (u16, Vec<u8>) {
        let heartbeat = first_heartbeat(&self.worker_id);
        assert_eq!(self.json(PATH_HEARTBEAT, &heartbeat).await.0, 200);
        let claim = claim_request(&self.worker_id, FORMAL, wait_secs);
        self.json(PATH_CLAIM, &claim).await
    }

    /// Claim and start the only job there is.
    async fn begin(&self) -> LeaseRef {
        let (status, body) = self.claim(20).await;
        assert_eq!(status, 200);
        let given = ClaimAssignment::decode(&body).unwrap().lease;
        let lease = LeaseRef {
            lease_id: given.lease_id,
            request_id: given.request_id,
            epoch: given.epoch,
            attempt: given.attempt,
        };
        let start = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        assert_eq!(self.json(PATH_START, &start).await.0, 200);
        lease
    }

    async fn submit(&self, lease: LeaseRef, result: EdgeResult, certificate: Option<&[u8]>) {
        let report = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease,
            elapsed_ms: 1_000,
            result,
        };
        let meta = report.encode().unwrap();
        let mut form = Vec::new();
        let parts = [(PART_META, Some(&meta[..])), (PART_KPROOF, certificate)];
        for (name, bytes) in parts {
            let Some(bytes) = bytes else { continue };
            let head = format!("--b\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n");
            form.extend_from_slice(head.as_bytes());
            form.extend_from_slice(bytes);
            form.extend_from_slice(b"\r\n");
        }
        form.extend_from_slice(b"--b--\r\n");
        let kind = "multipart/form-data; boundary=b";
        let (status, body) = self.send(PATH_SUBMIT_RESULT, kind, form).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    }

    /// Claim the job and hand in a certificate that proves nothing.
    async fn claim_success(&self) -> Vec<u8> {
        let mut certificate = KPROOF_MAGIC.to_vec();
        certificate.extend_from_slice(&[1, 1, 1]);
        certificate.resize(4_096, 7);
        self.deliver(&certificate).await;
        certificate
    }

    async fn deliver(&self, certificate: &[u8]) {
        let lease = self.begin().await;
        let result = EdgeResult::KproofUploaded(KproofReport {
            kproof_sha256: hex::encode(Sha256::digest(certificate)),
            kproof_size_bytes: certificate.len() as u64,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: certificate.len() as u64,
        });
        self.submit(lease, result, Some(certificate)).await;
    }

    async fn claim_fault(&self) {
        let lease = self.begin().await;
        let result = EdgeResult::InfraFault(InfraFaultReport {
            failure_class: FailureClass::Environment,
            detail: Some("disk is full".into()),
        });
        self.submit(lease, result, None).await;
    }

    async fn claim_failure(&self) {
        let lease = self.begin().await;
        let result = EdgeResult::Failed(FailedReport {
            diagnostics: "error: type mismatch".into(),
        });
        self.submit(lease, result, None).await;
    }
}

/// No central review is configured here, so a delivered certificate has to wait for one.
async fn assert_waits_for_review(host: &Host, job: &Value, time: Duration) {
    let end = Instant::now() + time;
    while Instant::now() < end {
        let status = judged(host, job).await;
        let waiting = matches!(&status, TrustedJobStatus::Pending { state } if state == "leased");
        assert!(waiting, "{status:?}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn wrong_job() -> Value {
    job("wrong", FORMAL, "theorem Demo.bad : 2 + 2 = 5", "rfl", &[])
}

/// Whatever a node claims, only the central review may turn it into a pass.
#[tokio::test(flavor = "multi_thread")]
async fn a_claimed_pass_for_a_false_statement_is_never_believed() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let server = Process::server(&edge_vars(dir.path(), &origin, &unused_pack()));
    let host = Host::new(server.address("L1"), SUBMIT);
    let wrong = wrong_job();
    assert_eq!(host.enqueue(&wrong).await.0, 200);
    Node::new(&server, WORKER_TOKEN).claim_success().await;
    // Longer than one round of the task that settles jobs without a kernel.
    assert_waits_for_review(&host, &wrong, Duration::from_secs(8)).await;
}

/// A node cannot end a job by reporting a fault. The next members carry it to a verdict.
#[tokio::test(flavor = "multi_thread")]
async fn other_members_finish_what_the_first_one_could_not() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let server = Process::server(&edge_vars(dir.path(), &origin, &unused_pack()));
    let host = Host::new(server.address("L1"), SUBMIT);
    let wrong = wrong_job();
    assert_eq!(host.enqueue(&wrong).await.0, 200);

    let first = Node::new(&server, WORKER_TOKEN);
    first.claim_fault().await;
    let status = judged(&host, &wrong).await;
    assert!(
        matches!(&status, TrustedJobStatus::Pending { state } if state == "queued"),
        "{status:?}"
    );
    // The job waits, but not for the member that just failed on it.
    assert_eq!(first.claim(2).await.0, 204);

    Node::new(&server, OTHER_TOKEN).claim_failure().await;
    let status = judged(&host, &wrong).await;
    assert!(
        matches!(status, TrustedJobStatus::Pending { .. }),
        "{status:?}"
    );
    Node::new(&server, THIRD_TOKEN).claim_failure().await;
    let end = Instant::now() + Duration::from_secs(10);
    let status = loop {
        let status = judged(&host, &wrong).await;
        if !matches!(status, TrustedJobStatus::Pending { .. }) {
            break status;
        }
        assert!(Instant::now() < end, "{}", server.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        matches!(&status, TrustedJobStatus::Completed { outcome, .. } if outcome == "failed"),
        "{status:?}"
    );
}

// ------------------------------------------------------- crashes of the center

/// What an hour of downtime does to the leases of the stopped server. No lease of a
/// node lasts that long, and one that never ends stays that way.
fn outlast_all_leases(state: &Path) {
    let database = rusqlite::Connection::open(state.join("store").join(DATABASE)).unwrap();
    let changed = database
        .execute(
            "UPDATE job_leases SET expires_at_ms = expires_at_ms - 3600000
             WHERE released_at_ms IS NULL",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn contains_file(dir: &Path, content: &[u8]) -> bool {
    std::fs::read_dir(dir).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            contains_file(&path, content)
        } else {
            std::fs::read(path).unwrap() == content
        }
    })
}

/// The first certificate below `dir`.
fn find_certificate(dir: &Path) -> Option<Vec<u8>> {
    std::fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
        let path = entry.path();
        if path.is_dir() {
            find_certificate(&path)
        } else {
            std::fs::read(path)
                .ok()
                .filter(|bytes| bytes.starts_with(KPROOF_MAGIC))
        }
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delivered_certificate_survives_a_long_downtime() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let vars = edge_vars(dir.path(), &origin, &unused_pack());
    let wrong = wrong_job();

    let server = Process::server(&vars);
    let host = Host::new(server.address("L1"), SUBMIT);
    assert_eq!(host.enqueue(&wrong).await.0, 200);
    let certificate = Node::new(&server, WORKER_TOKEN).claim_success().await;
    let before = host.status("wrong").await;
    drop(server);
    outlast_all_leases(dir.path());

    let server = Process::server(&vars);
    let host = Host::new(server.address("L1"), SUBMIT);
    // The result is there, so nobody is asked to do the work again.
    let other = Node::new(&server, OTHER_TOKEN);
    let given = other.claim(3).await.0;
    assert_eq!(given, 204, "{}", server.log());
    assert_waits_for_review(&host, &wrong, Duration::from_secs(5)).await;
    // Same state and, above all, the same number of attempts.
    assert_eq!(host.status("wrong").await, before);
    let attachments = dir.path().join("edge").join("attachments");
    assert!(contains_file(&attachments, &certificate));
}

/// Kills the server once before the receipt reaches the disk and once between that and
/// the commit in the database.
#[tokio::test(flavor = "multi_thread")]
async fn a_verdict_is_signed_once_whenever_the_center_crashes() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let vars = edge_vars(dir.path(), &origin, &unused_pack());
    let wrong = wrong_job();
    let store = dir.path().join("store");
    let unsigned = dir.path().join("unsigned");
    let receipts = dir.path().join("lanes").join("L1").join("signed_receipts");
    let receipt = receipts.join(pmev_contract::pm_v1::plan_file_name("wrong"));

    // A directory in place of the receipt stops the server right before it is stored.
    std::fs::create_dir_all(&receipt).unwrap();
    let server = Process::server(&vars);
    let host = Host::new(server.address("L1"), SUBMIT);
    assert_eq!(host.enqueue(&wrong).await.0, 200);
    Node::new(&server, WORKER_TOKEN).claim_failure().await;
    Node::new(&server, OTHER_TOKEN).claim_failure().await;
    let end = Instant::now() + Duration::from_secs(10);
    while !server.log().contains("cannot settle a job") {
        assert!(Instant::now() < end, "{}", server.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let status = judged(&host, &wrong).await;
    assert!(
        matches!(status, TrustedJobStatus::Pending { .. }),
        "{status:?}"
    );
    drop(server);
    std::fs::remove_dir(&receipt).unwrap();
    outlast_all_leases(dir.path());
    copy_tree(&store, &unsigned);

    let mut signed = Vec::new();
    for round in ["not stored", "stored but not committed"] {
        let server = Process::server(&vars);
        let host = Host::new(server.address("L1"), SUBMIT);
        // Recovery is over before the edge listener opens.
        server.address("edge");
        let status = judged(&host, &wrong).await;
        assert!(
            matches!(&status, TrustedJobStatus::Completed { outcome, .. } if outcome == "failed"),
            "{round}: {status:?}\n{}",
            server.log()
        );
        signed.push(host.status("wrong").await);
        drop(server);
        assert!(receipt.is_file());
        // Back to the database from before the commit; the receipt stays.
        std::fs::remove_dir_all(&store).unwrap();
        copy_tree(&unsigned, &store);
    }
    assert_eq!(signed[0], signed[1]);
}

// ------------------------------------------------------------- the real worker

/// Built beside the server unless `PMEV_TEST_WORKER` names another one.
fn worker_binary() -> PathBuf {
    std::env::var_os("PMEV_TEST_WORKER").map_or_else(
        || {
            Path::new(env!("CARGO_BIN_EXE_pmev-server"))
                .with_file_name(format!("pmev-worker{}", std::env::consts::EXE_SUFFIX))
        },
        PathBuf::from,
    )
}

fn compile(module: &str, source: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir
        .path()
        .join(module.replace('.', "/"))
        .with_extension("lean");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, source).unwrap();
    let output = dir.path().join("out.olean");
    let lean = format!("lean{}", std::env::consts::EXE_SUFFIX);
    let status = Command::new(setting("PMEV_TEST_LEAN").join("bin").join(lean))
        .current_dir(dir.path())
        .arg("-R")
        .arg(dir.path())
        .arg("-o")
        .arg(&output)
        .arg(&file)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read(output).unwrap()
}

type Files = Arc<HashMap<&'static str, Bytes>>;

async fn file(
    State(files): State<Files>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(body) = files.get(name.as_str()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(range) = headers.get(header::RANGE) else {
        return body.clone().into_response();
    };
    let range = range.to_str().unwrap().strip_prefix("bytes=").unwrap();
    let (from, to) = range.split_once('-').unwrap();
    let (from, to): (usize, usize) = (from.parse().unwrap(), to.parse().unwrap());
    let content_range = format!("bytes {from}-{to}/{}", body.len());
    (
        StatusCode::PARTIAL_CONTENT,
        [(header::CONTENT_RANGE, content_range)],
        body.slice(from..=to),
    )
        .into_response()
}

struct Published {
    pack: PackRef,
    /// `pack_trust_root` of the worker configuration, and the trust file of the server.
    root: Value,
    key: SigningKey,
    /// The only module in it.
    object: Vec<u8>,
}

/// A signed pack with one module compiled by the real Lean, behind HTTP.
async fn publish() -> Published {
    let object = compile("Chain.Base", "def Chain.two : Nat := 2\n");
    let (moved, _) = relocate_group(&[&object], BASE_WINDOW.start).unwrap();
    let key = SigningKey::from_bytes(&[1; 32]);
    let online = SigningKey::from_bytes(&[3; 32]);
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
            data: &moved[0],
        }],
    };
    let built = build_pack(&spec, &[module], None).unwrap();
    let manifest = sign_manifest(&built.manifest, std::slice::from_ref(&key)).unwrap();
    let public = |key: &SigningKey| key.verifying_key().to_bytes();
    let root = json!({
        "version": 1,
        "base_keys": [hex::encode(public(&key))],
        "base_threshold": 1,
        "extension_keys": [hex::encode(public(&online))],
        "extension_threshold": 1,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let pack = PackRef {
        pack_id: spec.pack_id.into(),
        bao_root: built.outboard.root().to_hex().to_string(),
        size: built.lcas.len() as u64,
        r2_url: format!("{base}/pack"),
        manifest_url: format!("{base}/manifest"),
        manifest_size: manifest.len() as u32,
        outboard_url: format!("{base}/outboard"),
        dictionary_url: None,
        p2p_peers: Vec::new(),
    };
    let files: Files = Arc::new(HashMap::from([
        ("pack", built.lcas.into()),
        ("manifest", manifest.into()),
        ("outboard", built.outboard.encode().into()),
    ]));
    let app = axum::Router::new()
        .route("/{name}", axum::routing::get(file))
        .with_state(files);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Published {
        pack,
        root,
        key,
        object: moved.concat(),
    }
}

/// On Linux in a scope of its own, as the sandbox needs a delegated cgroup.
fn sandboxing(program: &Path) -> Command {
    if !cfg!(target_os = "linux") {
        return Command::new(program);
    }
    let mut command = Command::new("systemd-run");
    command
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(program);
    command
}

fn start_worker(home: &Path, config: &Path) -> Process {
    let mut command = sandboxing(&worker_binary());
    command
        .args(["start", "--config"])
        .arg(config)
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .env("PMEV_WORKER_TOKEN", WORKER_TOKEN);
    Process::spawn(command)
}

/// Polls until `done` returns something. The logs tell why it did not.
async fn until<T>(
    seconds: u64,
    what: &str,
    processes: [&Process; 2],
    mut done: impl AsyncFnMut() -> Option<T>,
) -> T {
    let end = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Some(value) = done().await {
            return value;
        }
        assert!(
            Instant::now() < end,
            "{what}; server:\n{}\nworker:\n{}",
            processes[0].log(),
            processes[1].log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN (a private copy of Lean 4.36.0), \
            PMEV_KPROOF_EXPORT, PMEV_SIEVE and PMEV_REPLAY"]
async fn real_worker_real_lean_real_server() {
    run_full_chain(true).await;
}

/// D46 (Route A): full real server + real worker + real Lean 4.36.0 + real `kproof-export` +
/// real official `kproof-replay` WITHOUT `PMEV_SIEVE`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN (a private copy of Lean 4.36.0), \
            PMEV_KPROOF_EXPORT and PMEV_REPLAY (no PMEV_SIEVE)"]
async fn real_worker_real_lean_real_server_official_only() {
    run_full_chain(false).await;
}

async fn run_full_chain(with_sieve: bool) {
    let published = publish().await;
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    // Next to the test program, on the disk that holds the build: about 600 MB.
    let program = std::env::current_exe().unwrap();
    let central = tempfile::tempdir_in(program.parent().unwrap()).unwrap();
    let modules = [("Chain.Base", &published.object[..])];
    let review = if with_sieve {
        install(
            central.path(),
            "env-v1",
            TOOLCHAIN,
            &modules,
            &published.key,
        )
    } else {
        install_official_only(
            central.path(),
            "env-v1",
            TOOLCHAIN,
            &modules,
            &published.key,
        )
    };
    let trust = dir.path().join("trust.json");
    std::fs::write(&trust, published.root.to_string()).unwrap();
    let pack = serde_json::to_value(&published.pack).unwrap();
    let mut vars = edge_vars(dir.path(), &origin, &pack);
    for (name, file) in [
        ("PM_VERIFY_EDGE_PACK_TRUST_ROOT", &trust),
        ("PM_VERIFY_CENTRAL_REVIEW", &review),
    ] {
        vars.insert(name.into(), file.to_str().unwrap().into());
    }
    let mut command = sandboxing(Path::new(env!("CARGO_BIN_EXE_pmev-server")));
    command.envs(&vars);
    let server = Process::spawn(command);
    let host = Host::new(server.address("L1"), SUBMIT);

    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let text = json!({
        "server_url": format!("http://{}", server.address("edge")),
        "toolchains": { TOOLCHAIN: setting("PMEV_TEST_LEAN") },
        "pack_trust_root": published.root,
        "disk_reserve_gb": 1,
        "yield": { "when_active": false, "pause_on_battery": false, "min_battery_percent": 0 },
        "kproof_export": {
            "program": exporter,
            "sha256": sha256(&exporter),
            "lean_version": "4.36.0",
        },
    });
    std::fs::write(&config, text.to_string()).unwrap();

    let two = "theorem Demo.ok : Chain.two + Chain.two = 4";
    let five = "theorem Demo.bad : Chain.two + Chain.two = 5";
    let base = ["Chain.Base"];
    let good_draft = job("good-draft", DRAFT, two, "rfl", &base);
    let bad_draft = job("bad-draft", DRAFT, five, "rfl", &base);
    let hollow_draft = job("hollow-draft", DRAFT, five, "sorry", &base);
    let good = job("good", FORMAL, two, "rfl", &base);
    let bad = job("bad", FORMAL, five, "rfl", &base);
    for job in [&good_draft, &bad_draft, &hollow_draft, &good, &bad] {
        assert_eq!(host.enqueue(job).await.0, 200);
    }

    let worker = start_worker(home.path(), &config);
    let both = [&server, &worker];
    for (job, expected) in [
        (&good_draft, "passed"),
        (&bad_draft, "failed"),
        (&hollow_draft, "failed"),
    ] {
        let status = until(240, "no verdict on a draft", both, async || {
            let status = judged(&host, job).await;
            (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
        })
        .await;
        let TrustedJobStatus::DraftCompleted {
            outcome, worker_id, ..
        } = &status
        else {
            panic!("{status:?}");
        };
        assert_eq!(outcome, expected, "{status:?}\n{}", worker.log());
        assert_eq!(worker_id.as_deref(), Some(&*edge_worker_id(WORKER_TOKEN)));
    }

    // The certificate of the worker, seen on its way through the center.
    let attachments = dir.path().join("edge").join("attachments");
    let certificate = until(180, "no certificate", both, async || {
        find_certificate(&attachments)
    })
    .await;
    let status = until(400, "no verdict on a good proof", both, async || {
        assert!(!says_passed(&judged(&host, &bad).await));
        let status = judged(&host, &good).await;
        (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
    })
    .await;
    assert!(
        matches!(&status, TrustedJobStatus::Completed { outcome, .. } if outcome == "passed"),
        "{status:?}\n{}",
        server.log()
    );

    // A second member presents that valid certificate as proof of the false statement.
    Node::new(&server, OTHER_TOKEN).deliver(&certificate).await;
    let admin = Host::new(server.address("admin"), ADMIN);
    until(120, "the center did not refuse it", both, async || {
        let (status, metrics) = admin.get("/metrics").await;
        assert_eq!(status, 200);
        metrics
            .contains("pmev_central_reviews_total{result=\"invalid\"} 1\n")
            .then_some(())
    })
    .await;
    let status = judged(&host, &bad).await;
    assert!(
        matches!(status, TrustedJobStatus::Pending { .. }),
        "{status:?}\n{}",
        server.log()
    );
    println!("server:\n{}\nworker:\n{}", server.log(), worker.log());
    assert!(!server.log().contains(WORKER_TOKEN) && !worker.log().contains(WORKER_TOKEN));
}
