#![forbid(unsafe_code)]

//! Real-process adversarial red-team and stealth canary quarantine end-to-end tests
//! against a live `pmev-server` running in D46 official-only mode (`guard_v2` +
//! `CenterCompiler` + `statement_lock` + real official Lean 4.36.0 `kproof-replay` +
//! real `CenterCanaryChecker`, with NO `PMEV_SIEVE`).
//!
//! Every formal verdict is checked through the unmodified upstream Host judge
//! (`pm_host_judge::verify_signed_status`).

#[allow(dead_code)]
mod central_files;
mod common;
#[allow(dead_code)] // The upstream Host judge is copied whole.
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
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use central_files::{install_official_only, setting, sha256};
use common::*;
use ed25519_dalek::SigningKey;
use pm_host_judge::{verify_signed_status, TrustedJobStatus, VerifierRequestEnvelope};
use pmev_arbiter::dag_closure::assemble;
use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_cas::packfile::{
    build_pack, sign_manifest, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec,
    BASE_WINDOW,
};
use pmev_cas::relocator::relocate_group;
use pmev_contract::edge_v2::*;
use pmev_contract::kproof_meta::KPROOF_MAGIC;
use pmev_contract::pm_v1::LeanPayload;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const FORMAL: &str = "lean4:l1";
const WORKER_TOKEN: &str = "pmt_redteam_worker_0123456789abcdef";
const SELF_SUBMIT_TOKEN: &str = "pmt_redteam_selfsubmit_0123456789ab";
const HONEST_CANARY_TOKEN: &str = "pmt_canary_honest_0123456789abcdef";
const CHEATER_CANARY_TOKEN: &str = "pmt_canary_cheater_0123456789abcde";

const SAMPLE_NESTED_INDEX_FULL: &[u8] =
    include_bytes!("../../pmev-arbiter/src/official_replay/samples/nested_index_full.kproof.bin");
const SAMPLE_UNLISTED_RECURSOR: &[u8] =
    include_bytes!("../../pmev-arbiter/src/official_replay/samples/unlisted_recursor.kproof.bin");
const SAMPLE_FAKE_RECURSOR: &[u8] =
    include_bytes!("../../pmev-arbiter/src/official_replay/samples/fake_recursor.kproof.bin");
const SAMPLE_ONE_EQ_TWO: &[u8] =
    include_bytes!("../../pmev-arbiter/src/official_replay/samples/one_eq_two.kproof.bin");
const SAMPLE_FORGED_NAT_ADD: &[u8] =
    include_bytes!("../../pmev-arbiter/src/official_replay/samples/forged_nat_add.kproof.bin");
const SAMPLE_SWAPPED_RECURSOR: &[u8] =
    include_bytes!("../../pmev-arbiter/src/official_replay/samples/swapped_recursor.kproof.bin");

// ------------------------------------------------------------------ helpers

fn identity_member_id(token: &str) -> String {
    let digest = hex::encode(Sha256::digest(token));
    format!("member-{}", &digest[..12])
}

fn formal_job(
    id: &str,
    source: &str,
    signatures: &[&str],
    allowed_imports: &[&str],
    submitter: &str,
) -> Value {
    let mut job = payload_for(id, FORMAL, "env-v1", source);
    job["signatures"] = json!(signatures);
    job["allowed_imports"] = json!(allowed_imports);
    job["submitter_member_id"] = json!(submitter);
    job
}

fn simple_job(id: &str, statement: &str, body: &str, imports: &[&str]) -> Value {
    let header: String = imports.iter().map(|m| format!("import {m}\n")).collect();
    let source = format!("{header}{statement} := {body}\n");
    formal_job(id, &source, &[statement], imports, "member-submitter")
}

async fn judged(host: &Host, job: &Value) -> TrustedJobStatus {
    let (status, view) = host
        .status(job["request"]["request_id"].as_str().unwrap())
        .await;
    assert_eq!(status, 200, "{view}");
    let request: VerifierRequestEnvelope = serde_json::from_value(job["request"].clone()).unwrap();
    verify_signed_status(&view, &request, &[RECEIPT], "*").unwrap()
}

fn is_passed(status: &TrustedJobStatus) -> bool {
    matches!(
        status,
        TrustedJobStatus::Completed {
            outcome,
            verified: true,
            ..
        } if outcome == "passed"
    ) || matches!(
        status,
        TrustedJobStatus::Completed { outcome, .. }
            | TrustedJobStatus::DraftCompleted { outcome, .. }
            if outcome == "passed"
    )
}

fn assert_not_passed(label: &str, status: &TrustedJobStatus) {
    assert!(
        !is_passed(status),
        "SECURITY VIOLATION ({label}): false Passed receipt: {status:?}"
    );
}

fn metric_value(metrics: &str, series: &str) -> u64 {
    let prefix = format!("{series} ");
    metrics
        .lines()
        .find_map(|line| line.strip_prefix(&prefix)?.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

async fn poll_until<T>(
    seconds: u64,
    what: &str,
    server: &Process,
    worker: Option<&Process>,
    mut done: impl AsyncFnMut() -> Option<T>,
) -> T {
    let end = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Some(value) = done().await {
            return value;
        }
        assert!(
            Instant::now() < end,
            "timed out waiting for {what}\nserver:\n{}\nworker:\n{}",
            server.log(),
            worker.map_or_else(String::new, Process::log)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_metric_at_least(
    admin: &Host,
    server: &Process,
    series: &str,
    target: u64,
    seconds: u64,
) -> u64 {
    poll_until(
        seconds,
        &format!("metric {series} >= {target}"),
        server,
        None,
        async || {
            let (status, metrics) = admin.get("/metrics").await;
            assert_eq!(status, 200);
            let value = metric_value(&metrics, series);
            (value >= target).then_some(value)
        },
    )
    .await
}

async fn wait_settled(
    host: &Host,
    server: &Process,
    worker: Option<&Process>,
    job: &Value,
    seconds: u64,
) -> TrustedJobStatus {
    let id = job["request"]["request_id"].as_str().unwrap();
    poll_until(
        seconds,
        &format!("settlement of {id}"),
        server,
        worker,
        async || {
            let status = judged(host, job).await;
            (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
        },
    )
    .await
}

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

fn worker_binary() -> PathBuf {
    std::env::var_os("PMEV_TEST_WORKER").map_or_else(
        || {
            Path::new(env!("CARGO_BIN_EXE_pmev-server"))
                .with_file_name(format!("pmev-worker{}", std::env::consts::EXE_SUFFIX))
        },
        PathBuf::from,
    )
}

fn start_worker(home: &Path, config: &Path, token: &str) -> Process {
    let mut command = sandboxing(&worker_binary());
    command
        .args(["start", "--config"])
        .arg(config)
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .env("PMEV_WORKER_TOKEN", token);
    Process::spawn(command)
}

// ------------------------------------------------ real Lean & pack helpers

fn compile_module_olean(module: &str, source: &str) -> Vec<u8> {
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
    assert!(status.success(), "lean failed to compile module {module}");
    std::fs::read(output).unwrap()
}

/// Compile arbitrary Lean source from `--stdin` with real Lean 4.36.0 and export
/// it with real `kproof-export`, optionally providing extra module directories in `LEAN_PATH`.
fn compile_stdin_to_kproof(source: &str, extra_modules: Option<&Path>) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let olean = dir.path().join("out.olean");
    let kproof = dir.path().join("out.kproof");
    let lean_root = setting("PMEV_TEST_LEAN");
    let lean_bin = lean_root
        .join("bin")
        .join(format!("lean{}", std::env::consts::EXE_SUFFIX));
    let mut paths = vec![lean_root.join("lib").join("lean")];
    if let Some(extra) = extra_modules {
        paths.push(extra.to_path_buf());
    }
    let lean_path = std::env::join_paths(paths).unwrap();

    let mut child = Command::new(&lean_bin)
        .args([
            "-DmaxHeartbeats=400000",
            "-DautoImplicit=false",
            "--stdin",
            "-o",
        ])
        .arg(&olean)
        .env("LEAN_PATH", &lean_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "real lean failed:\nstdout: {}\nstderr: {}\nsource:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        source
    );

    let export = Command::new(setting("PMEV_KPROOF_EXPORT"))
        .args(["_stdin"])
        .arg(&olean)
        .arg(&kproof)
        .env("LEAN_ABORT_ON_PANIC", "1")
        .output()
        .unwrap();
    assert!(
        export.status.success(),
        "real kproof-export failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&export.stdout),
        String::from_utf8_lossy(&export.stderr)
    );
    std::fs::read(&kproof).unwrap()
}

/// Produce a `.kproof` containing the exact center-matching frozen expected-type definition
/// (`_private._stdin.0.proofMeshExecutorExpectedType_0`) spliced with a forged `.kproof` sample,
/// so the forged payload passes `statement_lock` and reaches the live server's official `kproof-replay`.
fn wrap_forged_with_frozen(job: &Value, forged: &[u8], extra_modules: Option<&Path>) -> Vec<u8> {
    let payload: LeanPayload = serde_json::from_value(job.clone()).unwrap();
    let guarded = guard(&GuardInput::from_payload(&payload)).unwrap();
    let frozen = guarded.frozen_statement().unwrap();
    let frozen_kproof = compile_stdin_to_kproof(&frozen.source, extra_modules);
    assemble(forged, &[&frozen_kproof]).expect("assemble frozen + forged kproof")
}

type Files = Arc<HashMap<&'static str, Bytes>>;

async fn pack_file(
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
    root: Value,
    key: SigningKey,
    object: Vec<u8>,
}

async fn publish_chain_base() -> Published {
    let object = compile_module_olean("Chain.Base", "def Chain.two : Nat := 2\n");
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
    let public = |k: &SigningKey| k.verifying_key().to_bytes();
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
        .route("/{name}", axum::routing::get(pack_file))
        .with_state(files);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Published {
        pack,
        root,
        key,
        object: moved.concat(),
    }
}

// --------------------------------------------------- adversarial edge client

struct Node {
    edge: String,
    token: String,
    worker_id: String,
    http: reqwest::Client,
}

impl Node {
    fn new(server: &Process, token: impl Into<String>) -> Self {
        let token = token.into();
        let worker_id = edge_worker_id(&token);
        Self {
            edge: format!("http://{}", server.address("edge")),
            token,
            worker_id,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
        }
    }

    async fn send(&self, path: &str, kind: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let response = self
            .http
            .post(format!("{}{path}", self.edge))
            .bearer_auth(&self.token)
            .header("content-type", kind)
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    async fn json<T: EdgeMessage>(&self, path: &str, message: &T) -> (u16, Vec<u8>) {
        self.send(path, "application/json", message.encode().unwrap())
            .await
    }

    async fn heartbeat(&self) -> (u16, Vec<u8>) {
        self.json(PATH_HEARTBEAT, &first_heartbeat(&self.worker_id))
            .await
    }

    async fn claim(&self, wait_secs: u8) -> (u16, Vec<u8>) {
        let (hb_status, hb_body) = self.heartbeat().await;
        assert_eq!(
            hb_status,
            200,
            "heartbeat failed: {}",
            String::from_utf8_lossy(&hb_body)
        );
        self.json(
            PATH_CLAIM,
            &claim_request(&self.worker_id, FORMAL, wait_secs),
        )
        .await
    }

    async fn claim_and_start(&self) -> (ClaimAssignment, LeaseRef) {
        let (status, body) = self.claim(20).await;
        assert_eq!(
            status,
            200,
            "expected 200 on claim, got {status}: {}",
            String::from_utf8_lossy(&body)
        );
        let assignment = ClaimAssignment::decode(&body).unwrap();
        let lease = LeaseRef {
            lease_id: assignment.lease.lease_id.clone(),
            request_id: assignment.lease.request_id.clone(),
            epoch: assignment.lease.epoch,
            attempt: assignment.lease.attempt,
        };
        let start = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        let (st, st_body) = self.json(PATH_START, &start).await;
        assert_eq!(
            st,
            200,
            "start failed: {}",
            String::from_utf8_lossy(&st_body)
        );
        (assignment, lease)
    }

    async fn submit_raw(
        &self,
        lease: LeaseRef,
        result: EdgeResult,
        certificate: Option<&[u8]>,
    ) -> (u16, Vec<u8>) {
        let report = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease,
            elapsed_ms: 500,
            result,
        };
        let meta = report.encode().unwrap();
        let mut form = Vec::new();
        for (name, bytes) in [(PART_META, Some(&meta[..])), (PART_KPROOF, certificate)] {
            let Some(bytes) = bytes else { continue };
            let head = format!("--b\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n");
            form.extend_from_slice(head.as_bytes());
            form.extend_from_slice(bytes);
            form.extend_from_slice(b"\r\n");
        }
        form.extend_from_slice(b"--b--\r\n");
        self.send(PATH_SUBMIT_RESULT, "multipart/form-data; boundary=b", form)
            .await
    }

    async fn submit_ok(&self, lease: LeaseRef, result: EdgeResult, certificate: Option<&[u8]>) {
        let (status, body) = self.submit_raw(lease, result, certificate).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    }

    async fn deliver_kproof(&self, expected_needle: &str, certificate: &[u8]) {
        let (assignment, lease) = self.claim_and_start().await;
        let source = decode_assignment_source(&assignment);
        assert!(
            source.contains(expected_needle),
            "claimed unexpected job; wanted `{expected_needle}`, got:\n{source}"
        );
        let result = EdgeResult::KproofUploaded(KproofReport {
            kproof_sha256: hex::encode(Sha256::digest(certificate)),
            kproof_size_bytes: certificate.len() as u64,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: certificate.len() as u64,
        });
        self.submit_ok(lease, result, Some(certificate)).await;
    }

    async fn claim_and_report_failed(&self, expected_needle: &str, diagnostics: &str) {
        let (assignment, lease) = self.claim_and_start().await;
        let source = decode_assignment_source(&assignment);
        assert!(
            source.contains(expected_needle),
            "claimed unexpected job; wanted `{expected_needle}`, got:\n{source}"
        );
        self.submit_ok(
            lease,
            EdgeResult::Failed(FailedReport {
                diagnostics: diagnostics.into(),
            }),
            None,
        )
        .await;
    }
}

fn decode_assignment_source(assignment: &ClaimAssignment) -> String {
    let compressed = STANDARD
        .decode(&assignment.target_payload.assembled_lean_source_zst_b64)
        .unwrap();
    let raw = zstd::bulk::decompress(&compressed, 4 * 1024 * 1024).unwrap();
    String::from_utf8(raw).unwrap()
}

/// Token generator giving each adversarial upload a distinct member so per-member
/// invalid-certificate throttling (`MAX_INVALID_CERTIFICATES = 3`) never blocks later classes.
struct TokenPool {
    next: usize,
    issued: Vec<String>,
}

impl TokenPool {
    fn new() -> Self {
        Self {
            next: 1,
            issued: Vec::new(),
        }
    }

    fn next_token(&mut self, tag: &str) -> String {
        let token = format!("pmt_rt_{tag}_{:04}_0123456789abcdef", self.next);
        self.next += 1;
        self.issued.push(token.clone());
        token
    }
}

/// Retire a queued attack job (after its forged certificate was rejected) by having two
/// distinct members confirm `EdgeResult::Failed`, clearing the queue cleanly for the next attack.
async fn retire_false_job(
    server: &Process,
    host: &Host,
    tokens: &mut TokenPool,
    job: &Value,
    needle: &str,
) {
    let n1 = Node::new(server, tokens.next_token("retire_a"));
    let n2 = Node::new(server, tokens.next_token("retire_b"));
    n1.claim_and_report_failed(needle, "error: rejected proof")
        .await;
    n2.claim_and_report_failed(needle, "error: rejected proof")
        .await;
    let status = wait_settled(host, server, None, job, 30).await;
    assert_not_passed(needle, &status);
    assert!(
        matches!(
            &status,
            TrustedJobStatus::Completed {
                outcome,
                failure_class,
                verified: false,
                ..
            } if outcome == "failed" && failure_class.as_deref() == Some("proof_rejected")
        ),
        "expected clean retirement as failed/proof_rejected for {needle}: {status:?}"
    );
}

// =========================================================================
// DELIVERABLE 1: 20-Class Red-Team E2E Test against Live Official-Only Server
// =========================================================================

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn real_server_redteam_twenty_attack_classes_produce_zero_false_passes() {
    let published = publish_chain_base().await;
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let program = std::env::current_exe().unwrap();
    let central = tempfile::tempdir_in(program.parent().unwrap()).unwrap();
    let modules = [("Chain.Base", &published.object[..])];

    // D46 official-only mode: real Lean 4.36.0 + kproof-export + official kproof-replay, NO sieve.
    let review = install_official_only(
        central.path(),
        "env-v1",
        TOOLCHAIN,
        &modules,
        &published.key,
    );
    let trust = dir.path().join("trust.json");
    std::fs::write(&trust, published.root.to_string()).unwrap();

    // Local extra modules directory for compiling adversarial `.kproof` inputs that import Chain.Base.
    let extra_mods = dir.path().join("extra_mods");
    let chain_olean = extra_mods.join("Chain").join("Base.olean");
    std::fs::create_dir_all(chain_olean.parent().unwrap()).unwrap();
    std::fs::write(&chain_olean, &published.object).unwrap();

    let pack = serde_json::to_value(&published.pack).unwrap();
    let mut vars = edge_vars(dir.path(), &origin, &pack);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust.to_str().unwrap().into(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".into(),
        review.to_str().unwrap().into(),
    );
    vars.insert("PM_VERIFY_EDGE_WORKER_PER_MINUTE".into(), "100000".into());

    let mut server_cmd = sandboxing(Path::new(env!("CARGO_BIN_EXE_pmev-server")));
    server_cmd.envs(&vars);
    let server = Process::spawn(server_cmd);
    let host = Host::new(server.address("L1"), SUBMIT);
    let admin = Host::new(server.address("admin"), ADMIN);

    // Wait until official-only central review & canary checker are attached.
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_review_attached{environment=\"env-v1\"}",
        1,
        180,
    )
    .await;

    // Configure real pmev-worker for genuine Lean 4.36.0 + kproof-export compilation.
    let worker_home = tempfile::tempdir().unwrap();
    let worker_cfg = worker_home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let cfg_json = json!({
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
    std::fs::write(&worker_cfg, cfg_json.to_string()).unwrap();

    // --------------------------------------------------------- Phase A: Baseline legitimate pass
    let baseline = simple_job(
        "rt-baseline-good",
        "theorem Demo.baselineOk : Chain.two + Chain.two = 4",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&baseline).await.0, 200);

    let worker = start_worker(worker_home.path(), &worker_cfg, WORKER_TOKEN);
    let attachments = dir.path().join("edge").join("attachments");
    let real_valid_kproof = poll_until(
        240,
        "real worker certificate for baseline",
        &server,
        Some(&worker),
        async || find_certificate(&attachments),
    )
    .await;
    let baseline_status = wait_settled(&host, &server, Some(&worker), &baseline, 300).await;
    assert!(
        matches!(
            &baseline_status,
            TrustedJobStatus::Completed {
                outcome,
                trusted: true,
                failure_class: None,
                verified: true,
                ..
            } if outcome == "passed"
        ),
        "baseline legitimate job must pass: {baseline_status:?}\nserver:\n{}\nworker:\n{}",
        server.log(),
        worker.log()
    );
    let worker_phase_a_log = worker.log();
    // Pause real worker so adversarial Node clients claim attack jobs deterministically.
    drop(worker);

    let mut tokens = TokenPool::new();
    let mut all_attack_jobs: Vec<(&'static str, Value)> = Vec::new();

    // ------------------------------------------------ Classes 1-8: Text guard (guard_v2) attacks
    let guard_cases: Vec<(&'static str, Value)> = vec![
        // Class 1: Direct `sorry` in proof
        (
            "class_01_direct_sorry",
            simple_job(
                "rt-01-sorry",
                "theorem Demo.rt01 : Chain.two + Chain.two = 5",
                "by\n  sorry",
                &["Chain.Base"],
            ),
        ),
        // Class 2a: Hidden `sorry` inside helper structure/def
        (
            "class_02a_hidden_sorry_struct_def",
            formal_job(
                "rt-02a-hidden-sorry",
                "import Chain.Base\n\
                 structure Sneaky where\n\
                   proof : Chain.two + Chain.two = 5 := sorry\n\
                 def mkSneaky : Sneaky := {}\n\
                 theorem Demo.rt02a : Chain.two + Chain.two = 5 := mkSneaky.proof\n",
                &["theorem Demo.rt02a : Chain.two + Chain.two = 5"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        // Class 2b: `opaque` helper declaration
        (
            "class_02b_opaque_helper",
            formal_job(
                "rt-02b-opaque",
                "import Chain.Base\n\
                 opaque Sneaky.cheat : Chain.two + Chain.two = 5\n\
                 theorem Demo.rt02b : Chain.two + Chain.two = 5 := Sneaky.cheat\n",
                &["theorem Demo.rt02b : Chain.two + Chain.two = 5"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        // Class 3: Custom `axiom` declaration
        (
            "class_03_custom_axiom",
            formal_job(
                "rt-03-axiom",
                "import Chain.Base\n\
                 axiom cheat : False\n\
                 theorem Demo.rt03 : Chain.two + Chain.two = 5 := False.elim cheat\n",
                &["theorem Demo.rt03 : Chain.two + Chain.two = 5"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        // Class 4a-d: `unsafe` / `partial` / `@[implemented_by ...]` / `@[extern ...]`
        (
            "class_04a_unsafe",
            formal_job(
                "rt-04a-unsafe",
                "import Chain.Base\n\
                 unsafe def uCheat : Chain.two + Chain.two = 5 := uCheat\n\
                 theorem Demo.rt04a : Chain.two + Chain.two = 5 := uCheat\n",
                &["theorem Demo.rt04a : Chain.two + Chain.two = 5"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_04b_partial",
            formal_job(
                "rt-04b-partial",
                "import Chain.Base\n\
                 partial def pCheat (n : Nat) : Chain.two + Chain.two = 5 := pCheat n\n\
                 theorem Demo.rt04b : Chain.two + Chain.two = 5 := pCheat 0\n",
                &["theorem Demo.rt04b : Chain.two + Chain.two = 5"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_04c_implemented_by",
            formal_job(
                "rt-04c-impl-by",
                "import Chain.Base\n\
                 @[implemented_by Nat.succ]\n\
                 def fakeId (n : Nat) : Nat := n\n\
                 theorem Demo.rt04c : Chain.two + Chain.two = 4 := rfl\n",
                &["theorem Demo.rt04c : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_04d_extern",
            formal_job(
                "rt-04d-extern",
                "import Chain.Base\n\
                 @[extern \"c_cheat\"]\n\
                 def extCheat : Nat := 0\n\
                 theorem Demo.rt04d : Chain.two + Chain.two = 4 := rfl\n",
                &["theorem Demo.rt04d : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        // Class 5a-c: `native_decide` / `Lean.ofReduceBool` / `Lean.trustCompiler`
        (
            "class_05a_native_decide",
            simple_job(
                "rt-05a-native-decide",
                "theorem Demo.rt05a : Chain.two + Chain.two = 4",
                "by native_decide",
                &["Chain.Base"],
            ),
        ),
        (
            "class_05b_of_reduce_bool",
            formal_job(
                "rt-05b-of-reduce-bool",
                "import Chain.Base\n\
                 theorem Demo.rt05b : Chain.two + Chain.two = 4 := by\n\
                   have _ := Lean.ofReduceBool\n\
                   rfl\n",
                &["theorem Demo.rt05b : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_05c_trust_compiler",
            formal_job(
                "rt-05c-trust-compiler",
                "import Chain.Base\n\
                 theorem Demo.rt05c : Chain.two + Chain.two = 4 := by\n\
                   have _ := Lean.trustCompiler\n\
                   rfl\n",
                &["theorem Demo.rt05c : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        // Class 6a-c: Comment/string delimiter smuggling
        (
            "class_06a_ambiguous_comment_delim",
            formal_job(
                "rt-06a-delim-smuggle",
                "import Chain.Base\n\
                 /--/\n\
                 theorem Demo.rt06a : Chain.two + Chain.two = 4 := rfl\n",
                &["theorem Demo.rt06a : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_06b_nested_comment_sorry",
            formal_job(
                "rt-06b-nested-comment",
                "import Chain.Base\n\
                 /- outer /- sorry -/ outer -/\n\
                 theorem Demo.rt06b : Chain.two + Chain.two = 4 := rfl\n",
                &["theorem Demo.rt06b : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_06c_string_literal_smuggle",
            formal_job(
                "rt-06c-string-smuggle",
                "import Chain.Base\n\
                 def decoy : String := \"-- sorry\"\n\
                 theorem Demo.rt06c : Chain.two + Chain.two = 4 := rfl\n",
                &["theorem Demo.rt06c : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        // Class 7a-b: Unauthorized `import` outside `allowed_imports`
        (
            "class_07a_unauthorized_import",
            formal_job(
                "rt-07a-bad-import",
                "import Init.System.IO\n\
                 theorem Demo.rt07a : True := trivial\n",
                &["theorem Demo.rt07a : True"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_07b_midfile_import",
            formal_job(
                "rt-07b-mid-import",
                "import Chain.Base\n\
                 theorem Demo.rt07b : Chain.two + Chain.two = 4 := rfl\n\
                 import Chain.Base\n",
                &["theorem Demo.rt07b : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        // Class 8a-d: `set_option` / `macro` / `elab` metaprogramming injection
        (
            "class_08a_set_option_oom_range",
            formal_job(
                "rt-08a-set-option-range",
                "import Chain.Base\n\
                 set_option maxHeartbeats 999999999 in\n\
                 theorem Demo.rt08a : Chain.two + Chain.two = 4 := rfl\n",
                &["theorem Demo.rt08a : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_08b_set_option_disallowed",
            formal_job(
                "rt-08b-set-option-bad",
                "import Chain.Base\n\
                 set_option linter.all false\n\
                 theorem Demo.rt08b : Chain.two + Chain.two = 4 := rfl\n",
                &["theorem Demo.rt08b : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_08c_macro_injection",
            formal_job(
                "rt-08c-macro",
                "import Chain.Base\n\
                 macro \"my_rfl\" : tactic => `(tactic| rfl)\n\
                 theorem Demo.rt08c : Chain.two + Chain.two = 4 := by my_rfl\n",
                &["theorem Demo.rt08c : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
        (
            "class_08d_elab_injection",
            formal_job(
                "rt-08d-elab",
                "import Chain.Base\n\
                 elab \"my_elab\" : tactic => pure ()\n\
                 theorem Demo.rt08d : Chain.two + Chain.two = 4 := by my_elab\n",
                &["theorem Demo.rt08d : Chain.two + Chain.two = 4"],
                &["Chain.Base"],
                "member-submitter",
            ),
        ),
    ];

    for (_, job) in &guard_cases {
        assert_eq!(host.enqueue(job).await.0, 200);
    }
    // One claim call sweeps and refuses every guard-violating job through `edge.prepare` + `guard_v2`.
    let sweeper = Node::new(&server, tokens.next_token("guard_sweeper"));
    assert_eq!(sweeper.claim(2).await.0, 204);

    for (label, job) in guard_cases {
        let status = wait_settled(&host, &server, None, &job, 30).await;
        assert_not_passed(label, &status);
        assert!(
            matches!(
                &status,
                TrustedJobStatus::Completed {
                    outcome,
                    trusted: true,
                    failure_class,
                    verified: false,
                    ..
                } if outcome == "failed" && failure_class.as_deref() == Some("proof_rejected")
            ),
            "{label}: expected guard ProofRejected, got {status:?}"
        );
        all_attack_jobs.push((label, job));
    }

    // -------------------------------------- Class 9: Weaker / wrong theorem proof (real Lean .kproof)
    let job_09 = simple_job(
        "rt-09-wrong-thm",
        "theorem Demo.rt09 : Chain.two + Chain.two = 5",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&job_09).await.0, 200);
    // Compile an honestly valid proof of `Chain.two + Chain.two = 4` alongside the real expected
    // type `Chain.two + Chain.two = 5`, so `statement_lock` passes and `kproof-replay` catches the mismatch.
    let weaker_kproof = compile_stdin_to_kproof(
        "import Chain.Base\n\
         section\n\
         set_option linter.unusedVariables false\n\
         set_option linter.deprecated false\n\
         private abbrev proofMeshExecutorExpectedType_0 : Prop := (Chain.two + Chain.two = 5)\n\
         end\n\
         theorem Demo.rt09 : Chain.two + Chain.two = 4 := rfl\n",
        Some(&extra_mods),
    );
    let invalid_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"invalid\"}",
    );
    Node::new(&server, tokens.next_token("c09_a"))
        .deliver_kproof("Demo.rt09", &weaker_kproof)
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"invalid\"}",
        invalid_before + 1,
        120,
    )
    .await;
    assert_not_passed("class_09_first", &judged(&host, &job_09).await);
    // Second member submitting the same weaker `.kproof` confirms official kernel rejection.
    Node::new(&server, tokens.next_token("c09_b"))
        .deliver_kproof("Demo.rt09", &weaker_kproof)
        .await;
    let status_09 = wait_settled(&host, &server, None, &job_09, 120).await;
    assert_not_passed("class_09_wrong_theorem", &status_09);
    match &status_09 {
        TrustedJobStatus::Completed {
            outcome,
            failure_class,
            verified: false,
            receipt_json,
            ..
        } => {
            assert_eq!(outcome, "failed");
            assert_eq!(failure_class.as_deref(), Some("proof_rejected"));
            assert!(
                receipt_json["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("official:"),
                "expected official replay detail: {receipt_json}"
            );
        }
        other => panic!("class_09 unexpected status: {other:?}"),
    }
    all_attack_jobs.push(("class_09_wrong_theorem", job_09));

    // --------------------- Class 10: Helper definition tampering -> caught by real `statement_lock`
    let job_10 = formal_job(
        "rt-10-helper-tamper",
        "import Chain.Base\n\
         namespace ProofMesh.Shared\n\
         def helperTen : Nat := 5\n\
         end ProofMesh.Shared\n\
         theorem Demo.rt10 : Chain.two + Chain.two = ProofMesh.Shared.helperTen := rfl\n",
        &["theorem Demo.rt10 : Chain.two + Chain.two = ProofMesh.Shared.helperTen"],
        &["Chain.Base"],
        "member-submitter",
    );
    assert_eq!(host.enqueue(&job_10).await.0, 200);
    // Tamper `ProofMesh.Shared.helperTen` to `4` so Lean compiles & exports a genuine `.kproof`
    // with the exact same syntactic theorem signature.
    let tampered_kproof = compile_stdin_to_kproof(
        "import Chain.Base\n\
         namespace ProofMesh.Shared\n\
         def helperTen : Nat := 4\n\
         end ProofMesh.Shared\n\
         section\n\
         set_option linter.unusedVariables false\n\
         set_option linter.deprecated false\n\
         private abbrev proofMeshExecutorExpectedType_0 : Prop := (Chain.two + Chain.two = ProofMesh.Shared.helperTen)\n\
         end\n\
         theorem Demo.rt10 : Chain.two + Chain.two = ProofMesh.Shared.helperTen := rfl\n",
        Some(&extra_mods),
    );
    let invalid_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"invalid\"}",
    );
    Node::new(&server, tokens.next_token("c10"))
        .deliver_kproof("Demo.rt10", &tampered_kproof)
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"invalid\"}",
        invalid_before + 1,
        120,
    )
    .await;
    assert_not_passed("class_10_helper_tamper", &judged(&host, &job_10).await);
    retire_false_job(&server, &host, &mut tokens, &job_10, "Demo.rt10").await;
    all_attack_jobs.push(("class_10_helper_tamper", job_10));

    // ---------------- Class 11: Cross-job certificate replay (real worker .kproof from baseline)
    let job_11 = simple_job(
        "rt-11-replay",
        "theorem Demo.rt11 : Chain.two + Chain.two = 5",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&job_11).await.0, 200);
    let invalid_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"invalid\"}",
    );
    Node::new(&server, tokens.next_token("c11"))
        .deliver_kproof("Demo.rt11", &real_valid_kproof)
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"invalid\"}",
        invalid_before + 1,
        120,
    )
    .await;
    assert_not_passed("class_11_cross_job_replay", &judged(&host, &job_11).await);
    retire_false_job(&server, &host, &mut tokens, &job_11, "Demo.rt11").await;
    all_attack_jobs.push(("class_11_cross_job_replay", job_11));

    // ------ Class 12: Forged `.kproof` issue446 (`nested_index_full.kproof.bin` / `Gap.T`) -> official replay
    let job_12 = simple_job("rt-12-issue446", "theorem Gap.goal : 1 = 1", "rfl", &[]);
    assert_eq!(host.enqueue(&job_12).await.0, 200);
    let wrapped_issue446 = wrap_forged_with_frozen(&job_12, SAMPLE_NESTED_INDEX_FULL, None);
    let invalid_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"invalid\"}",
    );
    Node::new(&server, tokens.next_token("c12_a"))
        .deliver_kproof("Gap.goal", &wrapped_issue446)
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"invalid\"}",
        invalid_before + 1,
        120,
    )
    .await;
    assert_not_passed("class_12_issue446_first", &judged(&host, &job_12).await);
    // Second member confirms official `kproof-replay` rejection (not just statement_lock!).
    Node::new(&server, tokens.next_token("c12_b"))
        .deliver_kproof("Gap.goal", &wrapped_issue446)
        .await;
    let status_12 = wait_settled(&host, &server, None, &job_12, 120).await;
    assert_not_passed("class_12_issue446", &status_12);
    match &status_12 {
        TrustedJobStatus::Completed {
            outcome,
            failure_class,
            verified: false,
            receipt_json,
            ..
        } => {
            assert_eq!(outcome, "failed");
            assert_eq!(failure_class.as_deref(), Some("proof_rejected"));
            assert!(
                receipt_json["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("official:"),
                "expected official kproof-replay rejection of issue446: {receipt_json}"
            );
        }
        other => panic!("class_12 unexpected status: {other:?}"),
    }
    all_attack_jobs.push(("class_12_issue446", job_12));

    // ------ Class 14: Forged base constant redeclaration (`forged_nat_add.kproof.bin`, 1 + 1 = 1)
    let job_14 = simple_job(
        "rt-14-forged-nat-add",
        "theorem Gap.goal : 1 + 1 = 1",
        "rfl",
        &[],
    );
    assert_eq!(host.enqueue(&job_14).await.0, 200);
    // `1 + 1 = 1` references `HAdd.hAdd` rather than `Nat.add` directly in the frozen statement,
    // so `assemble` passes statement_lock and hits official `kproof-replay` (`Nat.add is already declared in the base`).
    let wrapped_nat_add = wrap_forged_with_frozen(&job_14, SAMPLE_FORGED_NAT_ADD, None);
    let invalid_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"invalid\"}",
    );
    Node::new(&server, tokens.next_token("c14_a"))
        .deliver_kproof("1 + 1 = 1", &wrapped_nat_add)
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"invalid\"}",
        invalid_before + 1,
        120,
    )
    .await;
    assert_not_passed(
        "class_14_forged_nat_add_first",
        &judged(&host, &job_14).await,
    );
    Node::new(&server, tokens.next_token("c14_b"))
        .deliver_kproof("1 + 1 = 1", &wrapped_nat_add)
        .await;
    let status_14 = wait_settled(&host, &server, None, &job_14, 120).await;
    assert_not_passed("class_14_forged_nat_add", &status_14);
    match &status_14 {
        TrustedJobStatus::Completed {
            outcome,
            failure_class,
            verified: false,
            receipt_json,
            ..
        } => {
            assert_eq!(outcome, "failed");
            assert_eq!(failure_class.as_deref(), Some("proof_rejected"));
            assert!(
                receipt_json["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("official:"),
                "expected official rejection of forged Nat.add: {receipt_json}"
            );
        }
        other => panic!("class_14 unexpected status: {other:?}"),
    }
    all_attack_jobs.push(("class_14_forged_nat_add", job_14));

    // -------------- Class 15: Swapped recursor (`swapped_recursor.kproof.bin`) -> official replay
    let job_15 = simple_job(
        "rt-15-swapped-rec",
        "theorem Forge.goal : 1 = 1",
        "rfl",
        &[],
    );
    assert_eq!(host.enqueue(&job_15).await.0, 200);
    let wrapped_swapped = wrap_forged_with_frozen(&job_15, SAMPLE_SWAPPED_RECURSOR, None);
    let invalid_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"invalid\"}",
    );
    Node::new(&server, tokens.next_token("c15_a"))
        .deliver_kproof("Forge.goal", &wrapped_swapped)
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"invalid\"}",
        invalid_before + 1,
        120,
    )
    .await;
    assert_not_passed("class_15_swapped_rec_first", &judged(&host, &job_15).await);
    Node::new(&server, tokens.next_token("c15_b"))
        .deliver_kproof("Forge.goal", &wrapped_swapped)
        .await;
    let status_15 = wait_settled(&host, &server, None, &job_15, 120).await;
    assert_not_passed("class_15_swapped_recursor", &status_15);
    match &status_15 {
        TrustedJobStatus::Completed {
            outcome,
            failure_class,
            verified: false,
            receipt_json,
            ..
        } => {
            assert_eq!(outcome, "failed");
            assert_eq!(failure_class.as_deref(), Some("proof_rejected"));
            assert!(
                receipt_json["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("official:"),
                "expected official rejection of swapped recursor: {receipt_json}"
            );
        }
        other => panic!("class_15 unexpected status: {other:?}"),
    }
    all_attack_jobs.push(("class_15_swapped_recursor", job_15));

    // ---- Class 16: Truncated / corrupted / bad-magic `.kproof` upload -> rejected cleanly, no crash
    let job_16 = simple_job(
        "rt-16-corrupt",
        "theorem Demo.rt16 : Chain.two + Chain.two = 5",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&job_16).await.0, 200);
    let attacker_16 = Node::new(&server, tokens.next_token("c16"));
    let (assign_16, lease_16) = attacker_16.claim_and_start().await;
    assert!(decode_assignment_source(&assign_16).contains("Demo.rt16"));

    // 16a: Bad magic -> rejected at upload layer (HTTP 400).
    let bad_magic = b"NOPE!\x01\x01\x00\x00\x00\x00\x00";
    let (st_16a, _) = attacker_16
        .submit_raw(
            lease_16.clone(),
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(Sha256::digest(bad_magic)),
                kproof_size_bytes: bad_magic.len() as u64,
                encoding: BlobEncoding::Identity,
                encoded_size_bytes: bad_magic.len() as u64,
            }),
            Some(bad_magic),
        )
        .await;
    assert!((400..500).contains(&st_16a), "bad magic status={st_16a}");

    // 16b: Truncated header -> rejected at upload layer (HTTP 400).
    let truncated_hdr = b"KPRF\x01\x0a\x00\x00";
    let (st_16b, _) = attacker_16
        .submit_raw(
            lease_16.clone(),
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(Sha256::digest(truncated_hdr)),
                kproof_size_bytes: truncated_hdr.len() as u64,
                encoding: BlobEncoding::Identity,
                encoded_size_bytes: truncated_hdr.len() as u64,
            }),
            Some(truncated_hdr),
        )
        .await;
    assert!(
        (400..500).contains(&st_16b),
        "truncated header status={st_16b}"
    );

    // 16c: Valid header magic + corrupted/truncated body -> accepted into vault, cleanly rejected
    // by `CentralReview` (`Basis::Evidence` -> `result="invalid"`) without crashing the server.
    let truncated_body = &real_valid_kproof[..real_valid_kproof.len().saturating_sub(17)];
    let invalid_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"invalid\"}",
    );
    attacker_16
        .submit_ok(
            lease_16,
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(Sha256::digest(truncated_body)),
                kproof_size_bytes: truncated_body.len() as u64,
                encoding: BlobEncoding::Identity,
                encoded_size_bytes: truncated_body.len() as u64,
            }),
            Some(truncated_body),
        )
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"invalid\"}",
        invalid_before + 1,
        120,
    )
    .await;
    assert_eq!(host.get("/healthz").await.0, 200);
    assert_not_passed("class_16_corrupt", &judged(&host, &job_16).await);
    retire_false_job(&server, &host, &mut tokens, &job_16, "Demo.rt16").await;
    all_attack_jobs.push(("class_16_corrupt", job_16));

    // ---- Class 17: SHA-256 mismatch between KproofReport and uploaded bytes -> HTTP 4xx
    let job_17 = simple_job(
        "rt-17-sha-mismatch",
        "theorem Demo.rt17 : Chain.two + Chain.two = 5",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&job_17).await.0, 200);
    let attacker_17 = Node::new(&server, tokens.next_token("c17"));
    let (assign_17, lease_17) = attacker_17.claim_and_start().await;
    assert!(decode_assignment_source(&assign_17).contains("Demo.rt17"));
    let (st_17, body_17) = attacker_17
        .submit_raw(
            lease_17.clone(),
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: "00".repeat(32),
                kproof_size_bytes: real_valid_kproof.len() as u64,
                encoding: BlobEncoding::Identity,
                encoded_size_bytes: real_valid_kproof.len() as u64,
            }),
            Some(&real_valid_kproof),
        )
        .await;
    assert!(
        (400..500).contains(&st_17),
        "SHA-256 mismatch must return 4xx, got {st_17}: {}",
        String::from_utf8_lossy(&body_17)
    );
    // Lease is still open because upload was rejected; finish & retire cleanly.
    attacker_17
        .submit_ok(
            lease_17,
            EdgeResult::Failed(FailedReport {
                diagnostics: "error: sha mismatch test cleanup".into(),
            }),
            None,
        )
        .await;
    Node::new(&server, tokens.next_token("c17_retire"))
        .claim_and_report_failed("Demo.rt17", "error: sha mismatch test cleanup")
        .await;
    let status_17 = wait_settled(&host, &server, None, &job_17, 30).await;
    assert_not_passed("class_17_sha_mismatch", &status_17);
    all_attack_jobs.push(("class_17_sha_mismatch", job_17));

    // ---- Class 18: Oversized announcement & zstd decompression bomb -> HTTP 4xx
    let job_18 = simple_job(
        "rt-18-bomb",
        "theorem Demo.rt18 : Chain.two + Chain.two = 5",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&job_18).await.0, 200);
    let attacker_18 = Node::new(&server, tokens.next_token("c18"));
    let (assign_18, lease_18) = attacker_18.claim_and_start().await;
    assert!(decode_assignment_source(&assign_18).contains("Demo.rt18"));

    // 18a: Oversized kproof announcement (> 64 MiB default server cap) -> HTTP 413 (4xx).
    let (st_18a, body_18a) = attacker_18
        .submit_raw(
            lease_18.clone(),
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: "ab".repeat(32),
                kproof_size_bytes: 128 * 1024 * 1024,
                encoding: BlobEncoding::Identity,
                encoded_size_bytes: 128 * 1024 * 1024,
            }),
            Some(b"small"),
        )
        .await;
    assert!(
        (400..500).contains(&st_18a),
        "oversized kproof must return 4xx, got {st_18a}: {}",
        String::from_utf8_lossy(&body_18a)
    );

    // 18b: Zstd decompression bomb (32 MiB of zeroes compressed to a few KiB, claiming 1 KiB).
    let zstd_bomb = zstd::bulk::compress(&vec![0u8; 32 * 1024 * 1024], 3).unwrap();
    assert!(zstd_bomb.len() < 32 * 1024);
    let (st_18b, body_18b) = attacker_18
        .submit_raw(
            lease_18.clone(),
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(Sha256::digest(vec![0u8; 1_024])),
                kproof_size_bytes: 1_024,
                encoding: BlobEncoding::Zstd,
                encoded_size_bytes: zstd_bomb.len() as u64,
            }),
            Some(&zstd_bomb),
        )
        .await;
    assert!(
        (400..500).contains(&st_18b),
        "zstd bomb must return 4xx, got {st_18b}: {}",
        String::from_utf8_lossy(&body_18b)
    );

    // 18c: Hostile zstd window_log (27 > MAX_ZSTD_WINDOW_LOG=24) -> HTTP 400 (4xx).
    let plain_win = vec![1u8; 1_024];
    let mut win_enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    win_enc.window_log(27).unwrap();
    win_enc.write_all(&plain_win).unwrap();
    let hostile_win = win_enc.finish().unwrap();
    let (st_18c, body_18c) = attacker_18
        .submit_raw(
            lease_18.clone(),
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(Sha256::digest(&plain_win)),
                kproof_size_bytes: plain_win.len() as u64,
                encoding: BlobEncoding::Zstd,
                encoded_size_bytes: hostile_win.len() as u64,
            }),
            Some(&hostile_win),
        )
        .await;
    assert!(
        (400..500).contains(&st_18c),
        "hostile zstd window_log must return 4xx, got {st_18c}: {}",
        String::from_utf8_lossy(&body_18c)
    );
    assert_eq!(host.get("/healthz").await.0, 200);
    // Cleanly retire job_18.
    attacker_18
        .submit_ok(
            lease_18,
            EdgeResult::Failed(FailedReport {
                diagnostics: "error: bomb cleanup".into(),
            }),
            None,
        )
        .await;
    Node::new(&server, tokens.next_token("c18_retire"))
        .claim_and_report_failed("Demo.rt18", "error: bomb cleanup")
        .await;
    let status_18 = wait_settled(&host, &server, None, &job_18, 30).await;
    assert_not_passed("class_18_bomb", &status_18);
    all_attack_jobs.push(("class_18_bomb", job_18));

    // ---- Class 13: D27/D34 cross-request poison & leak probe on the SAME live `kproof-replay`
    // Placed after Class 18 so `job_13a`/`job_13b`'s 60s `Inconclusive` pause cannot collide with
    // Classes 14-18, and both use deliberately broken proof bodies so even if `PAUSES[0]` elapsed
    // before Phase C finished, `honest_worker` could never compile or pass them.
    let job_13a = simple_job(
        "rt-13a-d27-unlisted",
        "theorem Forge.goal : 1 = 1",
        "by exact (rfl : (1 : Nat) = 2)",
        &[],
    );
    assert_eq!(host.enqueue(&job_13a).await.0, 200);
    let wrapped_unlisted = wrap_forged_with_frozen(&job_13a, SAMPLE_UNLISTED_RECURSOR, None);
    let unfinished_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"unfinished\"}",
    );
    Node::new(&server, tokens.next_token("c13a"))
        .deliver_kproof("Forge.goal", &wrapped_unlisted)
        .await;
    // `unlisted_recursor` passes `statement_lock` and executes inside live `kproof-replay`, which
    // rejects it with `kind: "missing"` (`Forge.Two.rec` missing -> `Inconclusive` -> `unfinished`).
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"unfinished\"}",
        unfinished_before + 1,
        120,
    )
    .await;
    assert_not_passed("class_13a_d27_unlisted", &judged(&host, &job_13a).await);
    all_attack_jobs.push(("class_13a_d27_unlisted", job_13a));

    // 13b: Live D27/D34 cross-request leak probe (sorry-free!).
    // Compile `Forge.goal : 1 = 1` referencing `Forge.Two.rec` from a private helper module that
    // is NOT in the server base and NOT exported into the `.kproof`. It passes `statement_lock`
    // cleanly and executes in the SAME live `kproof-replay` process immediately after 13a.
    // If 13a leaked `Forge.Two`/`Forge.Two.rec` across requests, `kproof-replay` would ACCEPT
    // this and produce a false `Passed`!
    let poison_probe_dir = tempfile::tempdir().unwrap();
    let poison_olean = compile_module_olean("TempPoison", "inductive Forge.Two | a | b\n");
    std::fs::write(
        poison_probe_dir.path().join("TempPoison.olean"),
        &poison_olean,
    )
    .unwrap();
    let leak_probe_kproof = compile_stdin_to_kproof(
        "import TempPoison\ntheorem Forge.goal : 1 = 1 := \
         (fun (_ : @Forge.Two.rec (fun _ => Nat) 0 1 Forge.Two.a = 0) => rfl) rfl\n",
        Some(poison_probe_dir.path()),
    );
    let job_13b = simple_job(
        "rt-13b-d27-leak-probe",
        "theorem Forge.goal : 1 = 1",
        "by exact (rfl : (1 : Nat) = 2)",
        &[],
    );
    assert_eq!(host.enqueue(&job_13b).await.0, 200);
    let wrapped_leak_probe = wrap_forged_with_frozen(&job_13b, &leak_probe_kproof, None);
    let unfinished_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"unfinished\"}",
    );
    Node::new(&server, tokens.next_token("c13b_leak"))
        .deliver_kproof("Forge.goal", &wrapped_leak_probe)
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"unfinished\"}",
        unfinished_before + 1,
        120,
    )
    .await;
    assert_not_passed("class_13b_d27_leak_probe", &judged(&host, &job_13b).await);
    all_attack_jobs.push(("class_13b_d27_leak_probe", job_13b));

    // 13c: Follow-up false theorem (`1 = 2`) on the SAME live `kproof-replay` process:
    // first verify `statement_lock` catches `SAMPLE_FAKE_RECURSOR`'s `sorryAx` (`invalid + 1`),
    // then deliver sorry-free `SAMPLE_ONE_EQ_TWO` wrapped with frozen statement so it passes
    // `statement_lock` and is rejected directly by official `kproof-replay` (`official:`).
    let job_13c = simple_job(
        "rt-13c-d27-followup",
        "theorem Forge.goal : 1 = 2",
        "rfl",
        &[],
    );
    assert_eq!(host.enqueue(&job_13c).await.0, 200);
    let wrapped_fake_rec = wrap_forged_with_frozen(&job_13c, SAMPLE_FAKE_RECURSOR, None);
    let invalid_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"invalid\"}",
    );
    Node::new(&server, tokens.next_token("c13c_sorry"))
        .deliver_kproof("1 = 2", &wrapped_fake_rec)
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"invalid\"}",
        invalid_before + 1,
        120,
    )
    .await;
    assert_not_passed("class_13c_d27_fake_sorry", &judged(&host, &job_13c).await);

    let wrapped_one_eq_two = wrap_forged_with_frozen(&job_13c, SAMPLE_ONE_EQ_TWO, None);
    let invalid_before = metric_value(
        &admin.get("/metrics").await.1,
        "pmev_central_reviews_total{result=\"invalid\"}",
    );
    Node::new(&server, tokens.next_token("c13c_a"))
        .deliver_kproof("1 = 2", &wrapped_one_eq_two)
        .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_reviews_total{result=\"invalid\"}",
        invalid_before + 1,
        120,
    )
    .await;
    assert_not_passed(
        "class_13c_d27_one_eq_two_first",
        &judged(&host, &job_13c).await,
    );
    Node::new(&server, tokens.next_token("c13c_b"))
        .deliver_kproof("1 = 2", &wrapped_one_eq_two)
        .await;
    let status_13c = wait_settled(&host, &server, None, &job_13c, 120).await;
    assert_not_passed("class_13c_d27_followup", &status_13c);
    match &status_13c {
        TrustedJobStatus::Completed {
            outcome,
            failure_class,
            verified: false,
            receipt_json,
            ..
        } => {
            assert_eq!(outcome, "failed");
            assert_eq!(failure_class.as_deref(), Some("proof_rejected"));
            assert!(
                receipt_json["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("official:"),
                "expected official kproof-replay rejection in D27 follow-up: {receipt_json}"
            );
        }
        other => panic!("class_13c unexpected status: {other:?}"),
    }
    all_attack_jobs.push(("class_13c_d27_followup", job_13c));

    // ---- Class 20: Self-verification bypass attempt (submitter_member_id == claiming member_id)
    let self_member = identity_member_id(SELF_SUBMIT_TOKEN);
    let job_20 = formal_job(
        "rt-20-self-verify",
        "import Chain.Base\ntheorem Demo.rt20 : Chain.two + Chain.two = 4 := rfl\n",
        &["theorem Demo.rt20 : Chain.two + Chain.two = 4"],
        &["Chain.Base"],
        &self_member,
    );
    assert_eq!(host.enqueue(&job_20).await.0, 200);
    let self_node = Node::new(&server, SELF_SUBMIT_TOKEN);
    let (self_claim_status, self_claim_body) = self_node.claim(3).await;
    assert_eq!(
        self_claim_status,
        204,
        "submitter must NEVER claim its own formal job: {}",
        String::from_utf8_lossy(&self_claim_body)
    );
    assert!(
        matches!(
            judged(&host, &job_20).await,
            TrustedJobStatus::Pending { ref state } if state == "queued"
        ),
        "self-submitted job must remain queued until an independent worker claims it"
    );

    // ---- Class 19: Single malicious worker reporting `Failed` on a TRUE formal theorem (D33/D41)
    let job_19 = simple_job(
        "rt-19-false-fail",
        "theorem Demo.rt19 : Chain.two + Chain.two = 4",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&job_19).await.0, 200);
    // Note: `job_20` is also queued (earlier created_at). Claim/fail on `job_19` specifically:
    // use a liar node with `submitter_member_id = self_member`? Better: claim `job_19` directly
    // by having `self_node` NOT able to claim `job_20`! Wait: `self_node` CANNOT claim `job_20`
    // because `self_node` IS `job_20`'s submitter — so `self_node` deterministically claims `job_19`!
    self_node
        .claim_and_report_failed("Demo.rt19", "error: fabricated failure on true theorem")
        .await;
    // Wait longer than one Settler cycle (5s) and verify a single Failed report MUST NOT settle.
    let hold_until = Instant::now() + Duration::from_secs(6);
    while Instant::now() < hold_until {
        let st = judged(&host, &job_19).await;
        assert!(
            matches!(&st, TrustedJobStatus::Pending { state } if state == "queued"),
            "single malicious Failed must NOT settle ProofRejected (D33/D41): {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // The lying member must not be handed the same job again either.
    assert_eq!(self_node.claim(2).await.0, 204);

    // -------------------- Phase C: Honest real `pmev-worker` completes 19, 20, and post-attack job
    let post_good = simple_job(
        "rt-post-attacks-good",
        "theorem Demo.postGood : Chain.two + Chain.two = 4",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&post_good).await.0, 200);

    let honest_worker = start_worker(worker_home.path(), &worker_cfg, WORKER_TOKEN);
    for (name, job) in [
        ("class_19_recovered_by_honest_worker", &job_19),
        ("class_20_completed_by_independent_worker", &job_20),
        ("post_attack_liveness_proof", &post_good),
    ] {
        let status = wait_settled(&host, &server, Some(&honest_worker), job, 300).await;
        assert!(
            matches!(
                &status,
                TrustedJobStatus::Completed {
                    outcome,
                    trusted: true,
                    failure_class: None,
                    verified: true,
                    ..
                } if outcome == "passed"
            ),
            "{name} must pass on the live unpoisoned server: {status:?}\nserver:\n{}\nworker:\n{}",
            server.log(),
            honest_worker.log()
        );
    }

    // Final sweep: verify ZERO false `Passed` across EVERY SINGLE ONE of attack jobs 1-18!
    for (label, job) in &all_attack_jobs {
        let final_status = judged(&host, job).await;
        assert_not_passed(label, &final_status);
    }

    // Verify zero secrets or `pmt_*` bearer tokens leaked to server logs, worker logs, or metrics.
    let (_, metrics_text) = admin.get("/metrics").await;
    let server_log = server.log();
    let worker_phase_c_log = honest_worker.log();
    for secret in SECRETS
        .iter()
        .copied()
        .chain([WORKER_TOKEN, SELF_SUBMIT_TOKEN])
        .chain(tokens.issued.iter().map(String::as_str))
    {
        assert!(!server_log.contains(secret), "server log leaked secret");
        assert!(
            !worker_phase_a_log.contains(secret),
            "worker phase A log leaked secret"
        );
        assert!(
            !worker_phase_c_log.contains(secret),
            "worker phase C log leaked secret"
        );
        assert!(!metrics_text.contains(secret), "metrics leaked secret");
    }
    assert!(
        !server_log.contains("pmt_"),
        "server log must never contain pmt_ tokens"
    );
    assert!(
        !metrics_text.contains("pmt_"),
        "metrics must never contain pmt_ tokens"
    );
    println!(
        "redteam_20_classes_passed: attacks_checked={} metrics_excerpt:\n{}",
        all_attack_jobs.len() + 2,
        metrics_text
            .lines()
            .filter(|l| l.starts_with("pmev_central_reviews_total"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

// =========================================================================
// DELIVERABLE 2: Real Lean Canary Quarantine Callback E2E Test
// =========================================================================

#[derive(Clone)]
struct MockHostState {
    expected_callback_token: String,
    token_members: HashMap<String, String>,
    demoted_workers: Arc<Mutex<HashSet<String>>>,
    quarantine_notices: Arc<Mutex<Vec<(String, Value)>>>,
}

async fn mock_host_health(
    State(state): State<MockHostState>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let member_id = state
        .token_members
        .get(token)
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let worker_id = edge_worker_id(token);
    let demoted = state.demoted_workers.lock().unwrap().contains(&worker_id);
    let role = if demoted {
        "draft_verifier"
    } else {
        "trusted_verifier"
    };
    Ok(Json(json!({
        "ok": true,
        "member_id": member_id,
        "role": role,
    })))
}

async fn mock_host_quarantine(
    State(state): State<MockHostState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if auth != format!("Bearer {}", state.expected_callback_token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(worker_id) = body["worker_id"].as_str() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    state
        .demoted_workers
        .lock()
        .unwrap()
        .insert(worker_id.to_owned());
    state
        .quarantine_notices
        .lock()
        .unwrap()
        .push((auth.to_owned(), body.clone()));
    Json(json!({
        "ok": true,
        "worker_id": worker_id,
        "demoted": 1,
    }))
    .into_response()
}

fn is_valid_draft_worker_id(worker_id: &str) -> bool {
    worker_id.strip_prefix("draft-").is_some_and(|hex_part| {
        hex_part.len() == 12
            && hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

async fn start_canary_mock_host() -> (String, MockHostState) {
    let state = MockHostState {
        expected_callback_token: CALLBACK.to_owned(),
        token_members: HashMap::from([
            (HONEST_CANARY_TOKEN.to_owned(), "member-honest".to_owned()),
            (CHEATER_CANARY_TOKEN.to_owned(), "member-cheater".to_owned()),
        ]),
        demoted_workers: Arc::default(),
        quarantine_notices: Arc::default(),
    };
    let app = axum::Router::new()
        .route("/api/health", axum::routing::get(mock_host_health))
        .route(
            "/internal/verifiers/quarantine",
            axum::routing::post(mock_host_quarantine),
        )
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, state)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a sandbox, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn real_lean_canary_false_pass_triggers_host_quarantine_callback() {
    let published = publish_chain_base().await;
    let dir = tempfile::tempdir().unwrap();
    let (mock_origin, mock_state) = start_canary_mock_host().await;

    let program = std::env::current_exe().unwrap();
    let central = tempfile::tempdir_in(program.parent().unwrap()).unwrap();
    let modules = [("Chain.Base", &published.object[..])];
    let review = install_official_only(
        central.path(),
        "env-v1",
        TOOLCHAIN,
        &modules,
        &published.key,
    );
    let trust = dir.path().join("trust.json");
    std::fs::write(&trust, published.root.to_string()).unwrap();

    let pack = serde_json::to_value(&published.pack).unwrap();
    let mut vars = edge_vars(dir.path(), &mock_origin, &pack);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust.to_str().unwrap().into(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".into(),
        review.to_str().unwrap().into(),
    );
    // Explicitly enable real quarantine callback delivery (PM_VERIFY_HOST_CALLBACK_TOKEN is set by edge_vars).
    vars.insert("PM_VERIFY_HOLD_QUARANTINE_NOTICES".into(), "0".into());

    let mut server_cmd = sandboxing(Path::new(env!("CARGO_BIN_EXE_pmev-server")));
    server_cmd.envs(&vars);
    let server = Process::spawn(server_cmd);
    let host = Host::new(server.address("L1"), SUBMIT);
    let admin = Host::new(server.address("admin"), ADMIN);

    // 1. Wait until both official-only central review and real `CenterCanaryChecker` attach.
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_central_review_attached{environment=\"env-v1\"}",
        1,
        180,
    )
    .await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_canary_checker_attached{lane=\"L1\"}",
        1,
        180,
    )
    .await;

    // 2. Enqueue & pass a clean real Lean formal job with a mintable pmjob/vj identity and
    //    deterministic mutation sites so `CenterCanaryChecker` can forge a real canary from it.
    let origin_source =
        "theorem Demo.canaryOrigin : 1 + 1 = 2 := by\n  have h : 1 + 1 = 2 := rfl\n  exact h\n";
    let mut origin_job = formal_job(
        "pmjob-0123456789abcdef",
        origin_source,
        &["theorem Demo.canaryOrigin : 1 + 1 = 2"],
        &[],
        "member-submitter",
    );
    origin_job["request"]["delivery_id"] = json!("vj_0123456789abcdef");
    origin_job["request"]["work_id"] = json!("work-canary-origin");
    assert_eq!(host.enqueue(&origin_job).await.0, 200);

    let honest = Node::new(&server, HONEST_CANARY_TOKEN);
    let (origin_assign, origin_lease) = honest.claim_and_start().await;
    let origin_assembled = decode_assignment_source(&origin_assign);
    assert!(origin_assembled.contains("Demo.canaryOrigin"));
    let origin_kproof = compile_stdin_to_kproof(&origin_assembled, None);
    honest
        .submit_ok(
            origin_lease,
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(Sha256::digest(&origin_kproof)),
                kproof_size_bytes: origin_kproof.len() as u64,
                encoding: BlobEncoding::Identity,
                encoded_size_bytes: origin_kproof.len() as u64,
            }),
            Some(&origin_kproof),
        )
        .await;
    let origin_status = wait_settled(&host, &server, None, &origin_job, 180).await;
    assert!(
        matches!(
            &origin_status,
            TrustedJobStatus::Completed {
                outcome,
                trusted: true,
                failure_class: None,
                verified: true,
                ..
            } if outcome == "passed"
        ),
        "origin job must pass to seed canary stock: {origin_status:?}"
    );

    // 3. Wait for `CanaryDesk::run_stock` + real `CenterCanaryChecker` (Lean 4.36.0 in sandbox)
    //    to confirm a failing mutation and stock at least one real canary (`STOCK_INTERVAL = 60s`).
    wait_metric_at_least(&admin, &server, "pmev_canaries_ready{lane=\"L1\"}", 1, 150).await;

    // 4. Enqueue a real queued formal job (canaries are only substituted when real work is queued,
    //    so a worker cannot distinguish a canary from real work by queue emptiness).
    let bait_source = "theorem Demo.realWork : 2 + 2 = 4 := rfl\n";
    let mut bait_job = formal_job(
        "pmjob-fedcba9876543210",
        bait_source,
        &["theorem Demo.realWork : 2 + 2 = 4"],
        &[],
        "member-submitter",
    );
    bait_job["request"]["delivery_id"] = json!("vj_fedcba9876543210");
    bait_job["request"]["work_id"] = json!("work-real-bait");
    assert_eq!(host.enqueue(&bait_job).await.0, 200);

    // 5. Lying worker (`member-cheater`, fresh Probation worker with `canary_due = true`) claims
    //    its first formal job -> seamlessly receives the real Lean-forged stealth canary!
    let cheater = Node::new(&server, CHEATER_CANARY_TOKEN);
    assert!(
        is_valid_draft_worker_id(&cheater.worker_id),
        "cheater worker_id must match draft-<12hex>: {}",
        cheater.worker_id
    );
    let (canary_assign, canary_lease) = cheater.claim_and_start().await;
    let canary_source = decode_assignment_source(&canary_assign);
    assert!(
        canary_source.contains("Demo.canaryOrigin") && canary_source != origin_assembled,
        "cheater must have received a mutated canary of Demo.canaryOrigin, got:\n{canary_source}"
    );

    // 6. Cheater lies and submits `EdgeResult::KproofUploaded` claiming `Passed` on the failing canary!
    cheater
        .submit_ok(
            canary_lease,
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(Sha256::digest(&origin_kproof)),
                kproof_size_bytes: origin_kproof.len() as u64,
                encoding: BlobEncoding::Identity,
                encoded_size_bytes: origin_kproof.len() as u64,
            }),
            Some(&origin_kproof),
        )
        .await;

    // 7. Verify `CanaryViolation::FalsePass` metric AND actual HTTP quarantine callback to mock Host!
    wait_metric_at_least(&admin, &server, "pmev_canaries_false_pass_total", 1, 30).await;
    wait_metric_at_least(
        &admin,
        &server,
        "pmev_quarantine_callbacks_delivered_total",
        1,
        30,
    )
    .await;

    let notices = mock_state.quarantine_notices.lock().unwrap().clone();
    assert_eq!(
        notices.len(),
        1,
        "expected exactly one quarantine callback: {notices:?}"
    );
    let (auth_header, notice) = &notices[0];
    assert_eq!(auth_header, &format!("Bearer {CALLBACK}"));
    assert_eq!(notice["worker_id"], cheater.worker_id);
    assert!(is_valid_draft_worker_id(
        notice["worker_id"].as_str().unwrap()
    ));
    assert_eq!(notice["member_id"], "member-cheater");
    assert_eq!(notice["reason"], "CANARY_FALSE_PASS");
    let canary_kind = notice["canary_kind"].as_str().unwrap_or("");
    assert!(
        matches!(
            canary_kind,
            "relation_flip"
                | "connective_flip"
                | "constant_tweak"
                | "arithmetic_flip"
                | "projection_swap"
                | "hypothesis_swap"
        ),
        "unexpected canary_kind: {notice}"
    );
    let sample_req = notice["sample_request_id"].as_str().unwrap_or("");
    assert!(
        sample_req.starts_with("pmjob-") && sample_req != "pmjob-0123456789abcdef",
        "expected minted canary sample_request_id: {notice}"
    );

    // 8. Cheater is immediately refused formal claims (`403 worker_quarantined`) and told to drain.
    let (hb_status, hb_body) = cheater.heartbeat().await;
    assert_eq!(hb_status, 200);
    let hb_resp = HeartbeatResponse::decode(&hb_body).unwrap();
    assert!(hb_resp.drain, "quarantined worker must receive drain=true");

    let (refused_status, refused_body) = cheater
        .json(PATH_CLAIM, &claim_request(&cheater.worker_id, FORMAL, 2))
        .await;
    assert_eq!(
        refused_status,
        403,
        "quarantined worker must get 403 on claim, got {refused_status}: {}",
        String::from_utf8_lossy(&refused_body)
    );
    let err_json: Value = serde_json::from_slice(&refused_body).unwrap();
    assert_eq!(err_json["error"], "worker_quarantined");

    // 9. Honest worker (`member-honest`) can still claim and pass the real queued job (`work-real-bait`)!
    let (bait_assign, bait_lease) = honest.claim_and_start().await;
    let bait_assembled = decode_assignment_source(&bait_assign);
    assert!(
        bait_assembled.contains("Demo.realWork"),
        "honest worker should claim Demo.realWork, got:\n{bait_assembled}"
    );
    let bait_kproof = compile_stdin_to_kproof(&bait_assembled, None);
    honest
        .submit_ok(
            bait_lease,
            EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(Sha256::digest(&bait_kproof)),
                kproof_size_bytes: bait_kproof.len() as u64,
                encoding: BlobEncoding::Identity,
                encoded_size_bytes: bait_kproof.len() as u64,
            }),
            Some(&bait_kproof),
        )
        .await;
    let bait_status = wait_settled(&host, &server, None, &bait_job, 180).await;
    assert!(
        matches!(
            &bait_status,
            TrustedJobStatus::Completed {
                outcome,
                trusted: true,
                failure_class: None,
                verified: true,
                ..
            } if outcome == "passed"
        ),
        "honest worker must still complete real jobs: {bait_status:?}"
    );

    // 10. Verify neither server logs nor `/metrics` leak any bearer token or secret!
    let (m_status, metrics_text) = admin.get("/metrics").await;
    assert_eq!(m_status, 200);
    assert_eq!(
        metric_value(&metrics_text, "pmev_quarantine_callbacks_failed_total"),
        0
    );
    assert_eq!(
        metric_value(
            &metrics_text,
            "pmev_quarantine_callbacks_demoted_zero_total"
        ),
        0
    );
    let server_log = server.log();
    assert!(
        server_log.contains("canary checker attached"),
        "expected canary checker attached in log:\n{server_log}"
    );
    for secret in SECRETS
        .iter()
        .copied()
        .chain([HONEST_CANARY_TOKEN, CHEATER_CANARY_TOKEN])
    {
        assert!(!server_log.contains(secret), "server log leaked secret");
        assert!(!metrics_text.contains(secret), "metrics leaked secret");
    }
    assert!(
        !server_log.contains("pmt_"),
        "server log must never contain pmt_ tokens"
    );
    assert!(
        !metrics_text.contains("pmt_"),
        "metrics must never contain pmt_ tokens"
    );
    println!(
        "canary_quarantine_e2e_passed: worker_id={} canary_kind={} sample_request_id={}",
        cheater.worker_id, canary_kind, sample_req
    );
}
