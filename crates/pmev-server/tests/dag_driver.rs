//! End-to-end integration tests for `DagDriver` (DAG-L2 center sealing, D39 closure
//! review, crash recovery, D29 overall deadline, and Settler coexistence).

mod common;

use common::*;
use pmev_arbiter::receipt_signer::ReceiptSigner;
use pmev_contract::edge_v2::NatType;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{FailureClass, InternalJobState, Outcome, Receipt};
use pmev_contract::tier::MemoryTier;
use pmev_scheduler::dag_l2::{
    module_task_id, Certificate, Plan, Progress, DAG_CAPABILITY, MODULE_CAPABILITY,
};
use pmev_server::app::lane_signer;
use pmev_server::config::{ConnectionLimits, LaneConfig, Secret};
use pmev_server::dag_api::{router, DagLane};
use pmev_server::dag_driver::{
    generate_seal_source, module_relative_base, signature_constant_name, ClosureReviewRequest,
    ClosureVerdict, CompileError, CompiledModule, CompiledSeal, DagClosureReviewer, DagCompiler,
    DagDriver, DagDriverConfig, DefinitionCompileRequest, SealCompileRequest,
    StatementCompileRequest,
};
use pmev_server::http_util::serve;
use pmev_server::internal_api::StoreGates;
use pmev_server::metrics::Metrics;
use pmev_store::{
    ClaimFilter, NewDag, NewJob, Store, StoreOptions, Submission, WorkerProfile, WorkerReport,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};

const TOKEN: &str = "e2e-dag-driver-token-0123456789abcdef";
const LANE: &str = "DAG_L2";
const ENV: &str = "env-dag";
const DEFS_SRC: &str = "def Big.two : Nat := 2\n";

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn lane_config(state: &Path) -> LaneConfig {
    let l1 = config(&vars(state)).lanes.remove(0);
    LaneConfig {
        id: LANE.into(),
        lane: LeanLane::DagL2,
        capability: DAG_CAPABILITY.into(),
        environment: ENV.into(),
        submit_token: Secret::new(TOKEN).unwrap(),
        canonical_worker_id: Some("dag-center".into()),
        ..l1
    }
}

fn make_signer(state: &Path) -> ReceiptSigner {
    lane_signer(state, &lane_config(state)).unwrap()
}

fn register_worker(store: &Store, worker_id: &str, member_id: &str, now: u64) {
    let profile = WorkerProfile {
        worker_id: worker_id.into(),
        member_id: member_id.into(),
        display_name: None,
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        zram_cap_mb: 0,
        cpu_logical_cores: 8,
        nat_type: NatType::Cone,
        uplink_kbps: 20_000,
        isp_region_tag: "test".into(),
        iroh_node_id: None,
    };
    store.register_worker(profile, now).unwrap();
}

fn proof_module(name: &str, deps: &[&str]) -> (Value, String) {
    let sig = format!("theorem {name}.main : Big.two = 2");
    let src = format!("{sig} := rfl\n");
    let module = json!({
        "module_name": name,
        "role": "proof",
        "source_sha256": sha(src.as_bytes()),
        "deps": deps,
        "imports": ["Init"],
        "signatures": [sig],
    });
    (module, src)
}

/// 3-module chain: `Big.Defs` (definitions) -> `Big.A` (proof) -> `Big.Root` (proof).
fn chain_manifest() -> (String, BTreeMap<String, String>) {
    let defs = json!({
        "module_name": "Big.Defs",
        "role": "definitions",
        "source_sha256": sha(DEFS_SRC.as_bytes()),
        "imports": ["Init"],
    });
    let (mod_a, src_a) = proof_module("Big.A", &["Big.Defs"]);
    let (mod_root, src_root) = proof_module("Big.Root", &["Big.A"]);
    let manifest = json!({
        "schema_version": 1,
        "root": "Big.Root",
        "modules": [defs, mod_a, mod_root],
    })
    .to_string();
    let sources = BTreeMap::from([
        (sha(DEFS_SRC.as_bytes()), DEFS_SRC.to_owned()),
        (sha(src_a.as_bytes()), src_a),
        (sha(src_root.as_bytes()), src_root),
    ]);
    (manifest, sources)
}

/// 4-module diamond: `Big.Defs` -> (`Big.A`, `Big.B`) -> `Big.Root`.
fn diamond_manifest() -> (String, BTreeMap<String, String>) {
    let defs = json!({
        "module_name": "Big.Defs",
        "role": "definitions",
        "source_sha256": sha(DEFS_SRC.as_bytes()),
        "imports": ["Init"],
    });
    let (mod_a, src_a) = proof_module("Big.A", &["Big.Defs"]);
    let (mod_b, src_b) = proof_module("Big.B", &["Big.Defs"]);
    let (mod_root, src_root) = proof_module("Big.Root", &["Big.A", "Big.B"]);
    let manifest = json!({
        "schema_version": 1,
        "root": "Big.Root",
        "modules": [defs, mod_a, mod_b, mod_root],
    })
    .to_string();
    let sources = BTreeMap::from([
        (sha(DEFS_SRC.as_bytes()), DEFS_SRC.to_owned()),
        (sha(src_a.as_bytes()), src_a),
        (sha(src_b.as_bytes()), src_b),
        (sha(src_root.as_bytes()), src_root),
    ]);
    (manifest, sources)
}

/// Single proof module (no definitions): useful to verify D29 queue-time immunity.
fn single_proof_manifest() -> (String, BTreeMap<String, String>) {
    let sig = "theorem Solo.Root.main : True";
    let src = "theorem Solo.Root.main : True := trivial\n";
    let root = json!({
        "module_name": "Solo.Root",
        "role": "proof",
        "source_sha256": sha(src.as_bytes()),
        "deps": [],
        "imports": ["Init"],
        "signatures": [sig],
    });
    let manifest = json!({
        "schema_version": 1,
        "root": "Solo.Root",
        "modules": [root],
    })
    .to_string();
    let sources = BTreeMap::from([(sha(src.as_bytes()), src.to_owned())]);
    (manifest, sources)
}

fn enqueue_dag_direct(
    store: &Store,
    request_id: &str,
    manifest: &str,
    sources: &BTreeMap<String, String>,
    now: u64,
) {
    let plan = Plan::parse(manifest).unwrap();
    plan.check_sources(sources).unwrap();
    let raw_payload = payload_for(request_id, DAG_CAPABILITY, ENV, manifest);
    let request = serde_json::from_value(raw_payload["request"].clone()).unwrap();
    let envelope = serde_json::to_string(&request).unwrap();
    let root = plan.root();
    let payload = pmev_contract::pm_v1::LeanPayload {
        request,
        source: manifest.to_owned(),
        signatures: root.signatures.clone(),
        allowed_imports: None,
        required_modules: BTreeSet::new(),
        target_module: Some(root.module_name.clone()),
        allow_sorry: false,
        submitter_member_id: Some("member-submitter".into()),
    };
    store
        .enqueue_dag(
            NewDag {
                job: NewJob {
                    lane_id: LANE.into(),
                    payload,
                    request_envelope: Some(envelope),
                    schedule: Default::default(),
                },
                sources: sources.values().cloned().collect(),
                progress: Progress::new(&plan).to_json(),
            },
            now,
        )
        .unwrap();
}

/// Claims a waiting `lean4:dag-module` job, starts it, writes a deterministic raw `.kproof`
/// into `state_dir/edge/attachments/<sha256>`, and submits `WorkerReport::KproofUploaded`.
fn edge_complete_module_with_kproof(
    store: &Store,
    state_dir: &Path,
    worker_id: &str,
    request_id: Option<&str>,
    raw_kproof_bytes: &[u8],
    now: u64,
) -> String {
    let claimed = store
        .claim(
            ClaimFilter {
                lane_id: LANE.into(),
                worker_id: worker_id.into(),
                capabilities: vec![MODULE_CAPABILITY.into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV.into()],
                start_ttl_ms: 60_000,
                trusted: false,
                memory_cap_mb: 8_192,
                request_id: request_id.map(str::to_owned),
            },
            now,
        )
        .unwrap()
        .expect("expected a ready lean4:dag-module job");
    let lease = claimed.lease;
    store
        .start(&lease.lease_ref(), worker_id, 120_000, now)
        .unwrap();
    let kproof_sha = sha(raw_kproof_bytes);
    let cert_dir = state_dir.join("edge").join("attachments");
    fs::create_dir_all(&cert_dir).unwrap();
    fs::write(cert_dir.join(&kproof_sha), raw_kproof_bytes).unwrap();
    store
        .submit(
            Submission {
                lease: lease.lease_ref(),
                worker_id: worker_id.into(),
                digest: sha(format!("submit-{}-{}", lease.request_id, kproof_sha).as_bytes()),
                report: WorkerReport::KproofUploaded {
                    sha256: kproof_sha,
                    size_bytes: raw_kproof_bytes.len() as u64,
                },
            },
            now,
        )
        .unwrap();
    lease.request_id
}

fn edge_fail_module(
    store: &Store,
    worker_id: &str,
    request_id: Option<&str>,
    report: WorkerReport,
    now: u64,
) -> String {
    let claimed = store
        .claim(
            ClaimFilter {
                lane_id: LANE.into(),
                worker_id: worker_id.into(),
                capabilities: vec![MODULE_CAPABILITY.into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV.into()],
                start_ttl_ms: 60_000,
                trusted: true,
                memory_cap_mb: 8_192,
                request_id: request_id.map(str::to_owned),
            },
            now,
        )
        .unwrap()
        .expect("expected a ready lean4:dag-module job");
    let lease = claimed.lease;
    store
        .start(&lease.lease_ref(), worker_id, 120_000, now)
        .unwrap();
    store
        .submit(
            Submission {
                lease: lease.lease_ref(),
                worker_id: worker_id.into(),
                digest: sha(format!("fail-{}", lease.request_id).as_bytes()),
                report,
            },
            now,
        )
        .unwrap();
    lease.request_id
}

// ---------------------------------------------------------------------------
// Deterministic test doubles for `DagCompiler` and `DagClosureReviewer`
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RecordingCompiler {
    compiled_defs: Mutex<Vec<String>>,
    compiled_seals: Mutex<Vec<(String, Vec<PathBuf>)>>,
}

impl DagCompiler for RecordingCompiler {
    fn compile_definition(
        &self,
        req: DefinitionCompileRequest,
    ) -> Result<CompiledModule, CompileError> {
        self.compiled_defs
            .lock()
            .unwrap()
            .push(req.module_name.clone());
        let rel = format!("{}.olean", module_relative_base(&req.module_name)?);
        let olean_bytes = format!("olean:def:{}", req.module_name).into_bytes();
        let public_olean_blake3 = blake3::hash(&olean_bytes).to_hex().to_string();
        let raw_kproof_bytes = format!("KPRF\x01def:{}", req.module_name).into_bytes();
        Ok(CompiledModule {
            olean_files: BTreeMap::from([(rel, olean_bytes)]),
            public_olean_blake3,
            raw_kproof_bytes,
            source_for_edge: req.assembled_source,
        })
    }

    fn compile_seal(&self, req: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
        self.compiled_seals
            .lock()
            .unwrap()
            .push((req.module_name.clone(), req.upstream_olean_dirs.clone()));
        let rel = format!("{}.olean", module_relative_base(&req.module_name)?);
        let seal_source = generate_seal_source(&req.imports, &req.deps, &req.signatures)?;
        let olean_bytes = format!("olean:seal:{}", req.module_name).into_bytes();
        let public_olean_blake3 = blake3::hash(&olean_bytes).to_hex().to_string();
        let seal_kproof_bytes = format!("KPRF\x01seal:{}", req.module_name).into_bytes();
        Ok(CompiledSeal {
            olean_files: BTreeMap::from([(rel, olean_bytes)]),
            public_olean_blake3,
            seal_kproof_bytes,
            seal_source,
            theorem_type_digests: req.expected_theorem_type_digests,
        })
    }

    fn compile_statement(&self, req: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
        Ok(format!("KPRF\x01stmt:{}", sha(req.frozen_source.as_bytes())).into_bytes())
    }
}

type VerdictFn = Box<dyn Fn(&ClosureReviewRequest) -> ClosureVerdict + Send + Sync>;
type ObservedUpstreams = BTreeMap<String, (Vec<String>, Vec<String>)>;

struct ScriptedReviewer {
    calls: Mutex<Vec<String>>,
    observed_upstreams: Mutex<ObservedUpstreams>,
    decide: VerdictFn,
}

impl ScriptedReviewer {
    fn new(
        decide: impl Fn(&ClosureReviewRequest) -> ClosureVerdict + Send + Sync + 'static,
    ) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            observed_upstreams: Mutex::new(BTreeMap::new()),
            decide: Box::new(decide),
        }
    }

    fn pass_all() -> Self {
        Self::new(|req| {
            let theorems: BTreeMap<String, String> = req
                .module_payload
                .signatures
                .iter()
                .map(|sig| {
                    let name = signature_constant_name(sig).unwrap().to_owned();
                    let digest = sha(format!("type-digest:{name}").as_bytes());
                    (name, digest)
                })
                .collect();
            let closure_sha256 = sha(format!(
                "closure:{}:{}",
                req.module_name, req.submitted_kproof_sha256
            )
            .as_bytes());
            ClosureVerdict::Passed {
                closure_sha256,
                theorem_type_digests: theorems,
                raw_module_kproof_sha256: req.submitted_kproof_sha256.clone(),
            }
        })
    }
}

impl DagClosureReviewer for ScriptedReviewer {
    fn review_closure(&self, req: ClosureReviewRequest) -> ClosureVerdict {
        self.calls.lock().unwrap().push(req.module_name.clone());
        self.observed_upstreams.lock().unwrap().insert(
            req.module_name.clone(),
            (
                req.upstream_definitions
                    .iter()
                    .map(|d| d.module_name.clone())
                    .collect(),
                req.upstream_proofs
                    .iter()
                    .map(|p| p.module_name.clone())
                    .collect(),
            ),
        );
        (self.decide)(&req)
    }
}

fn parse_receipt_from_status(store: &Store, signer: &ReceiptSigner, request_id: &str) -> Receipt {
    let status = store
        .job_status(LANE, request_id)
        .unwrap()
        .expect("outer DAG job must be visible in job_status");
    let signed = status
        .view
        .signed
        .expect("settled DAG job must carry a signed receipt");
    assert!(
        signer.verify(&signed),
        "signed receipt failed lane signer verification"
    );
    assert!(mac_is_valid(
        RECEIPT,
        &json!({
            "payload": signed.payload,
            "mac": signed.mac,
            "kid": signed.kid,
        })
    ));
    serde_json::from_str(&signed.payload).unwrap()
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multi_module_dag_end_to_end_passes_with_verified_receipt_and_hides_modules() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    register_worker(&store, "draft-0123456789ab", "member-worker", now);

    // Mount real HTTP `DagLane` router alongside `DagDriver`.
    let lane_cfg = lane_config(dir.path());
    let lane = DagLane::new(
        &lane_cfg,
        store.clone(),
        StoreGates::default(),
        Duration::from_secs(10),
        Default::default(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(serve(
        listener,
        router(lane),
        ConnectionLimits::default(),
        stop_rx,
    ));
    let host = Host::new(addr, TOKEN);

    let (manifest, sources) = chain_manifest();
    let raw_payload = payload_for("dag-pass-1", DAG_CAPABILITY, ENV, &manifest);
    let submit_body = json!({
        "request": raw_payload["request"],
        "manifest": manifest,
        "sources": sources,
        "submitter_member_id": "member-submitter",
    });
    let (code, ack) = host.post("/v1/enqueue-dag", &submit_body).await;
    assert_eq!((code, &ack["status"]), (200, &json!("enqueued")));

    let compiler = Arc::new(RecordingCompiler::default());
    let reviewer = Arc::new(ScriptedReviewer::pass_all());
    let wake = Arc::new(Notify::new());
    let metrics = Arc::new(Metrics::default());
    let clock = Arc::new(AtomicU64::new(now));
    let clock_ref = clock.clone();
    let driver = DagDriver::new(
        DagDriverConfig {
            dispatch_scope: Some("test-scope".into()),
            ..DagDriverConfig::new(LANE, ENV)
        },
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        compiler.clone(),
        reviewer.clone(),
        metrics,
        wake.clone(),
    )
    .unwrap()
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)));

    // Pass 1: compiles Big.Defs and dispatches Big.A.
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(
        compiler.compiled_defs.lock().unwrap().as_slice(),
        ["Big.Defs"]
    );
    assert!(compiler.compiled_seals.lock().unwrap().is_empty());

    // Edge worker completes Big.A.
    let mod_a_id = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01raw-module-a",
        now + 100,
    );
    // `/v1/status` MUST hide `lean4:dag-module` jobs (D30)!
    assert!(store.job_status(LANE, &mod_a_id).unwrap().is_none());
    assert_eq!(host.status(&mod_a_id).await.0, 404);
    // Persisted dispatch bundle for Big.A must include Big.Defs as a `SourceModule`.
    let bundle_a = driver
        .load_dispatch_bundle("dag-pass-1", &mod_a_id)
        .unwrap()
        .expect("dispatch bundle for Big.A");
    assert_eq!(bundle_a.module_name, "Big.A");
    assert_eq!(bundle_a.source_modules.len(), 1);
    assert_eq!(bundle_a.source_modules[0].module, "Big.Defs");

    // Before the D39 conclusion, only the exact live order is usable.
    let mut payload = store.load_payload(LANE, &mod_a_id).unwrap();
    assert!(payload.submitter_member_id.is_some());
    assert!(driver.checked_dispatch(&payload, "test-scope").is_err());
    // Match Store::leased_payload, preserving the submitter only in the center.
    payload.submitter_member_id = None;
    assert_eq!(
        driver.checked_dispatch(&payload, "test-scope").unwrap(),
        bundle_a
    );
    assert!(driver
        .checked_dispatch(&payload, "other-toolchain")
        .is_err());
    let mut swapped = payload.clone();
    swapped.request.request_id = "dag-different".into();
    assert!(driver.checked_dispatch(&swapped, "test-scope").is_err());
    swapped = payload.clone();
    swapped.source.push_str("\n-- stale");
    assert!(driver.checked_dispatch(&swapped, "test-scope").is_err());
    let dir_a = driver.dag_dir("dag-pass-1");
    let dispatch_path = dir_a
        .join("dispatch")
        .join(format!("{}.json", sha(mod_a_id.as_bytes())));
    let original = std::fs::read(&dispatch_path).unwrap();
    for variant in ["missing", "swap", "digest", "drop", "other-parent"] {
        let mut changed = bundle_a.clone();
        match variant {
            "swap" => changed.module_name = "Big.Root".into(),
            "digest" => changed.source_modules[0].expected_public_olean_blake3 = "0".repeat(64),
            "drop" => changed.source_modules.clear(),
            "other-parent" => changed.parent_request_id = "other".into(),
            _ => {}
        }
        if variant == "missing" {
            std::fs::remove_file(&dispatch_path).unwrap();
        } else {
            std::fs::write(&dispatch_path, serde_json::to_vec(&changed).unwrap()).unwrap();
        }
        assert!(
            driver.checked_dispatch(&payload, "test-scope").is_err(),
            "{variant}"
        );
    }
    std::fs::write(&dispatch_path, original).unwrap();
    let defs = dir_a
        .join("modules")
        .join(sha(b"Big.Defs"))
        .join("olean/Big");
    let hidden = defs.join("Defs.olean.private");
    std::fs::write(&hidden, b"unapproved").unwrap();
    assert!(driver.checked_dispatch(&payload, "test-scope").is_err());
    std::fs::remove_file(hidden).unwrap();
    assert!(driver.checked_dispatch(&payload, "test-scope").is_ok());

    // Pass 2: reviews Big.A closure, compiles Big.A seal, retires Big.A, dispatches Big.Root.
    clock.store(now + 200, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(driver.checked_dispatch(&payload, "test-scope").is_err());
    assert_eq!(
        store.job(LANE, &mod_a_id).unwrap().unwrap().state,
        InternalJobState::Exhausted
    );
    assert!(store.job_status(LANE, &mod_a_id).unwrap().is_none());
    {
        let seals = compiler.compiled_seals.lock().unwrap();
        assert_eq!(seals.len(), 1);
        assert_eq!(seals[0].0, "Big.A");
        assert_eq!(seals[0].1.len(), 1, "Big.A seal gets Big.Defs olean dir");
    }

    // Edge worker completes Big.Root.
    let mod_root_id = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01raw-module-root",
        now + 300,
    );
    assert!(store.job_status(LANE, &mod_root_id).unwrap().is_none());
    assert_eq!(host.status(&mod_root_id).await.0, 404);
    // Dispatch bundle for Big.Root must carry Big.Defs AND Big.A seal in topological order!
    let bundle_root = driver
        .load_dispatch_bundle("dag-pass-1", &mod_root_id)
        .unwrap()
        .expect("dispatch bundle for Big.Root");
    let bundle_names: Vec<&str> = bundle_root
        .source_modules
        .iter()
        .map(|s| s.module.as_str())
        .collect();
    assert_eq!(bundle_names, ["Big.Defs", "Big.A"]);

    // Pass 3: D39 full-closure review of Big.Root closes DAG directly without sealing root,
    // signs Passed receipt via lane ReceiptSigner, and retires Big.Root.
    clock.store(now + 400, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    // Root module was NOT sealed (D39 direct closure).
    assert_eq!(compiler.compiled_seals.lock().unwrap().len(), 1);
    // Reviewer saw full transitive upstream defs + proofs when reviewing Big.Root.
    {
        let upstreams = reviewer.observed_upstreams.lock().unwrap();
        assert_eq!(
            upstreams.get("Big.Root"),
            Some(&(vec!["Big.Defs".into()], vec!["Big.A".into()]))
        );
    }
    // Both module jobs are retired and carry zero receipts / remain 404 on `/v1/status`.
    for mod_id in [&mod_a_id, &mod_root_id] {
        assert_eq!(
            store.job(LANE, mod_id).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
        assert!(store.job_status(LANE, mod_id).unwrap().is_none());
        assert_eq!(host.status(mod_id).await.0, 404);
    }

    // Verify outer DAG `/v1/status` receipt cryptographically!
    let (status_code, view) = host.status("dag-pass-1").await;
    assert_eq!((status_code, &view["state"]), (200, &json!("completed")));
    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-pass-1");
    assert_eq!(receipt.capability, DAG_CAPABILITY);
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert_eq!(receipt.failure_class, None);
    assert!(receipt.trusted);
    assert_eq!(receipt.worker_id, "dag-center");
    assert_eq!(receipt.content_sha256, sha(manifest.as_bytes()));

    let _ = stop_tx.send(true);
}

#[test]
fn proof_rejection_on_intermediate_module_stops_downstream_and_settles_failed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    register_worker(&store, "draft-0123456789ab", "member-worker-1", now);
    register_worker(&store, "draft-fedcba987654", "member-worker-2", now);

    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-rej-closure", &manifest, &sources, now);
    enqueue_dag_direct(&store, "dag-rej-edge", &manifest, &sources, now);

    // Case A: Closure reviewer rejects Big.A on `dag-rej-closure`.
    let compiler = Arc::new(RecordingCompiler::default());
    let reviewer = Arc::new(ScriptedReviewer::new(|req| {
        if req.module_name == "Big.A" {
            ClosureVerdict::Rejected {
                detail: "both kernels rejected Big.A".into(),
            }
        } else {
            panic!(
                "downstream module {} must never be reviewed",
                req.module_name
            );
        }
    }));
    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        compiler.clone(),
        reviewer,
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();

    assert_eq!(driver.pass().unwrap(), 2);

    // Submit Big.A for `dag-rej-closure` from member-worker-1 (first untrusted rejection).
    let rec_a = store.dag(LANE, "dag-rej-closure").unwrap().unwrap();
    let plan = Plan::parse(&manifest).unwrap();
    let prog_a = Progress::from_json(&plan, &rec_a.progress).unwrap();
    let order_a = prog_a.order(&plan, "Big.A").unwrap();
    let mod_a_closure = module_task_id(&rec_a.payload, &order_a);
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        Some(&mod_a_closure),
        b"KPRF\x01bad-a-1",
        now + 100,
    );

    // Submit Big.A for `dag-rej-edge` with confirmed edge failure.
    let rec_b = store.dag(LANE, "dag-rej-edge").unwrap().unwrap();
    let prog_b = Progress::from_json(&plan, &rec_b.progress).unwrap();
    let order_b = prog_b.order(&plan, "Big.A").unwrap();
    let mod_a_edge = module_task_id(&rec_b.payload, &order_b);
    edge_fail_module(
        &store,
        "draft-0123456789ab",
        Some(&mod_a_edge),
        WorkerReport::Failed {
            detail: "elaboration failed".into(),
            confirmations: 1,
        },
        now + 100,
    );

    // Pass 2: `dag-rej-edge` settles immediately (confirmed in Store); `dag-rej-closure`
    // MUST NOT fail on member-worker-1 alone (D33 / Audit CRITICAL #1) — it requeues Big.A!
    assert_eq!(driver.pass().unwrap(), 2);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-rej-closure"]);
    assert_eq!(
        store.job(LANE, &mod_a_closure).unwrap().unwrap().state,
        InternalJobState::Queued
    );

    // Second distinct member (`member-worker-2`) also submits a rejected proof for Big.A.
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-fedcba987654",
        Some(&mod_a_closure),
        b"KPRF\x01bad-a-2",
        now + 200,
    );

    // Pass 3 settles `dag-rej-closure` as Failed/ProofRejected and never dispatches Big.Root!
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    assert!(compiler.compiled_seals.lock().unwrap().is_empty());

    let signer = make_signer(dir.path());
    for (dag_id, mod_id) in [
        ("dag-rej-closure", mod_a_closure),
        ("dag-rej-edge", mod_a_edge),
    ] {
        let receipt = parse_receipt_from_status(&store, &signer, dag_id);
        assert_eq!(receipt.outcome, Outcome::Failed);
        assert_eq!(receipt.failure_class, Some(FailureClass::ProofRejected));
        assert!(receipt.trusted);
        assert_eq!(
            store.job(LANE, &mod_id).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
        // Verify Big.Root was NEVER dispatched.
        let rec = store.dag(LANE, dag_id).unwrap().unwrap();
        let prog = Progress::from_json(&plan, &rec.progress).unwrap();
        assert!(prog.order(&plan, "Big.Root").is_none());
    }
}

#[test]
fn closure_exceeding_256_mib_settles_resource_limit_and_never_passes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    register_worker(&store, "draft-0123456789ab", "member-worker-1", now);
    register_worker(&store, "draft-fedcba987654", "member-worker-2", now);

    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-huge", &manifest, &sources, now);

    let reviewer = Arc::new(ScriptedReviewer::new(|_| ClosureVerdict::ResourceLimit {
        detail: "closure exceeds 256 MiB center review limit".into(),
    }));
    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        reviewer,
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(move || now + 500));

    assert_eq!(driver.pass().unwrap(), 1);
    let mod_a = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01huge-a-1",
        now + 100,
    );
    // Single untrusted worker hitting ResourceLimit disputes & requeues (anti-DoS).
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-huge"]);
    assert_eq!(
        store.job(LANE, &mod_a).unwrap().unwrap().state,
        InternalJobState::Queued
    );

    // Second distinct member confirms ResourceLimit -> settles InfraFault/ResourceLimit.
    let mod_a_2 = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-fedcba987654",
        Some(&mod_a),
        b"KPRF\x01huge-a-2",
        now + 200,
    );
    assert_eq!(mod_a_2, mod_a);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());

    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-huge");
    assert_eq!(receipt.outcome, Outcome::InfraFault);
    assert_eq!(receipt.failure_class, Some(FailureClass::ResourceLimit));
    assert!(!receipt.trusted);
    assert!(receipt
        .detail
        .as_deref()
        .is_some_and(|d| d.contains("256 MiB")));
    assert_eq!(
        store.job(LANE, &mod_a).unwrap().unwrap().state,
        InternalJobState::Exhausted
    );
}

#[test]
fn synthesis_failure_and_kernel_disagreement_settle_environment_fault() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    register_worker(&store, "draft-0123456789ab", "member-worker-1", now);
    register_worker(&store, "draft-fedcba987654", "member-worker-2", now);

    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-synth", &manifest, &sources, now);
    enqueue_dag_direct(&store, "dag-disagree", &manifest, &sources, now);

    let reviewer = Arc::new(ScriptedReviewer::new(|req| {
        if req.parent_request_id == "dag-synth" {
            ClosureVerdict::InvalidCertificate {
                detail: "closure synthesis failed: inconsistent seal".into(),
            }
        } else {
            ClosureVerdict::Inconclusive {
                detail: "the kernels disagree on DAG closure; sieve: accepted; official: rejected"
                    .into(),
            }
        }
    }));
    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        reviewer,
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(move || now + 500));

    assert_eq!(driver.pass().unwrap(), 2);
    let mod1 = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01synth-1",
        now + 100,
    );
    let mod2 = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01disagree-1",
        now + 100,
    );
    // First member: both requeue to another member per D40 / anti-forgery.
    assert_eq!(driver.pass().unwrap(), 2);
    assert_eq!(store.open_dags(LANE, 10).unwrap().len(), 2);

    // Second distinct member also hits InvalidCertificate / Inconclusive -> both settle!
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-fedcba987654",
        Some(&mod1),
        b"KPRF\x01synth-2",
        now + 200,
    );
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-fedcba987654",
        Some(&mod2),
        b"KPRF\x01disagree-2",
        now + 200,
    );
    assert_eq!(driver.pass().unwrap(), 2);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());

    let signer = make_signer(dir.path());
    for (dag_id, mod_id) in [("dag-synth", mod1), ("dag-disagree", mod2)] {
        let receipt = parse_receipt_from_status(&store, &signer, dag_id);
        assert_eq!(receipt.outcome, Outcome::InfraFault);
        assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
        assert!(!receipt.trusted);
        assert_eq!(
            store.job(LANE, &mod_id).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
    }
}

#[test]
fn overall_deadline_expiry_respects_d29_clock_and_retires_inflight_modules() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let t0 = 1_700_000_000_000u64;
    let deadline_ms = 60_000u64;
    register_worker(&store, "draft-0123456789ab", "member-worker", t0);

    // Part A: Proof-only DAG waits in queue past deadline -> MUST NOT expire (D29)!
    let (solo_manifest, solo_sources) = single_proof_manifest();
    enqueue_dag_direct(&store, "dag-timeout", &solo_manifest, &solo_sources, t0);

    let clock = Arc::new(AtomicU64::new(t0));
    let clock_ref = clock.clone();
    let mut cfg = DagDriverConfig::new(LANE, ENV);
    cfg.deadline_ms = deadline_ms;
    let driver = DagDriver::new(
        cfg.clone(),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)));

    // Pass 1 dispatches Solo.Root (still queued, never started).
    assert_eq!(driver.pass().unwrap(), 1);
    // Advance clock well beyond deadline while queued -> still open (D29)!
    clock.store(t0 + deadline_ms * 5, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-timeout"]);

    // Worker claims and starts Solo.Root at `t_start`.
    let t_start = t0 + deadline_ms * 5 + 1_000;
    let claimed = store
        .claim(
            ClaimFilter {
                lane_id: LANE.into(),
                worker_id: "draft-0123456789ab".into(),
                capabilities: vec![MODULE_CAPABILITY.into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV.into()],
                start_ttl_ms: 60_000,
                trusted: false,
                memory_cap_mb: 8_192,
                request_id: None,
            },
            t_start,
        )
        .unwrap()
        .unwrap();
    store
        .start(
            &claimed.lease.lease_ref(),
            "draft-0123456789ab",
            120_000,
            t_start,
        )
        .unwrap();
    let mod_req_id = claimed.lease.request_id.clone();

    // Halfway through deadline: clock starts at `t_start`, still running!
    clock.store(t_start + deadline_ms / 2, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-timeout"]);

    // Deadline expires -> DAG settles as InfraFault/Timeout & retires in-flight module!
    clock.store(t_start + deadline_ms, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());

    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-timeout");
    assert_eq!(receipt.outcome, Outcome::InfraFault);
    assert_eq!(receipt.failure_class, Some(FailureClass::Timeout));
    assert!(!receipt.trusted);
    assert_eq!(
        store.job(LANE, &mod_req_id).unwrap().unwrap().state,
        InternalJobState::Exhausted
    );

    // Part B: Diamond DAG where Big.A faults with ResourceLimit while Big.B is still running;
    // when deadline expires, overall verdict preserves earlier ResourceLimit fault class!
    let t_diamond = t_start + deadline_ms + 1_000;
    clock.store(t_diamond, Ordering::Relaxed);
    let (diamond_manifest, diamond_sources) = diamond_manifest();
    enqueue_dag_direct(
        &store,
        "dag-diamond-exp",
        &diamond_manifest,
        &diamond_sources,
        t_diamond,
    );
    assert_eq!(driver.pass().unwrap(), 1);
    let plan = Plan::parse(&diamond_manifest).unwrap();
    let rec = store.dag(LANE, "dag-diamond-exp").unwrap().unwrap();
    let prog = Progress::from_json(&plan, &rec.progress).unwrap();
    let mod_a = module_task_id(&rec.payload, &prog.order(&plan, "Big.A").unwrap());
    let mod_b = module_task_id(&rec.payload, &prog.order(&plan, "Big.B").unwrap());

    // Big.A hits OOM ResourceLimit; Big.B stays running.
    edge_fail_module(
        &store,
        "draft-0123456789ab",
        Some(&mod_a),
        WorkerReport::OomExceededTier {
            detail: "oom".into(),
            next: pmev_store::ResourceDecision::Finish,
            exclude_member: false,
            state: "{}".into(),
        },
        t_diamond + 100,
    );
    clock.store(t_diamond + 200, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    // Still waiting for in-flight Big.B before deadline!
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-diamond-exp"]);

    // Deadline expires -> settles with earlier ResourceLimit class and retires Big.B!
    clock.store(t_diamond + deadline_ms, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-diamond-exp");
    assert_eq!(receipt.outcome, Outcome::InfraFault);
    assert_eq!(receipt.failure_class, Some(FailureClass::ResourceLimit));
    assert_eq!(
        store.job(LANE, &mod_b).unwrap().unwrap().state,
        InternalJobState::Exhausted
    );
}

#[test]
fn recovery_preflight_checks_pending_scope_without_reissuing_a_completed_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = single_proof_manifest();
    let open = || Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let driver = |store: &Store, env: &str, scope: &str| {
        let mut config = DagDriverConfig::new(LANE, env);
        config.max_open_dags_per_pass = 1;
        config.dispatch_scope = Some(scope.into());
        DagDriver::new(
            config,
            store.clone(),
            make_signer(state),
            state.to_owned(),
            Arc::new(RecordingCompiler::default()),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap()
        .with_clock(Arc::new(move || now + 1000))
    };
    let signed = {
        let store = open();
        register_worker(&store, "draft-0123456789ab", "member-worker", now);
        enqueue_dag_direct(&store, "finished", &manifest, &sources, now);
        let first = driver(&store, ENV, "base-A");
        first.check_recovery().unwrap();
        assert_eq!(first.pass().unwrap(), 1);
        edge_complete_module_with_kproof(
            &store,
            state,
            "draft-0123456789ab",
            None,
            b"KPRF\x01finished",
            now + 1100,
        );
        assert_eq!(first.pass().unwrap(), 1);
        assert_eq!(
            parse_receipt_from_status(&store, &make_signer(state), "finished").outcome,
            Outcome::Passed
        );
        // A terminal DAG does not pin an old environment.
        driver(&store, "other-env", "base-B")
            .check_recovery()
            .unwrap();
        for id in ["pending-one", "pending-two"] {
            enqueue_dag_direct(&store, id, &manifest, &sources, now + 1200);
        }
        store
            .job_status(LANE, "finished")
            .unwrap()
            .unwrap()
            .view
            .signed
            .unwrap()
    };
    let store = open();
    assert!(driver(&store, "other-env", "base-B")
        .check_recovery()
        .is_err());
    let restarted = driver(&store, ENV, "base-A");
    restarted.check_recovery().unwrap();
    for id in ["pending-one", "pending-two"] {
        assert_eq!(restarted.pass().unwrap(), 1);
        let rec = store.dag(LANE, id).unwrap().unwrap();
        let plan = Plan::parse(&rec.payload.source).unwrap();
        assert_eq!(
            Progress::from_json(&plan, &rec.progress)
                .unwrap()
                .running(&plan),
            ["Solo.Root"]
        );
    }
    let previous = store
        .job_status(LANE, "finished")
        .unwrap()
        .unwrap()
        .view
        .signed
        .unwrap();
    assert_eq!(previous, signed);
    assert_eq!(store.lease_history(LANE, "finished").unwrap().len(), 1);

    restarted.check_recovery().unwrap();
    let other = driver(&store, ENV, "base-B");
    let err = other.check_recovery().unwrap_err();
    assert!(err.to_string().contains("base packs"), "{err}");
    let scope = restarted.dag_dir("pending-one").join("order-scope.json");
    let saved = std::fs::read(&scope).unwrap();
    std::fs::remove_file(&scope).unwrap();
    assert!(restarted.check_recovery().is_err());
    std::fs::write(&scope, saved).unwrap();
    restarted.check_recovery().unwrap();

    // Older binaries could persist a proposal now barred by the module policy.
    // Refuse it before any listener or compiler can pick it up on restart.
    let (manifest, mut sources) = chain_manifest();
    let raw = "set_option autoImplicit true\ndef Big.two : Nat := 2\n";
    let old = sha(DEFS_SRC.as_bytes());
    let new = sha(raw.as_bytes());
    sources.remove(&old);
    sources.insert(new.clone(), raw.into());
    enqueue_dag_direct(
        &store,
        "legacy",
        &manifest.replace(&old, &new),
        &sources,
        now + 1400,
    );
    let err = restarted.check_recovery().unwrap_err();
    assert!(err.to_string().contains("module policy"), "{err}");
    assert!(store.lease_history(LANE, "legacy").unwrap().is_empty());
}

#[test]
fn closure_review_rechecks_each_upstream_against_the_dispatched_order() {
    let worker = "draft-0123456789ab";
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    for (name, file, field, change_label) in [
        ("Big.Defs", "raw.kproof", "raw_kproof_sha256", true),
        ("Big.Defs", "raw.kproof", "raw_kproof_sha256", false),
        ("Big.A", "seal.kproof", "seal_kproof_sha256", true),
        ("Big.A", "seal.kproof", "seal_kproof_sha256", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        register_worker(&store, worker, "member-worker", now);
        enqueue_dag_direct(&store, "dag-version", &manifest, &sources, now);
        let reviewer = Arc::new(ScriptedReviewer::pass_all());
        let driver = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            Arc::new(RecordingCompiler::default()),
            reviewer.clone(),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap()
        .with_clock(Arc::new(move || now));
        assert_eq!(driver.pass().unwrap(), 1);
        edge_complete_module_with_kproof(&store, dir.path(), worker, None, b"KPRF\x01a", now);
        assert_eq!(driver.pass().unwrap(), 1);
        edge_complete_module_with_kproof(&store, dir.path(), worker, None, b"KPRF\x01root", now);

        // After root dispatch, replace a transitive definition or direct seal
        // with a different revision and a locally consistent file digest.
        let module = driver
            .dag_dir("dag-version")
            .join("modules")
            .join(sha(name.as_bytes()));
        let path = module.join("meta.json");
        let mut meta: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let other = b"KPRF\x01different-revision";
        fs::write(module.join(file), other).unwrap();
        meta[field] = json!(sha(other));
        if change_label {
            meta["artifact_sha256"] = json!(sha(other));
        }
        fs::write(path, serde_json::to_vec(&meta).unwrap()).unwrap();

        assert_eq!(driver.pass().unwrap(), 1);
        assert_eq!(reviewer.calls.lock().unwrap().as_slice(), ["Big.A"]);
        let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-version");
        assert_eq!(receipt.outcome, Outcome::InfraFault);
        assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
    }
}

#[test]
fn crash_and_restart_recovery_mid_dag_and_before_settlement() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    let plan = Plan::parse(&manifest).unwrap();

    // --- Phase 1: Driver #1 compiles Big.Defs, dispatches & seals Big.A, dispatches Big.Root ---
    let (mod_a_id, mod_root_id) = {
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        register_worker(&store, "draft-0123456789ab", "member-worker", now);
        enqueue_dag_direct(&store, "dag-crash", &manifest, &sources, now);

        let compiler = Arc::new(RecordingCompiler::default());
        let driver = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            compiler.clone(),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap();

        assert_eq!(driver.pass().unwrap(), 1);
        let mod_a = edge_complete_module_with_kproof(
            &store,
            dir.path(),
            "draft-0123456789ab",
            None,
            b"KPRF\x01crash-a",
            now + 100,
        );
        assert_eq!(driver.pass().unwrap(), 1);
        let rec = store.dag(LANE, "dag-crash").unwrap().unwrap();
        let prog = Progress::from_json(&plan, &rec.progress).unwrap();
        assert_eq!(prog.running(&plan), ["Big.Root"]);
        let mod_root = module_task_id(&rec.payload, &prog.order(&plan, "Big.Root").unwrap());
        (mod_a, mod_root)
    }; // Driver #1 AND Store dropped here (simulated process crash #1)!

    // --- Phase 2: Reopen Store & Driver #2; verify no recompilation of sealed upstream ---
    let expected_closure_sha = {
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        let compiler2 = Arc::new(RecordingCompiler::default());
        let reviewer2 = Arc::new(ScriptedReviewer::pass_all());
        let driver2 = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            compiler2.clone(),
            reviewer2.clone(),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap();

        // Pass while Big.Root is still queued: neither Big.Defs nor Big.A is recompiled!
        assert_eq!(driver2.pass().unwrap(), 1);
        assert!(compiler2.compiled_defs.lock().unwrap().is_empty());
        assert!(compiler2.compiled_seals.lock().unwrap().is_empty());

        // Simulate crash #2: Root is sealed in Progress (via `save_dag`) BEFORE `settle_dag`
        // / `complete_dag_passed` runs!
        let rec = store.dag(LANE, "dag-crash").unwrap().unwrap();
        let mut prog = Progress::from_json(&plan, &rec.progress).unwrap();
        let order_root = prog.order(&plan, "Big.Root").unwrap();
        let closure_sha = sha(b"verified-root-closure-after-crash");
        let root_cert = Certificate {
            module_name: "Big.Root".into(),
            artifact_sha256: closure_sha.clone(),
            dependencies: order_root.dependencies,
            theorems: BTreeMap::from([("Big.Root.main".into(), sha(b"type-digest:Big.Root.main"))]),
            axioms: BTreeSet::new(),
            assumed: BTreeMap::new(),
        };
        prog.seal(&plan, &root_cert).unwrap();
        store
            .save_dag(LANE, "dag-crash", rec.revision, prog.to_json(), now + 500)
            .unwrap();
        closure_sha
    }; // Driver #2 AND Store dropped here (simulated process crash #2 right before settle)!

    // --- Phase 3: Reopen Store & Driver #3; settles cleanly with idempotent receipt ---
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let compiler3 = Arc::new(RecordingCompiler::default());
    let driver3 = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        compiler3.clone(),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();

    assert_eq!(driver3.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    assert!(compiler3.compiled_defs.lock().unwrap().is_empty());
    assert!(compiler3.compiled_seals.lock().unwrap().is_empty());

    // Subsequent pass is a clean idempotent no-op.
    assert_eq!(driver3.pass().unwrap(), 0);

    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-crash");
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);
    let leases = store.lease_history(LANE, "dag-crash").unwrap();
    assert_eq!(
        leases.last().unwrap().kproof_sha256.as_deref(),
        Some(expected_closure_sha.as_str())
    );
    for mod_id in [mod_a_id, mod_root_id] {
        assert_eq!(
            store.job(LANE, &mod_id).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
        assert!(store.job_status(LANE, &mod_id).unwrap().is_none());
    }
}

#[test]
fn corrupt_progress_settles_cleanly_as_environment_fault_without_panicking() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-corrupt", &manifest, &sources, now);

    let rec = store.dag(LANE, "dag-corrupt").unwrap().unwrap();
    store
        .save_dag(
            LANE,
            "dag-corrupt",
            rec.revision,
            "{not valid progress json".into(),
            now + 10,
        )
        .unwrap();

    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();

    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-corrupt");
    assert_eq!(receipt.outcome, Outcome::InfraFault);
    assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
    assert!(!receipt.trusted);
}

#[tokio::test]
async fn async_run_loop_drives_dag_and_shuts_down_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-async", &manifest, &sources, now);

    let mut cfg = DagDriverConfig::new(LANE, ENV);
    cfg.poll_interval = Duration::from_millis(25);
    let compiler = Arc::new(RecordingCompiler::default());
    let driver = Arc::new(
        DagDriver::new(
            cfg,
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            compiler.clone(),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap(),
    );

    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = tokio::spawn(driver.run(stop_rx));

    // Wait briefly for the background driver loop to compile Big.Defs and dispatch Big.A.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while compiler.compiled_defs.lock().unwrap().is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "DagDriver::run did not compile definitions in time"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("DagDriver::run did not stop on shutdown")
        .unwrap();
}

#[test]
fn definition_compile_errors_map_to_exact_failure_classes() {
    struct FailingDefCompiler(CompileError);
    impl DagCompiler for FailingDefCompiler {
        fn compile_definition(
            &self,
            _: DefinitionCompileRequest,
        ) -> Result<CompiledModule, CompileError> {
            Err(self.0.clone())
        }
        fn compile_seal(&self, _: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
            unreachable!()
        }
        fn compile_statement(&self, _: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
            unreachable!()
        }
    }

    let cases = [
        (
            "dag-def-rej",
            CompileError::SourceRejected("type mismatch in Big.Defs".into()),
            1usize,
            Outcome::Failed,
            FailureClass::ProofRejected,
            true,
        ),
        (
            "dag-def-oom",
            CompileError::ResourceLimit("definitions exceeded memory limit".into()),
            1usize,
            Outcome::InfraFault,
            FailureClass::ResourceLimit,
            false,
        ),
        (
            "dag-def-inc",
            CompileError::Inconclusive("sandbox unavailable".into()),
            // Audit HIGH #6: inconclusive definitions retry MAX_CENTRAL_ATTEMPTS (3) times
            // before exhausting on the 4th pass.
            4usize,
            Outcome::InfraFault,
            FailureClass::Environment,
            false,
        ),
    ];

    let (manifest, sources) = chain_manifest();
    for (req_id, err, passes_to_settle, expected_outcome, expected_class, expected_trusted) in cases
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        let now = 1_700_000_000_000u64;
        enqueue_dag_direct(&store, req_id, &manifest, &sources, now);

        let driver = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            Arc::new(FailingDefCompiler(err)),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap();
        for pass_idx in 1..passes_to_settle {
            assert_eq!(driver.pass().unwrap(), 1);
            assert_eq!(
                store.open_dags(LANE, 10).unwrap(),
                [req_id],
                "pass {pass_idx} should still retry inconclusive definition compile"
            );
        }
        assert_eq!(driver.pass().unwrap(), 1);
        assert!(store.open_dags(LANE, 10).unwrap().is_empty());

        let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), req_id);
        assert_eq!(receipt.outcome, expected_outcome);
        assert_eq!(receipt.failure_class, Some(expected_class));
        assert_eq!(receipt.trusted, expected_trusted);
    }
}

#[test]
fn untrusted_forged_kproof_cannot_fail_dag_and_d41_center_handoff_works() {
    // Part A: Malicious untrusted worker submits a forged `.kproof` on Solo.Root;
    // DagDriver bars the attacker via `reject_evidence`, requeues Solo.Root, and
    // an honest second member completes the DAG cleanly!
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    register_worker(&store, "draft-111111111111", "member-attacker", now);
    register_worker(&store, "draft-222222222222", "member-honest", now);

    let (manifest, sources) = single_proof_manifest();
    enqueue_dag_direct(&store, "dag-forged-survives", &manifest, &sources, now);

    let reviewer = Arc::new(ScriptedReviewer::new(|req| {
        if req.worker_id == "draft-111111111111" {
            ClosureVerdict::Rejected {
                detail: "forged .kproof rejected by both kernels".into(),
            }
        } else {
            let name = "Solo.Root.main".to_owned();
            ClosureVerdict::Passed {
                closure_sha256: sha(b"honest-closure"),
                theorem_type_digests: BTreeMap::from([(name, sha(b"type:Solo.Root.main"))]),
                raw_module_kproof_sha256: req.submitted_kproof_sha256.clone(),
            }
        }
    }));
    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        reviewer,
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(move || now + 500));

    assert_eq!(driver.pass().unwrap(), 1);
    let mod_id = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-111111111111",
        None,
        b"KPRF\x01forged-by-attacker",
        now + 100,
    );
    // Attacker's bad proof MUST NOT fail the DAG!
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-forged-survives"]);
    assert_eq!(
        store.job(LANE, &mod_id).unwrap().unwrap().state,
        InternalJobState::Queued
    );
    assert_eq!(store.invalid_certificates("member-attacker", 0).unwrap(), 1);

    // Honest second member claims Solo.Root and proves it -> DAG passes!
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-222222222222",
        Some(&mod_id),
        b"KPRF\x01honest-proof",
        now + 200,
    );
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    let receipt =
        parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-forged-survives");
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);

    // Part B (D41): Two colluding untrusted members both send rejected `.kproof`s while a
    // center worker can run the environment -> routed to `center_only` instead of failing;
    // then center worker decides!
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Store::open(&dir2.path().join("store"), StoreOptions::default()).unwrap();
    register_worker(&store2, "draft-aaaaaaaaaaaa", "member-colluder-1", now);
    register_worker(&store2, "draft-bbbbbbbbbbbb", "member-colluder-2", now);
    register_worker(&store2, "draft-cccccccccccc", "member-center", now);
    enqueue_dag_direct(&store2, "dag-d41-center", &manifest, &sources, now);

    let mut cfg = DagDriverConfig::new(LANE, ENV);
    cfg.central_members.insert("member-center".into());
    let reviewer2 = Arc::new(ScriptedReviewer::new(|_| ClosureVerdict::Rejected {
        detail: "both kernels rejected".into(),
    }));
    let driver2 = DagDriver::new(
        cfg,
        store2.clone(),
        make_signer(dir2.path()),
        dir2.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        reviewer2,
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(move || now + 500))
    .with_center_can_run(Arc::new(|env, _| env == ENV));

    assert_eq!(driver2.pass().unwrap(), 1);
    let mod2 = edge_complete_module_with_kproof(
        &store2,
        dir2.path(),
        "draft-aaaaaaaaaaaa",
        None,
        b"KPRF\x01c1",
        now + 100,
    );
    assert_eq!(driver2.pass().unwrap(), 1);
    assert_eq!(store2.open_dags(LANE, 10).unwrap(), ["dag-d41-center"]);

    edge_complete_module_with_kproof(
        &store2,
        dir2.path(),
        "draft-bbbbbbbbbbbb",
        Some(&mod2),
        b"KPRF\x01c2",
        now + 200,
    );
    // Still open because center can run -> routed to `center_only`!
    assert_eq!(driver2.pass().unwrap(), 1);
    assert_eq!(store2.open_dags(LANE, 10).unwrap(), ["dag-d41-center"]);
    assert_eq!(
        store2.job(LANE, &mod2).unwrap().unwrap().state,
        InternalJobState::Queued
    );

    // Center worker claims with `trusted: true`, submits, and its rejection settles immediately!
    let claimed = store2
        .claim(
            ClaimFilter {
                lane_id: LANE.into(),
                worker_id: "draft-cccccccccccc".into(),
                capabilities: vec![MODULE_CAPABILITY.into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV.into()],
                start_ttl_ms: 60_000,
                trusted: true,
                memory_cap_mb: 8_192,
                request_id: Some(mod2.clone()),
            },
            now + 300,
        )
        .unwrap()
        .expect("center worker must be able to claim center_only module");
    store2
        .start(
            &claimed.lease.lease_ref(),
            "draft-cccccccccccc",
            120_000,
            now + 300,
        )
        .unwrap();
    let kproof_bytes = b"KPRF\x01center-bad";
    let kproof_sha = sha(kproof_bytes);
    let cert_dir = dir2.path().join("edge").join("attachments");
    fs::create_dir_all(&cert_dir).unwrap();
    fs::write(cert_dir.join(&kproof_sha), kproof_bytes).unwrap();
    store2
        .submit(
            Submission {
                lease: claimed.lease.lease_ref(),
                worker_id: "draft-cccccccccccc".into(),
                digest: sha(b"submit-center"),
                report: WorkerReport::KproofUploaded {
                    sha256: kproof_sha,
                    size_bytes: kproof_bytes.len() as u64,
                },
            },
            now + 300,
        )
        .unwrap();
    assert_eq!(driver2.pass().unwrap(), 1);
    assert!(store2.open_dags(LANE, 10).unwrap().is_empty());
    let receipt2 = parse_receipt_from_status(&store2, &make_signer(dir2.path()), "dag-d41-center");
    assert_eq!(receipt2.outcome, Outcome::Failed);
    assert_eq!(receipt2.failure_class, Some(FailureClass::ProofRejected));
}

#[test]
fn shutdown_during_compile_or_seal_leaves_dag_unfailed_and_cursor_paginates_all_open_dags() {
    // 1. Audit HIGH #6: CompileError::Shutdown on definitions & seals leaves DAG intact.
    struct ShutdownCompiler;
    impl DagCompiler for ShutdownCompiler {
        fn compile_definition(
            &self,
            _: DefinitionCompileRequest,
        ) -> Result<CompiledModule, CompileError> {
            Err(CompileError::Shutdown)
        }
        fn compile_seal(&self, _: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
            Err(CompileError::Shutdown)
        }
        fn compile_statement(&self, _: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
            Err(CompileError::Shutdown)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-shutdown", &manifest, &sources, now);

    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(ShutdownCompiler),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();
    assert_eq!(driver.pass().unwrap(), 1);
    // DAG must remain open and unfailed!
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-shutdown"]);
    let rec = store.dag(LANE, "dag-shutdown").unwrap().unwrap();
    let plan = Plan::parse(&manifest).unwrap();
    let prog = Progress::from_json(&plan, &rec.progress).unwrap();
    assert!(prog.outcome(&plan).is_none());

    // 2. Audit MEDIUM #11: rotating cursor advances > max_open_dags_per_pass DAGs fairly.
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Store::open(&dir2.path().join("store"), StoreOptions::default()).unwrap();
    let (solo_m, solo_s) = single_proof_manifest();
    let solo_plan = Plan::parse(&solo_m).unwrap();
    for i in 1..=5 {
        enqueue_dag_direct(&store2, &format!("dag-page-{i}"), &solo_m, &solo_s, now + i);
    }
    let mut cfg = DagDriverConfig::new(LANE, ENV);
    cfg.max_open_dags_per_pass = 2;
    let driver2 = DagDriver::new(
        cfg,
        store2.clone(),
        make_signer(dir2.path()),
        dir2.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();

    // Pass 1 -> DAGs 1, 2; Pass 2 -> DAGs 3, 4; Pass 3 -> DAG 5!
    assert_eq!(driver2.pass().unwrap(), 2);
    assert_eq!(driver2.pass().unwrap(), 2);
    assert_eq!(driver2.pass().unwrap(), 1);
    for i in 1..=5 {
        let rec = store2.dag(LANE, &format!("dag-page-{i}")).unwrap().unwrap();
        let prog = Progress::from_json(&solo_plan, &rec.progress).unwrap();
        assert_eq!(
            prog.running(&solo_plan),
            ["Solo.Root"],
            "dag-page-{i} must have been dispatched via rotating cursor"
        );
    }
}

#[test]
fn crash_after_marking_proof_building_before_enqueue_recovers_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    let plan = Plan::parse(&manifest).unwrap();

    // Compile Big.Defs, then simulate crash right after marking Big.A as Building in
    // Progress BEFORE `store.enqueue` created Big.A's module job.
    {
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        register_worker(&store, "draft-0123456789ab", "member-worker", now);
        enqueue_dag_direct(&store, "dag-half-dispatch", &manifest, &sources, now);

        // Drive pass 1 to compile Big.Defs and persist its artifacts; then manually rewind
        // to simulate a crash where Big.Root is Building in Progress but not yet enqueued.
        let driver = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            Arc::new(RecordingCompiler::default()),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap();
        assert_eq!(driver.pass().unwrap(), 1);
        let mod_a = edge_complete_module_with_kproof(
            &store,
            dir.path(),
            "draft-0123456789ab",
            None,
            b"KPRF\x01half-a",
            now + 50,
        );
        assert_eq!(driver.pass().unwrap(), 1);
        assert_eq!(
            store.job(LANE, &mod_a).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
        // Simulate a brand-new DAG whose Solo.Root was marked Building before `store.enqueue`.
        let (solo_m, solo_s) = single_proof_manifest();
        let solo_plan = Plan::parse(&solo_m).unwrap();
        enqueue_dag_direct(&store, "dag-solo-crash", &solo_m, &solo_s, now);
        let rec = store.dag(LANE, "dag-solo-crash").unwrap().unwrap();
        let mut prog = Progress::from_json(&solo_plan, &rec.progress).unwrap();
        prog.start(&solo_plan, "Solo.Root").unwrap();
        let mod_solo = module_task_id(&rec.payload, &prog.order(&solo_plan, "Solo.Root").unwrap());
        assert!(store.job(LANE, &mod_solo).unwrap().is_none());
        store
            .save_dag(
                LANE,
                "dag-solo-crash",
                rec.revision,
                prog.to_json(),
                now + 10,
            )
            .unwrap();
    }

    // Restart: reopen store & driver, verify `pass()` enqueues Solo.Root and completes it!
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();
    assert_eq!(driver.pass().unwrap(), 2);

    let (solo_m, _) = single_proof_manifest();
    let solo_plan = Plan::parse(&solo_m).unwrap();
    let rec = store.dag(LANE, "dag-solo-crash").unwrap().unwrap();
    let prog = Progress::from_json(&solo_plan, &rec.progress).unwrap();
    let mod_solo = module_task_id(&rec.payload, &prog.order(&solo_plan, "Solo.Root").unwrap());
    // Missing module job was recovered and enqueued by `pass()`!
    assert_eq!(
        store.job(LANE, &mod_solo).unwrap().unwrap().state,
        InternalJobState::Queued
    );
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        Some(&mod_solo),
        b"KPRF\x01solo-ok",
        now + 200,
    );
    assert_eq!(driver.pass().unwrap(), 2);
    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-solo-crash");
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);

    // Finish the remaining Big.Root on `dag-half-dispatch` too to confirm isolation.
    let rec = store.dag(LANE, "dag-half-dispatch").unwrap().unwrap();
    let prog = Progress::from_json(&plan, &rec.progress).unwrap();
    let mod_root = module_task_id(&rec.payload, &prog.order(&plan, "Big.Root").unwrap());
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        Some(&mod_root),
        b"KPRF\x01half-root",
        now + 300,
    );
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
}
