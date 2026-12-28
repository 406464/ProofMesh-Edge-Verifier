//! `/v1/enqueue-dag` over real sockets and with the real store, and that no other way
//! in accepts its capabilities. The center's reviews are made up by the tests: sealing
//! and the closure review do not exist yet.

mod common;

use common::*;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{FailureClass, Outcome, Receipt};
use pmev_scheduler::dag_l2::{
    module_payload, Certificate, DagOutcome, Plan, Progress, ProgressError, DAG_CAPABILITY,
    MODULE_CAPABILITY,
};
use pmev_server::app::lane_signer;
use pmev_server::config::{ConnectionLimits, LaneConfig, Secret, ServerConfig};
use pmev_server::dag_api::{router, DagLane, MAX_BODY_BYTES};
use pmev_server::http_util::serve;
use pmev_server::internal_api::StoreGates;
use pmev_server::now_ms;
use pmev_store::{Store, StoreError, StoreOptions, Verdict};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

const TOKEN: &str = "e2e-dag-submit-token-0123456789abcdef";
const LANE: &str = "DAG_L2";

fn sha(text: &str) -> String {
    hex::encode(Sha256::digest(text))
}

fn lane_config(state: &Path) -> LaneConfig {
    let l1 = config(&vars(state)).lanes.remove(0);
    LaneConfig {
        id: LANE.into(),
        lane: LeanLane::DagL2,
        capability: DAG_CAPABILITY.into(),
        environment: "env-dag".into(),
        submit_token: Secret::new(TOKEN).unwrap(),
        canonical_worker_id: Some("dag-center".into()),
        ..l1
    }
}

/// A DAG listener. The store is closed when it is dropped.
struct Rig {
    store: Store,
    host: Host,
    address: SocketAddr,
    _stop: watch::Sender<bool>,
}

async fn rig(state: &Path) -> Rig {
    let store = Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let lane = DagLane::new(
        &lane_config(state),
        store.clone(),
        StoreGates::default(),
        Duration::from_secs(12),
        Default::default(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, shutdown) = watch::channel(false);
    tokio::spawn(serve(
        listener,
        router(lane),
        ConnectionLimits::default(),
        shutdown,
    ));
    Rig {
        store,
        host: Host::new(address, TOKEN),
        address,
        _stop: stop,
    }
}

const DEFS: &str = "def Big.two : Nat := 2\n";

fn module(name: &str, deps: &[&str]) -> (Value, String) {
    let signature = format!("theorem {name}.main : Big.two = 2");
    let source = format!("{signature} := rfl\n");
    let module = json!({
        "module_name": name,
        "role": "proof",
        "source_sha256": sha(&source),
        "deps": deps,
        "imports": ["Init"],
        "signatures": [signature],
    });
    (module, source)
}

/// Root needs A and B, which both need Defs.
fn manifest() -> (Value, Vec<String>) {
    let defs = json!({
        "module_name": "Big.Defs",
        "role": "definitions",
        "source_sha256": sha(DEFS),
        "imports": ["Init"],
    });
    let (mut modules, mut sources) = (vec![defs], vec![DEFS.to_owned()]);
    for (name, deps) in [
        ("Big.A", &["Big.Defs"][..]),
        ("Big.B", &["Big.Defs"]),
        ("Big.Root", &["Big.A", "Big.B"]),
    ] {
        let (module, source) = module(name, deps);
        modules.push(module);
        sources.push(source);
    }
    let manifest = json!({ "schema_version": 1, "root": "Big.Root", "modules": modules });
    (manifest, sources)
}

fn body_of(request_id: &str, manifest: &Value, sources: &[String]) -> Value {
    let manifest = manifest.to_string();
    let payload = payload_for(request_id, DAG_CAPABILITY, "env-dag", &manifest);
    let sources: serde_json::Map<String, Value> =
        sources.iter().map(|s| (sha(s), json!(s))).collect();
    json!({
        "request": payload["request"],
        "manifest": manifest,
        "sources": sources,
        "submitter_member_id": "member-submitter",
    })
}

fn body(request_id: &str) -> Value {
    let (manifest, sources) = manifest();
    body_of(request_id, &manifest, &sources)
}

#[tokio::test]
async fn a_dag_is_accepted_and_replayed_also_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let first = rig(dir.path()).await;
    let (code, ack) = first.host.post("/v1/enqueue-dag", &body("dag-1")).await;
    assert_eq!((code, &ack["status"]), (200, &json!("enqueued")), "{ack}");
    let (code, view) = first.host.status("dag-1").await;
    assert_eq!((code, &view["request"]), (200, &body("dag-1")["request"]));
    assert_eq!(
        (&view["state"], &view["signed"]),
        (&json!("queued"), &Value::Null)
    );
    drop(first);
    // The listener ends a moment after its sender is gone.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let again = rig(dir.path()).await;
    let (code, ack) = again.host.post("/v1/enqueue-dag", &body("dag-1")).await;
    assert_eq!((code, &ack["status"]), (200, &json!("replayed")), "{ack}");
    assert_eq!(again.store.open_dags(LANE, 10).unwrap(), ["dag-1"]);
    let record = again.store.dag(LANE, "dag-1").unwrap().unwrap();
    let plan = Plan::parse(&record.payload.source).unwrap();
    let progress = Progress::from_json(&plan, &record.progress).unwrap();
    assert_eq!(progress.ready(&plan), ["Big.Defs"]);
    assert_eq!(
        again.store.dag_source(LANE, "dag-1", &sha(DEFS)).unwrap(),
        DEFS
    );
}

#[tokio::test]
async fn changed_content_under_a_known_id_is_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    let good = body("dag-1");
    assert_eq!(rig.host.post("/v1/enqueue-dag", &good).await.0, 200);
    let before = rig.store.dag(LANE, "dag-1").unwrap();

    let mut other_request = good.clone();
    other_request["request"]["work_version"] = json!(2);
    let mut other_member = good.clone();
    other_member["submitter_member_id"] = json!("member-other");
    let (mut changed, mut sources) = manifest();
    sources[0] = "def Big.two : Nat := 1 + 1\n".into();
    changed["modules"][0]["source_sha256"] = json!(sha(&sources[0]));
    let other_sources = body_of("dag-1", &changed, &sources);
    for changed in [other_request, other_member, other_sources] {
        let answer = rig.host.post("/v1/enqueue-dag", &changed).await;
        assert_eq!(answer, (409, error("request_conflict")));
    }
    assert_eq!(rig.store.dag(LANE, "dag-1").unwrap(), before);
}

#[tokio::test]
async fn bad_submissions_are_refused_and_not_stored() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    type Change = fn(&mut Value, &mut Vec<String>);
    let cases: &[(Change, &str)] = &[
        (
            |m, _| m["modules"][1]["deps"] = json!(["Big.Root"]),
            "the dependencies form a cycle",
        ),
        (
            |m, _| m["modules"][1]["deps"] = json!(["Big.Gone"]),
            "module Big.A needs Big.Gone, which is not listed",
        ),
        (
            |m, _| m["modules"][2]["module_name"] = json!("Big.A"),
            "module Big.A is listed twice",
        ),
        (
            |m, _| m["modules"] = json!(vec![m["modules"][0].clone(); 1_025]),
            "a manifest holds 1 to 1024 modules",
        ),
        (|m, _| m["extra"] = json!(1), "the manifest is malformed"),
        (
            |_, s| drop(s.remove(1)),
            "the source of module Big.A is missing",
        ),
        (|_, s| s.push("x".into()), "a source belongs to no module"),
    ];
    for (change, detail) in cases {
        let (mut manifest, mut sources) = manifest();
        change(&mut manifest, &mut sources);
        let answer = rig
            .host
            .post("/v1/enqueue-dag", &body_of("dag-1", &manifest, &sources))
            .await;
        let expected = json!({ "error": "manifest_rejected", "detail": detail });
        assert_eq!(answer, (422, expected));
    }

    type Edit = fn(&mut Value);
    let cases: &[(Edit, u16, &str)] = &[
        // A forged source under the digest of the right one.
        (
            |b| b["sources"][sha(DEFS)] = json!("def Big.two : Nat := 3\n"),
            422,
            "manifest_rejected",
        ),
        // The digest of the request is over the bytes, not over the JSON value.
        (
            |b| b["manifest"] = json!(format!("{} ", b["manifest"].as_str().unwrap())),
            400,
            "invalid_request",
        ),
        (
            |b| b["request"]["work_version"] = json!(0),
            400,
            "invalid_request",
        ),
        (|b| b["trusted"] = json!(true), 422, "invalid_request"),
        (
            |b| b["submitter_member_id"] = json!("\n"),
            400,
            "invalid_request",
        ),
        (
            |b| b["request"]["environment_id"] = json!("env-v1"),
            422,
            "scope_mismatch",
        ),
        (
            |b| b["request"]["capability"] = json!(MODULE_CAPABILITY),
            422,
            "scope_mismatch",
        ),
    ];
    for (i, (change, code, name)) in cases.iter().enumerate() {
        let mut bad = body("dag-1");
        change(&mut bad);
        let (status, answer) = rig.host.post("/v1/enqueue-dag", &bad).await;
        assert_eq!(
            (status, &answer["error"]),
            (*code, &json!(name)),
            "case {i}"
        );
    }
    let (status, _) = rig.host.post_bytes("/v1/enqueue-dag", b"{".to_vec()).await;
    assert_eq!(status, 400);
    assert_eq!(rig.host.status("dag-1").await, (404, error("not_found")));
    assert!(rig.store.open_dags(LANE, 10).unwrap().is_empty());
}

#[tokio::test]
async fn mode_m_rejects_untrusted_commands_before_any_job_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    for (index, command) in [
        (0, "set_option maxHeartbeats 0"),
        (0, "#eval 1"),
        (0, "instance : Inhabited Nat := ⟨0⟩"),
        (0, "module"),
        (0, "import all X"),
        (0, "@[simp] def Big.s : Nat := 1"),
        (1, "set_option maxHeartbeats 1"),
    ] {
        let (mut manifest, mut sources) = manifest();
        sources[index] = format!("{command}\n{}", sources[index]);
        manifest["modules"][index]["source_sha256"] = json!(sha(&sources[index]));
        let answer = rig
            .host
            .post("/v1/enqueue-dag", &body_of("mode-m", &manifest, &sources))
            .await;
        assert_eq!(
            (answer.0, &answer.1["error"]),
            (422, &json!("manifest_rejected"))
        );
        assert!(!answer.1.to_string().contains("set_option"));
    }
    for name in ["Lake", "Lake.DSL", "all"] {
        let (mut manifest, sources) = manifest();
        manifest["modules"][0]["imports"] = json!([name]);
        let answer = rig
            .host
            .post("/v1/enqueue-dag", &body_of("mode-m", &manifest, &sources))
            .await;
        assert_eq!(answer.0, 422, "{name}");
        assert_eq!(answer.1["detail"], "module Big.Defs is outside Mode-M");
    }
    let (mut manifest, sources) = manifest();
    manifest["modules"][1]["signatures"][0] =
        json!("theorem Big.A.main : True\nset_option pp.all true");
    let answer = rig
        .host
        .post("/v1/enqueue-dag", &body_of("mode-m", &manifest, &sources))
        .await;
    assert_eq!(answer.0, 422);
    assert_eq!(answer.1["detail"], "module Big.A is outside Mode-M");
    assert_eq!(rig.host.status("mode-m").await.0, 404);
    assert!(rig.store.open_dags(LANE, 10).unwrap().is_empty());
}

#[tokio::test]
async fn the_token_comes_first_and_other_interfaces_are_absent() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    // A valid body with the token of another lane, and no body at all.
    let stranger = Host::new(rig.address, SUBMIT);
    let answer = stranger.post("/v1/enqueue-dag", &body("dag-1")).await;
    assert_eq!(answer, (401, error("unauthorized")));
    let head = format!(
        "POST /v1/enqueue-dag HTTP/1.1\r\nhost: v\r\ncontent-length: {}\r\n\r\n",
        MAX_BODY_BYTES + 1
    );
    assert!(raw(rig.address, head.as_bytes())
        .await
        .starts_with("HTTP/1.1 401"));
    let long = head.replace(
        "host: v",
        &format!("host: v\r\nauthorization: Bearer {TOKEN}"),
    );
    // The last byte ends the discarding, so nothing unread can reset the connection.
    let sent = long + &" ".repeat((16 << 20) + 1);
    assert!(raw(rig.address, sent.as_bytes())
        .await
        .starts_with("HTTP/1.1 413"));

    for path in ["/v1/enqueue-lean", "/v1/enqueue"] {
        let answer = rig.host.post(path, &payload("req-1")).await;
        assert_eq!(answer, (404, error("not_found")));
    }
    assert_eq!(rig.host.get("/v1/enqueue-dag").await.0, 405);
    assert_eq!(rig.host.get("/healthz").await.0, 200);
}

/// Decision D30: the older interfaces and the configuration know neither capability.
#[tokio::test]
async fn no_other_way_in_accepts_the_capabilities() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let source = body("r")["manifest"].as_str().unwrap().to_owned();
    for (lane, environment) in [("L1", "env-v1"), ("AXIOMS", "env-ax")] {
        let host = running.host(lane);
        for capability in [DAG_CAPABILITY, MODULE_CAPABILITY] {
            let mut lean = payload_for("req-1", capability, environment, &source);
            lean["target_module"] = json!("Big.Root");
            assert_eq!(host.enqueue(&lean).await, (400, error("invalid_request")));
            let answer = host.post("/v1/enqueue", &lean["request"]).await;
            assert_eq!(answer, (422, error("scope_mismatch")));
        }
        let answer = host.post("/v1/enqueue-dag", &body("req-1")).await;
        assert_eq!(answer, (404, error("not_found")));
        assert_eq!(host.status("req-1").await.0, 404);
    }
    running.stop().await;

    for capability in [DAG_CAPABILITY, MODULE_CAPABILITY] {
        let mut vars = vars(dir.path());
        vars.insert("PM_VERIFY_CAPABILITY".into(), capability.into());
        assert!(ServerConfig::load(&|name| Ok(vars.get(name).cloned())).is_err());
        // The router does not take a lane made for something else either.
        let other = LaneConfig {
            lane: LeanLane::from_scope("lean4:l1", "env-v1").unwrap(),
            ..lane_config(dir.path())
        };
        let store = Store::open(&dir.path().join("other"), StoreOptions::default()).unwrap();
        let gates = StoreGates::default();
        let wait = Duration::from_secs(1);
        assert!(DagLane::new(&other, store, gates, wait, Default::default()).is_none());
    }
}

/// Drives a DAG as the center will, with a restart after every step: Defs is sealed, A
/// rejected. The Host then reads one signed rejection of the whole.
#[tokio::test]
async fn a_rejected_module_ends_the_dag_with_one_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    assert_eq!(
        rig.host.post("/v1/enqueue-dag", &body("dag-1")).await.0,
        200
    );
    let store = &rig.store;
    let step = |change: &dyn Fn(&Plan, &mut Progress)| {
        let record = store.dag(LANE, "dag-1").unwrap().unwrap();
        let plan = Plan::parse(&record.payload.source).unwrap();
        let mut progress = Progress::from_json(&plan, &record.progress).unwrap();
        change(&plan, &mut progress);
        let (revision, text) = (record.revision, progress.to_json());
        let saved = store.save_dag(LANE, "dag-1", revision, text.clone(), now_ms());
        assert_eq!(saved.unwrap(), revision + 1);
        // A second driver that read the same revision is held off.
        let late = store.save_dag(LANE, "dag-1", revision, text, now_ms());
        assert!(matches!(late, Err(StoreError::RevisionConflict)));
        progress.outcome(&plan)
    };
    let defs = |artifact: &str| Certificate {
        module_name: "Big.Defs".into(),
        artifact_sha256: sha(artifact),
        dependencies: Default::default(),
        theorems: Default::default(),
        axioms: Default::default(),
        assumed: Default::default(),
    };
    step(&|plan, progress| progress.start(plan, "Big.Defs").unwrap());
    step(&|plan, progress| progress.seal(plan, &defs("olean")).unwrap());
    step(&|plan, progress| {
        // Another build of the same module cannot replace the sealed one.
        let forged = progress.seal(plan, &defs("forged"));
        assert_eq!(forged, Err(ProgressError::Conflict));
        assert_eq!(progress.ready(plan), ["Big.A", "Big.B"]);
        progress.start(plan, "Big.A").unwrap();
    });
    let parent = store.dag(LANE, "dag-1").unwrap().unwrap().payload;
    let outcome = step(&|plan, progress| {
        let order = progress.order(plan, "Big.A").unwrap();
        let digest = &plan.module("Big.A").unwrap().source_sha256;
        let source = store.dag_source(LANE, "dag-1", digest).unwrap();
        let job = module_payload(plan, &parent, &order, &source).unwrap();
        assert_eq!(job.request.capability, MODULE_CAPABILITY);
        progress
            .fail(plan, "Big.A", FailureClass::ProofRejected, "error: no")
            .unwrap();
    });
    let module = "Big.A".to_owned();
    assert_eq!(outcome, Some(DagOutcome::Rejected { module }));
    assert_eq!(rig.host.status("dag-1").await.1["signed"], Value::Null);

    // The receipt is for the last lease; an earlier one no longer counts.
    let stale = store
        .settle_dag(LANE, "dag-1", "dag-center", now_ms())
        .unwrap();
    let lease = store
        .settle_dag(LANE, "dag-1", "dag-center", now_ms())
        .unwrap();
    let signer = lane_signer(dir.path(), &lane_config(dir.path())).unwrap();
    let sign = |lease: &pmev_store::JobLease| {
        let receipt = Receipt::from_request_and_lease(
            &parent.request,
            &lease.execution_lease(),
            Outcome::Failed,
            Some(FailureClass::ProofRejected),
            true,
            Some("module Big.A was rejected".into()),
        );
        let verdict = Verdict::Signed(signer.sign(&receipt).unwrap());
        store.complete(&lease.lease_ref(), "dag-center", verdict, now_ms())
    };
    assert!(sign(&stale).is_err());
    sign(&lease).unwrap();
    let (code, view) = rig.host.status("dag-1").await;
    assert_eq!((code, &view["state"]), (200, &json!("completed")));
    assert!(mac_is_valid(RECEIPT, &view["signed"]));
    let receipt: Value = serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["outcome"], "failed");
    assert_eq!(
        receipt["content_sha256"],
        json!(parent.request.content_sha256)
    );
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    let (_, ack) = rig.host.post("/v1/enqueue-dag", &body("dag-1")).await;
    assert_eq!(ack["status"], "replayed");
}

/// The store has no certificate for a DAG yet, so nobody can sign `passed` by mistake.
#[tokio::test]
async fn a_dag_cannot_be_passed_yet() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    assert_eq!(
        rig.host.post("/v1/enqueue-dag", &body("dag-1")).await.0,
        200
    );
    let request = rig
        .store
        .dag(LANE, "dag-1")
        .unwrap()
        .unwrap()
        .payload
        .request;
    let lease = rig
        .store
        .settle_dag(LANE, "dag-1", "dag-center", now_ms())
        .unwrap();
    let lane = lane_config(dir.path());
    let receipt = Receipt::from_request_and_lease(
        &request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        None,
    );
    let signed = lane_signer(dir.path(), &lane)
        .unwrap()
        .sign(&receipt)
        .unwrap();
    let refused = rig.store.complete(
        &lease.lease_ref(),
        "dag-center",
        Verdict::Signed(signed),
        now_ms(),
    );
    assert!(refused.is_err());
    assert_eq!(rig.host.status("dag-1").await.1["signed"], Value::Null);
}
