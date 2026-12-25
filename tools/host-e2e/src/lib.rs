//! A pmev-server on loopback ports, the Host client configured for it, and a worker
//! that reports straight to the store.

use pm_service::verifier::client::{
    ExternalVerifierConfig, HttpExternalVerifier, SameHostPlanConfig, TrustedVerifierConfig,
    VerifierLeanPayload, VerifierRequestEnvelope,
};
use pmev_contract::edge_v2::NatType;
use pmev_contract::pm_v1::{FailureClass, Outcome, Receipt};
use pmev_contract::tier::MemoryTier;
use pmev_server::app::{self, lane_signer, Server};
use pmev_server::config::ServerConfig;
use pmev_server::now_ms;
use pmev_store::{
    ClaimFilter, ClaimedJob, Store, Submission, Verdict, WorkerProfile, WorkerReport,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;
use tokio::sync::watch;

pub const SUBMIT: &str = "e2e-submit-token-0123456789abcdef-01";
pub const RECEIPT: &str = "e2e-receipt-key-0123456789abcdef-001";
pub const AX_SUBMIT: &str = "e2e-ax-submit-token-0123456789abcdef";
pub const AX_RECEIPT: &str = "e2e-ax-receipt-key-0123456789abcdef0";
pub const CALLBACK: &str = "e2e-callback-token-0123456789abcdef0";
pub const WORKER: &str = "draft-0123456789ab";
pub const MEMBER: &str = "Member-Ada";

pub type Vars = BTreeMap<String, String>;

/// The L1 lane and one specialized lane.
pub fn vars(state: &Path) -> Vars {
    [
        ("PM_VERIFY_STATE", state.to_str().unwrap()),
        ("PM_VERIFY_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_ENVIRONMENT", "env-v1"),
        ("PM_VERIFY_SUBMIT_TOKEN", SUBMIT),
        ("PM_VERIFY_RECEIPT_KEY", RECEIPT),
        ("PM_VERIFY_LANES", "AXIOMS"),
        ("PM_VERIFY_AXIOMS_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_AXIOMS_ENVIRONMENT", "env-ax"),
        ("PM_VERIFY_AXIOMS_SUBMIT_TOKEN", AX_SUBMIT),
        ("PM_VERIFY_AXIOMS_RECEIPT_KEY", AX_RECEIPT),
        ("PM_VERIFY_AXIOMS_WORKER_ID", "axioms-worker"),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .into()
}

pub struct Verifier {
    pub server: Server,
    pub config: ServerConfig,
    stop: watch::Sender<bool>,
}

impl Verifier {
    pub async fn start(vars: &Vars) -> Self {
        let config = ServerConfig::load(&|name| Ok(vars.get(name).cloned())).unwrap();
        let (stop, shutdown) = watch::channel(false);
        let server = app::start(config.clone(), shutdown).await.unwrap();
        Self {
            server,
            config,
            stop,
        }
    }

    pub fn store(&self) -> &Store {
        &self.server.store
    }

    pub fn url(&self, lane: &str) -> String {
        format!("http://{}", self.server.address(lane).unwrap())
    }

    pub async fn stop(self) {
        self.stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(20), self.server.wait())
            .await
            .expect("shutdown takes too long")
            .unwrap();
    }

    /// Claim and start the next job of a lane as [`WORKER`].
    pub fn run(&self, lane: &str, capability: &str) -> ClaimedJob {
        let profile = WorkerProfile {
            worker_id: WORKER.into(),
            member_id: MEMBER.into(),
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
        self.store().register_worker(profile, now_ms()).unwrap();
        let filter = ClaimFilter {
            lane_id: lane.into(),
            worker_id: WORKER.into(),
            capabilities: vec![capability.into()],
            ip_prefix_16: "203.0".into(),
            start_ttl_ms: 30_000,
            trusted: true,
            memory_cap_mb: 8_192,
            request_id: None,
            environment_ids: ["env-v1", "env-ax"].map(String::from).into(),
        };
        let job = self
            .store()
            .claim(filter, now_ms())
            .unwrap()
            .expect("a job");
        self.store()
            .start(&job.lease.lease_ref(), WORKER, 60_000, now_ms())
            .unwrap();
        job
    }

    pub fn report(&self, job: &ClaimedJob, report: WorkerReport) {
        let submission = Submission {
            lease: job.lease.lease_ref(),
            worker_id: WORKER.into(),
            digest: sha256(&format!("{report:?}")),
            report,
        };
        self.store().submit(submission, now_ms()).unwrap();
    }

    /// Report and settle a formal job with a receipt of the signer of the lane.
    pub fn settle(&self, lane: &str, job: &ClaimedJob, outcome: Outcome) {
        let lease_ref = job.lease.lease_ref();
        let failure = match outcome {
            Outcome::Passed => {
                self.report(
                    job,
                    WorkerReport::KproofUploaded {
                        sha256: "ab".repeat(32),
                        size_bytes: 64,
                    },
                );
                self.store()
                    .begin_verification(&lease_ref, WORKER, now_ms())
                    .unwrap();
                None
            }
            Outcome::Failed => {
                self.report(
                    job,
                    WorkerReport::Failed {
                        detail: "type mismatch".into(),
                        confirmations: 1,
                    },
                );
                Some(FailureClass::ProofRejected)
            }
            other => panic!("not settled here: {other:?}"),
        };
        let lane = self.config.lanes.iter().find(|l| l.id == lane).unwrap();
        let mut lease = job.lease.execution_lease();
        if let Some(canonical) = &lane.canonical_worker_id {
            lease.worker_id = canonical.clone();
        }
        let receipt = Receipt::from_request_and_lease(
            &job.job.request,
            &lease,
            outcome,
            failure,
            true,
            failure.map(|_| "type mismatch".into()),
        );
        let signed = lane_signer(&self.config.state_dir, lane)
            .unwrap()
            .issue(&receipt)
            .unwrap();
        self.store()
            .complete(&lease_ref, WORKER, Verdict::Signed(signed), now_ms())
            .unwrap();
    }
}

pub fn sha256(text: &str) -> String {
    hex::encode(Sha256::digest(text))
}

/// The Host configured for the L1 lane.
pub fn l1_config(url: String) -> TrustedVerifierConfig {
    TrustedVerifierConfig {
        url,
        submit_token: SUBMIT.into(),
        receipt_key: RECEIPT.into(),
        fallback_receipt_keys: vec![],
        // Receipts of the L1 lane name the worker that did the job.
        worker_id: "*".into(),
        capability: "lean4:l1".into(),
        environment_id: "env-v1".into(),
        required_modules: Default::default(),
        same_host_plans: None,
    }
}

pub fn axioms_config(url: String) -> TrustedVerifierConfig {
    TrustedVerifierConfig {
        submit_token: AX_SUBMIT.into(),
        receipt_key: AX_RECEIPT.into(),
        worker_id: "axioms-worker".into(),
        capability: "lean4:axioms".into(),
        environment_id: "env-ax".into(),
        ..l1_config(url)
    }
}

pub fn client(config: TrustedVerifierConfig) -> HttpExternalVerifier {
    HttpExternalVerifier::new(ExternalVerifierConfig {
        trusted: Some(config),
        reconcile_interval: Duration::from_secs(5),
    })
    .unwrap()
}

pub fn plans(directory: &Path) -> SameHostPlanConfig {
    SameHostPlanConfig {
        plans_dir: directory.into(),
        lean: "/opt/lean/bin/lean".into(),
        lake: None,
        directory: "/opt/lean/project".into(),
        revision: "ab".repeat(20),
        toolchain: "leanprover/lean4:v4.36.0".into(),
        manifest_sha256: "cd".repeat(32),
        timeout_secs: 600,
        memory_mb: 4_096,
    }
}

pub fn payload(request_id: &str, capability: &str) -> VerifierLeanPayload {
    let source = "theorem Demo.ok : True := trivial\n";
    let axioms = capability == "lean4:axioms";
    VerifierLeanPayload {
        request: VerifierRequestEnvelope {
            schema_version: 1,
            request_id: request_id.into(),
            project_id: "task-1".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "1".into(),
            work_id: "node-1".into(),
            work_version: 1,
            delivery_id: "vj-1".into(),
            capability: capability.into(),
            environment_id: if axioms { "env-ax" } else { "env-v1" }.into(),
            content_sha256: sha256(source),
        },
        source: source.into(),
        signatures: vec!["theorem Demo.ok : True".into()],
        allowed_imports: Default::default(),
        target_module: axioms.then(|| "Demo.ok".into()),
        allow_sorry: capability == "lean4:l1-draft",
        submitter_member_id: Some("member-submitter".into()),
    }
}
