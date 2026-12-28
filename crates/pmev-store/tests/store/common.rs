use pmev_contract::{
    edge_v2::{LeaseRef, NatType},
    pm_v1::{FailureClass, LeanPayload, Outcome, Receipt, Request, SignedReceipt},
    tier::MemoryTier,
};
use pmev_store::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use tempfile::TempDir;

pub const LANE: &str = "l1";
pub const FORMAL: &str = "lean4:l1";
pub const DRAFT: &str = "lean4:l1-draft";
pub const TTL: u64 = 60_000;
pub const T0: u64 = 1_800_000_000_000;

pub fn sha(text: &str) -> String {
    Sha256::digest(text)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn payload(request_id: &str, capability: &str) -> LeanPayload {
    let source = format!("theorem t : True := trivial -- {request_id}");
    LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: request_id.into(),
            project_id: "project".into(),
            bench_id: "bench".into(),
            manifest_version: "1".into(),
            work_id: "work".into(),
            work_version: 1,
            delivery_id: "delivery".into(),
            capability: capability.into(),
            environment_id: "lean436".into(),
            content_sha256: sha(&source),
        },
        source,
        signatures: vec!["theorem t : True".into()],
        allowed_imports: Some(["Mathlib".to_owned()].into()),
        required_modules: Default::default(),
        target_module: None,
        allow_sorry: false,
        submitter_member_id: Some("Author".into()),
    }
}

pub fn job(request_id: &str, capability: &str) -> NewJob {
    NewJob {
        lane_id: LANE.into(),
        payload: payload(request_id, capability),
        request_envelope: None,
        schedule: JobSchedule::default(),
    }
}

pub struct Fixture {
    pub store: Store,
    pub dir: TempDir,
}

impl Fixture {
    pub fn new() -> Self {
        Self::with(StoreOptions::default())
    }

    pub fn with(options: StoreOptions) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), options).unwrap();
        // One worker per member and network, all on the smallest tier.
        for name in ["a", "b", "c", "d"] {
            store
                .register_worker(profile(name, MemoryTier::T1_16G), T0)
                .unwrap();
        }
        Self { store, dir }
    }

    pub fn reopen(self) -> Self {
        let Self { store, dir } = self;
        drop(store);
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        Self { store, dir }
    }

    pub fn sql(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.path().join("pmev.sqlite3")).unwrap()
    }

    pub fn enqueue(&self, request_id: &str) {
        self.store.enqueue(job(request_id, FORMAL), T0).unwrap();
    }

    pub fn try_claim(&self, worker: &str, now: u64) -> Option<ClaimedJob> {
        self.store.claim(filter(worker), now).unwrap()
    }

    pub fn claim(&self, worker: &str, now: u64) -> JobLease {
        self.try_claim(worker, now).expect("a job").lease
    }

    /// Claim and start.
    pub fn run(&self, worker: &str, now: u64) -> JobLease {
        let lease = self.claim(worker, now);
        self.store
            .start(&lease.lease_ref(), worker, TTL, now)
            .unwrap();
        lease
    }

    pub fn run_trusted(&self, worker: &str, now: u64) -> JobLease {
        let claimed = self.store.claim(trusted(worker), now).unwrap();
        let lease = claimed.expect("a job").lease;
        self.store
            .start(&lease.lease_ref(), worker, TTL, now)
            .unwrap();
        lease
    }

    pub fn submit(
        &self,
        lease: &JobLease,
        report: WorkerReport,
        now: u64,
    ) -> Result<SubmitOutcome> {
        self.store
            .submit(submission(lease, report), now)
            .map(|reply| reply.outcome)
    }

    pub fn attempts(&self, request_id: &str) -> u32 {
        self.store.job(LANE, request_id).unwrap().unwrap().attempts
    }

    /// Sign and record a verdict, then check what the host sees.
    pub fn settle(
        &self,
        lease: &JobLease,
        outcome: Outcome,
        class: Option<FailureClass>,
        now: u64,
    ) -> Result<CompletionStatus> {
        let signed = receipt(&self.store, lease, outcome, class);
        self.store.complete(
            &lease.lease_ref(),
            &lease.worker_id,
            Verdict::Signed(signed),
            now,
        )
    }
}

pub fn profile(name: &str, memory_tier: MemoryTier) -> WorkerProfile {
    WorkerProfile {
        worker_id: name.into(),
        member_id: format!("member-{name}"),
        display_name: None,
        memory_tier,
        total_ram_mb: memory_tier.nominal_ram_mb(),
        sandbox_cap_ram_mb: 4_096,
        zram_cap_mb: 0,
        cpu_logical_cores: 8,
        nat_type: NatType::Cone,
        uplink_kbps: 10_000,
        isp_region_tag: "CN-East-CT".into(),
        iroh_node_id: None,
    }
}

pub fn filter(worker: &str) -> ClaimFilter {
    ClaimFilter {
        lane_id: LANE.into(),
        worker_id: worker.into(),
        capabilities: vec![FORMAL.into(), DRAFT.into()],
        environment_ids: vec!["lean436".into()],
        ip_prefix_16: format!("net-{worker}"),
        start_ttl_ms: TTL,
        trusted: false,
        memory_cap_mb: 4_096,
        request_id: None,
    }
}

/// For a machine of the center.
pub fn trusted(worker: &str) -> ClaimFilter {
    ClaimFilter {
        trusted: true,
        ..filter(worker)
    }
}

pub fn submission(lease: &JobLease, report: WorkerReport) -> Submission {
    Submission {
        lease: lease.lease_ref(),
        worker_id: lease.worker_id.clone(),
        digest: sha(&format!("{report:?}")),
        report,
    }
}

pub fn receipt(
    store: &Store,
    lease: &JobLease,
    outcome: Outcome,
    class: Option<FailureClass>,
) -> SignedReceipt {
    let request = store.job(LANE, &lease.request_id).unwrap().unwrap().request;
    let trusted = outcome != Outcome::InfraFault && outcome != Outcome::NotRun;
    let receipt = Receipt::from_request_and_lease(
        &request,
        &lease.execution_lease(),
        outcome,
        class,
        trusted,
        None,
    );
    let fields: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&serde_json::to_string(&receipt).unwrap()).unwrap();
    SignedReceipt {
        payload: serde_json::to_string(&fields).unwrap(),
        mac: sha("mac"),
        kid: Some("k1".into()),
    }
}

pub fn kproof() -> WorkerReport {
    WorkerReport::KproofUploaded {
        sha256: sha("kproof"),
        size_bytes: 10,
    }
}

pub fn fault() -> WorkerReport {
    WorkerReport::InfraFault {
        failure_class: FailureClass::Environment,
        detail: Some("disk".into()),
    }
}

pub fn failed() -> WorkerReport {
    WorkerReport::Failed {
        detail: "type mismatch".into(),
        confirmations: 2,
    }
}

/// The usual decision on an untrusted report: without this member, better a tier up.
pub fn oom(next: Option<MemoryTier>) -> WorkerReport {
    WorkerReport::OomExceededTier {
        detail: "oom".into(),
        next: next.map_or(ResourceDecision::Finish, |preferred_tier| {
            ResourceDecision::Retry {
                min_tier: MemoryTier::T1_16G,
                min_offer_mb: 0,
                preferred_tier,
                trusted_only: false,
            }
        }),
        exclude_member: true,
        state: "state".into(),
    }
}

pub fn stale<T: std::fmt::Debug>(result: Result<T>) {
    assert!(
        matches!(result, Err(StoreError::StaleLease(_))),
        "{result:?}"
    );
}

pub fn altered(lease: &LeaseRef) -> Vec<LeaseRef> {
    let mut all = vec![lease.clone(); 4];
    all[0].lease_id = "lease-00000000deadbeef".into();
    all[1].request_id = "other".into();
    all[2].epoch += 1;
    all[3].attempt += 1;
    all
}
