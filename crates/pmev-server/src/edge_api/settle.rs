//! Signs verdicts that need no kernel run: failures confirmed by a second member or
//! by the central text guard, and faults without attempts left.
//!
//! A reported pass is never settled here. It stays in `verifying_central` until the
//! central review decides. Canaries are not among the pending verdicts.

use crate::app::lane_signer;
use crate::config::LaneConfig;
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::internal_api::StatusWaiters;
use crate::now_ms;
use pmev_arbiter::receipt_signer::{receipt_worker_id, ReceiptSigner, SignerError};
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{FailureClass, Outcome, Receipt, Request};
use pmev_store::{PendingVerification, Store, StoreError, Verdict};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};

const INTERVAL: Duration = Duration::from_secs(5);
/// Small in tests, which then need several batches.
const BATCH: u32 = if cfg!(test) { 2 } else { 1_000 };
const RECOVERY_RETRY: Duration = Duration::from_secs(1);
/// A verdict that still cannot be signed then must not keep all nodes waiting. It stays
/// recorded, and `run` tries again.
const RECOVERY_ROUNDS: u32 = 10;

pub(crate) struct LaneKeys {
    pub signer: ReceiptSigner,
    pub canonical_worker: Option<String>,
    pub environment: String,
}

pub(crate) fn lane_keys(
    state_dir: &Path,
    lanes: &[LaneConfig],
) -> Result<HashMap<String, LaneKeys>, SignerError> {
    let load = |lane: &LaneConfig| {
        let keys = LaneKeys {
            signer: lane_signer(state_dir, lane)?,
            canonical_worker: lane.canonical_worker_id.clone(),
            environment: lane.environment.clone(),
        };
        Ok((lane.id.clone(), keys))
    };
    lanes.iter().map(load).collect()
}

/// Nothing may be signed for these jobs before the DAG lanes are enabled.
pub(crate) fn is_dag(request: &Request) -> bool {
    LeanLane::from_scope(&request.capability, &request.environment_id).is_some_and(LeanLane::is_dag)
}

pub struct Settler {
    store: Store,
    lanes: HashMap<String, Arc<LaneKeys>>,
    status_waiters: Option<Arc<StatusWaiters>>,
}

impl Settler {
    pub fn new(store: Store, state_dir: &Path, lanes: &[LaneConfig]) -> Result<Self, SignerError> {
        Ok(Self {
            store,
            lanes: lane_keys(state_dir, lanes)?
                .into_iter()
                .map(|(name, lane)| (name, Arc::new(lane)))
                .collect(),
            status_waiters: None,
        })
    }

    pub fn with_status_waiters(mut self, waiters: Option<Arc<StatusWaiters>>) -> Self {
        self.status_waiters = waiters;
        self
    }

    /// Sign what an earlier process left unsigned, before leases may expire and jobs be
    /// handed out. Does not return while the store cannot even list the verdicts.
    pub async fn recover(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        let mut rounds = 0;
        loop {
            match self.clone().pass_on(&gate).await {
                Some(0) => return,
                Some(left) => {
                    rounds += 1;
                    if rounds == RECOVERY_ROUNDS {
                        tracing::error!(left, "verdicts of an earlier run are still unsigned");
                        return;
                    }
                }
                None => {}
            }
            tokio::select! {
                () = stopped(&mut shutdown) => return,
                () = tokio::time::sleep(RECOVERY_RETRY) => {}
            }
        }
    }

    async fn pass_on(self: Arc<Self>, gate: &BlockingGate) -> Option<u32> {
        let left: Result<_, ApiError> = gate.run(move || Ok(self.pass().ok())).await;
        left.ok().flatten()
    }

    /// Settle whatever is due now and again whenever `poke` fires.
    pub async fn run(self: Arc<Self>, poke: Arc<Notify>, mut shutdown: watch::Receiver<bool>) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        loop {
            self.clone().pass_on(&gate).await;
            tokio::select! {
                () = stopped(&mut shutdown) => return,
                () = poke.notified() => {}
                () = tokio::time::sleep(INTERVAL) => {}
            }
        }
    }

    /// Go through all pending verdicts. Those waiting for the central review stay, so a
    /// single batch could consist of nothing else. Returns how many could not be settled;
    /// they stay as they are. An error means that the pass is incomplete.
    pub(crate) fn pass(&self) -> Result<u32, StoreError> {
        let mut last: Option<String> = None;
        let mut failed = 0;
        loop {
            let batch = self
                .store
                .pending_verifications(last.as_deref(), BATCH)
                .inspect_err(|_| tracing::warn!("cannot list pending verdicts"))?;
            let Some(end) = batch.last() else {
                return Ok(failed);
            };
            last = Some(end.lease.lease_id.clone());
            for item in batch {
                match self.settle(&item) {
                    // Someone else settled it meanwhile.
                    Ok(()) | Err(StoreError::StaleLease(_) | StoreError::AlreadySettled) => {}
                    // Nothing can be settled any more, nor should it be.
                    Err(error @ StoreError::DatabaseCorrupt(_)) => return Err(error),
                    Err(_) => {
                        tracing::error!(lane = %item.lane_id, "cannot settle a job");
                        failed += 1;
                    }
                }
            }
        }
    }

    fn settle(&self, item: &PendingVerification) -> Result<(), StoreError> {
        let (class, trusted) = match item.reported_outcome {
            Outcome::Failed => (FailureClass::ProofRejected, true),
            Outcome::InfraFault => {
                let class = item.reported_failure_class;
                (class.unwrap_or(FailureClass::Environment), false)
            }
            Outcome::Passed | Outcome::NotRun => return Ok(()),
        };
        let job = self
            .store
            .job(&item.lane_id, &item.lease.request_id)?
            .ok_or(StoreError::UnknownJob)?;
        // DAG jobs (`lean4:dag-l2` and `lean4:dag-module`) are owned by `DagDriver`.
        // `lean4:dag-module` must never be signed; `DagDriver` retires it via
        // `store.conclude_dag_module`.
        if is_dag(&job.request) {
            return Ok(());
        }
        let Some(keys) = self.lanes.get(&item.lane_id).cloned() else {
            return Err(StoreError::Invalid("lane is not configured"));
        };
        let mut lease = item.lease.execution_lease();
        if let Some(canonical) = &keys.canonical_worker {
            lease.worker_id =
                receipt_worker_id(&job.request.capability, &item.lease.worker_id, canonical)
                    .to_owned();
        }
        let receipt = Receipt::from_request_and_lease(
            &job.request,
            &lease,
            item.reported_outcome,
            Some(class),
            trusted,
            item.reported_detail.clone(),
        );
        let signed = keys
            .signer
            .sign(&receipt)
            .map_err(|_| StoreError::Invalid("receipt cannot be signed"))?;
        // A newer lease can win while this page waits. Only persist the
        // sidecar after the writer has checked the exact lease and receipt.
        self.store.complete_with_sidecar(
            &item.lease.lease_ref(),
            &item.lease.worker_id,
            Verdict::Signed(signed),
            now_ms(),
            move |signed| {
                keys.signer
                    .persist(signed)
                    .map_err(|_| StoreError::Invalid("receipt cannot be saved"))
            },
        )?;
        if let Some(waiters) = &self.status_waiters {
            waiters.notify_request(&item.lease.request_id);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use pmev_contract::edge_v2::NatType;
    use pmev_contract::pm_v1::InternalJobState;
    use pmev_contract::tier::MemoryTier;
    use pmev_store::{
        ClaimFilter, JobSchedule, NewJob, StoreOptions, Submission, WorkerProfile, WorkerReport,
    };
    use serde_json::json;

    fn lanes(state: &Path) -> Vec<LaneConfig> {
        let vars = [
            ("PM_VERIFY_STATE", state.to_str().unwrap()),
            ("PM_VERIFY_BIND", "127.0.0.1:0"),
            ("PM_VERIFY_ENVIRONMENT", "env-v1"),
            (
                "PM_VERIFY_SUBMIT_TOKEN",
                "unit-submit-token-0123456789abcdef-01",
            ),
            (
                "PM_VERIFY_RECEIPT_KEY",
                "unit-receipt-key-0123456789abcdef-001",
            ),
            ("PM_VERIFY_RECEIPT_KEY_ID", "k1"),
        ];
        let get = |name: &str| {
            let found = vars.iter().find(|(key, _)| *key == name);
            Ok(found.map(|(_, value)| (*value).to_owned()))
        };
        ServerConfig::load(&get).unwrap().lanes
    }

    /// A job whose worker reported, waiting for a receipt.
    fn reported(store: &Store, id: &str, report: WorkerReport) {
        reported_as("lean4:l1", store, id, report);
    }

    fn reported_as(capability: &str, store: &Store, id: &str, report: WorkerReport) {
        let payload = json!({
            "request": {
                "schema_version": 1, "request_id": id, "project_id": "p", "bench_id": "lean4",
                "manifest_version": "m1", "work_id": "w", "work_version": 1, "delivery_id": "d",
                "capability": capability, "environment_id": "env-v1",
                "content_sha256": super::super::sha256_hex(b"x"),
            },
            "source": "x", "signatures": ["theorem T : True"], "allowed_imports": [],
            "submitter_member_id": "submitter", "target_module": "T",
        });
        let job = NewJob {
            lane_id: "L1".into(),
            payload: serde_json::from_value(payload).unwrap(),
            request_envelope: None,
            schedule: JobSchedule::default(),
        };
        store.enqueue(job, now_ms()).unwrap();
        let filter = ClaimFilter {
            lane_id: "L1".into(),
            worker_id: "worker".into(),
            capabilities: vec![capability.into()],
            ip_prefix_16: "203.0".into(),
            start_ttl_ms: 30_000,
            trusted: true,
            memory_cap_mb: 8_192,
            request_id: None,
            environment_ids: vec!["env-v1".into()],
        };
        let lease = store.claim(filter, now_ms()).unwrap().unwrap().lease;
        store
            .start(&lease.lease_ref(), "worker", 60_000, now_ms())
            .unwrap();
        let submission = Submission {
            lease: lease.lease_ref(),
            worker_id: "worker".into(),
            digest: super::super::sha256_hex(id.as_bytes()),
            report,
        };
        store.submit(submission, now_ms()).unwrap();
    }

    fn store_in(dir: &Path) -> Store {
        let store = Store::open(&dir.join("store"), StoreOptions::default()).unwrap();
        let profile = WorkerProfile {
            worker_id: "worker".into(),
            member_id: "member".into(),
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
        store.register_worker(profile, now_ms()).unwrap();
        store
    }

    #[test]
    fn a_stale_settler_page_cannot_replace_the_winning_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let settler = Settler::new(store.clone(), dir.path(), &lanes(dir.path())).unwrap();
        let failure = |detail: &str| WorkerReport::Failed {
            detail: detail.into(),
            confirmations: 1,
        };
        reported(&store, "retry", failure("first worker"));
        // Simulate a paused settler between reading its page and signing.
        let old = store.pending_verifications(None, 1).unwrap().pop().unwrap();
        let now = now_ms();
        let mut replacement = store.worker("worker").unwrap().unwrap().profile;
        replacement.worker_id = "other".into();
        replacement.member_id = "member-other".into();
        store.register_worker(replacement, now).unwrap();
        let order = pmev_store::QuarantineOrder {
            worker_id: "worker".into(),
            reason: "failed canary".into(),
            canary_kind: None,
            sample_request_id: None,
        };
        assert_eq!(store.quarantine_worker(order, now), Ok(1));
        let filter = ClaimFilter {
            lane_id: "L1".into(),
            worker_id: "other".into(),
            capabilities: vec!["lean4:l1".into()],
            ip_prefix_16: "204.0".into(),
            start_ttl_ms: 30_000,
            trusted: true,
            memory_cap_mb: 8_192,
            request_id: Some("retry".into()),
            environment_ids: vec!["env-v1".into()],
        };
        let lease = store
            .claim_and_start(filter, 60_000, now)
            .unwrap()
            .unwrap()
            .lease;
        let report = Submission {
            lease: lease.lease_ref(),
            worker_id: "other".into(),
            digest: super::super::sha256_hex(b"second worker"),
            report: failure("second worker"),
        };
        store.submit(report, now).unwrap();
        assert_eq!(settler.pass(), Ok(0));
        let view = store.job_status("L1", "retry").unwrap().unwrap().view;
        let signed = view.signed.unwrap();
        let winner: Receipt = serde_json::from_str(&signed.payload).unwrap();
        assert_eq!(winner.lease_id, lease.lease_id);
        assert_eq!(settler.settle(&old), Err(StoreError::AlreadySettled));
        let saved = settler.lanes["L1"].signer.load(&winner).unwrap();
        assert_eq!(saved, Some(signed));
    }

    #[test]
    fn nothing_is_signed_for_a_module_of_a_dag() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let failed = WorkerReport::Failed {
            detail: "error: no".into(),
            confirmations: 1,
        };
        let fault = WorkerReport::OomExceededTier {
            detail: "oom ceiling hit".into(),
            next: pmev_store::ResourceDecision::Finish,
            exclude_member: false,
            state: "{}".into(),
        };
        reported_as("lean4:dag-module", &store, "module-failed", failed.clone());
        reported_as("lean4:dag-module", &store, "module-fault", fault);
        reported(&store, "leaf", failed);
        let settler = Settler::new(store.clone(), dir.path(), &lanes(dir.path())).unwrap();
        // `lean4:dag-module` jobs are skipped cleanly without counting as settler errors.
        assert_eq!(settler.pass(), Ok(0));
        // Internal DAG module jobs are hidden from `/v1/status` (D30) and never signed.
        for id in ["module-failed", "module-fault"] {
            assert!(store.job_status("L1", id).unwrap().is_none());
            assert_eq!(
                store.job("L1", id).unwrap().unwrap().state,
                InternalJobState::VerifyingCentral
            );
        }
        assert!(store
            .job_status("L1", "leaf")
            .unwrap()
            .unwrap()
            .view
            .signed
            .is_some());
    }

    #[test]
    fn a_pass_goes_beyond_a_batch_of_waiting_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        // More than one batch that only the central review can end comes first.
        let waiting = 2 * BATCH + 1;
        for n in 0..waiting {
            let report = WorkerReport::KproofUploaded {
                sha256: super::super::sha256_hex(&n.to_le_bytes()),
                size_bytes: 1,
            };
            reported(&store, &format!("passed-{n}"), report);
        }
        for n in 0..=BATCH {
            let report = WorkerReport::Failed {
                detail: "error: no".into(),
                confirmations: 1,
            };
            reported(&store, &format!("failed-{n}"), report);
        }
        let settler = Settler::new(store.clone(), dir.path(), &lanes(dir.path())).unwrap();
        assert_eq!(settler.pass(), Ok(0));
        let state = |id: String| store.job("L1", &id).unwrap().unwrap().state;
        for n in 0..=BATCH {
            assert_eq!(state(format!("failed-{n}")), InternalJobState::Completed);
        }
        for n in 0..waiting {
            let waits = InternalJobState::VerifyingCentral;
            assert_eq!(state(format!("passed-{n}")), waits);
        }
        // The certificates of all of them are kept, not only those of the first page.
        let needed = super::super::needed_certificates(&store).unwrap();
        assert_eq!(needed.len(), waiting as usize);
    }
}
