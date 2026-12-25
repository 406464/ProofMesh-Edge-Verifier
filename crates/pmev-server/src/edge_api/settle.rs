//! Signs verdicts that need no kernel run: failures confirmed by a second member or
//! by the central text guard, and faults without attempts left.
//!
//! A reported pass is never settled here. It stays in `verifying_central` until the
//! central review decides. Canaries are not among the pending verdicts.

use crate::app::lane_signer;
use crate::config::LaneConfig;
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::now_ms;
use pmev_arbiter::receipt_signer::{receipt_worker_id, ReceiptSigner, SignerError};
use pmev_contract::pm_v1::{FailureClass, Outcome, Receipt};
use pmev_store::{PendingVerification, Store, StoreError, Verdict};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};

const INTERVAL: Duration = Duration::from_secs(5);
const BATCH: u32 = 10_000;

struct LaneKeys {
    signer: ReceiptSigner,
    canonical_worker: Option<String>,
}

pub struct Settler {
    store: Store,
    lanes: Arc<HashMap<String, LaneKeys>>,
}

impl Settler {
    pub fn new(store: Store, state_dir: &Path, lanes: &[LaneConfig]) -> Result<Self, SignerError> {
        let lanes = lanes
            .iter()
            .map(|lane| {
                let keys = LaneKeys {
                    signer: lane_signer(state_dir, lane)?,
                    canonical_worker: lane.canonical_worker_id.clone(),
                };
                Ok((lane.id.clone(), keys))
            })
            .collect::<Result<_, SignerError>>()?;
        Ok(Self {
            store,
            lanes: Arc::new(lanes),
        })
    }

    /// Settle whatever is due now and again whenever `poke` fires.
    pub async fn run(self, poke: Arc<Notify>, mut shutdown: watch::Receiver<bool>) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        let settler = Arc::new(self);
        loop {
            let worker = settler.clone();
            let _: Result<(), ApiError> = gate
                .run(move || {
                    worker.pass();
                    Ok(())
                })
                .await;
            tokio::select! {
                () = stopped(&mut shutdown) => return,
                () = poke.notified() => {}
                () = tokio::time::sleep(INTERVAL) => {}
            }
        }
    }

    fn pass(&self) {
        let pending = match self.store.pending_verifications(BATCH) {
            Ok(pending) => pending,
            Err(_) => {
                tracing::warn!("cannot list pending verdicts");
                return;
            }
        };
        for item in pending {
            match self.settle(&item) {
                // Someone else settled or reaped it meanwhile.
                Ok(()) | Err(StoreError::StaleLease(_) | StoreError::AlreadySettled) => {}
                Err(_) => tracing::error!(lane = %item.lane_id, "cannot settle a job"),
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
        let Some(keys) = self.lanes.get(&item.lane_id) else {
            return Err(StoreError::Invalid("lane is not configured"));
        };
        let job = self
            .store
            .job(&item.lane_id, &item.lease.request_id)?
            .ok_or(StoreError::UnknownJob)?;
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
            .issue(&receipt)
            .map_err(|_| StoreError::Invalid("receipt cannot be signed"))?;
        self.store
            .complete(
                &item.lease.lease_ref(),
                &item.lease.worker_id,
                Verdict::Signed(signed),
                now_ms(),
            )
            .map(drop)
    }
}
