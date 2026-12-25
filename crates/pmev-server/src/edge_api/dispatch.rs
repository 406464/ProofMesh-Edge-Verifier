//! Matches waiting long polls with jobs.
//!
//! One task does all claiming, so a new job does not make every waiting node query the
//! database. After a wake-up, nodes of the same class are tried only until a few of
//! them found nothing. The others go first the next time.

use super::canary::CanaryDesk;
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::now_ms;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_store::{ClaimFilter, ClaimedJob, Store, StoreError};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{oneshot, watch, Notify};
use tokio::time::Instant;

/// Jobs become eligible again as time passes, without any notification.
const TICK: Duration = Duration::from_secs(1);
/// A job may be barred to some members, so one miss does not speak for a class.
const MISSES_PER_CLASS: u32 = 4;
const CANDIDATES: u32 = 64;

/// What a waiting node can take.
#[derive(Debug, Clone)]
pub struct Demand {
    pub worker_id: String,
    /// From the configuration, never claimed by the node.
    pub trusted: bool,
    /// One per lane, most urgent lane first.
    pub filters: Vec<ClaimFilter>,
    pub memory_cap_mb: u32,
}

impl Demand {
    fn class(&self) -> String {
        let mut class = format!("{}", self.memory_cap_mb / 2_048);
        for filter in &self.filters {
            class.push('|');
            class.push_str(&filter.lane_id);
            for capability in &filter.capabilities {
                class.push(',');
                class.push_str(capability);
            }
        }
        class
    }
}

/// A lease on its way to a node. Unless it is delivered or settled, dropping it gives
/// the lease back, so a vanished client delays nothing.
pub struct Offer {
    pub claimed: ClaimedJob,
    store: Store,
    gate: BlockingGate,
    wake: Arc<Notify>,
    armed: bool,
}

impl Offer {
    pub fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for Offer {
    fn drop(&mut self) {
        let Some(runtime) = self
            .armed
            .then(|| tokio::runtime::Handle::try_current().ok())
            .flatten()
        else {
            return;
        };
        let (store, gate, wake) = (self.store.clone(), self.gate.clone(), self.wake.clone());
        let (lease, worker) = (
            self.claimed.lease.lease_ref(),
            self.claimed.lease.worker_id.clone(),
        );
        runtime.spawn(async move {
            // Failing is harmless: the short claim lease runs out.
            let _: Result<_, ApiError> = gate
                .run(move || Ok(store.decline(&lease, &worker, Some(0), now_ms())))
                .await;
            wake.notify_waiters();
        });
    }
}

struct Waiter {
    demand: Demand,
    class: String,
    /// Not tried yet.
    fresh: bool,
    reply: oneshot::Sender<Offer>,
}

pub struct Dispatcher {
    store: Store,
    gate: BlockingGate,
    canaries: Arc<CanaryDesk>,
    waiters: Mutex<VecDeque<Waiter>>,
    arrivals: Notify,
    wake: Arc<Notify>,
}

impl Dispatcher {
    pub fn new(
        store: Store,
        gate: BlockingGate,
        canaries: Arc<CanaryDesk>,
        wake: Arc<Notify>,
    ) -> Self {
        Self {
            store,
            gate,
            canaries,
            waiters: Mutex::default(),
            arrivals: Notify::new(),
            wake,
        }
    }

    fn lock(&self) -> MutexGuard<'_, VecDeque<Waiter>> {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for a job. A node has one place in the queue; asking again replaces it,
    /// which also ends the older request.
    pub async fn wait(
        &self,
        demand: Demand,
        until: Instant,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Option<Offer> {
        let (reply, mut offer) = oneshot::channel();
        {
            let mut waiters = self.lock();
            waiters.retain(|w| w.demand.worker_id != demand.worker_id);
            waiters.push_back(Waiter {
                class: demand.class(),
                demand,
                fresh: true,
                reply,
            });
        }
        self.arrivals.notify_one();
        tokio::select! {
            biased;
            found = &mut offer => return found.ok(),
            () = stopped(shutdown) => {}
            () = tokio::time::sleep_until(until) => {}
        }
        // An offer made at the last moment still counts.
        offer.close();
        offer.try_recv().ok()
    }

    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut everyone = true;
        loop {
            let woken = self.wake.notified();
            tokio::pin!(woken);
            // `notify_waiters` leaves nothing behind, so listen before looking.
            woken.as_mut().enable();
            self.pass(everyone).await;
            everyone = tokio::select! {
                biased;
                () = stopped(&mut shutdown) => {
                    self.lock().clear();
                    return;
                }
                () = woken => true,
                () = self.arrivals.notified() => false,
                () = tokio::time::sleep(TICK) => true,
            };
        }
    }

    async fn pass(&self, everyone: bool) {
        let queue = std::mem::take(&mut *self.lock());
        let mut misses: HashMap<String, u32> = HashMap::new();
        let (mut skipped, mut tried) = (VecDeque::new(), VecDeque::new());
        for mut waiter in queue {
            if waiter.reply.is_closed() {
                continue;
            }
            let missed = misses.entry(waiter.class.clone()).or_default();
            if !waiter.fresh && (!everyone || *missed >= MISSES_PER_CLASS) {
                skipped.push_back(waiter);
                continue;
            }
            waiter.fresh = false;
            match self.claim(waiter.demand.clone()).await {
                // If the node is gone, the refused offer returns the lease itself.
                Some(offer) => drop(waiter.reply.send(offer)),
                None => {
                    *missed += 1;
                    tried.push_back(waiter);
                }
            }
        }
        skipped.append(&mut tried);
        let mut waiters = self.lock();
        // Nodes that asked again meanwhile have a new place already.
        skipped.retain(|old| {
            !waiters
                .iter()
                .any(|new| new.demand.worker_id == old.demand.worker_id)
        });
        skipped.append(&mut waiters);
        *waiters = skipped;
    }

    async fn claim(&self, demand: Demand) -> Option<Offer> {
        let (store, canaries) = (self.store.clone(), self.canaries.clone());
        let claimed = self
            .gate
            .run(move || Ok(claim_best(&store, &canaries, &demand)))
            .await;
        match claimed {
            Ok(Ok(claimed)) => claimed.map(|claimed| Offer {
                claimed,
                store: self.store.clone(),
                gate: self.gate.clone(),
                wake: self.wake.clone(),
                armed: true,
            }),
            // Quarantined since it began to wait; its next request says so.
            Ok(Err(StoreError::WorkerQuarantined)) => None,
            Ok(Err(_)) | Err(_) => {
                tracing::warn!("claiming a job failed");
                None
            }
        }
    }
}

fn claim_best(
    store: &Store,
    canaries: &CanaryDesk,
    demand: &Demand,
) -> Result<Option<ClaimedJob>, StoreError> {
    for filter in &demand.filters {
        let Some(fitting) = store
            .candidates(filter, now_ms(), CANDIDATES)?
            .into_iter()
            .find(|job| job.est_peak_ram_mb <= demand.memory_cap_mb)
            .map(|job| job.request_id)
        else {
            continue;
        };
        // Untrusted members only get drafts, which are never tested.
        let canary = filter
            .capabilities
            .iter()
            .any(|capability| capability != DRAFT_CAPABILITY)
            .then(|| canaries.pick(&filter.lane_id, &filter.worker_id, demand.memory_cap_mb))
            .flatten();
        for request_id in [canary, Some(fitting)].into_iter().flatten() {
            let named = ClaimFilter {
                request_id: Some(request_id),
                ..filter.clone()
            };
            if let Some(claimed) = store.claim(named, now_ms())? {
                return Ok(Some(claimed));
            }
        }
    }
    Ok(None)
}
