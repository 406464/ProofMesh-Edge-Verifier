//! Runs the canary engine of `pmev-scheduler` on the store.
//!
//! Three separate activities: stock is forged in the background, because it needs
//! kernel runs; a canary takes the place of a real job at the moment one would be
//! handed out; results are judged after they were recorded. Without a trusted checker
//! for an environment none of this happens there, and the metrics say so.

use super::p2p_directory::P2pDirectory;
use super::EdgeLane;
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::metrics::{CanaryLane, Metrics};
use crate::now_ms;
use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_contract::pm_v1::{InternalJobState, LeanPayload};
use pmev_scheduler::stealth_canary::{
    dispatch, forge, CanaryJudgement, CanaryRecord, CanaryStore, CanaryViolation, ConfirmedCanary,
    DispatchTarget, DispatchedCanary, EdgeTask, RandomSource, TaskSnapshot, TrustRecord,
    TrustedChecker,
};
use pmev_store::{
    JobSchedule, NewCanary, NewJob, QuarantineOrder, ReportedCanary, Store, StoreError,
    StoredCanary, WorkerRecord, WorkerTrust,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{watch, Notify};

/// Unused canaries kept per lane.
const STOCK: usize = 16;
/// Forged in one round, so that a lane does not starve the others.
const FORGED_PER_ROUND: usize = 4;
const VARIANTS_PER_ORIGIN: usize = 8;
const ORIGINS: u32 = 64;
const MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const STOCK_INTERVAL: Duration = Duration::from_secs(60);
const JUDGE_INTERVAL: Duration = Duration::from_secs(5);
const JUDGED_PER_ROUND: u32 = 256;

pub type Checkers = BTreeMap<String, Box<dyn TrustedChecker + Send>>;
type CheckerSlot = Arc<Mutex<Box<dyn TrustedChecker + Send>>>;

/// Numbers from the operating system.
#[derive(Default)]
struct OsRandom {
    /// The system had none. Nothing secret may be built from the numbers then.
    broken: bool,
}

impl RandomSource for OsRandom {
    fn next_u64(&mut self) -> u64 {
        getrandom::u64().unwrap_or_else(|_| {
            self.broken = true;
            0
        })
    }
}

fn parse(record: &str) -> Option<CanaryRecord> {
    serde_json::from_str(record).ok()
}

/// The canaries of one lane as the engine sees them.
struct LaneCanaries<'a> {
    store: &'a Store,
    lane_id: &'a str,
}

impl LaneCanaries<'_> {
    /// A record that cannot be read is of no use to anyone.
    fn read(&self, stored: StoredCanary) -> Result<Option<CanaryRecord>, StoreError> {
        let record = parse(&stored.record);
        if record.is_none() {
            tracing::error!(
                lane = self.lane_id,
                "a stored canary is unreadable and withdrawn"
            );
            self.store.conclude_canary(&stored.canary_id, now_ms())?;
        }
        Ok(record)
    }
}

impl CanaryStore for LaneCanaries<'_> {
    type Error = StoreError;

    fn insert(&mut self, record: &CanaryRecord) -> Result<bool, StoreError> {
        // Limits must be those of the original, or they would give the canary away.
        let Some(origin) = self.store.job(self.lane_id, &record.origin_request_id)? else {
            return Ok(false);
        };
        let task = record.task.clone();
        let payload = LeanPayload {
            request: task.request,
            source: task.source,
            signatures: task.signatures,
            allowed_imports: task.allowed_imports,
            required_modules: task.required_modules,
            target_module: task.target_module,
            allow_sorry: task.allow_sorry,
            submitter_member_id: None,
        };
        // A job the guard refuses never reaches a node.
        if guard(&GuardInput::from_payload(&payload)).is_err() {
            return Ok(false);
        }
        let text = serde_json::to_string(record)
            .map_err(|_| StoreError::Invalid("canary is not serializable"))?;
        let new = NewCanary {
            canary_id: record.canary_id.clone(),
            record: text,
            job: NewJob {
                lane_id: self.lane_id.to_owned(),
                payload,
                request_envelope: None,
                schedule: JobSchedule {
                    canary_kind: Some(record.mutation_kind.as_str().to_owned()),
                    ..origin.schedule
                },
            },
        };
        self.store.insert_canary(new, now_ms())
    }

    fn ready(
        &mut self,
        capability: &str,
        environment_id: &str,
        limit: usize,
    ) -> Result<Vec<CanaryRecord>, StoreError> {
        let limit = u32::try_from(limit).unwrap_or(u32::MAX);
        let stored = self
            .store
            .ready_canaries(self.lane_id, capability, environment_id, limit)?;
        let mut out = Vec::with_capacity(stored.len());
        for canary in stored {
            out.extend(self.read(canary)?);
        }
        Ok(out)
    }

    fn claim(
        &mut self,
        canary_id: &str,
        worker_id: &str,
        _member_id: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        self.store.assign_canary(canary_id, worker_id, now_ms)
    }

    fn outstanding(
        &mut self,
        worker_id: &str,
        capability: &str,
        environment_id: &str,
    ) -> Result<Option<CanaryRecord>, StoreError> {
        let lane = self.lane_id;
        match self
            .store
            .outstanding_canary(worker_id, lane, capability, environment_id)?
        {
            Some(canary) => self.read(canary),
            None => Ok(None),
        }
    }

    fn conclude(&mut self, canary_id: &str) -> Result<(), StoreError> {
        self.store.conclude_canary(canary_id, now_ms()).map(drop)
    }

    fn member_saw_work(
        &mut self,
        member_id: &str,
        project_id: &str,
        work_id: &str,
    ) -> Result<bool, StoreError> {
        self.store.member_saw_work(member_id, project_id, work_id)
    }
}

pub(crate) fn trust_record(trust: &WorkerTrust) -> TrustRecord {
    TrustRecord {
        state: trust.state,
        canary_passed: trust.canary_passed,
        canary_failed: trust.canary_failed,
        custody_passed: trust.custody_passed,
        custody_failed: trust.custody_failed,
        spot_audit_passed: trust.spot_audit_passed,
        spot_audit_failed: trust.spot_audit_failed,
        canary_due: trust.canary_due,
        quarantined_by: trust.quarantined_by.clone(),
    }
}

pub(crate) fn write_back(record: TrustRecord, trust: &mut WorkerTrust) {
    *trust = WorkerTrust {
        state: record.state,
        canary_passed: record.canary_passed,
        canary_failed: record.canary_failed,
        custody_passed: record.custody_passed,
        custody_failed: record.custody_failed,
        spot_audit_passed: record.spot_audit_passed,
        spot_audit_failed: record.spot_audit_failed,
        canary_due: record.canary_due,
        quarantined_by: record.quarantined_by,
    };
}

struct Lane {
    id: String,
    capability: String,
    environment: String,
    drafts: bool,
}

struct CheckerEntry {
    slot: CheckerSlot,
    fingerprint: String,
}

pub struct CanaryDesk {
    store: Store,
    lanes: Vec<Lane>,
    /// By environment: checker slot and cached fingerprint kept under one lock so
    /// concurrent `attach` and `restock_all` cannot overwrite a newer fingerprint with an older one.
    entries: Mutex<BTreeMap<String, CheckerEntry>>,
    p2p: Option<Arc<P2pDirectory>>,
    metrics: Arc<Metrics>,
    stock_poke: Arc<Notify>,
    judge_poke: Arc<Notify>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl CanaryDesk {
    pub(super) fn new(
        store: Store,
        lanes: &[EdgeLane],
        checkers: Checkers,
        metrics: Arc<Metrics>,
        judge_poke: Arc<Notify>,
    ) -> Self {
        let mut entries = BTreeMap::new();
        for (environment, checker) in checkers {
            let fingerprint = checker.environment_fingerprint();
            entries.insert(
                environment,
                CheckerEntry {
                    slot: Arc::new(Mutex::new(checker)),
                    fingerprint,
                },
            );
        }
        let lanes: Vec<Lane> = lanes
            .iter()
            .map(|lane| Lane {
                id: lane.id.clone(),
                capability: lane.capability.clone(),
                environment: lane.environment.clone(),
                drafts: lane.drafts,
            })
            .collect();
        for lane in &lanes {
            // The engine only knows how to alter L1 submissions.
            let checked = lane.drafts && entries.contains_key(&lane.environment);
            if !checked {
                tracing::warn!(lane = %lane.id, "no canaries: a trusted checker is not attached");
            }
            metrics.canary_lane(&lane.id, CanaryLane { checked, ready: 0 });
        }
        Self {
            store,
            lanes,
            entries: Mutex::new(entries),
            p2p: None,
            metrics,
            stock_poke: Arc::new(Notify::new()),
            judge_poke,
        }
    }

    pub(super) fn with_p2p(mut self, p2p: Arc<P2pDirectory>) -> Self {
        self.p2p = Some(p2p);
        self
    }

    /// Attach or replace the trusted checker for an environment after startup.
    /// Updates lane metrics and immediately wakes the stock and judging tasks.
    pub fn attach(&self, environment_id: &str, checker: Box<dyn TrustedChecker + Send>) {
        let fingerprint = checker.environment_fingerprint();
        let entry = CheckerEntry {
            slot: Arc::new(Mutex::new(checker)),
            fingerprint,
        };
        let replaced = lock(&self.entries)
            .insert(environment_id.to_owned(), entry)
            .is_some();
        if !replaced {
            for lane in &self.lanes {
                if lane.drafts && lane.environment == environment_id {
                    self.metrics.canary_lane(
                        &lane.id,
                        CanaryLane {
                            checked: true,
                            ready: 0,
                        },
                    );
                }
            }
        }
        tracing::info!(environment = environment_id, "canary checker attached");
        self.stock_poke.notify_one();
        self.judge_poke.notify_one();
    }

    fn fingerprint(&self, environment: &str) -> Option<String> {
        lock(&self.entries)
            .get(environment)
            .map(|entry| entry.fingerprint.clone())
    }

    /// Decide whether the job about to be handed out is replaced by a canary, and name
    /// it. Call this only with a real job at hand: a node that gets work while the
    /// queue is empty would know what it got.
    pub fn pick(&self, lane_id: &str, worker_id: &str, memory_cap_mb: u32) -> Option<String> {
        self.try_pick(lane_id, worker_id, memory_cap_mb)
            .unwrap_or_else(|_| {
                tracing::warn!(lane = lane_id, "choosing a canary failed");
                None
            })
    }

    fn try_pick(
        &self,
        lane_id: &str,
        worker_id: &str,
        memory_cap_mb: u32,
    ) -> Result<Option<String>, StoreError> {
        let Some(lane) = self
            .lanes
            .iter()
            .find(|lane| lane.id == lane_id && lane.drafts)
        else {
            return Ok(None);
        };
        let Some(fingerprint) = self.fingerprint(&lane.environment) else {
            return Ok(None);
        };
        let worker: WorkerRecord = self
            .store
            .worker(worker_id)?
            .ok_or(StoreError::UnknownWorker)?;
        let mut random = OsRandom::default();
        let mut trust = TrustRecord {
            state: worker.trust_state,
            canary_due: worker.canary_due,
            ..TrustRecord::default()
        };
        if !trust.wants_canary(&mut random) {
            return Ok(None);
        }
        if !worker.canary_due {
            self.store
                .update_trust(worker_id, |trust| trust.canary_due = true)?;
        }
        let mut canaries = LaneCanaries {
            store: &self.store,
            lane_id,
        };
        let target = DispatchTarget {
            worker_id,
            member_id: &worker.profile.member_id,
            capability: &lane.capability,
            environment_id: &lane.environment,
            environment_fingerprint: &fingerprint,
        };
        let Some(canary) = dispatch(&mut canaries, target, &mut random, now_ms(), MAX_AGE_MS)?
        else {
            return Ok(None);
        };
        let request_id = &canary.task().request.request_id;
        // It may be running on this node already, or not fit the memory it has now.
        let job = self.store.job(lane_id, request_id)?;
        Ok(job
            .filter(|job| {
                job.state == InternalJobState::Queued
                    && job.schedule.est_peak_ram_mb <= memory_cap_mb
            })
            .map(|job| job.request.request_id))
    }

    // ---------------------------------------------------------------- judging

    fn judge_all(&self) {
        let reported = match self.store.reported_canaries(JUDGED_PER_ROUND) {
            Ok(reported) => reported,
            Err(_) => {
                tracing::warn!("cannot list canary results");
                return;
            }
        };
        for canary in reported {
            if self.judge(canary).is_err() {
                tracing::error!("cannot judge a canary");
            }
        }
    }

    fn judge(&self, reported: ReportedCanary) -> Result<(), StoreError> {
        let ReportedCanary {
            canary_id,
            record,
            worker_id,
            member_id,
            outcome,
            ..
        } = reported;
        let Some(canary) = parse(&record)
            .and_then(|record| DispatchedCanary::resume(record, worker_id.clone(), member_id))
        else {
            tracing::error!("a reported canary is damaged and withdrawn");
            return self.store.conclude_canary(&canary_id, now_ms()).map(drop);
        };
        // Without a checker nobody can say whether the environment is still the same.
        // The result waits.
        let Some(fingerprint) = self.fingerprint(&canary.task().request.environment_id) else {
            return Ok(());
        };
        let judgement = canary.judge(outcome, &fingerprint, now_ms());
        let counter = match &judgement {
            CanaryJudgement::Caught => &self.metrics.canaries_caught,
            CanaryJudgement::FalsePass(_) => &self.metrics.canaries_false_pass,
            CanaryJudgement::Inconclusive | CanaryJudgement::Void => {
                if self.store.conclude_canary(&canary_id, now_ms())? {
                    self.metrics.canaries_void.add(1);
                }
                return Ok(());
            }
        };
        let is_false_pass = matches!(&judgement, CanaryJudgement::FalsePass(_));
        let settled = self
            .store
            .settle_canary(&canary_id, now_ms(), move |trust| {
                let mut record = trust_record(trust);
                let change = record.record_canary(&judgement);
                write_back(record, trust);
                match &judgement {
                    // `None` for a worker in quarantine already.
                    CanaryJudgement::FalsePass(violation) if change.is_some() => {
                        Some(order(violation))
                    }
                    _ => None,
                }
            })?;
        if settled {
            counter.add(1);
        }
        if is_false_pass {
            // Immediately remove quarantined worker from P2P seeder pool (D37 / Audit MEDIUM #7).
            if let Some(p2p) = &self.p2p {
                p2p.remove(&worker_id);
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ stock

    fn restock_all(&self) {
        let snapshot: Vec<(String, CheckerSlot)> = lock(&self.entries)
            .iter()
            .map(|(environment, entry)| (environment.clone(), entry.slot.clone()))
            .collect();
        for (environment, slot) in &snapshot {
            let fingerprint = lock(slot).environment_fingerprint();
            let mut entries = lock(&self.entries);
            if let Some(current) = entries.get_mut(environment) {
                if Arc::ptr_eq(&current.slot, slot) {
                    current.fingerprint = fingerprint;
                }
            }
        }
        for lane in self.lanes.iter().filter(|lane| lane.drafts) {
            let Some(slot) = lock(&self.entries)
                .get(&lane.environment)
                .map(|entry| entry.slot.clone())
            else {
                continue;
            };
            let mut checker = lock(&slot);
            match self.restock(lane, checker.as_mut()) {
                Ok(ready) => {
                    let ready = ready as u64;
                    self.metrics.canary_lane(
                        &lane.id,
                        CanaryLane {
                            checked: true,
                            ready,
                        },
                    );
                }
                Err(_) => tracing::warn!(lane = %lane.id, "cannot refill the canary stock"),
            }
        }
    }

    /// Returns how many canaries can be handed out.
    fn restock(&self, lane: &Lane, checker: &mut dyn TrustedChecker) -> Result<usize, StoreError> {
        let mut canaries = LaneCanaries {
            store: &self.store,
            lane_id: &lane.id,
        };
        let fingerprint = checker.environment_fingerprint();
        let mut ready = 0;
        for record in canaries.ready(&lane.capability, &lane.environment, 4 * STOCK)? {
            let id = record.canary_id.clone();
            let fresh = record.environment_fingerprint == fingerprint
                && now_ms().saturating_sub(record.confirmed_at_ms) <= MAX_AGE_MS;
            if fresh && ConfirmedCanary::from_record(record).is_some() {
                ready += 1;
            } else {
                canaries.conclude(&id)?;
            }
        }
        if ready >= STOCK {
            return Ok(ready);
        }
        let mut origins =
            self.store
                .canary_origins(&lane.id, &lane.capability, &lane.environment, ORIGINS)?;
        // Nodes get no jobs with project modules yet.
        origins.retain(|origin| origin.required_modules.is_empty());
        let mut random = OsRandom::default();
        for _ in 0..FORGED_PER_ROUND {
            if ready >= STOCK || origins.is_empty() {
                break;
            }
            let index = (random.next_u64() % origins.len() as u64) as usize;
            let origin = snapshot(origins.swap_remove(index));
            let forged = forge(&origin, checker, &mut random, now_ms(), VARIANTS_PER_ORIGIN);
            if random.broken {
                tracing::error!("the system has no random numbers; no canaries are forged");
                break;
            }
            match forged {
                Ok(canary) if canaries.insert(canary.record())? => ready += 1,
                Ok(_) => {}
                Err(error) => tracing::debug!(%error, "no canary from this job"),
            }
        }
        Ok(ready)
    }
}

fn order(violation: &CanaryViolation) -> QuarantineOrder {
    QuarantineOrder {
        worker_id: violation.worker_id().to_owned(),
        reason: CanaryViolation::REASON.to_owned(),
        canary_kind: Some(violation.mutation_kind().as_str().to_owned()),
        sample_request_id: Some(violation.sample_request_id().to_owned()),
    }
}

fn snapshot(payload: LeanPayload) -> TaskSnapshot {
    TaskSnapshot {
        task: EdgeTask {
            request: payload.request,
            source: payload.source,
            signatures: payload.signatures,
            allowed_imports: payload.allowed_imports,
            required_modules: payload.required_modules,
            target_module: payload.target_module,
            allow_sorry: payload.allow_sorry,
        },
        submitter_member_id: payload.submitter_member_id,
    }
}

async fn repeat(
    desk: Arc<CanaryDesk>,
    round: fn(&CanaryDesk),
    interval: Duration,
    poke: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gate = BlockingGate::new(1, Duration::from_secs(5));
    loop {
        let worker = desk.clone();
        let work = gate.run(move || {
            round(&worker);
            Ok(())
        });
        // A kernel run may be long. What it was for is not worth waiting at shutdown.
        let done: Result<(), ApiError> = tokio::select! {
            () = stopped(&mut shutdown) => return,
            done = work => done,
        };
        if done.is_err() {
            tracing::error!("a canary task failed");
        }
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = poke.notified() => {}
            () = tokio::time::sleep(interval) => {}
        }
    }
}

pub async fn run_stock(desk: Arc<CanaryDesk>, shutdown: watch::Receiver<bool>) {
    let poke = desk.stock_poke.clone();
    repeat(
        desk,
        CanaryDesk::restock_all,
        STOCK_INTERVAL,
        poke,
        shutdown,
    )
    .await;
}

/// Judges now and again whenever `poke` fires.
pub async fn run_judge(desk: Arc<CanaryDesk>, poke: Arc<Notify>, shutdown: watch::Receiver<bool>) {
    repeat(desk, CanaryDesk::judge_all, JUDGE_INTERVAL, poke, shutdown).await;
}
