//! Central final review of delivered certificates (docs/DECISIONS.md D16 to D18, D32 to D34).
//!
//! The store is the queue: a certificate is pending there until its job is settled, also
//! across a restart. A pass takes no more of them than there are review threads, and counts
//! the attempt in the store before the kernels see the file.
//!
//! Nothing here can make up a pass. It takes a [`Review`] that passed, and only a
//! [`FinalReviewer`] with a trusted statement compiler and official replay makes one.
//! A configured secondary kernel must agree. Missing pools leave jobs pending.

use crate::config::LaneConfig;
use crate::edge_api::settle::{is_dag, lane_keys, LaneKeys};
use crate::edge_api::{certificate_dir, Center, FinalReview};
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::internal_api::StatusWaiters;
use crate::metrics::Metrics;
use crate::now_ms;
use pmev_arbiter::final_review::{
    Basis, Disagreement, FinalReviewer, Review, ReviewJob, ReviewService,
};
use pmev_arbiter::kernel_pool::{KernelPool, PoolStatus};
use pmev_arbiter::official_replay::ReplayPool;
use pmev_arbiter::receipt_signer::SignerError;
use pmev_contract::pm_v1::{FailureClass, Outcome, Request};
use pmev_store::{CentralAttempt, JobLease, PendingVerification, Store, StoreError};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};

const INTERVAL: Duration = Duration::from_secs(5);
/// While certificates wait only for a kernel that is starting.
const NOT_READY: Duration = Duration::from_millis(500);
const BATCH: u32 = 1_000;
/// Pauses after the first, second, ... attempt that the center could not finish. They add up
/// to over an hour, so that a short outage does not use up the attempts of every job.
const PAUSES: [Duration; 4] = if cfg!(test) {
    [Duration::from_millis(10); 4]
} else {
    [
        Duration::from_secs(60),
        Duration::from_secs(5 * 60),
        Duration::from_secs(15 * 60),
        Duration::from_secs(60 * 60),
    ]
};
/// How often the store or the receipt directory may fail to take one result, before the
/// thread is freed and the certificate is reviewed again later.
const MAX_RECORDINGS: u32 = 10;
/// Reviews of one certificate without a verdict of the kernels before another member has
/// to try, see decision D40.
const MAX_INCONCLUSIVE: u32 = 2;
/// First rejections kept until another member confirms them.
const MAX_REJECTIONS: usize = 1_024;
const REMINDER: Duration = Duration::from_secs(10 * 60);
/// Certificates up to 256 KiB enter the fast central-review lane (P50 ~10.8 s vs >2 MiB
/// P95 ~136 s in live telemetry). Records with `kproof_size_bytes == None` are placed
/// conservatively in the slow lane so unknown/legacy rows cannot starve small proofs.
const FAST_KPROOF_BYTES: u64 = 256 * 1024;
/// 7:1 WFQ anti-starvation burst: while any slow certificate is waiting, at most 7 fast
/// certificates dispatch before the slow lane is guaranteed a turn.
const FAST_WFQ_BURST: u32 = 7;
/// A member with any rejected certificate within this window loses fast-lane 7:1 WFQ
/// priority and is routed to the slow lane so 466 B forged-certificate floods cannot
/// jump ahead of honest certificates (aligned with `INVALID_CERTIFICATE_WINDOW_MS`).
const PROBATION_INVALID_WINDOW_MS: u64 = 60 * 60 * 1000;

pub struct CentralReviewSetup<'a> {
    pub store: Store,
    pub state_dir: &'a Path,
    pub lanes: &'a [LaneConfig],
    pub metrics: Arc<Metrics>,
    /// Wakes the dispatcher when a job is queued again.
    pub wake: Arc<Notify>,
}

/// All that decides for one environment. `official` is always required; `sieve` is an optional
/// secondary independent kernel (decision D46).
pub struct CentralKernels {
    pub reviewer: Arc<FinalReviewer>,
    pub sieve: Option<Arc<KernelPool>>,
    pub official: Arc<ReplayPool>,
    /// Reviews at the same time.
    pub threads: usize,
}

struct Attached {
    // Dropped first, because its threads use the pools.
    service: ReviewService,
    sieve: Option<Arc<KernelPool>>,
    official: Arc<ReplayPool>,
    threads: usize,
}

impl Attached {
    /// An attempt counts even if no kernel was there to take the file, so wait for every
    /// configured kernel pool to serve.
    fn ready(&self) -> bool {
        let serves = |status: PoolStatus| status.idle + status.busy > 0;
        self.sieve.as_ref().is_none_or(|s| serves(s.status())) && serves(self.official.status())
    }
}

struct Work {
    lane_id: String,
    environment: String,
    request: Request,
    kproof_sha256: String,
    /// Lowercase member id of the worker that delivered the certificate.
    member_id: String,
    lease: JobLease,
    /// Which attempt of the center this is.
    attempt: u32,
}

/// Where the review threads leave their results. They must not wait for the store.
#[derive(Default)]
struct Inbox {
    results: Mutex<Vec<Review>>,
    news: Notify,
}

#[derive(Default)]
struct State {
    /// By request ID, all that a result tells about its job. An equal ID of another lane
    /// has to wait.
    reviewing: HashMap<String, Work>,
    /// Results the store has not taken yet, with the number of tries.
    results: Vec<(Review, u32)>,
    /// Leases to leave alone for now.
    paused: HashMap<String, Instant>,
    /// By lane and request ID: a member whose proof both kernels refused, and why.
    rejections: HashMap<(String, String), (String, Review)>,
    /// By environment: last lowercase member id dispatched, for round-robin fairness.
    last_member: HashMap<String, String>,
    /// By environment: consecutive fast-lane certificates dispatched while slow work waited.
    fast_streak: HashMap<String, u32>,
    reminded: Option<Instant>,
}

#[derive(Default)]
struct MemberQueues {
    fast: VecDeque<PendingVerification>,
    slow: VecDeque<PendingVerification>,
}

impl MemberQueues {
    fn is_empty(&self) -> bool {
        self.fast.is_empty() && self.slow.is_empty()
    }
}

fn is_fast_certificate(item: &PendingVerification) -> bool {
    item.kproof_size_bytes
        .is_some_and(|bytes| bytes <= FAST_KPROOF_BYTES)
}

pub struct CentralReview {
    store: Store,
    certificates: PathBuf,
    lanes: HashMap<String, Arc<LaneKeys>>,
    metrics: Arc<Metrics>,
    wake: Arc<Notify>,
    inbox: Arc<Inbox>,
    center: OnceLock<Center>,
    status_waiters: OnceLock<Arc<StatusWaiters>>,
    /// `None` once closed.
    attached: Mutex<Option<BTreeMap<String, Attached>>>,
    state: Mutex<State>,
}

impl FinalReview for CentralReview {
    fn notify(&self) {
        self.inbox.news.notify_one();
    }

    fn know_center(&self, mut center: Center) {
        center.members = center
            .members
            .into_iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        let _ = self.center.set(center);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// For `FinalReviewer::new`. A disagreement means that one of the kernels is wrong.
pub fn alert(metrics: Arc<Metrics>) -> impl Fn(&Disagreement) + Send + Sync + 'static {
    move |found| {
        metrics.kernel_disagreements.add(1);
        let sample = match &found.sample {
            Ok(path) => path.display().to_string(),
            Err(why) => format!("not kept: {why}"),
        };
        tracing::error!(
            request_id = %found.request_id,
            kproof_sha256 = %found.kproof_sha256,
            sieve = %found.sieve,
            official = %found.official,
            %sample,
            "the kernels disagree about a proof; one of them is wrong"
        );
    }
}

impl CentralReview {
    /// Reads the receipt keys only. Until [`Self::attach`], certificates stay pending.
    pub fn new(setup: CentralReviewSetup<'_>) -> Result<Arc<Self>, SignerError> {
        let lanes = lane_keys(setup.state_dir, setup.lanes)?;
        for keys in lanes.values() {
            setup.metrics.central_review(&keys.environment, false);
        }
        Ok(Arc::new(Self {
            store: setup.store,
            certificates: certificate_dir(setup.state_dir),
            lanes: lanes
                .into_iter()
                .map(|(id, keys)| (id, Arc::new(keys)))
                .collect(),
            metrics: setup.metrics,
            wake: setup.wake,
            inbox: Arc::default(),
            center: OnceLock::new(),
            status_waiters: OnceLock::new(),
            attached: Mutex::new(Some(BTreeMap::new())),
            state: Mutex::default(),
        }))
    }

    /// Attach targeted `/v1/status` long-poll wakeups for settled formal jobs.
    pub fn attach_status_waiters(&self, waiters: Arc<StatusWaiters>) {
        let _ = self.status_waiters.set(waiters);
    }

    /// Start to review the certificates of an environment.
    pub fn attach(&self, environment_id: &str, kernels: CentralKernels) -> io::Result<()> {
        let mut attached = lock(&self.attached);
        let Some(environments) = attached.as_mut() else {
            return Err(io::Error::other("the server is stopping"));
        };
        if environments.contains_key(environment_id) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let threads = kernels.threads.max(1);
        let inbox = self.inbox.clone();
        let service =
            ReviewService::start(kernels.reviewer, threads, threads, move |_, review| {
                lock(&inbox.results).push(review);
                inbox.news.notify_one();
            })?;
        let entry = Attached {
            service,
            sieve: kernels.sieve,
            official: kernels.official,
            threads,
        };
        environments.insert(environment_id.to_owned(), entry);
        drop(attached);
        self.metrics.central_review(environment_id, true);
        self.notify();
        Ok(())
    }

    /// Review what is pending, now and whenever something new arrives. On shutdown, waits
    /// for the reviews that are running and records their results.
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        loop {
            let this = self.clone();
            let pass: Result<_, ApiError> = gate.run(move || Ok(this.pass())).await;
            let pause = match pass {
                Ok(Ok(true)) => NOT_READY,
                _ => INTERVAL,
            };
            tokio::select! {
                () = stopped(&mut shutdown) => break,
                () = self.inbox.news.notified() => {}
                () = tokio::time::sleep(pause) => {}
            }
        }
        if tokio::task::spawn_blocking(move || self.close())
            .await
            .is_err()
        {
            tracing::error!("the central review did not end cleanly");
        }
    }

    fn close(&self) {
        // Joins the review threads.
        drop(lock(&self.attached).take());
        // What cannot be recorded now is reviewed again after the restart.
        let _ = self.record_results(&mut lock(&self.state));
    }

    /// Record results and hand out as many certificates as there are free threads. True if
    /// certificates only wait for a kernel to start. An error means that the store is of no
    /// use at the moment; everything unfinished stays pending there.
    fn pass(&self) -> Result<bool, StoreError> {
        let mut state = lock(&self.state);
        self.record_results(&mut state)?;
        let attached = lock(&self.attached);
        let Some(attached) = attached.as_ref() else {
            return Ok(false);
        };
        let ready: BTreeSet<&str> = attached
            .iter()
            .filter(|(_, kernels)| kernels.ready())
            .map(|(id, _)| id.as_str())
            .collect();
        let now = Instant::now();
        state.paused.retain(|_, until| *until > now);
        let (mut waiting, mut starting, mut unattended) = (0, false, false);
        let mut running_per_env: HashMap<String, usize> = HashMap::new();
        for work in state.reviewing.values() {
            *running_per_env.entry(work.environment.clone()).or_default() += 1;
        }
        // By environment_id -> lowercase member_id -> fast/slow FIFO queues for 7:1 WFQ.
        let mut eligible: BTreeMap<String, BTreeMap<String, MemberQueues>> = BTreeMap::new();
        let mut member_cache: HashMap<String, String> = HashMap::new();
        let mut suspect_cache: HashMap<String, bool> = HashMap::new();
        let review_now_ms = now_ms();
        let mut last: Option<String> = None;
        loop {
            let batch = self
                .store
                .pending_verifications(last.as_deref(), BATCH)
                .inspect_err(|_| tracing::warn!("cannot list certificates"))?;
            let Some(end) = batch.last() else { break };
            last = Some(end.lease.lease_id.clone());
            for item in batch {
                // The settler signs everything else.
                if item.kproof_sha256.is_none()
                    || item.reported_outcome != Outcome::Passed
                    || item.has_quorum
                {
                    continue;
                }
                waiting += 1;
                let environment = self.lanes.get(&item.lane_id).map(|keys| &keys.environment);
                let Some((id, kernels)) = environment.and_then(|id| attached.get_key_value(id))
                else {
                    unattended = true;
                    continue;
                };
                if !ready.contains(id.as_str()) {
                    starting = true;
                    continue;
                }
                if running_per_env.get(id).copied().unwrap_or(0) >= kernels.threads
                    || state.reviewing.contains_key(&item.lease.request_id)
                    || state.paused.contains_key(&item.lease.lease_id)
                {
                    continue;
                }
                let member_id = self.resolve_member(&mut member_cache, &item)?;
                let suspect =
                    self.is_suspect_member(&mut suspect_cache, &member_id, review_now_ms)?;
                let queues = eligible
                    .entry(id.clone())
                    .or_default()
                    .entry(member_id)
                    .or_default();
                // Bound per-member memory independently per lane so a backlog of >256 KiB
                // slow certificates cannot clip fast certificates from the same member.
                let member_cap = kernels.threads.saturating_mul(16).max(32);
                let lane = if !suspect && is_fast_certificate(&item) {
                    &mut queues.fast
                } else {
                    &mut queues.slow
                };
                if lane.len() < member_cap {
                    lane.push_back(item);
                }
            }
        }
        for (env_id, mut by_member) in eligible {
            let Some(kernels) = attached.get(&env_id) else {
                continue;
            };
            let mut active_total = 0usize;
            let mut active_by_member: HashMap<String, usize> = HashMap::new();
            for work in state.reviewing.values().filter(|w| w.environment == env_id) {
                active_total += 1;
                *active_by_member.entry(work.member_id.clone()).or_default() += 1;
            }
            while active_total < kernels.threads && !by_member.is_empty() {
                let has_fast = by_member.values().any(|q| !q.fast.is_empty());
                let has_slow = by_member.values().any(|q| !q.slow.is_empty());
                let streak = state.fast_streak.get(&env_id).copied().unwrap_or(0);
                let choose_fast = if has_fast && (!has_slow || streak < FAST_WFQ_BURST) {
                    true
                } else if has_slow {
                    false
                } else {
                    break;
                };
                let per_member_cap = (kernels.threads > 1 && by_member.len() > 1)
                    .then(|| (kernels.threads / 2).max(1));
                let cursor = state.last_member.get(&env_id).map(String::as_str);
                let Some(member_id) = pick_next_member(
                    &by_member,
                    choose_fast,
                    cursor,
                    &active_by_member,
                    per_member_cap,
                ) else {
                    break;
                };
                let item = {
                    let Some(queues) = by_member.get_mut(&member_id) else {
                        break;
                    };
                    let item = if choose_fast {
                        queues.fast.pop_front()
                    } else {
                        queues.slow.pop_front()
                    };
                    if queues.is_empty() {
                        by_member.remove(&member_id);
                    }
                    item
                };
                let Some(item) = item else {
                    continue;
                };
                if state.reviewing.contains_key(&item.lease.request_id) {
                    continue;
                }
                if self.begin(&mut state, &env_id, kernels, item, member_id.clone())? {
                    active_total += 1;
                    *active_by_member.entry(member_id.clone()).or_default() += 1;
                    state.last_member.insert(env_id.clone(), member_id);
                    if choose_fast {
                        if has_slow {
                            *state.fast_streak.entry(env_id.clone()).or_default() += 1;
                        } else {
                            state.fast_streak.insert(env_id.clone(), 0);
                        }
                    } else {
                        state.fast_streak.insert(env_id.clone(), 0);
                    }
                }
            }
        }
        self.metrics.certificates_waiting(waiting);
        if unattended && state.reminded.is_none_or(|at| at.elapsed() > REMINDER) {
            state.reminded = Some(now);
            tracing::error!(
                waiting,
                "certificates wait for a central review that is not available"
            );
        }
        Ok(starting)
    }

    fn is_suspect_member(
        &self,
        cache: &mut HashMap<String, bool>,
        member_id: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        if self.is_central(member_id) {
            return Ok(false);
        }
        if let Some(&suspect) = cache.get(member_id) {
            return Ok(suspect);
        }
        let since = now_ms.saturating_sub(PROBATION_INVALID_WINDOW_MS);
        let suspect = self.store.invalid_certificates(member_id, since)? > 0;
        cache.insert(member_id.to_owned(), suspect);
        Ok(suspect)
    }

    fn resolve_member(
        &self,
        cache: &mut HashMap<String, String>,
        item: &PendingVerification,
    ) -> Result<String, StoreError> {
        if let Some(member) = cache.get(&item.lease.worker_id) {
            return Ok(member.clone());
        }
        let member = if let Some(worker) = self.store.worker(&item.lease.worker_id)? {
            worker.profile.member_id
        } else {
            self.store
                .lease_history(&item.lane_id, &item.lease.request_id)?
                .into_iter()
                .find(|record| record.lease.lease_id == item.lease.lease_id)
                .map(|record| record.member_id)
                .unwrap_or_else(|| item.lease.worker_id.clone())
        };
        let member = member.to_ascii_lowercase();
        cache.insert(item.lease.worker_id.clone(), member.clone());
        Ok(member)
    }

    fn begin(
        &self,
        state: &mut State,
        environment: &str,
        kernels: &Attached,
        item: PendingVerification,
        member_id: String,
    ) -> Result<bool, StoreError> {
        let lease = item.lease;
        let payload = match self.store.load_payload(&item.lane_id, &lease.request_id) {
            Ok(payload) => payload,
            // It stays damaged, whoever proves the statement.
            Err(StoreError::Corrupt(_)) => {
                tracing::error!(lane = %item.lane_id, "the payload of a job is damaged");
                let reference = lease.lease_ref();
                self.store.abandon(
                    &reference,
                    &lease.worker_id,
                    FailureClass::Environment,
                    "the stored job is damaged",
                    now_ms(),
                )?;
                self.metrics.reviewed("gave_up");
                return Ok(false);
            }
            Err(error @ StoreError::DatabaseCorrupt(_)) => return Err(error),
            Err(_) => {
                tracing::warn!(lane = %item.lane_id, "cannot read the payload of a job");
                pause(state, lease.lease_id, 1);
                return Ok(false);
            }
        };
        if is_dag(&payload.request) {
            tracing::error!(lane = %item.lane_id, "modules of a dag are not reviewed yet");
            pause(state, lease.lease_id, u32::MAX);
            return Ok(false);
        }
        let begun = self
            .store
            .begin_verification(&lease.lease_ref(), &lease.worker_id, now_ms());
        let attempt = match begun {
            Ok(CentralAttempt::Begun { number }) => number,
            // The center stopped during every one of them.
            Ok(CentralAttempt::GaveUp) => {
                tracing::error!(lane = %item.lane_id, "gave up on reviewing a certificate");
                self.metrics.reviewed("gave_up");
                self.dispute(&lease, "the center could not review the certificate")?;
                return Ok(false);
            }
            Err(StoreError::StaleLease(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        let Some(sha256) = item.kproof_sha256 else {
            return Ok(false);
        };
        let request = payload.request.clone();
        let job = ReviewJob {
            payload,
            worker_id: lease.worker_id.clone(),
            kproof_path: self.certificates.join(&sha256),
            kproof_sha256: sha256.clone(),
        };
        if kernels.service.submit(job).is_err() {
            tracing::error!("a review thread is gone");
            pause(state, lease.lease_id, attempt);
            return Ok(false);
        }
        let work = Work {
            lane_id: item.lane_id,
            environment: environment.to_owned(),
            request,
            kproof_sha256: sha256,
            member_id,
            attempt,
            lease,
        };
        state.reviewing.insert(work.lease.request_id.clone(), work);
        Ok(true)
    }

    fn record_results(&self, state: &mut State) -> Result<(), StoreError> {
        let new = std::mem::take(&mut *lock(&self.inbox.results));
        state
            .results
            .extend(new.into_iter().map(|review| (review, 0)));
        for (review, tries) in std::mem::take(&mut state.results) {
            let request_id = review.request().request_id.clone();
            let Some(work) = state.reviewing.remove(&request_id) else {
                continue;
            };
            match self.record(state, &work, review.clone()) {
                // Someone else settled it meanwhile.
                Ok(()) | Err(StoreError::StaleLease(_) | StoreError::AlreadySettled) => {}
                Err(error @ StoreError::DatabaseCorrupt(_)) => return Err(error),
                Err(_) if tries + 1 < MAX_RECORDINGS => {
                    tracing::warn!(lane = %work.lane_id, "cannot record a review yet");
                    state.results.push((review, tries + 1));
                    state.reviewing.insert(request_id, work);
                }
                Err(_) => {
                    tracing::error!(lane = %work.lane_id, "cannot record a review");
                    pause(state, work.lease.lease_id, work.attempt);
                }
            }
        }
        Ok(())
    }

    fn record(&self, state: &mut State, work: &Work, mut review: Review) -> Result<(), StoreError> {
        if review.request() != &work.request
            || review.worker_id() != work.lease.worker_id
            || review.kproof_sha256() != work.kproof_sha256
        {
            return Err(StoreError::StaleLease(
                "review does not match the assignment",
            ));
        }
        let key = (work.lane_id.clone(), work.lease.request_id.clone());
        let Some(refusal) = review.refusal().cloned() else {
            self.complete(work, review)?;
            state.rejections.remove(&key);
            self.metrics.reviewed("passed");
            return Ok(());
        };
        let lease = work.lease.lease_ref();
        let worker_id = &work.lease.worker_id;
        if review.kernels_disagree() {
            self.dispute(&work.lease, &refusal.detail)?;
            self.metrics.reviewed("disagreement");
            return Ok(());
        }
        if review.needs_confirmation() {
            // The review knows workers only, and one member may have several.
            let member = self.member(work)?;
            // A machine of the center decides immediately on kernel-refuted proofs
            // (decision D41), even when running first (`trusted_only`), after a server
            // restart, or after `state.rejections` evicted an earlier entry. Never bar
            // or penalize a central member for a genuine kernel refutation.
            if self.is_central(&member) {
                review.confirm_by_center();
                self.complete(work, review)?;
                state.rejections.remove(&key);
                self.metrics.reviewed("rejected");
                return Ok(());
            }
            if let Some((first, rejection)) = state.rejections.get(&key) {
                if !first.eq_ignore_ascii_case(&member) && review.confirm(rejection) {
                    // Both may have sent a bad proof on purpose. See decision D41.
                    if self.center_decides(work, [first, &member])? {
                        self.store.reject_evidence_for_center(
                            &lease,
                            worker_id,
                            &refusal.detail,
                            now_ms(),
                        )?;
                        self.metrics.reviewed("invalid");
                        self.wake.notify_waiters();
                        return Ok(());
                    }
                    self.complete(work, review)?;
                    state.rejections.remove(&key);
                    self.metrics.reviewed("rejected");
                    return Ok(());
                }
            }
            self.reject(work, &refusal.detail)?;
            if state.rejections.len() >= MAX_REJECTIONS {
                // Any of them; its job then takes one more member.
                if let Some(old) = state.rejections.keys().next().cloned() {
                    state.rejections.remove(&old);
                }
            }
            state.rejections.insert(key, (member, review));
            return Ok(());
        }
        if review.certificate_is_invalid() {
            return self.reject(work, &refusal.detail);
        }
        if refusal.basis == Basis::Guard && refusal.class == FailureClass::ProofRejected {
            self.complete(work, review)?;
            state.rejections.remove(&key);
            self.metrics.reviewed("rejected");
            return Ok(());
        }
        tracing::warn!(
            lane = %work.lane_id,
            attempt = work.attempt,
            reason = %refusal.detail,
            "a central review could not be finished"
        );
        self.metrics.reviewed("unfinished");
        if !review.is_inconclusive() {
            // The certificate had no part in it, so this attempt does not count.
            let ended =
                self.store
                    .postpone_verification(&lease, worker_id, &refusal.detail, now_ms())?;
            if ended.is_none() {
                pause(state, work.lease.lease_id.clone(), work.attempt);
            }
        } else if work.attempt >= MAX_INCONCLUSIVE {
            self.dispute(&work.lease, &refusal.detail)?;
        } else {
            pause(state, work.lease.lease_id.clone(), work.attempt);
        }
        Ok(())
    }

    /// Nothing is proved against the member, but the job goes to another one. See
    /// decisions D34 and D40.
    fn dispute(&self, lease: &JobLease, detail: &str) -> Result<(), StoreError> {
        let reference = lease.lease_ref();
        self.store
            .dispute_evidence(&reference, &lease.worker_id, detail, now_ms())?;
        self.wake.notify_waiters();
        Ok(())
    }

    /// The certificate is worthless. The job goes to another member.
    fn reject(&self, work: &Work, detail: &str) -> Result<(), StoreError> {
        let lease = work.lease.lease_ref();
        self.store
            .reject_evidence(&lease, &work.lease.worker_id, detail, now_ms())?;
        self.metrics.reviewed("invalid");
        self.wake.notify_waiters();
        Ok(())
    }

    fn complete(&self, work: &Work, review: Review) -> Result<(), StoreError> {
        let keys = self
            .lanes
            .get(&work.lane_id)
            .cloned()
            .ok_or(StoreError::Invalid("lane is not configured"))?;
        let lease = work.lease.execution_lease();
        // A late review must not overwrite another lease's receipt. Only sign
        // once the writer has fenced this lease and its exact certificate.
        self.store.complete_certificate(
            &work.lease.lease_ref(),
            &work.lease.worker_id,
            &work.kproof_sha256,
            now_ms(),
            move || {
                let canonical = keys.canonical_worker.as_deref().unwrap_or(&lease.worker_id);
                let signed = review
                    .sign(&keys.signer, &lease, canonical)
                    .map_err(|_| StoreError::Invalid("receipt cannot be signed"))?;
                keys.signer
                    .persist(&signed)
                    .map_err(|_| StoreError::Invalid("receipt cannot be stored"))?;
                Ok(signed)
            },
        )?;
        if let Some(waiters) = self.status_waiters.get() {
            waiters.notify_request(&work.lease.request_id);
        }
        Ok(())
    }

    fn is_central(&self, member: &str) -> bool {
        let lower = member.to_ascii_lowercase();
        self.center
            .get()
            .is_some_and(|center| center.members.contains(&lower))
    }

    /// Whether a machine of the center should try the job before it fails.
    fn center_decides(&self, work: &Work, refused: [&str; 2]) -> Result<bool, StoreError> {
        let Some(center) = self.center.get() else {
            return Ok(false);
        };
        // It had its turn, and is barred from this job.
        if refused.into_iter().any(|m| self.is_central(m)) {
            return Ok(false);
        }
        let job = self
            .store
            .job(&work.lane_id, &work.lease.request_id)?
            .ok_or(StoreError::UnknownJob)?;
        let tier = job.schedule.min_memory_tier;
        Ok((center.can_run)(&job.request.environment_id, tier))
    }

    fn member(&self, work: &Work) -> Result<String, StoreError> {
        self.store
            .lease_history(&work.lane_id, &work.lease.request_id)?
            .into_iter()
            .find(|record| record.lease.lease_id == work.lease.lease_id)
            .map(|record| record.member_id)
            .ok_or(StoreError::UnknownJob)
    }
}

fn pick_next_member(
    by_member: &BTreeMap<String, MemberQueues>,
    choose_fast: bool,
    last_member: Option<&str>,
    active_by_member: &HashMap<String, usize>,
    per_member_cap: Option<usize>,
) -> Option<String> {
    let has_lane = |queues: &MemberQueues| {
        if choose_fast {
            !queues.fast.is_empty()
        } else {
            !queues.slow.is_empty()
        }
    };
    let ordered: Vec<&String> = match last_member {
        Some(last) => by_member
            .iter()
            .filter(|(member, q)| member.as_str() > last && has_lane(q))
            .chain(
                by_member
                    .iter()
                    .filter(|(member, q)| member.as_str() <= last && has_lane(q)),
            )
            .map(|(member, _)| member)
            .collect(),
        None => by_member
            .iter()
            .filter(|(_, q)| has_lane(q))
            .map(|(member, _)| member)
            .collect(),
    };
    if ordered.is_empty() {
        return None;
    }
    if let Some(cap) = per_member_cap {
        if let Some(under_cap) = ordered
            .iter()
            .find(|member| active_by_member.get(member.as_str()).copied().unwrap_or(0) < cap)
        {
            return Some((*under_cap).clone());
        }
        // Every waiting member is already at or above `cap` (e.g. odd thread count with two
        // active members); use the remaining slot for the least-active member in rotation order.
        let min_active = ordered
            .iter()
            .map(|member| active_by_member.get(member.as_str()).copied().unwrap_or(0))
            .min()
            .unwrap_or(0);
        return ordered
            .into_iter()
            .find(|member| {
                active_by_member.get(member.as_str()).copied().unwrap_or(0) == min_active
            })
            .cloned();
    }
    Some(ordered[0].clone())
}

fn pause(state: &mut State, lease_id: String, attempt: u32) {
    let step = (attempt.max(1) as usize - 1).min(PAUSES.len() - 1);
    state.paused.insert(lease_id, Instant::now() + PAUSES[step]);
}

#[cfg(test)]
mod tests;
