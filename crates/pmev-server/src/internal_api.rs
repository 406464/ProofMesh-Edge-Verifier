//! Host-facing API of one lane. Paths, fields and codes follow the previous
//! verifier, which `pm-service` talks to.
//!
//! Every lane has its own listener, token and router state. Nothing in a request
//! can select another lane.

use crate::config::{LaneConfig, PlansConfig};
use crate::http_util::{
    json, parse_json, raw_json, read_body, ApiError, BlockingGate, TokenDigest,
};
use crate::metrics::Metrics;
use crate::now_ms;
use crate::plans::{read_plan, PlanError};
use axum::body::Body;
use axum::extract::{Request as HttpRequest, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use pmev_contract::edge_v2::TrustState;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{
    is_valid_identifier, EnqueueAck, EnqueueStatus, LeanPayload, LeanPlan, Request, StatusRequest,
    DRAFT_CAPABILITY, MAX_LEAN_PAYLOAD_BYTES, MAX_RESPONSE_BYTES,
};
use pmev_scheduler::escalation::{GLUE_BUDGET_MS, LEAF_BUDGET_MS};
use pmev_store::{HostWorker, JobSchedule, LaneStats, NewJob, Store, StoreError, WorkerRecord};
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tokio::time::timeout;

const SMALL_BODY_BYTES: usize = 64 * 1024;
/// Large bodies held in memory at once, per lane.
const LARGE_BODIES: usize = 16;
const LARGE_BODY_WAIT: Duration = Duration::from_secs(2);
pub(crate) const ONLINE_WINDOW_MS: u64 = 120_000;
const LISTED_WINDOW_MS: u64 = 86_400_000;
const MAX_LISTED_WORKERS: u32 = 2_000;
const GLUE_PRIORITY: u8 = 100;

/// Blocking slots shared by the lanes. Reads have their own, so a burst of durable
/// writes cannot delay `/v1/status` and `/v1/stats`.
#[derive(Clone)]
pub struct StoreGates {
    pub reads: BlockingGate,
    pub writes: BlockingGate,
}

impl Default for StoreGates {
    fn default() -> Self {
        Self {
            reads: BlockingGate::new(8, Duration::from_secs(2)),
            writes: BlockingGate::new(16, Duration::from_secs(5)),
        }
    }
}

pub struct LaneState {
    id: String,
    idle_lane: String,
    pool_accepts_drafts: bool,
    capability: String,
    environment: String,
    accepts_drafts: bool,
    l1_family: bool,
    plans: Option<PlansConfig>,
    token: TokenDigest,
    store: Store,
    gates: StoreGates,
    large_bodies: Semaphore,
    body_timeout: Duration,
    metrics: Arc<Metrics>,
    /// Wakes edge long polls after a job was committed.
    wake: Arc<Notify>,
}

type Lane = Arc<LaneState>;

impl LaneState {
    pub fn new(
        config: &LaneConfig,
        store: Store,
        gates: StoreGates,
        body_timeout: Duration,
        metrics: Arc<Metrics>,
        wake: Arc<Notify>,
    ) -> Lane {
        Self::for_pool(
            config,
            std::slice::from_ref(config),
            store,
            gates,
            body_timeout,
            metrics,
            wake,
        )
    }

    pub(crate) fn for_pool(
        config: &LaneConfig,
        lanes: &[LaneConfig],
        store: Store,
        gates: StoreGates,
        body_timeout: Duration,
        metrics: Arc<Metrics>,
        wake: Arc<Notify>,
    ) -> Lane {
        // Prefer an L1 listener for idle nodes, independently of URL order.
        let idle = lanes
            .iter()
            .min_by_key(|lane| (!lane.lane.is_l1_family(), &lane.id))
            .unwrap_or(config);
        let l1_family = config.lane.is_l1_family();
        Arc::new(Self {
            id: config.id.clone(),
            idle_lane: idle.id.clone(),
            pool_accepts_drafts: idle.lane.is_l1_family(),
            capability: config.capability.clone(),
            environment: config.environment.clone(),
            accepts_drafts: l1_family,
            l1_family,
            plans: config.plans.clone(),
            token: TokenDigest::new(&config.submit_token),
            store,
            gates,
            large_bodies: Semaphore::new(LARGE_BODIES),
            body_timeout,
            metrics,
            wake,
        })
    }

    fn serves(&self, request: &Request, drafts: bool) -> bool {
        request.environment_id == self.environment
            && (request.capability == self.capability
                || (drafts && self.accepts_drafts && request.capability == DRAFT_CAPABILITY))
    }

    /// Blocking.
    fn enqueue(&self, envelope: String, payload: LeanPayload) -> Result<EnqueueAck, ApiError> {
        let schedule = schedule(&payload.request);
        let ack = self
            .store
            .enqueue(
                NewJob {
                    lane_id: self.id.clone(),
                    payload,
                    request_envelope: Some(envelope),
                    schedule,
                },
                now_ms(),
            )
            .map_err(store_error)?;
        if ack.status == EnqueueStatus::Enqueued {
            self.wake.notify_waiters();
        }
        Ok(ack)
    }
}

/// The Host waits about 20 seconds for glue checks before it answers "pending", so
/// they go first and never move to larger tiers. It marks them by the bench, also
/// on plain `lean4:l1` lanes.
///
/// The budget counts from the first start and ends in a signed `infra_fault`. A job
/// nobody started keeps waiting (D29).
fn schedule(request: &Request) -> JobSchedule {
    let glue = request.capability == "lean4:l1-glue" || request.bench_id == "lean4-glue";
    JobSchedule {
        priority: if glue { GLUE_PRIORITY } else { 0 },
        escalation_allowed: !glue,
        run_budget_ms: Some(if glue { GLUE_BUDGET_MS } else { LEAF_BUDGET_MS }),
        ..JobSchedule::default()
    }
}

/// Translate a store failure. Details go to the log only by category: messages can
/// contain paths or SQL.
pub fn store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::RequestConflict => ApiError::CONFLICT,
        StoreError::CapacityExceeded => ApiError::CAPACITY,
        StoreError::Busy | StoreError::Closed => ApiError::BUSY,
        StoreError::Invalid(_) => ApiError::INVALID,
        StoreError::UnknownJob | StoreError::UnknownWorker => ApiError::NOT_FOUND,
        // Reported once by the reaper. The Host asks again later.
        StoreError::DatabaseCorrupt(_) => ApiError::BUSY,
        StoreError::Corrupt(_) | StoreError::BadRecord(_) => {
            tracing::error!("store content is corrupt");
            ApiError::INTERNAL
        }
        StoreError::Io(_) => {
            tracing::error!("store I/O failed");
            ApiError::INTERNAL
        }
        StoreError::Sqlite(_) => {
            tracing::error!("database operation failed");
            ApiError::INTERNAL
        }
        _ => {
            tracing::error!("unexpected store error");
            ApiError::INTERNAL
        }
    }
}

pub fn router(state: Lane) -> Router {
    let no_method = || async { ApiError::METHOD };
    Router::new()
        .route("/v1/enqueue-lean", post(enqueue_lean).fallback(no_method))
        .route("/v1/enqueue", post(enqueue_plan).fallback(no_method))
        .route("/v1/status", post(status).fallback(no_method))
        .route("/v1/stats", get(stats).fallback(no_method))
        // Runs before any handler, so no body is read without a valid token.
        .route_layer(from_fn_with_state(state.clone(), require_token))
        .route("/healthz", get(healthz).fallback(no_method))
        .fallback(|| async { ApiError::NOT_FOUND })
        .layer(from_fn_with_state(state.clone(), count))
        .with_state(state)
}

async fn require_token(State(lane): State<Lane>, request: HttpRequest, next: Next) -> Response {
    if !lane.token.authorizes(request.headers()) {
        return ApiError::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

async fn count(State(lane): State<Lane>, request: HttpRequest, next: Next) -> Response {
    let endpoint = match request.uri().path() {
        "/v1/enqueue-lean" => "enqueue_lean",
        "/v1/enqueue" => "enqueue",
        "/v1/status" => "status",
        "/v1/stats" => "stats",
        "/healthz" => "healthz",
        _ => "other",
    };
    let response = next.run(request).await;
    lane.metrics
        .request(&lane.id, endpoint, response.status().as_u16());
    response
}

/// Whether requests can be served. It does not touch the store and reveals nothing.
async fn healthz(State(lane): State<Lane>) -> Response {
    if lane.store.is_damaged() {
        return raw_json(StatusCode::SERVICE_UNAVAILABLE, b"{\"ok\":false}".to_vec());
    }
    raw_json(StatusCode::OK, b"{\"ok\":true}".to_vec())
}

async fn enqueue_lean(State(lane): State<Lane>, body: Body) -> Result<Response, ApiError> {
    // Held until the job is stored, so buffered bodies stay bounded.
    let _slot = match timeout(LARGE_BODY_WAIT, lane.large_bodies.acquire()).await {
        Ok(Ok(slot)) => slot,
        _ => return Err(ApiError::BUSY),
    };
    let bytes = read_body(body, MAX_LEAN_PAYLOAD_BYTES, lane.body_timeout).await?;
    let worker = lane.clone();
    let ack = lane
        .gates
        .writes
        .run(move || {
            let payload: LeanPayload = parse_json(&bytes)?;
            payload.validate().map_err(|_| ApiError::INVALID)?;
            let request = &payload.request;
            // Known to the contract, but as unsupported here as an unknown capability.
            if LeanLane::from_scope(&request.capability, &request.environment_id)
                .is_some_and(LeanLane::is_dag)
            {
                return Err(ApiError::INVALID);
            }
            if !worker.serves(request, true) {
                return Err(ApiError::SCOPE);
            }
            worker.enqueue(envelope(&payload.request)?, payload)
        })
        .await?;
    Ok(json(StatusCode::OK, &ack))
}

async fn enqueue_plan(State(lane): State<Lane>, body: Body) -> Result<Response, ApiError> {
    let bytes = read_body(body, SMALL_BODY_BYTES, lane.body_timeout).await?;
    let worker = lane.clone();
    let ack = lane
        .gates
        .writes
        .run(move || {
            let request: Request = parse_json(&bytes)?;
            request.validate().map_err(|_| ApiError::INVALID)?;
            if !worker.serves(&request, false) {
                return Err(ApiError::SCOPE);
            }
            worker.enqueue_from_plan(request)
        })
        .await?;
    Ok(json(StatusCode::OK, &ack))
}

impl LaneState {
    /// Blocking. The Host deletes a plan once it has the verdict, so a repeated
    /// submission without a plan is still answered from the store.
    fn enqueue_from_plan(&self, request: Request) -> Result<EnqueueAck, ApiError> {
        if !self.l1_family {
            return Err(ApiError::LEAN_REQUIRED);
        }
        let Some(plans) = &self.plans else {
            return Err(ApiError::LEAN_REQUIRED);
        };
        let known = self
            .store
            .job_status(&self.id, &request.request_id)
            .map_err(store_error)?
            .map(|job| job.view.request);
        if known.as_ref().is_some_and(|stored| *stored != request) {
            return Err(ApiError::CONFLICT);
        }
        let bytes = match read_plan(plans, &request.request_id) {
            Ok(bytes) => bytes,
            Err(PlanError::Missing) if known.is_some() => {
                return Ok(EnqueueAck {
                    status: EnqueueStatus::Replayed,
                    request_id: request.request_id,
                    enqueue_seq: None,
                });
            }
            Err(PlanError::Missing) => return Err(ApiError::PLAN_REJECTED),
            Err(PlanError::Unsafe(reason)) => {
                tracing::warn!(lane = %self.id, reason, "refused a plan file");
                return Err(ApiError::PLAN_REJECTED);
            }
            Err(PlanError::Io) => {
                tracing::error!(lane = %self.id, "cannot read a plan file");
                return Err(ApiError::PLAN_UNREADABLE);
            }
        };
        let plan = LeanPlan::parse(&bytes, &request).map_err(|_| ApiError::PLAN_REJECTED)?;
        // Only the payload leaves this function: the toolchain paths in the plan
        // describe the Host machine and never reach the store or an edge node.
        self.enqueue(envelope(&request)?, plan.to_payload())
    }
}

/// The request as sent back by `/v1/status`.
fn envelope(request: &Request) -> Result<String, ApiError> {
    serde_json::to_string(request).map_err(|_| ApiError::INTERNAL)
}

async fn status(State(lane): State<Lane>, body: Body) -> Result<Response, ApiError> {
    let bytes = read_body(body, SMALL_BODY_BYTES, lane.body_timeout).await?;
    let query: StatusRequest = parse_json(&bytes)?;
    if !is_valid_identifier(&query.request_id) {
        return Err(ApiError::INVALID);
    }
    let reader = lane.clone();
    let view = lane
        .gates
        .reads
        .run(move || {
            Ok(reader
                .store
                .job_status(&reader.id, &query.request_id)
                .map_err(store_error)?
                .filter(|job| {
                    !LeanLane::from_scope(
                        &job.view.request.capability,
                        &job.view.request.environment_id,
                    )
                    .is_some_and(LeanLane::is_dag)
                })
                .ok_or(ApiError::NOT_FOUND)?
                .view)
        })
        .await?;
    let bytes = view.encode().map_err(|_| {
        // Sending it anyway would make the Host treat the verdict as forged.
        tracing::error!(lane = %lane.id, "stored job violates the status contract");
        ApiError::INTERNAL
    })?;
    let mut response = raw_json(StatusCode::OK, bytes);
    let kid = view.signed.and_then(|signed| signed.kid);
    if let Some(kid) = kid.and_then(|kid| HeaderValue::from_str(&kid).ok()) {
        response.headers_mut().insert("x-pm-signature-kid", kid);
    }
    Ok(response)
}

#[derive(Serialize)]
struct WorkerRow {
    worker_id: String,
    member_id: String,
    display_name: Option<String>,
    status: &'static str,
    health_status: &'static str,
    ready: bool,
    probe_pending: bool,
    trusted: bool,
    participant_shared_drafts: bool,
    capability: String,
    environment_id: String,
    active_jobs: u64,
    max_concurrency: u64,
    available_slots: u64,
    canary_passed: u64,
    canary_failed: u64,
    quarantined: bool,
    /// Unix seconds.
    last_seen: u64,
}

#[derive(Serialize)]
struct StatsAnswer {
    online_workers: usize,
    total_workers: usize,
    trusted_workers: usize,
    draft_workers: usize,
    quarantined_workers: usize,
    busy_slots: u64,
    total_slots: u64,
    queued_jobs: u64,
    queued_trusted_jobs: u64,
    queued_draft_jobs: u64,
    leased_jobs: u64,
    workers: Vec<WorkerRow>,
}

async fn stats(State(lane): State<Lane>) -> Result<Response, ApiError> {
    let reader = lane.clone();
    let bytes = lane
        .gates
        .reads
        .run(move || {
            let now = now_ms();
            let (stats, workers) = reader
                .store
                .host_stats(
                    &reader.id,
                    &reader.idle_lane,
                    now,
                    now.saturating_sub(LISTED_WINDOW_MS),
                    MAX_LISTED_WORKERS,
                )
                .map_err(store_error)?;
            encode_stats(stats_answer(&reader, stats, workers, now))
        })
        .await?;
    Ok(raw_json(StatusCode::OK, bytes))
}

/// The Host deduplicates worker rows by id and sums max(leased_jobs, busy_slots)
/// per source. Report each worker once with its global load, but count each busy
/// slot in the lane of its job. Only the owner contributes idle slots.
fn stats_answer(
    lane: &LaneState,
    stats: LaneStats,
    workers: Vec<HostWorker>,
    now: u64,
) -> StatsAnswer {
    let mut rows = Vec::with_capacity(workers.len());
    let mut busy_slots = 0;
    for worker in workers {
        let row = worker_row(lane, worker.record, worker.active_jobs, now);
        if row.ready {
            busy_slots += worker.active_here;
        }
        if worker.owned {
            rows.push(row);
        }
    }
    // Stable: the most recently seen stay first within each group.
    rows.sort_by_key(|row| !row.ready);
    let ready = || rows.iter().filter(|row| row.ready);
    StatsAnswer {
        online_workers: ready().count(),
        total_workers: rows.len(),
        trusted_workers: ready().filter(|row| row.trusted).count(),
        draft_workers: ready().filter(|row| row.participant_shared_drafts).count(),
        quarantined_workers: rows.iter().filter(|row| row.quarantined).count(),
        busy_slots,
        total_slots: busy_slots + ready().map(|row| row.available_slots).sum::<u64>(),
        queued_jobs: stats.formal.queued + stats.draft.queued,
        queued_trusted_jobs: stats.formal.queued,
        queued_draft_jobs: stats.draft.queued,
        leased_jobs: stats.formal.leased + stats.draft.leased,
        workers: rows,
    }
}

fn worker_row(lane: &LaneState, worker: WorkerRecord, active: u64, now: u64) -> WorkerRow {
    let quarantined = worker.trust_state == TrustState::Quarantined;
    let probing = worker.trust_state == TrustState::Probation;
    let online = now.saturating_sub(worker.last_seen_at_ms) <= ONLINE_WINDOW_MS;
    let (status, health_status) = match (quarantined, online, probing) {
        (true, _, _) => ("QUARANTINED", "QUARANTINED"),
        (_, false, _) => ("OFFLINE", "OFFLINE"),
        (_, _, true) => ("PROBING", "STARTING"),
        _ => ("ONLINE", "HEALTHY"),
    };
    let ready = status == "ONLINE";
    // The worker's configured slot limit is unknown. Keep the one-slot floor
    // and raise it only for observed concurrent work.
    let max_concurrency = active.max(1);
    WorkerRow {
        worker_id: worker.profile.worker_id,
        member_id: worker.profile.member_id,
        display_name: worker.profile.display_name,
        status,
        health_status,
        ready,
        probe_pending: online && probing,
        trusted: ready,
        participant_shared_drafts: lane.pool_accepts_drafts && ready,
        capability: lane.capability.clone(),
        environment_id: lane.environment.clone(),
        active_jobs: active,
        max_concurrency,
        available_slots: if ready { max_concurrency - active } else { 0 },
        canary_passed: worker.canary_passed.into(),
        canary_failed: worker.canary_failed.into(),
        quarantined,
        last_seen: worker.last_seen_at_ms / 1000,
    }
}

/// The Host refuses answers over the limit, so worker rows are dropped from the end
/// until the answer fits. The totals still count them.
fn encode_stats(mut answer: StatsAnswer) -> Result<Vec<u8>, ApiError> {
    loop {
        let bytes = serde_json::to_vec(&answer).map_err(|_| ApiError::INTERNAL)?;
        if bytes.len() < MAX_RESPONSE_BYTES {
            return Ok(bytes);
        }
        if answer.workers.is_empty() {
            return Err(ApiError::INTERNAL);
        }
        let keep = answer.workers.len() * (MAX_RESPONSE_BYTES - 1) / bytes.len();
        answer.workers.truncate(keep.min(answer.workers.len() - 1));
    }
}
