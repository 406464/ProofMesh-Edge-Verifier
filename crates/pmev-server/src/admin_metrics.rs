//! Operator endpoints on their own loopback listener, off by default.
//!
//! `GET /metrics` is Prometheus text. `GET /admin/workers` lists node tiers and the
//! canary record. Both need the admin token. Neither shows members, sources or
//! credentials.

use crate::config::Secret;
use crate::http_util::{json, ApiError, BlockingGate, TokenDigest};
use crate::internal_api::{store_error, ONLINE_WINDOW_MS};
use crate::metrics::{header, Metrics};
use crate::now_ms;
use axum::extract::{Request, State};
use axum::http::{header::CONTENT_TYPE, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use pmev_contract::edge_v2::TrustState;
use pmev_store::{LaneStats, Store, StoreError, WorkerRecord};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Arc;

/// Newest workers looked at. Larger fleets are truncated, which the answer reports.
const MAX_WORKERS: u32 = 20_000;
const MAX_AUDIT_ROWS: u32 = 1_000;
const MAX_PENDING_NOTICES: u32 = 100;

pub struct AdminState {
    token: TokenDigest,
    store: Store,
    lanes: Vec<String>,
    gate: BlockingGate,
    metrics: Arc<Metrics>,
}

type Admin = Arc<AdminState>;

impl AdminState {
    pub fn new(
        token: &Secret,
        store: Store,
        lanes: Vec<String>,
        gate: BlockingGate,
        metrics: Arc<Metrics>,
    ) -> Admin {
        Arc::new(Self {
            token: TokenDigest::new(token),
            store,
            lanes,
            gate,
            metrics,
        })
    }
}

pub fn router(state: Admin) -> Router {
    let no_method = || async { ApiError::METHOD };
    Router::new()
        .route("/metrics", get(metrics).fallback(no_method))
        .route("/admin/workers", get(workers).fallback(no_method))
        .route_layer(from_fn_with_state(state.clone(), require_token))
        .fallback(|| async { ApiError::NOT_FOUND })
        .with_state(state)
}

async fn require_token(State(admin): State<Admin>, request: Request, next: Next) -> Response {
    if !admin.token.authorizes(request.headers()) {
        return ApiError::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

async fn metrics(State(admin): State<Admin>) -> Result<Response, ApiError> {
    let reader = admin.clone();
    let text = admin
        .gate
        .run(move || {
            let mut text = match store_metrics(&reader) {
                // The alarm must get out although nothing can be read any more.
                Err(StoreError::DatabaseCorrupt(_)) => String::new(),
                result => result.map_err(store_error)?,
            };
            header(
                &mut text,
                "pmev_database_damaged",
                "gauge",
                "1 after SQLite found the database damaged. All work has stopped then.",
            );
            let damaged = u8::from(reader.store.is_damaged());
            let _ = writeln!(text, "pmev_database_damaged {damaged}");
            reader.metrics.render(&mut text);
            Ok(text)
        })
        .await?;
    Ok((
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        text,
    )
        .into_response())
}

fn store_metrics(admin: &AdminState) -> Result<String, StoreError> {
    let now = now_ms();
    let mut lanes = Vec::new();
    for id in &admin.lanes {
        lanes.push((id.clone(), admin.store.lane_stats(id, now)?));
    }
    let since = now.saturating_sub(ONLINE_WINDOW_MS);
    let online = admin.store.list_workers(since, MAX_WORKERS)?;
    let isolated = admin.store.isolated_count()?;
    let mut text = String::new();
    render_lanes(&mut text, &lanes);
    render_workers(&mut text, &online);
    header(
        &mut text,
        "pmev_jobs_isolated",
        "gauge",
        "Jobs taken out of dispatch after repeated trouble of the center.",
    );
    let _ = writeln!(text, "pmev_jobs_isolated {isolated}");
    Ok(text)
}

fn render_lanes(out: &mut String, lanes: &[(String, LaneStats)]) {
    header(out, "pmev_jobs", "gauge", "Unsettled jobs.");
    for (lane, stats) in lanes {
        for (kind, counts) in [("formal", &stats.formal), ("draft", &stats.draft)] {
            for (state, count) in [("queued", counts.queued), ("leased", counts.leased)] {
                let _ = writeln!(
                    out,
                    "pmev_jobs{{lane=\"{lane}\",kind=\"{kind}\",state=\"{state}\"}} {count}"
                );
            }
        }
    }
}

fn render_workers(out: &mut String, online: &[WorkerRecord]) {
    let mut groups: BTreeMap<(u8, &'static str), u64> = BTreeMap::new();
    for worker in online {
        *groups
            .entry((
                worker.profile.memory_tier.as_u8(),
                trust_name(worker.trust_state),
            ))
            .or_default() += 1;
    }
    header(
        out,
        "pmev_workers_online",
        "gauge",
        "Workers seen recently.",
    );
    for ((tier, trust), count) in groups {
        let _ = writeln!(
            out,
            "pmev_workers_online{{tier=\"{tier}\",trust=\"{trust}\"}} {count}"
        );
    }
}

fn trust_name(state: TrustState) -> &'static str {
    match state {
        TrustState::Probation => "probation",
        TrustState::Active => "active",
        TrustState::HighTrust => "high_trust",
        TrustState::Quarantined => "quarantined",
    }
}

#[derive(Serialize)]
struct AuditRow {
    worker_id: String,
    memory_tier: u8,
    trust_state: TrustState,
    canary_passed: u32,
    canary_failed: u32,
    custody_passed: u32,
    custody_failed: u32,
    spot_audit_passed: u32,
    spot_audit_failed: u32,
    unstarted_leases: u32,
    last_seen_at_ms: u64,
}

#[derive(Serialize)]
struct PendingNotice {
    worker_id: String,
    reason: String,
    canary_kind: Option<String>,
    sample_request_id: Option<String>,
    detected_at_ms: u64,
    attempts: u32,
}

#[derive(Serialize)]
struct AuditAnswer {
    /// More workers exist than are listed.
    truncated: bool,
    workers: Vec<AuditRow>,
    /// Quarantines the Host has not confirmed yet.
    pending_notices: Vec<PendingNotice>,
}

async fn workers(State(admin): State<Admin>) -> Result<Response, ApiError> {
    let reader = admin.clone();
    let answer = admin
        .gate
        .run(move || {
            let mut records = reader
                .store
                .list_workers(0, MAX_AUDIT_ROWS + 1)
                .map_err(store_error)?;
            let truncated = records.len() > MAX_AUDIT_ROWS as usize;
            records.truncate(MAX_AUDIT_ROWS as usize);
            // All unconfirmed notices, including those waiting for a retry.
            let notices = reader
                .store
                .due_quarantine_reports(i64::MAX as u64, MAX_PENDING_NOTICES)
                .map_err(store_error)?;
            Ok(AuditAnswer {
                truncated,
                workers: records.into_iter().map(audit_row).collect(),
                pending_notices: notices
                    .into_iter()
                    .map(|notice| PendingNotice {
                        worker_id: notice.worker_id,
                        reason: notice.reason,
                        canary_kind: notice.canary_kind,
                        sample_request_id: notice.sample_request_id,
                        detected_at_ms: notice.detected_at_ms,
                        attempts: notice.attempts,
                    })
                    .collect(),
            })
        })
        .await?;
    Ok(json(StatusCode::OK, &answer))
}

fn audit_row(record: WorkerRecord) -> AuditRow {
    AuditRow {
        worker_id: record.profile.worker_id,
        memory_tier: record.profile.memory_tier.as_u8(),
        trust_state: record.trust_state,
        canary_passed: record.canary_passed,
        canary_failed: record.canary_failed,
        custody_passed: record.custody_passed,
        custody_failed: record.custody_failed,
        spot_audit_passed: record.spot_audit_passed,
        spot_audit_failed: record.spot_audit_failed,
        unstarted_leases: record.unstarted_leases,
        last_seen_at_ms: record.last_seen_at_ms,
    }
}
