//! Quarantine notices for the Host.
//!
//! Notices are stored by `pmev-store` before anything is sent, and stay due until
//! the Host confirms them. The Host treats repeats as harmless.

use crate::config::CallbackConfig;
use crate::http_util::{stopped, BlockingGate};
use crate::internal_api::store_error;
use crate::metrics::Metrics;
use crate::now_ms;
use pmev_store::{QuarantineReport, Store};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ANSWER_BYTES: usize = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const BATCH: u32 = 16;
const FIRST_RETRY_MS: u64 = 5_000;
const MAX_RETRY_MS: u64 = 600_000;

/// Why a notice was not confirmed. Never contains the URL, the token or the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackError {
    Transport,
    Status(u16),
    BadAnswer,
}

impl fmt::Display for CallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport => f.write_str("transport error"),
            Self::Status(status) => write!(f, "HTTP status {status}"),
            Self::BadAnswer => f.write_str("unexpected answer"),
        }
    }
}

#[derive(Serialize)]
struct Notice<'a> {
    worker_id: &'a str,
    member_id: &'a str,
    reason: &'a str,
    canary_kind: Option<&'a str>,
    sample_request_id: Option<&'a str>,
    /// Unix seconds, as the previous verifier sent it.
    detected_at: u64,
}

#[derive(Deserialize)]
struct Answer {
    ok: bool,
    worker_id: String,
    demoted: u64,
}

pub struct QuarantineClient {
    http: reqwest::Client,
    url: String,
    token: crate::config::Secret,
}

impl QuarantineClient {
    /// The origin was checked by the configuration: HTTPS, or HTTP on loopback.
    pub fn new(config: &CallbackConfig) -> Result<Self, CallbackError> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tcp_nodelay(true)
            // Sporadic quarantine POSTs otherwise land in the 60s..90s half-closed dead window.
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(4)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| CallbackError::Transport)?;
        Ok(Self {
            http,
            url: format!("{}/internal/verifiers/quarantine", config.origin),
            token: config.token.clone(),
        })
    }

    /// Returns how many member tokens the Host demoted.
    pub async fn send(&self, report: &QuarantineReport) -> Result<u64, CallbackError> {
        let notice = Notice {
            worker_id: &report.worker_id,
            member_id: &report.member_id,
            reason: &report.reason,
            canary_kind: report.canary_kind.as_deref(),
            sample_request_id: report.sample_request_id.as_deref(),
            detected_at: report.detected_at_ms / 1000,
        };
        let body = serde_json::to_vec(&notice).map_err(|_| CallbackError::BadAnswer)?;
        let mut response = self
            .http
            .post(&self.url)
            .bearer_auth(self.token.expose())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| CallbackError::Transport)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(CallbackError::Status(response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| CallbackError::Transport)?
        {
            if bytes.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Err(CallbackError::BadAnswer);
            }
            bytes.extend_from_slice(&chunk);
        }
        let answer: Answer =
            serde_json::from_slice(&bytes).map_err(|_| CallbackError::BadAnswer)?;
        if !answer.ok || answer.worker_id != report.worker_id {
            return Err(CallbackError::BadAnswer);
        }
        Ok(answer.demoted)
    }
}

fn retry_delay_ms(attempts: u32) -> u64 {
    FIRST_RETRY_MS
        .saturating_mul(1 << attempts.min(16))
        .min(MAX_RETRY_MS)
}

/// Deliver due notices until shutdown.
pub async fn run_outbox(
    store: Store,
    client: QuarantineClient,
    gate: BlockingGate,
    metrics: Arc<Metrics>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            () = stopped(&mut shutdown) => return,
            () = deliver_due(&store, &client, &gate, &metrics) => {}
        }
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
}

/// One pass over the due notices. A pass that is cut off only causes a repeat.
pub async fn deliver_due(
    store: &Store,
    client: &QuarantineClient,
    gate: &BlockingGate,
    metrics: &Metrics,
) {
    let due = {
        let store = store.clone();
        gate.run(move || {
            store
                .due_quarantine_reports(now_ms(), BATCH)
                .map_err(store_error)
        })
        .await
    };
    let Ok(due) = due else {
        return;
    };
    for report in due {
        let id = report.report_id;
        let result = client.send(&report).await;
        let store = store.clone();
        let saved = match result {
            Ok(demoted) => {
                metrics.callback_delivered.add(1);
                if demoted == 0 {
                    // Normal for a node without trusted tokens or a repeated notice, but
                    // it also happens when the Host cannot match the worker id. Another
                    // attempt would give the same answer.
                    metrics.callback_demoted_zero.add(1);
                    tracing::warn!(
                        worker_id = %report.worker_id,
                        "Host accepted the quarantine notice but demoted no token"
                    );
                } else {
                    tracing::info!(worker_id = %report.worker_id, demoted, "worker demoted in Host");
                }
                gate.run(move || {
                    store
                        .quarantine_report_done(id, now_ms())
                        .map_err(store_error)
                })
                .await
            }
            Err(error) => {
                metrics.callback_failed.add(1);
                tracing::warn!(
                    worker_id = %report.worker_id,
                    attempts = report.attempts,
                    %error,
                    "quarantine notice not confirmed; it stays queued"
                );
                let retry_at = now_ms().saturating_add(retry_delay_ms(report.attempts));
                gate.run(move || {
                    store
                        .quarantine_report_failed(id, retry_at)
                        .map_err(store_error)
                })
                .await
            }
        };
        if saved.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_grows_and_is_bounded() {
        assert_eq!(retry_delay_ms(0), 5_000);
        assert_eq!(retry_delay_ms(1), 10_000);
        assert_eq!(retry_delay_ms(u32::MAX), MAX_RETRY_MS);
    }
}
