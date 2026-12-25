//! Center-side server: Host-facing lanes, callbacks and operator metrics.
#![forbid(unsafe_code)]

pub mod admin_metrics;
pub mod app;
pub mod callback;
pub mod config;
pub mod edge_api;
pub mod http_util;
pub mod internal_api;
pub mod metrics;
pub mod plans;

/// Unix milliseconds. A clock before 1970 reads as zero.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}
