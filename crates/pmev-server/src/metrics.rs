//! Process counters. Labels are lane names and fixed endpoint names only, so no
//! member, worker, request or credential can appear in them.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
pub struct Metrics {
    requests: Mutex<BTreeMap<(String, &'static str, u16), u64>>,
    pub callback_delivered: Counter,
    pub callback_demoted_zero: Counter,
    pub callback_failed: Counter,
    pub leases_reaped: Counter,
    pub canaries_caught: Counter,
    pub canaries_false_pass: Counter,
    /// Results without meaning, because the central environment changed meanwhile.
    pub canaries_void: Counter,
    canary_lanes: Mutex<BTreeMap<String, CanaryLane>>,
}

#[derive(Clone, Copy)]
pub struct CanaryLane {
    /// A trusted checker is attached. Without one, nodes of the lane are not tested.
    pub checked: bool,
    pub ready: u64,
}

impl Metrics {
    /// `listener` is a lane id or another configured name, `endpoint` a constant.
    pub fn request(&self, listener: &str, endpoint: &'static str, status: u16) {
        let mut requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        *requests
            .entry((listener.to_owned(), endpoint, status))
            .or_default() += 1;
    }

    pub fn canary_lane(&self, lane: &str, state: CanaryLane) {
        self.canary_lanes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(lane.to_owned(), state);
    }

    /// Prometheus text format.
    pub fn render(&self, out: &mut String) {
        header(
            out,
            "pmev_http_requests_total",
            "counter",
            "Answered HTTP requests.",
        );
        let requests = self.requests.lock().unwrap_or_else(PoisonError::into_inner);
        for ((listener, endpoint, status), count) in requests.iter() {
            let _ = writeln!(
                out,
                "pmev_http_requests_total{{listener=\"{listener}\",endpoint=\"{endpoint}\",status=\"{status}\"}} {count}"
            );
        }
        drop(requests);
        for (name, help, counter) in [
            (
                "pmev_quarantine_callbacks_delivered_total",
                "Quarantine notices the Host confirmed.",
                &self.callback_delivered,
            ),
            (
                "pmev_quarantine_callbacks_demoted_zero_total",
                "Confirmed notices for which the Host demoted no token.",
                &self.callback_demoted_zero,
            ),
            (
                "pmev_quarantine_callbacks_failed_total",
                "Failed attempts to deliver a quarantine notice.",
                &self.callback_failed,
            ),
            (
                "pmev_leases_reaped_total",
                "Leases that ended because they expired.",
                &self.leases_reaped,
            ),
            (
                "pmev_canaries_caught_total",
                "Canaries correctly reported as failing.",
                &self.canaries_caught,
            ),
            (
                "pmev_canaries_false_pass_total",
                "Canaries reported as passing. Each quarantines a worker.",
                &self.canaries_false_pass,
            ),
            (
                "pmev_canaries_void_total",
                "Canary results dropped because the central environment changed.",
                &self.canaries_void,
            ),
        ] {
            header(out, name, "counter", help);
            let _ = writeln!(out, "{name} {}", counter.get());
        }
        let lanes = self
            .canary_lanes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        header(
            out,
            "pmev_canary_checker_attached",
            "gauge",
            "0 means that nodes of the lane are not tested with canaries.",
        );
        for (lane, state) in lanes.iter() {
            let attached = u8::from(state.checked);
            let _ = writeln!(
                out,
                "pmev_canary_checker_attached{{lane=\"{lane}\"}} {attached}"
            );
        }
        header(
            out,
            "pmev_canaries_ready",
            "gauge",
            "Confirmed canaries in stock.",
        );
        for (lane, state) in lanes.iter() {
            let _ = writeln!(
                out,
                "pmev_canaries_ready{{lane=\"{lane}\"}} {}",
                state.ready
            );
        }
    }
}

pub fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}
