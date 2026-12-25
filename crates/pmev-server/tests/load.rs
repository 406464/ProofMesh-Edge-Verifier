//! Measures `/v1/status` at 500 requests per second while jobs are being accepted.
//! Run it alone, on a release build:
//! `cargo test --release -p pmev-server --test load -- --ignored --nocapture`

mod common;

use common::*;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::MissedTickBehavior;

const JOBS: usize = 2_000;
const STATUS_QPS: u64 = 500;
const ENQUEUE_QPS: u64 = 20;
const SECONDS: u64 = 20;

fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    sorted[(sorted.len() - 1) * percent / 100]
}

/// Resident and peak memory of a process. Linux only.
fn memory(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .filter(|line| line.starts_with("VmRSS") || line.starts_with("VmHWM"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[ignore = "a measurement, not a check of behaviour"]
#[tokio::test(flavor = "multi_thread")]
async fn status_latency_under_load() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pmev-server"))
        .envs(vars(dir.path()))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(child.stderr.take().unwrap()).lines();
    let address = loop {
        let line = log.next().expect("the server exited").unwrap();
        if line.contains("listener=\"L1\"") {
            break line
                .split("address=")
                .nth(1)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
        }
    };
    std::thread::spawn(move || log.for_each(drop));
    let host = Arc::new(Host::new(address, SUBMIT));
    for n in 0..JOBS {
        assert_eq!(host.enqueue(&payload(&format!("req-{n}"))).await.0, 200);
    }

    // Requests start on schedule whether or not earlier ones were answered, so a
    // stall shows up as latency and not as a lower rate.
    let run = |qps: u64, status: bool| {
        let host = host.clone();
        async move {
            let mut ticks = tokio::time::interval(Duration::from_secs(1) / qps as u32);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Burst);
            let mut calls = Vec::new();
            for n in 0..qps * SECONDS {
                let due = ticks.tick().await;
                let host = host.clone();
                calls.push(tokio::spawn(async move {
                    let code = if status {
                        host.status(&format!("req-{}", n as usize % JOBS)).await.0
                    } else {
                        host.enqueue(&payload(&format!("new-{n}"))).await.0
                    };
                    assert_eq!(code, 200);
                    due.elapsed()
                }));
            }
            let mut times = Vec::new();
            for call in calls {
                times.push(call.await.unwrap());
            }
            times.sort();
            times
        }
    };
    let started = Instant::now();
    let (status, enqueue) = tokio::join!(run(STATUS_QPS, true), run(ENQUEUE_QPS, false));
    let elapsed = started.elapsed();
    for (name, times) in [("status", status), ("enqueue", enqueue)] {
        println!(
            "{name}: {} requests in {elapsed:.1?}, p50 {:?} p99 {:?} max {:?}",
            times.len(),
            percentile(&times, 50),
            percentile(&times, 99),
            times[times.len() - 1]
        );
    }
    println!("server memory: {}", memory(child.id()));
    child.kill().unwrap();
    child.wait().unwrap();
}
