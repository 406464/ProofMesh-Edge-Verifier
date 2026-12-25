//! Measures `/v1/status` at 500 requests per second while jobs are being accepted and
//! 2,000 nodes hold a claim open, each on an HTTP/1.1 connection of its own.
//! Run it alone, on a release build:
//! `cargo test --release -p pmev-server --test load -- --ignored --nocapture`

mod common;

use common::*;
use pmev_contract::edge_v2::{edge_worker_id, EdgeMessage, PATH_CLAIM, PATH_HEARTBEAT};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::MissedTickBehavior;

const JOBS: usize = 2_000;
const STATUS_QPS: u64 = 500;
const ENQUEUE_QPS: u64 = 20;
/// Long enough for every claim to end and be repeated at least once.
const SECONDS: u64 = 60;
const NODES: usize = 2_000;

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

/// Open sockets of a process. Linux only.
fn sockets(pid: u32) -> usize {
    std::fs::read_dir(format!("/proc/{pid}/fd")).map_or(0, |entries| {
        entries
            .flatten()
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter(|target| target.to_string_lossy().starts_with("socket:"))
            .count()
    })
}

/// One idle node: a heartbeat, then a claim that finds nothing, over and over.
async fn idle_node(client: reqwest::Client, edge: String, n: usize, waiting: Arc<AtomicUsize>) {
    let token = format!("pmt_load{n:028}");
    let worker_id = edge_worker_id(&token);
    let post = |path: &str, body: Vec<u8>| {
        let request = client.post(format!("{edge}{path}")).bearer_auth(&token);
        request
            .header("content-type", "application/json")
            .body(body)
            .send()
    };
    let mut heartbeat = first_heartbeat(&worker_id);
    // Only formal jobs are submitted, so nothing ever fits.
    let claim = claim_request(&worker_id, "lean4:l1-draft", 25);
    loop {
        let answer = post(PATH_HEARTBEAT, heartbeat.encode().unwrap()).await;
        assert_eq!(answer.unwrap().status(), 200);
        heartbeat.profile = None;
        waiting.fetch_add(1, Ordering::Relaxed);
        let answer = post(PATH_CLAIM, claim.encode().unwrap()).await.unwrap();
        waiting.fetch_sub(1, Ordering::Relaxed);
        assert_eq!(answer.status(), 204);
        assert_eq!(answer.version(), reqwest::Version::HTTP_11);
    }
}

#[ignore = "a measurement, not a check of behaviour"]
#[tokio::test(flavor = "multi_thread")]
async fn status_latency_under_load() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let server = Process::server(&edge_vars(dir.path(), &origin, &unused_pack()));
    let address = server.address("L1");
    let edge = format!("http://{}", server.address("edge"));

    let waiting = Arc::new(AtomicUsize::new(0));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut nodes = tokio::task::JoinSet::new();
    for n in 0..NODES {
        nodes.spawn(idle_node(client.clone(), edge.clone(), n, waiting.clone()));
    }
    let connected = Instant::now();
    while waiting.load(Ordering::Relaxed) < NODES {
        assert!(connected.elapsed() < Duration::from_secs(120));
        if let Some(ended) = nodes.try_join_next() {
            ended.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!("{NODES} nodes waiting after {:.1?}", connected.elapsed());
    let pid = server.child.id();
    println!("idle: {} sockets, {}", sockets(pid), memory(pid));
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
    let watch = async {
        let mut least = (usize::MAX, usize::MAX);
        for _ in 0..SECONDS * 10 {
            least.0 = least.0.min(waiting.load(Ordering::Relaxed));
            least.1 = least.1.min(sockets(pid));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        least
    };
    let started = Instant::now();
    let (status, enqueue, least) =
        tokio::join!(run(STATUS_QPS, true), run(ENQUEUE_QPS, false), watch);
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
    println!(
        "fewest at any sample: {} claims waiting, {} server sockets",
        least.0, least.1
    );
    println!("loaded: {}", memory(pid));
    // A node that saw a wrong answer has ended.
    if let Some(ended) = nodes.try_join_next() {
        ended.unwrap();
    }
}
