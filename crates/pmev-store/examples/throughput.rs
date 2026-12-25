//! Reproducible throughput and latency of the store:
//!
//! ```text
//! cargo run --release -p pmev-store --example throughput -- [threads] [jobs] [directory]
//! ```
//!
//! Every number counts calls that returned, so after their commit.
use pmev_contract::{
    edge_v2::NatType,
    pm_v1::{LeanPayload, Outcome, Receipt, Request, SignedReceipt},
    tier::MemoryTier,
};
use pmev_store::*;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const NOW: u64 = 1_800_000_000_000;
const TTL: u64 = 3_600_000;
const CAPABILITY: &str = "lean4:l1";

fn sha(text: &str) -> String {
    Sha256::digest(text)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn job(n: usize) -> NewJob {
    // Around 4 KiB of source, a typical leaf.
    let source = format!(
        "-- job {n}\n{}",
        "theorem t : True := trivial\n".repeat(150)
    );
    NewJob {
        lane_id: "l1".into(),
        payload: LeanPayload {
            request: Request {
                schema_version: 1,
                request_id: format!("r{n}"),
                project_id: "p".into(),
                bench_id: "b".into(),
                manifest_version: "1".into(),
                work_id: format!("w{n}"),
                work_version: 1,
                delivery_id: "d".into(),
                capability: CAPABILITY.into(),
                environment_id: "lean436".into(),
                content_sha256: sha(&source),
            },
            source,
            signatures: vec!["theorem t : True".into()],
            allowed_imports: None,
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
            submitter_member_id: None,
        },
        request_envelope: None,
        schedule: JobSchedule::default(),
    }
}

fn filter(worker: &str) -> ClaimFilter {
    ClaimFilter {
        lane_id: "l1".into(),
        worker_id: worker.into(),
        capabilities: vec![CAPABILITY.into()],
        environment_ids: vec!["lean436".into()],
        ip_prefix_16: worker.into(),
        start_ttl_ms: TTL,
        trusted: false,
        memory_cap_mb: 4_096,
        request_id: None,
    }
}

/// Run `work(thread, latencies)` on all threads and print the rate and latencies.
fn phase<T: Send>(
    name: &str,
    threads: usize,
    work: impl Fn(usize, &mut Vec<Duration>) -> T + Sync,
) -> Vec<T> {
    let begin = Instant::now();
    let results: Vec<(Vec<Duration>, T)> = thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let work = &work;
                s.spawn(move || {
                    let mut latencies = Vec::new();
                    let value = work(t, &mut latencies);
                    (latencies, value)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let elapsed = begin.elapsed().as_secs_f64();
    let (latencies, values): (Vec<_>, Vec<_>) = results.into_iter().unzip();
    report(name, latencies.into_iter().flatten().collect(), elapsed);
    values
}

fn report(name: &str, mut all: Vec<Duration>, elapsed: f64) {
    all.sort_unstable();
    let at = |q: f64| all[((all.len() - 1) as f64 * q) as usize].as_secs_f64() * 1_000.0;
    println!(
        "{name:<34} {:>8} calls {:>9.0}/s  p50 {:>7.3} ms  p99 {:>7.3} ms  max {:>7.3} ms",
        all.len(),
        all.len() as f64 / elapsed,
        at(0.5),
        at(0.99),
        at(1.0)
    );
}

fn timed<T>(latencies: &mut Vec<Duration>, call: impl FnOnce() -> Result<T>) -> T {
    let begin = Instant::now();
    let value = call().unwrap();
    latencies.push(begin.elapsed());
    value
}

fn sign(request: &Request, lease: &JobLease) -> SignedReceipt {
    let lease = lease.execution_lease();
    let receipt =
        Receipt::from_request_and_lease(request, &lease, Outcome::Passed, None, true, None);
    let fields: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&serde_json::to_string(&receipt).unwrap()).unwrap();
    SignedReceipt {
        payload: serde_json::to_string(&fields).unwrap(),
        mac: sha("mac"),
        kid: None,
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let threads: usize = args.next().map_or(64, |v| v.parse().unwrap());
    let jobs: usize = args.next().map_or(10_000, |v| v.parse().unwrap());
    let parent = args.next().map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = tempfile::tempdir_in(parent).unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    println!("{threads} threads, {jobs} jobs, {}", dir.path().display());
    for t in 0..threads {
        let worker = WorkerProfile {
            worker_id: format!("w{t}"),
            member_id: format!("m{t}"),
            display_name: None,
            memory_tier: MemoryTier::T1_16G,
            total_ram_mb: 16_384,
            sandbox_cap_ram_mb: 8_192,
            zram_cap_mb: 0,
            cpu_logical_cores: 8,
            nat_type: NatType::Cone,
            uplink_kbps: 10_000,
            isp_region_tag: "CN".into(),
            iroh_node_id: None,
        };
        store.register_worker(worker, NOW).unwrap();
    }

    phase("enqueue (synced, new payload)", threads, |t, lat| {
        for n in (t..jobs).step_by(threads) {
            timed(lat, || store.enqueue(job(n), NOW));
        }
    });
    let claimed = phase("claim", threads, |t, lat| {
        let worker = format!("w{t}");
        let mut mine = Vec::new();
        while let Some(found) = timed(lat, || store.claim(filter(&worker), NOW)) {
            mine.push(found);
        }
        mine
    });
    let each = |t: usize, lat: &mut Vec<Duration>, call: &dyn Fn(&ClaimedJob) -> Result<()>| {
        for found in &claimed[t] {
            timed(lat, || call(found));
        }
    };
    phase("start", threads, |t, lat| {
        each(t, lat, &|c| {
            let lease = c.lease.lease_ref();
            store
                .start(&lease, &c.lease.worker_id, 60_000, NOW)
                .map(drop)
        })
    });
    phase("renew x5", threads, |t, lat| {
        for round in 1..=5 {
            each(t, lat, &|c| {
                let lease = c.lease.lease_ref();
                store
                    .renew(&lease, &c.lease.worker_id, 60_000, NOW + round)
                    .map(drop)
            });
        }
    });
    phase("submit (synced)", threads, |t, lat| {
        each(t, lat, &|c| {
            let submission = Submission {
                lease: c.lease.lease_ref(),
                worker_id: c.lease.worker_id.clone(),
                digest: sha(&c.lease.lease_id),
                report: WorkerReport::KproofUploaded {
                    sha256: sha("kproof"),
                    size_bytes: 1,
                },
            };
            store.submit(submission, NOW + 5).map(drop)
        })
    });
    phase("complete with receipt (synced)", threads, |t, lat| {
        each(t, lat, &|c| {
            let verdict = Verdict::Signed(sign(&c.job.request, &c.lease));
            store
                .complete(&c.lease.lease_ref(), &c.lease.worker_id, verdict, NOW + 6)
                .map(drop)
        })
    });
    phase("status, unpaced", threads, |t, lat| {
        for n in 0..5_000 {
            let id = format!("r{}", (n * 31 + t * 977) % jobs);
            timed(lat, || store.job_status("l1", &id));
        }
    });
    phase("claim on an empty queue", threads, |t, lat| {
        let worker = format!("w{t}");
        for _ in 0..2_000 {
            timed(lat, || store.claim(filter(&worker), NOW));
        }
    });

    // 500 status queries per second for 10 seconds while all threads write.
    let stop = AtomicBool::new(false);
    thread::scope(|s| {
        for t in 0..threads {
            let (store, stop) = (&store, &stop);
            s.spawn(move || {
                let worker = format!("w{t}");
                while !stop.load(Ordering::Relaxed) {
                    store.touch_worker(&worker, NOW).unwrap();
                    let _ = store.claim(filter(&worker), NOW).unwrap();
                }
            });
        }
        let begin = Instant::now();
        let mut latencies = Vec::new();
        for n in 0..5_000_u32 {
            let due = Duration::from_millis(2) * n;
            if let Some(wait) = due.checked_sub(begin.elapsed()) {
                thread::sleep(wait);
            }
            let id = format!("r{}", (n as usize * 31) % jobs);
            timed(&mut latencies, || store.job_status("l1", &id));
        }
        let elapsed = begin.elapsed().as_secs_f64();
        stop.store(true, Ordering::Relaxed);
        report("status, 500/s under write load", latencies, elapsed);
    });
    store.integrity_check().unwrap();
}
