//! Dispatch latency for 1,000 nodes and a 500,000-module catalogue.
//!
//! `cargo bench -p pmev-scheduler --bench dispatch`. Prints median, P99 and maximum of
//! single calls to `Router::route`, against the 0.5 ms design target. The catalogue is
//! synthetic: log-uniform sizes and random node contents, so caches are cold in the CPU
//! sense and early termination has little to exploit. Nodes report at most as many keys as
//! the center accepts, and the filters of all nodes stay within its memory budget.

use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pmev_contract::tier::MemoryTier;
use pmev_scheduler::chbl_router::{Closure, JobDemand, ModuleWeight, NodeSpec, Route, Router};
use pmev_scheduler::digest::{Baseline, BaselineFilter, Delta, MAX_REPORTED_KEYS};

const NODES: usize = 1_000;
const MODULES: usize = 500_000;
const JOBS: usize = 512;
const SAMPLES: usize = 20_000;
const TARGET: Duration = Duration::from_micros(500);

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn report(label: &str, mut times: Vec<Duration>) {
    times.sort_unstable();
    let at = |q: f64| times[((times.len() - 1) as f64 * q) as usize].as_secs_f64() * 1e6;
    let over = times.iter().filter(|t| **t >= TARGET).count();
    println!(
        "{label:<44} n={:<6} median {:>8.1} us  p99 {:>8.1} us  max {:>8.1} us  >=500us {over}",
        times.len(),
        at(0.5),
        at(0.99),
        at(1.0)
    );
}

fn worker(i: usize) -> String {
    format!("draft-{i:012x}")
}

fn build_router(rng: &mut Rng, catalogue: &[ModuleWeight], held: usize) -> Router {
    let mut router = Router::new();
    for i in 0..NODES {
        let id = worker(i);
        let tier = match i % 20 {
            0 => MemoryTier::T4_128G,
            1..=3 => MemoryTier::T3_64G,
            4..=9 => MemoryTier::T2_32G,
            _ => MemoryTier::T1_16G,
        };
        let spec = NodeSpec {
            worker_id: id.clone(),
            member_id: format!("member-{}", i / 2),
            tier,
            slots: 1 + (i % 3) as u32,
            trusted: i % 20 == 0,
        };
        router.register(spec, 0).expect("register");
        router.set_waiting(&id, true);
        let keys: Vec<u64> = (0..held)
            .map(|_| catalogue[rng.below(MODULES)].key)
            .collect();
        let baseline = Baseline {
            incarnation: 1,
            generation: 0,
            covers_seq: 0,
            filter: BaselineFilter::build(&keys).expect("build"),
        };
        router
            .apply_baseline(&id, baseline)
            .expect("registered")
            .expect("baseline");
        let added = (0..1_000)
            .map(|_| catalogue[rng.below(MODULES)].key)
            .collect();
        let delta = Delta {
            incarnation: 1,
            seq: 1,
            added,
            evicted: Vec::new(),
        };
        router
            .apply_delta(&id, delta)
            .expect("registered")
            .expect("delta");
    }
    router
}

fn build_jobs(rng: &mut Rng, catalogue: &[ModuleWeight], size: usize) -> Vec<JobDemand> {
    (0..JOBS)
        .map(|i| {
            let modules: Vec<ModuleWeight> =
                (0..size).map(|_| catalogue[rng.below(MODULES)]).collect();
            let closure = Closure::new(&[], &modules).expect("closure");
            JobDemand {
                submitter: Some(format!("member-{}", i % 500)),
                ..JobDemand::new(Arc::new(closure), MemoryTier::T1_16G)
            }
        })
        .collect()
}

fn main() {
    let mut rng = Rng(1);
    let catalogue: Vec<ModuleWeight> = (0..MODULES)
        .map(|_| ModuleWeight {
            key: rng.next(),
            // 16 KiB to 16 MiB, log-uniform.
            bytes: (1u64 << (14 + rng.below(10))) + rng.next() % 16_384,
        })
        .collect();

    for held in [8_000, MAX_REPORTED_KEYS] {
        println!("\n{NODES} nodes, {MODULES} modules, each node reports {held}");
        let mut router = build_router(&mut rng, &catalogue, held);
        println!("digests: {} bytes", router.digest_bytes());
        for size in [16, 128, 512, 2_048, 8_192] {
            let jobs = build_jobs(&mut rng, &catalogue, size);
            for ready_percent in [100, 20, 1] {
                for i in 0..NODES {
                    router.set_waiting(&worker(i), rng.below(100) < ready_percent);
                }
                router.set_waiting(&worker(NODES - 1), true);
                // `fresh` also scores busy nodes for deferral; `aged` must place the job.
                for (age, now) in [("fresh", 0), ("aged", 10_000)] {
                    let mut times = Vec::with_capacity(SAMPLES);
                    for i in 0..SAMPLES {
                        let job = &jobs[i % JOBS];
                        let start = Instant::now();
                        let route = black_box(router.route(black_box(job), now));
                        times.push(start.elapsed());
                        assert!(route != Route::NoCapacity || ready_percent == 1);
                    }
                    let label = format!("closure {size}, {ready_percent}% ready, {age}");
                    report(&label, times);
                }
            }
        }
    }

    println!("\nwork outside route()");
    for size in [512, 8_192] {
        let modules = &catalogue[..size];
        let times = (0..500)
            .map(|_| {
                let start = Instant::now();
                black_box(Closure::new(&[], black_box(modules)).expect("closure"));
                start.elapsed()
            })
            .collect();
        report(
            &format!("Closure::new, {size} modules (once per job)"),
            times,
        );
    }
    let keys: Vec<u64> = catalogue[..MAX_REPORTED_KEYS]
        .iter()
        .map(|m| m.key)
        .collect();
    let wire = BaselineFilter::build(&keys).expect("build").encode();
    println!(
        "baseline for {MAX_REPORTED_KEYS} keys: {} bytes",
        wire.len()
    );
    let times = (0..200)
        .map(|_| {
            let start = Instant::now();
            black_box(BaselineFilter::decode(black_box(&wire)).expect("decode"));
            start.elapsed()
        })
        .collect();
    report("BaselineFilter::decode", times);
}
