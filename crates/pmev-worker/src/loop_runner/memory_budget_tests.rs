//! Exercise the real runner and center. Only Host identity, RAM and Lean are simulated.
use super::tests::{profile, quick, wait_until, Center, FakeHost, TOKEN, TOOLCHAIN};
use super::*;
use crate::config::Token;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use std::sync::atomic::AtomicU64;

#[path = "memory_budget_center.rs"]
mod center;

const WAIT: Duration = Duration::from_secs(20);

#[derive(Default)]
struct Engine {
    starts: Mutex<Vec<u32>>,
    release: AtomicBool,
}

impl JobEngine for Engine {
    type Prepared = ();

    fn capabilities(&self) -> BTreeSet<String> {
        [DRAFT_CAPABILITY.to_owned()].into()
    }

    fn toolchains(&self) -> BTreeSet<String> {
        [TOOLCHAIN.to_owned()].into()
    }

    fn store(&self) -> Option<&LocalStore> {
        None
    }

    fn prepare(&self, _: &ClaimAssignment, _: &JobControl) -> Result<(), DeclineReason> {
        Ok(())
    }

    fn execute(&self, _: (), job: &ClaimAssignment, control: &JobControl) -> Submission {
        lock(&self.starts).push(job.execution_spec.memory_cap_mb);
        while !self.release.load(Ordering::SeqCst) && !control.cancelled() {
            thread::sleep(Duration::from_millis(5));
        }
        EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None }).into()
    }
}

fn machine(total: u32) -> (FakeHost, NodeProfile) {
    let host = FakeHost {
        total_mb: AtomicU64::new(total.into()),
        free_mb: AtomicU64::new(total.into()),
        ..FakeHost::default()
    };
    let node = NodeProfile {
        memory_tier: MemoryTier::from_total_ram_mb(total).unwrap(),
        total_ram_mb: total,
        sandbox_cap_ram_mb: total / 2,
        ..profile()
    };
    (host, node)
}

#[test]
fn real_center_overlaps_four_leaves_then_starts_queued_mathlib_exclusively() {
    for total in [32_768, 65_536, 131_072] {
        let center = center::Server::start();
        // Queue the heavy draft first. Even the split offer can cover its estimate.
        center.enqueue("heavy", "import Mathlib\n");
        // Keep light work queued across the bounded drain on the largest tier.
        let leaves = if total == 131_072 { 17 } else { 4 };
        for n in 0..leaves {
            center.enqueue(&format!("light-{n}"), "");
        }
        let (host, node) = machine(total);
        let engine = Engine::default();
        let stop = AtomicBool::new(false);
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            node,
            Settings {
                slots: 4,
                // The real center rate-limits renewals too. Use the production cadence
                // instead of the mock center's 50 ms interval during the 18-job burst.
                renew_interval: Settings::default().renew_interval,
                ..quick()
            },
            &stop,
        );
        thread::scope(|scope| {
            scope.spawn(|| runner.run());
            let _stop = Done(&stop);
            wait_until("four concurrent executions", WAIT, || {
                lock(&engine.starts).len() == 4
            });
            assert_eq!(*lock(&engine.starts), [total / 8; 4]);
            assert_eq!(lock(&runner.running).memory_mb, total / 2);
            assert!(!center.started("heavy"));
            engine.release.store(true, Ordering::SeqCst);
            wait_until("whole-budget execution", WAIT, || {
                lock(&engine.starts).len() == leaves + 1
            });
            assert!(center.started("heavy"));
            assert_eq!(
                lock(&engine.starts)[leaves.min(usize::from(MAX_PARTIAL_CLAIMS))],
                total / 2
            );
            wait_until("all leases released", WAIT, || {
                lock(&runner.running).jobs == 0
            });
        });
        assert_eq!(lock(&runner.running).memory_mb, 0);
        center.stop();
    }
}

#[test]
fn thread_budget_limits_explicit_and_auto_slots_even_under_nested_fractional_quota() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("parent/worker")).unwrap();
    fs::write(root.join("cpu.max"), "max 100000\n").unwrap();
    fs::write(root.join("parent/cpu.max"), "350000 100000\n").unwrap();
    let leaf = root.join("parent/worker/cpu.max");
    fs::write(&leaf, "800000 100000\n").unwrap();
    let probe = |visible| crate::quota_threads(visible, root, "0::/parent/worker\n");
    assert_eq!(probe(24), 3);
    assert_eq!(probe(2), 2);
    fs::write(leaf, "50000 100000\n").unwrap();
    assert_eq!(probe(24), 1);

    let center = Center::new();
    let engine = Engine::default();
    let stop = AtomicBool::new(false);
    for (cores, explicit, threads, slots) in [
        (24, Some(24), 24, 1),
        (24, Some(5), 5, 4),
        (3, Some(24), 3, 1),
        (3, None, 1, 3),
        (1, None, 1, 1),
        (24, None, 1, 8),
        (64, None, 4, 8),
    ] {
        let (host, mut node) = machine(131_072);
        node.cpu_logical_cores = cores;
        let lean_threads = crate::lean_threads_for(explicit, cores, 8);
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            node,
            Settings {
                slots: 8,
                lean_threads,
                ..quick()
            },
            &stop,
        );
        assert_eq!((lean_threads, runner.effective_slots()), (threads, slots));
        assert!(lean_threads * slots <= cores);
        let report = runner.capacity_report();
        assert_eq!(
            (report.configured_slots, report.effective_slots),
            (8, slots)
        );
        assert_eq!(report.available_slots, slots);
        assert_eq!(
            runner.capacity(Running::default()),
            (
                slots,
                (slots < 8).then_some(ResourceConstraint::ThreadBound)
            )
        );
    }
}

#[test]
fn memory_drop_blocks_admission_and_parallel_declines_return_every_reservation() {
    let center = Center::new();
    let engine = Engine::default();
    let stop = AtomicBool::new(false);
    let (host, node) = machine(32_768);
    let runner = Runner::new(
        center.client(),
        &engine,
        &host,
        node,
        Settings {
            slots: 4,
            ..quick()
        },
        &stop,
    );
    let cap = runner.claim_offer(false).cap_mb;
    let held: Vec<_> = (0..3).map(|_| runner.reserve(cap).unwrap()).collect();
    assert_eq!(lock(&runner.running).memory_mb, 3 * cap);
    host.free_mb.store(22_000, Ordering::SeqCst);
    assert!(runner.reserve(cap).is_none());
    assert_eq!(
        runner.capacity(*lock(&runner.running)),
        (0, Some(ResourceConstraint::MemoryBound))
    );
    // All three already-claimed leases discover the same cgroup shrink before start.
    host.total_mb.store(16_384, Ordering::SeqCst);
    thread::scope(|scope| {
        for (number, slot) in (1..).zip(held) {
            let mut assignment = tests::job(number);
            assignment.execution_spec.memory_cap_mb = cap;
            let pending = Pending {
                assigned: Assigned {
                    assignment,
                    r2_upload: false,
                    deadline: Instant::now() + WAIT,
                },
                slot: Some(slot),
                _guard: None,
            };
            let runner = &runner;
            scope.spawn(move || assert!(!runner.run_job(pending)));
        }
    });
    center.with(|inner| {
        assert_eq!(inner.declines, [DeclineReason::InsufficientMemory; 3]);
        assert!(inner.starts.is_empty());
    });
    assert_eq!(lock(&runner.running).memory_mb, 0);
    assert_eq!(lock(&runner.running).jobs, 0);
    host.total_mb.store(32_768, Ordering::SeqCst);
    let full = runner.claim_offer(true).cap_mb;
    let heavy = runner
        .reserve_for_claim(full, Some(MemoryClass::Whole))
        .unwrap();
    host.free_mb.store(32_768, Ordering::SeqCst);
    assert_eq!(runner.claim_offer(false).cap_mb, 0);
    assert!(runner.reserve(cap).is_none());
    drop(heavy);
    assert_eq!(runner.claim_offer(true).cap_mb, 16_384);
}

#[test]
fn constrained_nodes_report_one_whole_offer_and_no_capacity_while_full() {
    let center = Center::new();
    let engine = Engine::default();
    let stop = AtomicBool::new(false);
    for (total, slots, reason) in [
        (8_192, 4, ResourceConstraint::MemoryBound),
        (65_536, 1, ResourceConstraint::SingleSlotWholeBudget),
    ] {
        let (host, node) = machine(total);
        let runner = Runner::new(
            center.client(),
            &engine,
            &host,
            node,
            Settings { slots, ..quick() },
            &stop,
        );
        let offer = runner.claim_offer(false);
        assert_eq!(offer.memory_class, None);
        assert_eq!(offer.cap_mb, total / 2);
        assert_eq!(runner.capacity(Running::default()), (1, Some(reason)));
        let slot = runner.reserve(offer.cap_mb).unwrap();
        assert_eq!(runner.capacity(*lock(&runner.running)).0, 0);
        assert!(runner.reserve(256).is_none());
        drop(slot);
        assert_eq!(lock(&runner.running).memory_mb, 0);
    }
}
