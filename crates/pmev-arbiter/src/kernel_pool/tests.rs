use std::fs;
use std::time::Instant;

use super::*;
use crate::test_support::{eventually, limits, sign_tree, FakeKernel, TOOLCHAIN};

const PROOF: &[u8] = include_bytes!("../official_replay/samples/good_nested.kproof.bin");

struct Fixture {
    fake: FakeKernel,
    base: tempfile::TempDir,
    staging: Arc<Staging>,
    proof: StagedProof,
    _staging_dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        for module in ["Init", "Extra"] {
            fs::write(base.path().join(format!("{module}.olean")), module).unwrap();
        }
        let staging_dir = tempfile::tempdir().unwrap();
        let staging = Staging::open(staging_dir.path()).unwrap();
        let proof = staging
            .stage(&KProof::from_bytes(PROOF.to_vec()).unwrap())
            .unwrap();
        Self {
            fake: FakeKernel::new(),
            base,
            staging,
            proof,
            _staging_dir: staging_dir,
        }
    }

    fn config(&self, limits: PoolLimits) -> KernelConfig {
        KernelConfig {
            program: self.fake.program.clone(),
            program_sha256: self.fake.sha256.clone(),
            preload: vec!["Init".into()],
            threads: 1,
            limits,
        }
    }

    fn inventory(&self) -> Arc<BaseInventory> {
        let root = BaseRoot {
            dir: self.base.path().to_owned(),
            packs: sign_tree(self.base.path()),
        };
        Arc::new(BaseInventory::new(TOOLCHAIN, vec![root]).unwrap())
    }

    fn start(&self, limits: PoolLimits) -> KernelPool {
        KernelPool::start(self.config(limits), self.inventory(), self.staging.clone()).unwrap()
    }

    fn check(&self, pool: &KernelPool, root: &str) -> Result<KernelAccepted, KernelFailure> {
        pool.check(&self.proof, &[format!("Proof.{root}")])
    }

    #[track_caller]
    fn fails(&self, pool: &KernelPool, root: &str, kind: KernelFailureKind) {
        let failure = self.check(pool, root).unwrap_err();
        assert_eq!(failure.kind, kind, "{root}: {failure}");
    }
}

#[test]
fn verdicts_do_not_disturb_the_process() {
    let fixture = Fixture::new();
    let pool = fixture.start(limits());
    for (root, kind) in [
        ("bad", KernelFailureKind::ProofRejected),
        ("sorry", KernelFailureKind::NotAllowed),
        ("missing", KernelFailureKind::MissingDependency),
        ("novel", KernelFailureKind::NotChecked),
    ] {
        fixture.fails(&pool, root, kind);
        let accepted = fixture.check(&pool, "goal").unwrap();
        assert_eq!(accepted.sha256(), fixture.proof.sha256());
        assert_eq!(accepted.roots(), ["Proof.goal"]);
    }
    let starts = fixture.fake.starts();
    assert_eq!(starts.len(), 1, "{starts:?}");
    for expected in [
        "--serve-kproof",
        "--verify-builtins",
        "--allowed-axioms propext,Classical.choice,Quot.sound",
    ] {
        assert!(starts[0].contains(expected), "{}", starts[0]);
    }
}

#[test]
fn a_broken_process_is_replaced() {
    let fixture = Fixture::new();
    let pool = fixture.start(PoolLimits {
        check_timeout: Duration::from_secs(5),
        ..limits()
    });
    let mut starts = 1;
    for (root, kind) in [
        ("hang", KernelFailureKind::Timeout),
        ("crash", KernelFailureKind::NotChecked),
        ("huge", KernelFailureKind::NotChecked),
        ("garbage", KernelFailureKind::NotChecked),
        ("other_id", KernelFailureKind::NotChecked),
        ("poison", KernelFailureKind::NotChecked),
        ("memory", KernelFailureKind::Memory),
    ] {
        fixture.fails(&pool, root, kind);
        starts += 1;
        fixture.check(&pool, "goal").unwrap();
        assert_eq!(fixture.fake.starts().len(), starts, "{root}");
    }
}

#[test]
fn a_process_that_grew_too_large_is_replaced_after_its_answer() {
    let fixture = Fixture::new();
    // It grows after the answer, so at the latest the next ping finds out.
    let pool = fixture.start(PoolLimits {
        ping_interval: Duration::from_millis(200),
        ..limits()
    });
    fixture.check(&pool, "swollen").unwrap();
    eventually("the process is replaced", || {
        fixture.fake.starts().len() == 2
    });
    assert!(pool.status().last_error.unwrap().contains("memory"));
    fixture.check(&pool, "goal").unwrap();
    assert_eq!(fixture.fake.starts().len(), 2);
}

#[test]
fn a_surplus_answer_is_never_taken_for_the_next_one() {
    let fixture = Fixture::new();
    let pool = fixture.start(limits());
    fixture.check(&pool, "twice").unwrap();
    // The second line may still be on its way, hence the pause.
    thread_sleep(300);
    fixture.fails(&pool, "bad", KernelFailureKind::NotChecked);
    fixture.fails(&pool, "bad", KernelFailureKind::ProofRejected);
}

fn thread_sleep(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

#[test]
fn requests_queue_up_to_the_limit() {
    let fixture = Fixture::new();
    let pool = fixture.start(PoolLimits {
        max_waiting: 2,
        ..limits()
    });
    assert!(pool.wait_ready(Duration::from_secs(60)));
    std::thread::scope(|scope| {
        let first = scope.spawn(|| fixture.check(&pool, "slow"));
        eventually("the process is busy", || pool.status().busy == 1);
        let waiting: Vec<_> = (0..2)
            .map(|_| scope.spawn(|| fixture.check(&pool, "goal")))
            .collect();
        eventually("two requests wait", || pool.status().waiting == 2);
        fixture.fails(&pool, "goal", KernelFailureKind::Unavailable);
        first.join().unwrap().unwrap();
        for request in waiting {
            request.join().unwrap().unwrap();
        }
    });
    assert_eq!(pool.status().waiting, 0);
}

#[test]
fn a_bad_request_leaves_the_other_worker_alone() {
    let fixture = Fixture::new();
    let pool = fixture.start(PoolLimits {
        workers: 2,
        ..limits()
    });
    assert!(pool.wait_ready(Duration::from_secs(60)));
    std::thread::scope(|scope| {
        let slow = scope.spawn(|| fixture.check(&pool, "slow"));
        eventually("one process is busy", || pool.status().busy == 1);
        fixture.fails(&pool, "crash", KernelFailureKind::NotChecked);
        slow.join().unwrap().unwrap();
    });
    fixture.check(&pool, "goal").unwrap();
}

#[test]
fn a_failed_start_is_retried() {
    let fixture = Fixture::new();
    fixture.fake.set("refuse_start", true);
    let pool = fixture.start(limits());
    eventually("the failure is reported", || {
        pool.status().last_error.is_some()
    });
    assert_eq!(pool.status().starts, 0);
    fixture.fake.set("refuse_start", false);
    fixture.check(&pool, "goal").unwrap();
}

#[test]
fn only_the_pinned_files_are_run() {
    let fixture = Fixture::new();
    let base = fixture.inventory();
    let refused = |config: KernelConfig, why: &str| {
        let failure = KernelPool::start(config, base.clone(), fixture.staging.clone())
            .err()
            .expect(why);
        assert_eq!(failure.class(), FailureClass::Environment, "{why}");
        assert!(failure.detail.contains(why), "{failure}");
    };
    let config = fixture.config(limits());
    refused(
        KernelConfig {
            program_sha256: "0".repeat(64),
            ..config.clone()
        },
        "is not the pinned build",
    );
    refused(
        KernelConfig {
            program: "fake_kernel".into(),
            ..config.clone()
        },
        "absolute path",
    );
    refused(
        KernelConfig {
            preload: vec!["Mathlib".into()],
            ..config.clone()
        },
        "does not contain Mathlib",
    );
    let sidecar = fixture.base.path().join("Init.olean.private");
    fs::write(&sidecar, "x").unwrap();
    refused(config.clone(), "Init.olean.private is not listed");
    fs::remove_file(sidecar).unwrap();
    let module = fixture.base.path().join("Extra.olean");
    fs::write(&module, "extra").unwrap();
    refused(config.clone(), "wrong content");
    fs::remove_file(module).unwrap();
    refused(config, "Extra.olean is missing");
    assert!(fixture.fake.starts().is_empty());
}

#[test]
fn a_restart_checks_the_base_again() {
    let fixture = Fixture::new();
    let pool = fixture.start(PoolLimits {
        queue_timeout: Duration::from_secs(2),
        ..limits()
    });
    assert!(pool.wait_ready(Duration::from_secs(60)));
    fixture.check(&pool, "goal").unwrap();
    fs::write(fixture.base.path().join("Extra.olean"), "extra").unwrap();
    fixture.fails(&pool, "crash", KernelFailureKind::NotChecked);
    let failure = fixture.check(&pool, "goal").unwrap_err();
    assert_eq!(failure.kind, KernelFailureKind::Unavailable);
    assert!(failure.detail.contains("wrong content"), "{failure}");
    assert_eq!(fixture.fake.starts().len(), 1);
}

#[test]
fn a_module_outside_the_preload_needs_a_oneshot_run() {
    let fixture = Fixture::new();
    let pool = fixture.start(limits());
    let imports = ["Init.Data.Nat", "Extra", "Unknown"].map(str::to_owned);
    assert!(pool.needs_oneshot(&imports));
    assert!(!pool.needs_oneshot(&imports[..1]));
    assert!(!pool.needs_oneshot(&imports[2..]));
    fixture.fails(&pool, "missing", KernelFailureKind::MissingDependency);
    let run = |root: &str| pool.check_oneshot(&fixture.proof, &[root.to_owned()], &imports);
    run("Proof.missing").unwrap();
    assert_eq!(
        run("Proof.bad").unwrap_err().kind,
        KernelFailureKind::ProofRejected
    );
    let starts = fixture.fake.starts();
    let last = starts.last().unwrap();
    assert!(
        last.contains("--olean Init --olean Extra --lean-path"),
        "{last}"
    );
}

#[test]
fn a_file_that_changes_during_the_check_is_not_accepted() {
    let fixture = Fixture::new();
    let pool = fixture.start(limits());
    assert!(pool.wait_ready(Duration::from_secs(60)));
    std::thread::scope(|scope| {
        let check = scope.spawn(|| fixture.check(&pool, "slow"));
        eventually("the process is busy", || pool.status().busy == 1);
        fs::write(fixture.proof.path(), b"KPRF\x01 other").unwrap();
        let failure = check.join().unwrap().unwrap_err();
        assert!(failure.detail.contains("changed during"), "{failure}");
    });
}

#[cfg(unix)]
#[test]
fn checking_staged_bytes_rejects_links_and_fifos_even_for_refusals() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let proof = &fixture.proof;
    let other = proof.path().with_extension("other");
    fs::rename(proof.path(), &other).unwrap();
    symlink(&other, proof.path()).unwrap();
    assert!(!proof.is_unchanged(), "a symlink to the very same bytes");
    assert!(KProof::open(proof.path(), proof.sha256()).is_err());
    fs::remove_file(proof.path()).unwrap();
    assert!(std::process::Command::new("mkfifo")
        .arg(proof.path())
        .status()
        .unwrap()
        .success());
    assert!(!proof.is_unchanged());
    let reply = sieve::Reply {
        result: Err(KernelFailure::new(KernelFailureKind::ProofRejected, "bad")),
        poisoned: false,
    };
    assert_eq!(
        conclude(reply, proof, &["goal".into()]).unwrap_err().kind,
        KernelFailureKind::Unavailable,
    );
}

#[test]
fn unusual_names_never_reach_the_kernel() {
    let fixture = Fixture::new();
    let pool = fixture.start(limits());
    for roots in [
        vec![],
        vec!["".to_owned()],
        vec!["--serve-kproof".into()],
        vec!["a\nb".into()],
        vec![" a".into()],
        vec!["a".repeat(MAX_REQUEST_LINE)],
    ] {
        let failure = pool.check(&fixture.proof, &roots).unwrap_err();
        assert_eq!(failure.kind, KernelFailureKind::NotChecked);
    }
    assert!(fixture.fake.starts().len() <= 1);
}

#[test]
fn dropping_the_pool_stops_a_running_check() {
    let fixture = Fixture::new();
    let pool = fixture.start(limits());
    assert!(pool.wait_ready(Duration::from_secs(60)));
    let start = Instant::now();
    pool.pool.watch().stop.store(true, Ordering::Relaxed);
    fixture.fails(&pool, "hang", KernelFailureKind::Unavailable);
    drop(pool);
    assert!(start.elapsed() < Duration::from_secs(20));
}

#[test]
fn soft_high_watermark_recycles_swollen_worker_without_error_and_prevents_boot_thrash() {
    // 1. Soft recycle threshold logic + anti-thrash invariant.
    let lim = PoolLimits {
        memory_limit_bytes: 16 << 30,
        recycle_memory_bytes: Some(6 << 30),
        recycle_growth_bytes: Some(2 << 30),
        ..limits()
    };
    assert!(lim.validate().is_ok());
    // Normal post-job memory below both caps: keep warm.
    assert!(!lim.should_soft_recycle(4 << 30, 3 << 30));
    // Growth > 2 GiB above baseline (3 -> 5.5 GiB) triggers recycle even below 6 GiB abs cap.
    assert!(lim.should_soft_recycle((5 << 30) + (512 << 20), 3 << 30));
    // Absolute cap (6 GiB) triggers when baseline < cap and used > cap.
    assert!(lim.should_soft_recycle((6 << 30) + 1, 5 << 30));
    // Anti-thrash: if operator sets abs cap below freshly booted baseline, abs rule NEVER fires.
    let low_abs = PoolLimits {
        memory_limit_bytes: 16 << 30,
        recycle_memory_bytes: Some(2 << 30),
        recycle_growth_bytes: None,
        ..limits()
    };
    assert!(!low_abs.should_soft_recycle(3 << 30, 3 << 30));
    assert!(!low_abs.should_soft_recycle(4 << 30, 3 << 30));
    // Invalid bounds rejected.
    let bad_zero = PoolLimits {
        recycle_memory_bytes: Some(0),
        ..limits()
    };
    assert!(bad_zero.validate().is_err());
    let bad_above_hard = PoolLimits {
        recycle_memory_bytes: Some((200 << 20) + 1),
        ..limits()
    };
    assert!(bad_above_hard.validate().is_err());

    // 2. Live FakeKernel: `.swollen` allocates 400 MiB (below 800 MiB hard limit, above 150 MiB
    //    soft growth cap). Must gracefully replace WITHOUT populating `last_error`.
    let fixture = Fixture::new();
    let pool = fixture.start(PoolLimits {
        memory_limit_bytes: 800 << 20,
        recycle_memory_bytes: None,
        recycle_growth_bytes: Some(150 << 20),
        ping_interval: Duration::from_millis(200),
        ..limits()
    });
    fixture.check(&pool, "swollen").unwrap();
    eventually("swollen process is gracefully recycled", || {
        fixture.fake.starts().len() == 2
    });
    assert!(
        pool.status().last_error.is_none(),
        "soft high-watermark recycle must not record an error: {:?}",
        pool.status().last_error
    );
    fixture.check(&pool, "goal").unwrap();
    assert_eq!(fixture.fake.starts().len(), 2);
}
