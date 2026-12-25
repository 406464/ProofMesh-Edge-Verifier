//! The same paths with the pinned programs instead of fakes. They need Lean 4.36.0, the pinned
//! sieve and the replay tool, so they only run on request:
//!
//! PMEV_TOOLCHAIN=<lean> PMEV_SIEVE=<exe> PMEV_REPLAY=<exe> \
//!     cargo test -p pmev-arbiter --lib real_kernels -- --ignored --test-threads=1 --nocapture

use std::io::{BufRead, BufReader, Write};
use std::process::Stdio;
use std::time::Instant;

use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use super::*;
use crate::kernel_pool::hash_file;

const FALSE: &[u8] = include_bytes!("../../official_replay/samples/one_eq_two.kproof.bin");
/// Redefines `Nat.add`, which the pinned sieve computes natively, and proves `1 + 1 = 1`.
const FORGED_NAT_ADD: &[u8] =
    include_bytes!("../../official_replay/samples/forged_nat_add.kproof.bin");

pub fn variable(name: &str) -> PathBuf {
    std::env::var_os(name)
        .unwrap_or_else(|| panic!("{name} is not set"))
        .into()
}

fn real_limits(workers: usize) -> PoolLimits {
    PoolLimits {
        workers,
        startup_timeout: Duration::from_secs(300),
        queue_timeout: Duration::from_secs(300),
        memory_limit_bytes: 4 << 30,
        ..limits()
    }
}

/// Copies both programs, so that a test finds its own processes by their path.
pub fn installation(dir: &Path, workers: usize) -> Installation {
    let copy = |name: &str| {
        let from = variable(name);
        let to = dir.join(from.file_name().unwrap());
        fs::copy(&from, &to).unwrap();
        let sha256 = hash_file(&to, u64::MAX).unwrap();
        println!("{name} {sha256}");
        (to, sha256)
    };
    let (sieve, sieve_sha256) = copy("PMEV_SIEVE");
    let (replay, replay_sha256) = copy("PMEV_REPLAY");
    Installation {
        sieve,
        sieve_sha256,
        replay,
        replay_sha256,
        toolchain: variable("PMEV_TOOLCHAIN"),
        limits: real_limits(workers),
    }
}

fn sieve_pool(installation: &Installation, center: &Center) -> KernelPool {
    let base = installation.base();
    KernelPool::start(installation.sieve_config(), base, center.staging.clone()).unwrap()
}

fn kill_all(program: &Path) -> usize {
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    system
        .processes()
        .values()
        .filter(|process| process.exe() == Some(program) && process.kill())
        .count()
}

pub fn milliseconds(mut times: Vec<Duration>) -> String {
    times.sort();
    let at = |part: usize| times[(times.len() - 1) * part / 100].as_secs_f64() * 1e3;
    format!(
        "n={} p50={:.1} p95={:.1} max={:.1} ms",
        times.len(),
        at(50),
        at(95),
        at(100)
    )
}

#[test]
#[ignore = "needs the pinned sieve"]
fn sieve_serves_rejects_and_recovers() {
    let programs = tempfile::tempdir().unwrap();
    let center = Center::new();
    let installation = installation(programs.path(), 1);
    let pool = sieve_pool(&installation, &center);
    let start = Instant::now();
    assert!(
        pool.wait_ready(Duration::from_secs(300)),
        "{:?}",
        pool.status()
    );
    println!("sieve ready after {:?}", start.elapsed());

    let check = |bytes: &[u8], root: &str| {
        let proof = KProof::from_bytes(bytes.to_vec()).unwrap();
        let proof = center.staging.stage(&proof).unwrap();
        pool.check(&proof, &[root.to_owned()])
    };
    let mut times = Vec::new();
    for _ in 0..50 {
        let start = Instant::now();
        check(CONTROL, "Gap.goal").unwrap();
        times.push(start.elapsed());
    }
    println!("sieve accepts the control: {}", milliseconds(times));

    let mut trailing = CONTROL.to_vec();
    trailing.push(0);
    let cut = &CONTROL[..CONTROL.len() - 9];
    for (bytes, root, kind) in [
        (FALSE, "Forge.goal", KernelFailureKind::ProofRejected),
        (&trailing, "Gap.goal", KernelFailureKind::NotChecked),
        (cut, "Gap.goal", KernelFailureKind::NotChecked),
        (CONTROL, "Gap.absent", KernelFailureKind::NotChecked),
        (FORGED_NAT_ADD, "Gap.goal", KernelFailureKind::NotChecked),
    ] {
        let failure = check(bytes, root).unwrap_err();
        println!("{failure}");
        assert_eq!(failure.kind, kind);
        check(CONTROL, "Gap.goal").unwrap();
    }
    // A request that does not fit in a line never leaves this process.
    let proof = KProof::from_bytes(CONTROL.to_vec()).unwrap();
    let proof = center.staging.stage(&proof).unwrap();
    let many: Vec<_> = (0..200_000).map(|index| format!("Gap.g{index}")).collect();
    pool.check(&proof, &many).unwrap_err();
    assert_eq!(pool.status().starts, 1, "{:?}", pool.status());

    assert_eq!(kill_all(&installation.sieve), 1);
    let start = Instant::now();
    // The first request may be the one that finds the process dead.
    let first = check(CONTROL, "Gap.goal");
    if let Err(failure) = &first {
        assert_eq!(failure.class(), FailureClass::Environment, "{failure}");
        check(CONTROL, "Gap.goal").unwrap();
    }
    println!("served again {:?} after the kill", start.elapsed());
    assert_eq!(pool.status().starts, 2);
}

#[test]
#[ignore = "needs the pinned sieve"]
fn sieve_keeps_requests_apart() {
    let programs = tempfile::tempdir().unwrap();
    let center = Center::new();
    let pool = sieve_pool(&installation(programs.path(), 2), &center);
    assert!(
        pool.wait_ready(Duration::from_secs(300)),
        "{:?}",
        pool.status()
    );
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let (pool, center) = (&pool, &center);
            scope.spawn(move || {
                for round in 0..25 {
                    let good = (thread + round) % 2 == 0;
                    let (bytes, root) = if good {
                        (CONTROL, "Gap.goal")
                    } else {
                        (FALSE, "Forge.goal")
                    };
                    let proof = KProof::from_bytes(bytes.to_vec()).unwrap();
                    let proof = center.staging.stage(&proof).unwrap();
                    let checked = pool.check(&proof, &[root.into()]);
                    assert_eq!(checked.is_ok(), good, "{checked:?}");
                }
            });
        }
    });
}

/// The kernel's own answer to a line above its limit, which the pool never sends.
#[test]
#[ignore = "needs the pinned sieve"]
fn sieve_survives_an_oversized_line() {
    let library = variable("PMEV_TOOLCHAIN").join("lib").join("lean");
    let root = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(variable("PMEV_SIEVE"))
        .args(["--olean", "Init", "--serve-kproof", "-j", "4"])
        .args(["--allowed-axioms", "propext,Classical.choice,Quot.sound"])
        .arg("--lean-path")
        .arg(library)
        .arg("--kproof-root")
        .arg(root.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut huge = vec![b'x'; 9 << 20];
    huge.push(b'\n');
    // The kernel may close the connection, but it must not take the line for a request.
    let sent = input
        .write_all(&huge)
        .and_then(|()| input.write_all(b"{\"cmd\":\"ping\",\"id\":\"after\"}\n"));
    drop(input);
    let answers: Vec<String> = output.by_ref().map_while(Result::ok).collect();
    println!(
        "sent: {sent:?}, exit: {:?}, answers: {answers:?}",
        child.wait()
    );
    assert!(answers.iter().all(|line| !line.contains("accepted")));
}

#[test]
#[ignore = "needs the pinned sieve and the replay tool"]
fn both_kernels_decide_together() {
    let programs = tempfile::tempdir().unwrap();
    let center = Center::new();
    let installation = installation(programs.path(), 1);
    let (sieve, official) = installation.pools(&center);
    let reviewer = reviewer(&center, &sieve, &official);

    let mut reviews = Vec::new();
    for _ in 0..20 {
        // Both stay warm, so only the first round waits.
        let ready = Duration::from_secs(300);
        assert!(sieve.wait_ready(ready) && official.wait_ready(ready));
        let start = Instant::now();
        let review = reviewer.review(&center.goal(CONTROL));
        reviews.push(start.elapsed());
        assert_eq!(center.receipt(&review).outcome, Outcome::Passed);
    }
    println!("review of the control: {}", milliseconds(reviews));

    // D25: only Lean refuses it.
    center.assert_disagreement(&reviewer.review(&center.goal(GAP)), GAP);

    // D27: in this order, through the whole review.
    for (bytes, root, statement) in [
        (UNLISTED_RECURSOR, "Forge.goal", "1 = 1"),
        (FAKE_RECURSOR, "Forge.goal", "1 = 2"),
        (FORGED_NAT_ADD, "Gap.goal", "1 + 1 = 1"),
    ] {
        let review = reviewer.review(&center.job("edge-1", bytes, payload(root, statement)));
        println!("{statement}: {:?}", review.refusal());
        assert!(!review.passed());
    }
    // One process answered all of that.
    assert_eq!(official.status().starts, 1);
}

/// From the center's compiled statements to the receipt, with files that Lean produced.
#[test]
#[ignore = "needs the pinned sieve and the replay tool"]
fn a_compiled_submission_is_locked_and_signed() {
    let programs = tempfile::tempdir().unwrap();
    let center = Center::new();
    let (sieve, official) = installation(programs.path(), 1).pools(&center);
    let reviewer = FinalReviewer::new(
        center.config(),
        Arc::new(Compiler(Ok(STATEMENTS))),
        sieve.clone(),
        official.clone(),
        center.staging.clone(),
        center.alert(),
    );
    let review = |bytes: &[u8]| {
        let ready = Duration::from_secs(300);
        assert!(sieve.wait_ready(ready) && official.wait_ready(ready));
        let start = Instant::now();
        let review = reviewer.review(&center.job("edge-1", bytes, node_payload()));
        (start.elapsed(), review)
    };
    let mut times = Vec::new();
    for _ in 0..5 {
        let (time, review) = review(SUBMISSION);
        assert_eq!(center.receipt(&review).outcome, Outcome::Passed);
        times.push(time);
    }
    println!("review of a compiled submission: {}", milliseconds(times));

    let (_, review) = review(WEAKER);
    let refusal = review.refusal().unwrap();
    println!("{refusal:?}");
    assert_eq!(refusal.basis, Basis::Kernels);
    assert_eq!(refusal.class, FailureClass::ProofRejected);
    assert!(refusal.detail.contains("proofMeshWitness.w0"));
    assert!(review.needs_confirmation() && review.certificate_is_invalid());
}

/// D46 (Route A): official Lean 4.36.0 `kproof-replay` + statement lock WITHOUT `sieve`.
/// Needs only `PMEV_TOOLCHAIN` and `PMEV_REPLAY` (no `PMEV_SIEVE`).
#[test]
#[ignore = "needs Lean 4.36.0 in PMEV_TOOLCHAIN and kproof-replay in PMEV_REPLAY"]
fn official_only_locks_accepts_control_and_rejects_counterexamples() {
    let programs = tempfile::tempdir().unwrap();
    let from = variable("PMEV_REPLAY");
    let replay = programs.path().join(from.file_name().unwrap());
    fs::copy(&from, &replay).unwrap();
    let replay_sha256 = hash_file(&replay, u64::MAX).unwrap();
    let installation = Installation {
        sieve: PathBuf::new(),
        sieve_sha256: String::new(),
        replay,
        replay_sha256,
        toolchain: variable("PMEV_TOOLCHAIN"),
        limits: real_limits(1),
    };
    let center = Center::new();
    let official = Arc::new(
        ReplayPool::start(
            installation.replay_config(),
            installation.base(),
            &center.staging,
        )
        .unwrap(),
    );
    let ready = Duration::from_secs(300);
    assert!(official.wait_ready(ready));

    // 1. Open-gate checks on counterexamples: CONTROL passes; issue446 GAP, D27 pair, and
    //    forged Nat.add are all refused by official Lean 4.36.0.
    let open = official_only_reviewer(&center, &official);
    let ok = open.review(&center.goal(CONTROL));
    assert_eq!(center.receipt(&ok).outcome, Outcome::Passed);

    for (bytes, root, statement) in [
        (GAP, "Gap.goal", "1 = 1"),
        (UNLISTED_RECURSOR, "Forge.goal", "1 = 1"),
        (FAKE_RECURSOR, "Forge.goal", "1 = 2"),
        (FORGED_NAT_ADD, "Gap.goal", "1 + 1 = 1"),
    ] {
        let review = open.review(&center.job("edge-1", bytes, payload(root, statement)));
        println!("official-only {statement}: {:?}", review.refusal());
        assert!(!review.passed());
    }

    // 2. Full guard + statement lock + official replay on compiled Lean submission.
    let locked = FinalReviewer::new_official_only(
        center.config(),
        Arc::new(Compiler(Ok(STATEMENTS))),
        official.clone(),
        center.staging.clone(),
        center.alert(),
    );
    let passed = locked.review(&center.job("edge-1", SUBMISSION, node_payload()));
    assert_eq!(center.receipt(&passed).outcome, Outcome::Passed);

    let weaker = locked.review(&center.job("edge-1", WEAKER, node_payload()));
    let refusal = weaker.refusal().unwrap();
    assert_eq!(refusal.basis, Basis::Kernels);
    assert_eq!(refusal.class, FailureClass::ProofRejected);
    assert!(refusal.detail.contains("proofMeshWitness.w0"));
    assert!(weaker.needs_confirmation() && weaker.certificate_is_invalid());
    assert_eq!(official.status().starts, 1);
}

/// D27 in a single process. `PMEV_REPLAY_VULNERABLE` is a tool from before the repair.
#[test]
#[ignore = "needs the replay tool and an early build of it"]
fn a_tool_with_the_leak_never_serves() {
    let programs = tempfile::tempdir().unwrap();
    let center = Center::new();
    let mut installation = installation(programs.path(), 1);
    installation.replay = variable("PMEV_REPLAY_VULNERABLE");
    installation.replay_sha256 = hash_file(&installation.replay, u64::MAX).unwrap();
    let config = installation.replay_config();
    let pool = ReplayPool::start(config, installation.base(), &center.staging).unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    while pool.status().last_error.is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    let status = pool.status();
    println!("{status:?}");
    assert_eq!((status.starts, status.idle), (0, 0));
    assert!(status.last_error.unwrap().contains("fake_recursor"));
}
