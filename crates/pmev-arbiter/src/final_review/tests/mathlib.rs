//! Real submissions on top of Mathlib, from the text guard to the receipt. The kernels take
//! turns, because each one needs several GiB for this base:
//!
//! PMEV_TOOLCHAIN=<lean> PMEV_SIEVE=<exe> PMEV_REPLAY=<exe> PMEV_KPROOF_EXPORT=<exe> \
//! PMEV_MATHLIB_PATH=<library directories, separated like PATH> \
//!     cargo test --release -p pmev-arbiter --lib mathlib -- --ignored --nocapture
//!
//! PMEV_PRELOAD replaces `Mathlib` with other modules, separated by commas. No kernel starts
//! before PMEV_FREE_GIB (12) are free, and none may use more than that.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Instant;

use sysinfo::System;

use super::real_kernels::{installation, milliseconds, variable};
use super::*;
use crate::guard_v2::LEAN_OPTIONS;

const ROUNDS: usize = 10;

fn needed_bytes() -> u64 {
    let gib = std::env::var("PMEV_FREE_GIB").map_or(12, |text| text.parse().unwrap());
    gib << 30
}

/// Lean and the exporter, without the sandbox that production puts around them.
struct Lean {
    dir: tempfile::TempDir,
}

impl Lean {
    fn run(command: &mut Command, input: &str) {
        let mut child = command
            .env("LEAN_PATH", variable("PMEV_MATHLIB_PATH"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{text}");
        println!("{text}");
    }

    fn compile(&self, source: &str) -> Vec<u8> {
        let olean = self.dir.path().join("out.olean");
        let kproof = self.dir.path().join("out.kproof");
        let lean = variable("PMEV_TOOLCHAIN").join("bin").join("lean");
        Self::run(
            Command::new(lean)
                .args(LEAN_OPTIONS)
                .args(["--stdin", "-o"])
                .arg(&olean),
            source,
        );
        Self::run(
            Command::new(variable("PMEV_KPROOF_EXPORT"))
                .arg("_stdin")
                .args([&olean, &kproof]),
            "",
        );
        fs::read(kproof).unwrap()
    }
}

impl StatementCompiler for Lean {
    fn compile(&self, _: &str, _: &str, frozen: &FrozenStatement) -> Result<KProof, String> {
        let start = Instant::now();
        let bytes = Lean::compile(self, &frozen.source);
        println!("center compiled the statements in {:?}", start.elapsed());
        KProof::from_bytes(bytes).map_err(|err| err.to_string())
    }
}

/// Starts a kernel for each question and stops it again. The first answer of a process is
/// listed apart from the later ones.
struct InTurn {
    installation: Installation,
    base: Arc<BaseInventory>,
    preload: Vec<String>,
    staging: Arc<Staging>,
}

impl InTurn {
    fn measure<P, T>(
        name: &str,
        start: impl FnOnce() -> P,
        ready: impl FnOnce(&P) -> bool,
        ask: impl Fn(&P) -> T,
    ) -> T {
        let deadline = Instant::now() + Duration::from_secs(1200);
        let mut system = System::new();
        loop {
            system.refresh_memory();
            if system.available_memory() >= needed_bytes() {
                break;
            }
            assert!(Instant::now() < deadline, "not enough free memory");
            std::thread::sleep(Duration::from_secs(1));
        }
        let begin = Instant::now();
        let pool = start();
        assert!(ready(&pool), "{name} did not start");
        println!("{name} ready after {:?}", begin.elapsed());
        let begin = Instant::now();
        let mut answer = ask(&pool);
        println!("{name}, first answer: {:?}", begin.elapsed());
        let mut times = Vec::new();
        for _ in 0..ROUNDS {
            let begin = Instant::now();
            answer = ask(&pool);
            times.push(begin.elapsed());
        }
        println!("{name}, later answers: {}", milliseconds(times));
        answer
    }
}

impl Kernels for InTurn {
    fn has_secondary(&self) -> bool {
        true
    }

    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        _: &[String],
    ) -> Option<Result<KernelAccepted, KernelFailure>> {
        let mut config = self.installation.sieve_config();
        config.preload = self.preload.clone();
        config.threads = 8;
        let result = Self::measure(
            "sieve",
            || KernelPool::start(config, self.base.clone(), self.staging.clone()).unwrap(),
            |pool| {
                let ready = pool.wait_ready(Duration::from_secs(600));
                println!("{:?}", pool.status());
                ready
            },
            |pool| pool.check(proof, roots),
        );
        println!("{result:?}");
        Some(result)
    }

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        _: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure> {
        let mut config = self.installation.replay_config();
        config.preload = self.preload.clone();
        let result = Self::measure(
            "replay",
            || ReplayPool::start(config, self.base.clone(), &self.staging).unwrap(),
            |pool| {
                let ready = pool.wait_ready(Duration::from_secs(600));
                println!("{:?}", pool.status());
                ready
            },
            |pool| pool.replay(proof, roots),
        );
        println!("{result:?}");
        result
    }
}

#[test]
#[ignore = "needs Lean, Mathlib, both kernels and 12 GiB of free memory"]
fn submissions_on_mathlib_are_signed() {
    // The guard comes first, because it can refuse a case long before the base is hashed.
    let mut cases = Vec::new();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/final_review/tests/mathlib_cases");
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "lean") {
            continue;
        }
        let mut payload = payload("goal", "1 = 1");
        payload.source = fs::read_to_string(&path).unwrap();
        payload.signatures = vec![fs::read_to_string(path.with_extension("signature")).unwrap()];
        payload.request.content_sha256 = hex::encode(Sha256::digest(payload.source.as_bytes()));
        let begin = Instant::now();
        let guarded = guard(&GuardInput::from_payload(&payload)).unwrap();
        println!("{}: guard {:?}", path.display(), begin.elapsed());
        guarded.frozen_statement().unwrap();
        cases.push((path, payload, guarded));
    }
    assert!(!cases.is_empty());

    let programs = tempfile::tempdir().unwrap();
    let center = Center::new();
    let mut installation = installation(programs.path(), 1);
    installation.limits.memory_limit_bytes = needed_bytes();
    installation.limits.startup_timeout = Duration::from_secs(600);
    installation.limits.check_timeout = Duration::from_secs(120);

    let library = installation.toolchain.join("lib").join("lean");
    let path = variable("PMEV_MATHLIB_PATH");
    let roots = std::iter::once(library)
        .chain(std::env::split_paths(&path))
        .map(|dir| BaseRoot {
            packs: sign_tree(&dir),
            dir,
        })
        .collect();
    let base = Arc::new(BaseInventory::new(TOOLCHAIN, roots).unwrap());
    let begin = Instant::now();
    base.verify(&AtomicBool::new(false)).unwrap();
    println!("verified the base in {:?}", begin.elapsed());

    let preload = std::env::var("PMEV_PRELOAD").unwrap_or_else(|_| "Mathlib".into());
    let reviewer = FinalReviewer::with_kernels(
        center.config(),
        Box::new(CompiledStatements(Arc::new(Lean {
            dir: tempfile::tempdir().unwrap(),
        }))),
        Box::new(InTurn {
            installation,
            base,
            preload: preload.split(',').map(str::to_owned).collect(),
            staging: center.staging.clone(),
        }),
        center.staging.clone(),
        Box::new(center.alert()),
    );
    let edge = Lean {
        dir: tempfile::tempdir().unwrap(),
    };

    for (path, payload, guarded) in cases {
        println!("== {}", path.display());
        let begin = Instant::now();
        let proof = edge.compile(&guarded.assembled);
        println!("edge compiled the proof in {:?}", begin.elapsed());

        let central = edge.compile(&guarded.frozen_statement().unwrap().source);
        let begin = Instant::now();
        let targets = &guarded.frozen_statement().unwrap().targets;
        let locked = Frozen::from_kproof(&central, targets).unwrap().lock(&proof);
        println!("lock: {:?}, {} bytes", begin.elapsed(), proof.len());
        println!("roots {:?}", locked.unwrap().roots);

        let review = reviewer.review(&center.job("edge-1", &proof, payload));
        assert!(review.passed(), "{:?}", review.refusal());
        assert_eq!(center.receipt(&review).outcome, Outcome::Passed);
    }
}
