//! Independent replay of a staged proof through the kernel of Lean 4.36.0.
//!
//! The pinned fast kernel accepts at least one inductive type that Lean refuses, so nothing
//! passes without this second verdict (docs/DECISIONS.md D18). The tool and its protocol are
//! in `tools/kproof-export/Replay.lean`.
//!
//! An earlier build of the tool let one request influence the next and then accepted 1 = 2
//! (D27). So every process has to refuse the known counterexamples in a row, and accept their
//! controls, before it serves anything, and it only serves a limited number of proofs (D34).

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use pmev_contract::pm_v1::is_valid_sha256_hex;
use serde_json::{json, Value};

use crate::guard_v2::ALLOWED_AXIOMS;
use crate::kernel_pool::{
    before_the_proof, check_roots, clean_command, extra_modules, verify_program, BaseError,
    BaseInventory, Engine, Fault, Health, KProof, KernelFailure, KernelFailureKind, LineProcess,
    PoolLimits, PoolStatus, StagedProof, Staging, Watch, WorkerPool, MAX_REQUEST_LINE,
};

pub const LEAN_VERSION: &str = "4.36.0";
pub const LEAN_GITHASH: &str = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9";

struct SampleFile {
    name: &'static str,
    bytes: &'static [u8],
    root: &'static str,
    accepted: bool,
}

macro_rules! sample {
    ($name:literal, $root:literal, $accepted:expr) => {
        SampleFile {
            name: $name,
            bytes: include_bytes!(concat!("official_replay/samples/", $name, ".kproof.bin")),
            root: $root,
            accepted: $accepted,
        }
    };
}

/// The `Gap` files come from `samples/NestedIndexGap.lean`, which names its upstream source
/// and licence, the `Forge` files from `tools/kproof-export/Forge.lean`. The last two are the
/// attack of D27: an inductive type that does not list its recursor, then a file that
/// declares that recursor as a theorem of 1 = 2. They only work in this order.
const SAMPLES: [SampleFile; 7] = [
    sample!("nested_index_control", "Gap.goal", true),
    sample!("nested_index_full", "Gap.goal", false),
    sample!("good_nested", "Forge.goal", true),
    sample!("swapped_recursor", "Forge.goal", false),
    sample!("one_eq_two", "Forge.goal", false),
    sample!("unlisted_recursor", "Forge.goal", false),
    sample!("fake_recursor", "Forge.goal", false),
];

#[derive(Debug, Clone)]
pub struct ReplayConfig {
    /// The replay tool, statically linked so that its digest covers the kernel.
    pub program: PathBuf,
    pub program_sha256: String,
    /// The Lean installation. Its `lib/lean` must be one of the roots of the base.
    pub toolchain: PathBuf,
    pub preload: Vec<String>,
    /// A process is replaced after this many proofs, and after one that it could not finish.
    pub proofs_per_process: NonZeroU32,
    pub limits: PoolLimits,
}

/// Proof that Lean's kernel accepted exactly these bytes for exactly these roots. Only a
/// replay in this module creates one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayAccepted {
    sha256: String,
    roots: Vec<String>,
}

impl ReplayAccepted {
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn roots(&self) -> &[String] {
        &self.roots
    }

    #[cfg(test)]
    pub(crate) fn for_test(sha256: &str, roots: &[String]) -> Self {
        Self {
            sha256: sha256.into(),
            roots: roots.to_vec(),
        }
    }
}

/// Why there is no [`ReplayAccepted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayFailure {
    /// The tool read the file and refused it. The kind is `ProofRejected` only if the tool
    /// said that a declaration is wrong, as opposed to unknown, too large or malformed.
    Refused(KernelFailure),
    /// Nothing was learned about the file.
    NotChecked(KernelFailure),
}

impl<E: Into<KernelFailure>> From<E> for ReplayFailure {
    fn from(error: E) -> Self {
        Self::NotChecked(error.into())
    }
}

fn not_checked(why: &str) -> ReplayFailure {
    KernelFailure::new(KernelFailureKind::NotChecked, why).into()
}

struct Sample {
    name: &'static str,
    proof: StagedProof,
    root: [String; 1],
    accepted: bool,
}

struct Replay {
    config: ReplayConfig,
    base: Arc<BaseInventory>,
    samples: Vec<Sample>,
    next_id: AtomicU64,
}

impl Replay {
    fn command_for(&self, modules: &[String]) -> Command {
        let mut command = clean_command(&self.config.program);
        let separator = if cfg!(windows) { ";" } else { ":" };
        command
            .args(modules)
            // Compiled Lean otherwise carries on with a made-up value after a panic.
            .env("LEAN_ABORT_ON_PANIC", "1")
            // Return freed mimalloc segments to the OS via decommit/MADV_DONTNEED with a 200 ms
            // grace window: avoids mid-request page-fault churn seen at `delay=0` on P50 (~400-500 KiB)
            // proofs while bounding retained USS across `.dedicated` thread rotations (Wave 2 sweep).
            .env("MIMALLOC_PURGE_DELAY", "200")
            .env("MIMALLOC_PURGE_DECOMMITS", "1")
            .env("LEAN_SYSROOT", &self.config.toolchain)
            .env("LEAN_PATH", self.base.lean_path(separator));
        command
    }

    fn replay(
        &self,
        process: &mut LineProcess,
        proof: &StagedProof,
        roots: &[String],
        watch: Watch<'_>,
    ) -> Result<Reply, Fault> {
        let id = self.id("replay");
        let Some(path) = proof.path().to_str() else {
            return Err(Fault::Io("the staging path is not UTF-8".into()));
        };
        let request = json!({"id": id, "kproof": path, "roots": roots}).to_string();
        let timeout = self.config.limits.check_timeout;
        read_reply(&process.exchange(&request, timeout, watch)?, &id)
    }

    fn id(&self, what: &str) -> String {
        format!("{what}-{}", self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn verify_files(&self, stop: &AtomicBool) -> Result<(), Fault> {
        verify_program(&self.config.program, &self.config.program_sha256)?;
        self.base.verify(stop).map_err(|err| match err {
            BaseError::Stopped => Fault::Stopped,
            other => Fault::Io(other.to_string()),
        })
    }

    /// Sends all samples, before the process sees anything else.
    fn prove(&self, process: &mut LineProcess, watch: Watch<'_>) -> Result<(), Fault> {
        let mut misjudged = Vec::new();
        for sample in &self.samples {
            let right = match self.replay(process, &sample.proof, &sample.root, watch)? {
                Reply::Accepted => sample.accepted,
                Reply::Rejected(_) => !sample.accepted,
                // A tool that cannot read files must not look strict.
                Reply::Error(_) => false,
            };
            if !right {
                misjudged.push(sample.name);
            }
        }
        if misjudged.is_empty() {
            return Ok(());
        }
        let names = misjudged.join(", ");
        Err(Fault::Protocol(format!(
            "the replay tool misjudged {names}"
        )))
    }

    fn extra_modules(&self, imports: &[String]) -> Vec<String> {
        extra_modules(&self.config.preload, &self.base, imports)
    }
}

impl Engine for Replay {
    fn prepare(&self, stop: &AtomicBool) -> Result<(), Fault> {
        self.verify_files(stop)
    }

    fn command(&self) -> Command {
        self.command_for(&self.config.preload)
    }

    fn await_ready(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault> {
        read_ready(&process.next_line(timeout, watch)?)?;
        self.prove(process, watch)
    }

    fn ping(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault> {
        let id = self.id("ping");
        let request = json!({"cmd": "ping", "id": id}).to_string();
        let value = parse(&process.exchange(&request, timeout, watch)?)?;
        if value["id"] != id.as_str() || value["ok"] != true {
            return Err(Fault::Protocol("unexpected answer to ping".into()));
        }
        Ok(())
    }
}

pub struct ReplayPool {
    pool: WorkerPool<Replay>,
    /// A one-shot replay loads its own base, so only one may exist at a time.
    oneshot: Mutex<()>,
}

impl ReplayPool {
    /// Checks the binary and the whole base now, then warms the processes in the background.
    pub fn start(
        config: ReplayConfig,
        base: Arc<BaseInventory>,
        staging: &Arc<Staging>,
    ) -> Result<Self, KernelFailure> {
        let invalid = |why: &str| Err(KernelFailure::new(KernelFailureKind::Unavailable, why));
        if !config.program.is_absolute() || !is_valid_sha256_hex(&config.program_sha256) {
            return invalid("the replay tool needs an absolute path and a SHA-256 digest");
        }
        // The tool searches this directory in any case, so it has to be a verified one.
        if !base.has_root(&config.toolchain.join("lib").join("lean")) {
            return invalid("the library of the toolchain is not part of the verified base");
        }
        if config.preload.is_empty() {
            return invalid("the replay tool needs a module to preload");
        }
        if let Some(module) = config.preload.iter().find(|name| !base.contains(name)) {
            return invalid(&format!("the base does not contain {module}"));
        }
        let mut samples = Vec::with_capacity(SAMPLES.len());
        for file in SAMPLES {
            let staged = KProof::from_bytes(file.bytes.to_vec())
                .map_err(|err| err.to_string())
                .and_then(|proof| staging.stage(&proof).map_err(|err| err.to_string()));
            match staged {
                Ok(proof) => samples.push(Sample {
                    name: file.name,
                    proof,
                    root: [file.root.to_owned()],
                    accepted: file.accepted,
                }),
                Err(why) => return invalid(&format!("cannot stage a sample: {why}")),
            }
        }
        let limits = config.limits.clone();
        let engine = Replay {
            config,
            base,
            samples,
            next_id: AtomicU64::new(0),
        };
        engine.verify_files(&AtomicBool::new(false))?;
        let pool = WorkerPool::start(engine, limits)
            .map_err(|why| KernelFailure::new(KernelFailureKind::Unavailable, why))?;
        Ok(Self {
            pool,
            oneshot: Mutex::new(()),
        })
    }

    pub fn status(&self) -> PoolStatus {
        self.pool.status()
    }

    pub fn wait_ready(&self, timeout: Duration) -> bool {
        self.pool.wait_ready(timeout)
    }

    /// Blocks until the tool answered or a limit was hit. Never repeats a failed request.
    pub fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure> {
        check_request(roots)?;
        let engine = self.pool.engine();
        let reply = self.pool.run(|process, watch| {
            process.proofs += 1;
            let reply = engine.replay(process, proof, roots, watch)?;
            let spent = process.proofs >= engine.config.proofs_per_process.get()
                || matches!(reply, Reply::Error(_));
            Ok((reply, if spent { Health::Spent } else { Health::Good }))
        })?;
        conclude(reply, proof, roots)
    }

    /// Whether `imports` names a module that the base has but the warm processes did not load.
    pub fn needs_oneshot(&self, imports: &[String]) -> bool {
        !self.pool.engine().extra_modules(imports).is_empty()
    }

    /// Replays in a fresh process that also loads the listed `imports`. Refused while another
    /// one runs.
    pub fn replay_oneshot(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure> {
        check_request(roots)?;
        let _turn = match self.oneshot.try_lock() {
            Ok(turn) => turn,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                let why = "another one-shot replay is running";
                return Err(KernelFailure::new(KernelFailureKind::Unavailable, why).into());
            }
        };
        let engine = self.pool.engine();
        let watch = self.pool.watch();
        engine.prepare(watch.stop).map_err(before_the_proof)?;
        let mut modules = engine.config.preload.clone();
        modules.extend(engine.extra_modules(imports));
        let mut process =
            LineProcess::spawn(engine.command_for(&modules)).map_err(before_the_proof)?;
        engine
            .await_ready(&mut process, self.pool.limits().startup_timeout, watch)
            .map_err(before_the_proof)?;
        let reply = engine.replay(&mut process, proof, roots, watch)?;
        conclude(reply, proof, roots)
    }
}

fn check_request(roots: &[String]) -> Result<(), ReplayFailure> {
    check_roots(roots)?;
    // Leaves ample room for the path and the JSON around the names.
    if roots.iter().map(|root| 2 * root.len() + 3).sum::<usize>() > MAX_REQUEST_LINE / 2 {
        return Err(not_checked("too many target constants for one request"));
    }
    Ok(())
}

fn conclude(
    reply: Reply,
    proof: &StagedProof,
    roots: &[String],
) -> Result<ReplayAccepted, ReplayFailure> {
    if !proof.is_unchanged() {
        let why = "the staged proof changed during the replay";
        return Err(KernelFailure::new(KernelFailureKind::Unavailable, why).into());
    }
    match reply {
        Reply::Accepted => Ok(ReplayAccepted {
            sha256: proof.sha256().to_owned(),
            roots: roots.to_vec(),
        }),
        Reply::Rejected(failure) => Err(ReplayFailure::Refused(failure)),
        Reply::Error(failure) => Err(ReplayFailure::NotChecked(failure)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Reply {
    Accepted,
    Rejected(KernelFailure),
    Error(KernelFailure),
}

fn parse(line: &[u8]) -> Result<Value, Fault> {
    match serde_json::from_slice(line) {
        Ok(value @ Value::Object(_)) => Ok(value),
        _ => Err(Fault::Protocol("response is not a JSON object".into())),
    }
}

fn read_ready(line: &[u8]) -> Result<(), Fault> {
    let value = parse(line)?;
    if value["ready"] != true || value["lean"] != LEAN_VERSION || value["githash"] != LEAN_GITHASH {
        return Err(Fault::Protocol(format!(
            "the replay tool is not built with Lean {LEAN_VERSION}"
        )));
    }
    Ok(())
}

/// Resource-limit errors from official Lean 4.36.0 that frozen `Replay.lean`'s
/// `replayFailure` (`endsWith "(kernel) deep recursion detected"`, etc.) misclassifies as
/// `kind: "invalid"`:
/// - `Kernel.Exception.deepRecursion` (`Lean/Message.lean:895`) appends
///   `, use \`set_option maxRecDepth <num>\` to increase the limit`.
/// - `check_nat_size` / `reduce_pow` / `get_count_arg` (`src/kernel/type_checker.cpp:299-313,636-639`)
///   throw `kernel_exception` (`Kernel.Exception.other`) on `LEAN_NAT_MAX_SIZE` or 32-bit count caps.
///
/// Reclassifying these as `Reply::Error(NotChecked)` preserves D22 (never blame a valid proof for
/// a resource cap) and triggers `Health::Spent` process recycling (D34) without modifying frozen
/// `Replay.lean`.
const MISCLASSIFIED_LIMIT_SUFFIXES: [&str; 5] = [
    "(kernel) deep recursion detected, use `set_option maxRecDepth <num>` to increase the limit",
    "(kernel) the kernel refused a `Nat` numeral because its size exceeds the maximum; increase the LEAN_NAT_MAX_SIZE environment variable to allow it",
    "(kernel) the kernel refused to evaluate `Nat.pow` because the result would exceed the maximum numeral size; increase the LEAN_NAT_MAX_SIZE environment variable to allow it",
    "(kernel) the kernel refused to evaluate `Nat.pow` because its second argument does not fit in a 32-bit unsigned integer",
    "(kernel) the kernel refused to evaluate `Nat.shiftLeft` because its second argument does not fit in a 32-bit unsigned integer",
];

/// `tools/kproof-export/Replay.lean` truncates `"error"` at 4000 characters (`msg.take 4000`).
/// A truncated error message can end in a spoofed limit suffix whose closing quote/text was
/// sliced off by truncation, so truncated messages must never be reclassified as limits.
const REPLAY_ERROR_TRUNCATE_CHARS: usize = 4000;

fn is_misclassified_limit(error: &str) -> bool {
    if error.chars().count() >= REPLAY_ERROR_TRUNCATE_CHARS {
        return false;
    }
    MISCLASSIFIED_LIMIT_SUFFIXES.iter().any(|suffix| {
        error == *suffix
            || error
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('\n') && !prefix.contains("(kernel)"))
    })
}

fn read_reply(line: &[u8], id: &str) -> Result<Reply, Fault> {
    let protocol = |why: &str| Err(Fault::Protocol(why.to_owned()));
    let value = parse(line)?;
    if value["id"] != id {
        return protocol("response belongs to another request");
    }
    let error_msg = value["error"].as_str().unwrap_or_default();
    let failure = |kind| KernelFailure::new(kind, error_msg);
    match value["outcome"].as_str() {
        Some("accepted") => {}
        Some("rejected") => {
            // A missing or unknown kind says nothing about the proof (D22).
            let kind = match value["kind"].as_str() {
                // The tool gave up, so it does not contradict a kernel that went further.
                Some("limit") => return Ok(Reply::Error(failure(KernelFailureKind::NotChecked))),
                Some("invalid") if is_misclassified_limit(error_msg) => {
                    return Ok(Reply::Error(failure(KernelFailureKind::NotChecked)));
                }
                Some("invalid") => KernelFailureKind::ProofRejected,
                Some("not_allowed") => KernelFailureKind::NotAllowed,
                Some("missing") => KernelFailureKind::MissingDependency,
                _ => KernelFailureKind::NotChecked,
            };
            return Ok(Reply::Rejected(failure(kind)));
        }
        Some("error") => return Ok(Reply::Error(failure(KernelFailureKind::NotChecked))),
        _ => return protocol("unknown outcome"),
    }
    if !value["error"].is_null() || value["declarations"].as_u64().unwrap_or(0) == 0 {
        return protocol("acceptance contradicts itself");
    }
    // The tool leaves out axioms it already saw below a base constant, so the list only
    // serves to notice a forbidden one.
    let allowed = |axiom: &Value| axiom.as_str().is_some_and(|a| ALLOWED_AXIOMS.contains(&a));
    match value["axioms"].as_array() {
        Some(axioms) if axioms.iter().all(allowed) => Ok(Reply::Accepted),
        _ => protocol("accepted with axioms outside the allowed set"),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::kernel_pool::BaseRoot;
    use crate::test_support::{eventually, limits, sign_tree, FakeKernel, TOOLCHAIN};

    struct Fixture {
        fake: FakeKernel,
        toolchain: tempfile::TempDir,
        staging: Arc<Staging>,
        _staging_dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let toolchain = tempfile::tempdir().unwrap();
            let library = toolchain.path().join("lib").join("lean");
            fs::create_dir_all(&library).unwrap();
            for module in ["Init", "Extra"] {
                fs::write(library.join(format!("{module}.olean")), module).unwrap();
            }
            let staging_dir = tempfile::tempdir().unwrap();
            Self {
                fake: FakeKernel::new(),
                toolchain,
                staging: Staging::open(staging_dir.path()).unwrap(),
                _staging_dir: staging_dir,
            }
        }

        fn start(&self, toolchain: PathBuf) -> Result<ReplayPool, KernelFailure> {
            let library = self.toolchain.path().join("lib").join("lean");
            let root = BaseRoot {
                packs: sign_tree(&library),
                dir: library,
            };
            let config = ReplayConfig {
                program: self.fake.program.clone(),
                program_sha256: self.fake.sha256.clone(),
                toolchain,
                preload: vec!["Init".into()],
                proofs_per_process: NonZeroU32::new(2).unwrap(),
                limits: limits(),
            };
            let base = BaseInventory::new(TOOLCHAIN, vec![root]).unwrap();
            ReplayPool::start(config, Arc::new(base), &self.staging)
        }
    }

    #[test]
    fn verdicts_of_the_tool_are_sorted() {
        let fixture = Fixture::new();
        let pool = fixture.start(fixture.toolchain.path().into()).unwrap();
        let bytes = include_bytes!("official_replay/samples/good_nested.kproof.bin");
        let proof = KProof::from_bytes(bytes.to_vec()).unwrap();
        let proof = fixture.staging.stage(&proof).unwrap();
        let replay = |root: &str| pool.replay(&proof, &[format!("Proof.{root}")]);
        let accepted = replay("goal").unwrap();
        assert_eq!(accepted.sha256(), proof.sha256());
        assert_eq!(accepted.roots(), ["Proof.goal"]);
        for (root, kind) in [
            ("bad", KernelFailureKind::ProofRejected),
            ("sorry", KernelFailureKind::NotAllowed),
            ("missing", KernelFailureKind::MissingDependency),
            ("novel", KernelFailureKind::NotChecked),
        ] {
            let Err(ReplayFailure::Refused(failure)) = replay(root) else {
                panic!("{root}");
            };
            assert_eq!(failure.kind, kind, "{root}");
        }
        assert_eq!(pool.status().last_error, None);
        for root in ["crash", "garbage", "huge"] {
            let result = replay(root);
            assert!(
                matches!(result, Err(ReplayFailure::NotChecked(_))),
                "{root}"
            );
            replay("goal").unwrap();
        }
        assert!(pool.needs_oneshot(&["Extra".into()]));
        pool.replay_oneshot(&proof, &["Proof.goal".into()], &["Extra".into()])
            .unwrap();
        assert!(fixture.fake.starts().contains(&"Init Extra".to_owned()));
    }

    #[test]
    fn a_process_serves_a_limited_number_of_proofs() {
        let fixture = Fixture::new();
        let pool = fixture.start(fixture.toolchain.path().into()).unwrap();
        let bytes = include_bytes!("official_replay/samples/good_nested.kproof.bin");
        let proof = KProof::from_bytes(bytes.to_vec()).unwrap();
        let proof = fixture.staging.stage(&proof).unwrap();
        let ready = || assert!(pool.wait_ready(Duration::from_secs(60)));
        for starts in [1, 1, 2, 2] {
            ready();
            pool.replay(&proof, &["Proof.goal".into()]).unwrap();
            assert_eq!(pool.status().starts, starts);
        }
        // A new process, which gives up on its first proof.
        for starts in [4, 5] {
            ready();
            assert_eq!(pool.status().starts, starts - 1);
            let result = pool.replay(&proof, &["Proof.limit".into()]);
            assert!(matches!(result, Err(ReplayFailure::NotChecked(_))));
            ready();
            assert_eq!(pool.status().starts, starts);
        }
    }

    #[test]
    fn a_tool_that_approves_a_counterexample_never_serves() {
        for (flaw, error) in [
            (
                "approve_all",
                "misjudged nested_index_full, swapped_recursor",
            ),
            ("other_lean", "not built with Lean"),
        ] {
            let fixture = Fixture::new();
            fixture.fake.set(flaw, true);
            let pool = fixture.start(fixture.toolchain.path().into()).unwrap();
            eventually(flaw, || {
                let status = pool.status();
                assert_eq!(status.starts, 0);
                status.last_error.is_some_and(|why| why.contains(error))
            });
        }
    }

    #[test]
    fn the_library_of_the_toolchain_must_be_verified() {
        let fixture = Fixture::new();
        let elsewhere = tempfile::tempdir().unwrap();
        let failure = fixture.start(elsewhere.path().into()).err().unwrap();
        assert!(failure.detail.contains("not part of the verified base"));
    }

    fn accepted() -> Value {
        json!({"id": "a", "outcome": "accepted", "declarations": 4, "axioms": ["propext"], "error": null})
    }

    fn read(value: &Value) -> Result<Reply, Fault> {
        read_reply(value.to_string().as_bytes(), "a")
    }

    #[test]
    fn only_a_consistent_acceptance_counts() {
        assert!(matches!(read(&accepted()), Ok(Reply::Accepted)));
        for (field, bad) in [
            ("id", json!("b")),
            ("id", Value::Null),
            ("outcome", json!("Accepted")),
            ("outcome", json!("verified")),
            ("outcome", Value::Null),
            ("declarations", json!(0)),
            ("declarations", Value::Null),
            ("axioms", json!(["sorryAx"])),
            ("axioms", json!([1])),
            ("axioms", Value::Null),
            ("error", json!("x")),
        ] {
            let mut value = accepted();
            value[field] = bad.clone();
            assert!(
                matches!(read(&value), Err(Fault::Protocol(_))),
                "{field} = {bad}"
            );
        }
        for line in [&b""[..], b"{", b"[]", b"\xff"] {
            assert!(read_reply(line, "a").is_err());
        }
    }

    #[test]
    fn a_rejection_blames_the_proof_only_when_the_tool_says_so() {
        for (kind, expected) in [
            (json!("invalid"), KernelFailureKind::ProofRejected),
            (json!("not_allowed"), KernelFailureKind::NotAllowed),
            (json!("missing"), KernelFailureKind::MissingDependency),
            (json!("malformed"), KernelFailureKind::NotChecked),
            (json!("brand_new"), KernelFailureKind::NotChecked),
            (Value::Null, KernelFailureKind::NotChecked),
        ] {
            let value = json!({"id": "a", "outcome": "rejected", "kind": kind, "error": "x"});
            let Ok(Reply::Rejected(failure)) = read(&value) else {
                panic!("{kind}");
            };
            assert_eq!(failure.kind, expected, "{kind}");
        }
        for (outcome, kind) in [("error", "invalid"), ("rejected", "limit")] {
            let value = json!({"id": "a", "outcome": outcome, "kind": kind, "error": "x"});
            let Ok(Reply::Error(failure)) = read(&value) else {
                panic!("{outcome} {kind} says nothing about the proof");
            };
            assert_eq!(failure.kind, KernelFailureKind::NotChecked);
        }
    }

    #[test]
    fn lean_436_resource_limits_reported_as_invalid_are_reclassified_as_not_checked() {
        for suffix in MISCLASSIFIED_LIMIT_SUFFIXES {
            for error in [
                suffix.to_owned(),
                format!("while replaying declaration 'Foo.bar':\n{suffix}"),
            ] {
                let value =
                    json!({"id": "a", "outcome": "rejected", "kind": "invalid", "error": error});
                let Ok(Reply::Error(failure)) = read(&value) else {
                    panic!("expected Reply::Error for {error}");
                };
                assert_eq!(failure.kind, KernelFailureKind::NotChecked, "{error}");
            }
        }
        // Spoofed/embedded text inside a declaration name, ordinary type mismatch,
        // untruncated `(kernel) ...` prefix, or 4000-char truncated message (Audit H1)
        // must stay ProofRejected.
        let deep_rec = MISCLASSIFIED_LIMIT_SUFFIXES[0];
        let spoof_prefix = "(kernel) failed to add declaration to environment, duplicate universe level parameter: '";
        let pad_len = REPLAY_ERROR_TRUNCATE_CHARS - spoof_prefix.len() - 1 - deep_rec.len();
        let truncated_spoof = format!("{spoof_prefix}{}\n{deep_rec}", "A".repeat(pad_len));
        assert_eq!(truncated_spoof.chars().count(), REPLAY_ERROR_TRUNCATE_CHARS);
        let kernel_prefix_spoof =
            format!("while replaying declaration 'Foo':\n(kernel) unknown constant 'x\n{deep_rec}");
        for error in [
            "while replaying declaration '(kernel) deep recursion detected, use `set_option maxRecDepth <num>` to increase the limit':\n(kernel) declaration type mismatch",
            "while replaying declaration 'Foo.bar':\n(kernel) unknown constant '(kernel) deep recursion detected, use `set_option maxRecDepth <num>` to increase the limit'",
            "prefix (kernel) deep recursion detected, use `set_option maxRecDepth <num>` to increase the limit",
            "while replaying declaration 'Foo.bar':\n(kernel) declaration type mismatch",
            truncated_spoof.as_str(),
            kernel_prefix_spoof.as_str(),
        ] {
            let value = json!({"id": "a", "outcome": "rejected", "kind": "invalid", "error": error});
            let Ok(Reply::Rejected(failure)) = read(&value) else {
                panic!("expected Reply::Rejected for {error}");
            };
            assert_eq!(failure.kind, KernelFailureKind::ProofRejected, "{error}");
        }
    }

    #[test]
    fn another_lean_is_refused() {
        let ready =
            json!({"ready": true, "lean": LEAN_VERSION, "githash": LEAN_GITHASH, "modules": 1});
        assert!(read_ready(ready.to_string().as_bytes()).is_ok());
        for field in ["ready", "lean", "githash"] {
            let mut other = ready.clone();
            other[field] = json!("4.37.0");
            assert!(read_ready(other.to_string().as_bytes()).is_err(), "{field}");
        }
    }
}
