//! Warm fast-lean-kernel processes for the central check.
//!
//! An acceptance here is necessary for a formal pass but not sufficient: the pinned kernel
//! accepts at least one inductive type that Lean refuses (docs/DECISIONS.md D18). Only
//! `final_review` can combine it with the other evidence.

mod base;
mod process;
mod sieve;
mod staging;
#[cfg(test)]
mod tests;
mod workers;

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use pmev_contract::pm_v1::{is_valid_sha256_hex, sanitize_detail, FailureClass};

pub use base::{BaseError, BaseInventory, BaseRoot};
pub(crate) use process::{clean_command, Fault, LineProcess, Watch, MAX_REQUEST_LINE};
pub(crate) use staging::hash_file;
pub use staging::{KProof, KProofError, StagedProof, Staging};
pub(crate) use workers::{Engine, Health, RunError, WorkerPool};
pub use workers::{PoolLimits, PoolStatus};

use crate::guard_v2::ALLOWED_AXIOMS;

/// Larger than any build of either kernel.
pub(crate) const MAX_PROGRAM_BYTES: u64 = 1 << 30;

#[derive(Debug, Clone)]
pub struct KernelConfig {
    pub program: PathBuf,
    /// Digest of the reviewed build. Checked before every start.
    pub program_sha256: String,
    /// Modules loaded once per process, for example `Mathlib`.
    pub preload: Vec<String>,
    pub threads: u32,
    pub limits: PoolLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelFailureKind {
    /// A declaration was checked and is wrong.
    ProofRejected,
    /// The file uses something that no proof may use, such as another axiom.
    NotAllowed,
    /// The proof uses a constant that the loaded base does not have.
    MissingDependency,
    /// The kernel gave no usable verdict.
    NotChecked,
    Timeout,
    Memory,
    /// No process could take the request, or the center spoiled it.
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFailure {
    pub kind: KernelFailureKind,
    pub detail: String,
}

impl KernelFailure {
    pub(crate) fn new(kind: KernelFailureKind, detail: impl AsRef<str>) -> Self {
        Self {
            kind,
            detail: sanitize_detail(detail.as_ref()).unwrap_or_default(),
        }
    }

    /// How to file this failure on its own. The final review decides over both kernels.
    pub fn class(&self) -> FailureClass {
        match self.kind {
            KernelFailureKind::ProofRejected => FailureClass::ProofRejected,
            KernelFailureKind::Timeout => FailureClass::Timeout,
            KernelFailureKind::Memory => FailureClass::ResourceLimit,
            KernelFailureKind::NotAllowed
            | KernelFailureKind::MissingDependency
            | KernelFailureKind::NotChecked
            | KernelFailureKind::Unavailable => FailureClass::Environment,
        }
    }
}

/// For faults of a process that has not seen a proof yet.
pub(crate) fn before_the_proof(fault: Fault) -> KernelFailure {
    KernelFailure::new(KernelFailureKind::Unavailable, fault.to_string())
}

impl From<RunError> for KernelFailure {
    fn from(error: RunError) -> Self {
        match error {
            RunError::Unavailable(why) => Self::new(KernelFailureKind::Unavailable, why),
            RunError::Fault(fault) => fault.into(),
        }
    }
}

impl From<Fault> for KernelFailure {
    fn from(fault: Fault) -> Self {
        let kind = match &fault {
            Fault::Timeout => KernelFailureKind::Timeout,
            Fault::Memory { .. } => KernelFailureKind::Memory,
            Fault::Stopped => KernelFailureKind::Unavailable,
            Fault::Exited(_) | Fault::Protocol(_) | Fault::Io(_) => KernelFailureKind::NotChecked,
        };
        Self::new(kind, fault.to_string())
    }
}

impl fmt::Display for KernelFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for KernelFailure {}

/// Proof that the kernel accepted exactly these bytes for exactly these roots. Only a check
/// in this module creates one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAccepted {
    sha256: String,
    roots: Vec<String>,
    used_axioms: Vec<String>,
}

impl KernelAccepted {
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn roots(&self) -> &[String] {
        &self.roots
    }

    pub fn used_axioms(&self) -> &[String] {
        &self.used_axioms
    }

    #[cfg(test)]
    pub(crate) fn for_test(sha256: &str, roots: &[String]) -> Self {
        Self {
            sha256: sha256.into(),
            roots: roots.to_vec(),
            used_axioms: Vec::new(),
        }
    }
}

struct Sieve {
    config: KernelConfig,
    base: Arc<BaseInventory>,
    staging: Arc<Staging>,
    ping: AtomicU64,
}

impl Sieve {
    fn base_command(&self, modules: &[String]) -> Command {
        let mut command = clean_command(&self.config.program);
        for module in modules {
            command.arg("--olean").arg(module);
        }
        command
            .arg("--lean-path")
            .arg(self.base.lean_path(";"))
            .arg("--allowed-axioms")
            .arg(ALLOWED_AXIOMS.join(","))
            // Without it a base that redefines Nat.add is believed (upstream 65fef71 made
            // the check the default later).
            .arg("--verify-builtins")
            .arg("-j")
            .arg(self.config.threads.to_string());
        // `clean_command` clears the parent environment, so `sieve` does not inherit systemd's
        // `MALLOC_ARENA_MAX`. On many-core Linux hosts, cap glibc arenas and disable dynamic
        // mmap-threshold inflation (which otherwise auto-scales to 32 MiB and traps freed heavy
        // proof buffers in thread arenas) so >= 512 KiB transient allocations `munmap` on drop.
        #[cfg(target_os = "linux")]
        command
            .env("MALLOC_ARENA_MAX", "2")
            .env("MALLOC_MMAP_THRESHOLD_", "524288");
        command
    }

    fn oneshot_command(&self, file: &Path, roots: &[String], modules: &[String]) -> Command {
        let mut command = self.base_command(modules);
        command.arg("--kproof").arg(file).arg("--json");
        for root in roots {
            command.arg("--check-axioms-of").arg(root);
        }
        command
    }
}

impl Engine for Sieve {
    fn prepare(&self, stop: &AtomicBool) -> Result<(), Fault> {
        verify_program(&self.config.program, &self.config.program_sha256)?;
        self.base.verify(stop).map_err(|err| match err {
            BaseError::Stopped => Fault::Stopped,
            other => Fault::Io(other.to_string()),
        })
    }

    fn command(&self) -> Command {
        let mut command = self.base_command(&self.config.preload);
        command
            .arg("--serve-kproof")
            .arg("--kproof-root")
            .arg(self.staging.dir());
        command
    }

    /// The daemon reads its input only once the base is loaded, so the first answer to a
    /// ping means ready.
    fn await_ready(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault> {
        self.ping(process, timeout, watch)
    }

    fn ping(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault> {
        let id = format!("ping-{}", self.ping.fetch_add(1, Ordering::Relaxed));
        let line = process.exchange(&sieve::ping_request(&id), timeout, watch)?;
        sieve::read_ping(&line, &id)
    }
}

pub(crate) fn verify_program(path: &Path, expected: &str) -> Result<(), Fault> {
    let actual = hash_file(path, MAX_PROGRAM_BYTES)
        .map_err(|err| Fault::Io(format!("cannot read {}: {err}", path.display())))?;
    if actual != expected {
        return Err(Fault::Io(format!(
            "{} is not the pinned build",
            path.display()
        )));
    }
    Ok(())
}

/// Names go on a command line and into JSON; the kernels look them up verbatim.
pub(crate) fn check_roots(roots: &[String]) -> Result<(), KernelFailure> {
    let usable = |root: &String| {
        !root.is_empty()
            && !root.starts_with('-')
            && root.trim() == root
            && !root.chars().any(char::is_control)
    };
    if roots.is_empty() || !roots.iter().all(usable) {
        return Err(KernelFailure::new(
            KernelFailureKind::NotChecked,
            "the target constants cannot be named to the kernel",
        ));
    }
    Ok(())
}

/// By Lean convention `Mathlib` imports all of `Mathlib.*`.
pub(crate) fn extra_modules(
    preload: &[String],
    base: &BaseInventory,
    imports: &[String],
) -> Vec<String> {
    let covered = |module: &str| {
        preload.iter().any(|loaded| {
            module
                .strip_prefix(loaded.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        })
    };
    imports
        .iter()
        .filter(|module| !covered(module) && base.contains(module))
        .cloned()
        .collect()
}

pub struct KernelPool {
    pool: WorkerPool<Sieve>,
    /// A one-shot run loads its own base, so only one may exist at a time.
    oneshot: Mutex<()>,
    next_id: AtomicU64,
}

impl KernelPool {
    /// Checks the binary and the whole base now, so a bad deployment fails here, then warms
    /// the processes in the background. Both are checked again before every restart.
    pub fn start(
        config: KernelConfig,
        base: Arc<BaseInventory>,
        staging: Arc<Staging>,
    ) -> Result<Self, KernelFailure> {
        let invalid = |why: &str| Err(KernelFailure::new(KernelFailureKind::Unavailable, why));
        if !config.program.is_absolute() || !is_valid_sha256_hex(&config.program_sha256) {
            return invalid("the kernel needs an absolute path and a SHA-256 digest");
        }
        if config.threads == 0 || config.preload.is_empty() {
            return invalid("the kernel needs threads and a module to preload");
        }
        if let Some(module) = config.preload.iter().find(|name| !base.contains(name)) {
            return invalid(&format!("the base does not contain {module}"));
        }
        let limits = config.limits.clone();
        let engine = Sieve {
            config,
            base,
            staging,
            ping: AtomicU64::new(0),
        };
        engine.prepare(&AtomicBool::new(false))?;
        let pool = WorkerPool::start(engine, limits)
            .map_err(|why| KernelFailure::new(KernelFailureKind::Unavailable, why))?;
        Ok(Self {
            pool,
            oneshot: Mutex::new(()),
            next_id: AtomicU64::new(0),
        })
    }

    pub fn status(&self) -> PoolStatus {
        self.pool.status()
    }

    pub fn wait_ready(&self, timeout: Duration) -> bool {
        self.pool.wait_ready(timeout)
    }

    /// Blocks until the kernel answered or a limit was hit. Never repeats a failed request.
    pub fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
    ) -> Result<KernelAccepted, KernelFailure> {
        check_roots(roots)?;
        let Some(file) = proof.name_in(&self.pool.engine().staging) else {
            return Err(KernelFailure::new(
                KernelFailureKind::Unavailable,
                "the proof was staged for another pool",
            ));
        };
        let id = format!("check-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let request = sieve::check_request(&id, file, roots);
        if request.len() >= MAX_REQUEST_LINE {
            return Err(KernelFailure::new(
                KernelFailureKind::NotChecked,
                "too many target constants for one request",
            ));
        }
        let timeout = self.pool.limits().check_timeout;
        let reply = self.pool.run(|process, watch| {
            let line = process.exchange(&request, timeout, watch)?;
            let reply = sieve::read_check(&line, &id)?;
            let health = if reply.poisoned {
                Health::Recycle
            } else {
                Health::Good
            };
            Ok((reply, health))
        })?;
        conclude(reply, proof, roots)
    }

    /// Whether `imports` names a module that the base has but the warm processes did not load.
    pub fn needs_oneshot(&self, imports: &[String]) -> bool {
        !self.extra_modules(imports).is_empty()
    }

    fn extra_modules(&self, imports: &[String]) -> Vec<String> {
        let engine = self.pool.engine();
        extra_modules(&engine.config.preload, &engine.base, imports)
    }

    /// Checks in a fresh process that also loads the listed `imports`. Far slower than
    /// [`Self::check`], and refused while another one runs.
    pub fn check_oneshot(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<KernelAccepted, KernelFailure> {
        check_roots(roots)?;
        let _turn = match self.oneshot.try_lock() {
            Ok(turn) => turn,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(KernelFailure::new(
                    KernelFailureKind::Unavailable,
                    "another one-shot check is running",
                ))
            }
        };
        let engine = self.pool.engine();
        let watch = self.pool.watch();
        engine.prepare(watch.stop).map_err(before_the_proof)?;
        let mut modules = engine.config.preload.clone();
        modules.extend(self.extra_modules(imports));
        let command = engine.oneshot_command(proof.path(), roots, &modules);
        let limits = self.pool.limits();
        let mut process = LineProcess::spawn(command).map_err(before_the_proof)?;
        process.close_stdin();
        let line = process.next_line(limits.startup_timeout + limits.check_timeout, watch)?;
        let status = process.finish(limits.ping_timeout, watch)?;
        conclude(sieve::read_oneshot(&line, status.code())?, proof, roots)
    }
}

fn conclude(
    reply: sieve::Reply,
    proof: &StagedProof,
    roots: &[String],
) -> Result<KernelAccepted, KernelFailure> {
    let accepted = reply
        .result
        .map_err(|failure| KernelFailure::new(failure.kind, failure.detail))?;
    if !proof.is_unchanged() {
        return Err(KernelFailure::new(
            KernelFailureKind::Unavailable,
            "the staged proof changed during the check",
        ));
    }
    Ok(KernelAccepted {
        sha256: proof.sha256().to_owned(),
        roots: roots.to_vec(),
        used_axioms: accepted.used_axioms,
    })
}
