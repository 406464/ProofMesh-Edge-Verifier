//! Compiles frozen statements at the center (docs/DECISIONS.md D16, D30).
//!
//! The statement lock compares an edge proof with what this module produces, so nothing here
//! may come from an edge worker. The frozen source is still outside content: elaborating it
//! can run arbitrary code, hence both the compiler and the exporter run in the sandbox, cut
//! off from the network and with bounded time, memory and output.
//!
//! What the programs read is checked against digests when the server starts: the native files
//! of the toolchain, the exporter, and every library file listed in the signed manifests.
//! Unlisted files are refused. A change made after that check is not noticed, so none of these
//! files may be writable for the account of the server.
//!
//! Finished exports are kept in memory only. No other program can write there, and the key
//! covers everything the result depends on.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use pmev_arbiter::final_review::StatementCompiler;
use pmev_arbiter::guard_v2::{FrozenStatement, LEAN_OPTIONS};
use pmev_arbiter::kernel_pool::{BaseInventory, BaseRoot, KProof};
use pmev_cas::packfile::{FileKind, VerifiedManifest};
use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{ExecReport, KillReason, SandboxError, Termination};
use sha2::{Digest, Sha256};

const WORK_PREFIX: &str = "pmev-statement-";
const HEADER_DIR: &str = "header-snapshots";
const HEADER_SNAP: &str = "header.snap";
const HEADER_DEPS: &str = "header.snap.deps";
const OLEAN: &str = "statement.olean";
const KPROOF: &str = "statement.kproof";
/// Upper bound for a single `--incr-header-save` snapshot (full Mathlib header is ~210-310 MiB).
const MAX_HEADER_SNAP_BYTES: u64 = 512 * MIB;
/// Upper bound for the companion `.snap.deps` manifest (~5-6 MiB for full Mathlib).
const MAX_HEADER_DEPS_BYTES: u64 = 32 * MIB;
/// Upper bound on distinct header keys tracked for 2-hit admission (prevents unbounded growth).
const MAX_HEADER_SEEN_KEYS: usize = 1_024;
/// Deeper than any Lean installation, shallow enough to stop a directory cycle.
const MAX_DEPTH: usize = 64;
/// How much of a compiler message goes to the log.
const MAX_LOGGED_BYTES: usize = 2_000;

// ------------------------------------------------------------------ installation

/// One search path directory with the signed manifests that describe all of it.
pub struct LibraryRoot {
    pub dir: PathBuf,
    pub packs: Vec<VerifiedManifest>,
}

pub struct LeanInstallConfig {
    /// The name the manifests were signed for, for example `leanprover/lean4:v4.36.0`.
    pub toolchain: String,
    /// Directory that holds `bin` and `lib`.
    pub root: PathBuf,
    /// SHA-256 of every program and shared library below `root`, by relative path with `/`.
    pub native: BTreeMap<String, String>,
    /// `kproof-export`, in a directory of its own.
    pub exporter: PathBuf,
    pub exporter_sha256: String,
    /// In search order. `lib/lean` of the toolchain has to be one of them, because Lean
    /// searches it in any case.
    pub library: Vec<LibraryRoot>,
}

/// An installation whose files matched their digests.
#[derive(Debug)]
pub struct LeanInstall {
    lean: PathBuf,
    exporter: PathBuf,
    lean_path: OsString,
    compile_reads: Vec<PathBuf>,
    exporter_dir: PathBuf,
    /// Covers every name and digest checked by [`LeanInstall::verify`].
    identity: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallError(String);

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lean installation: {}", self.0)
    }
}

impl std::error::Error for InstallError {}

fn refuse<T>(why: impl Into<String>) -> Result<T, InstallError> {
    Err(InstallError(why.into()))
}

impl LeanInstall {
    /// Reads every file once. With Mathlib this takes a while.
    pub fn verify(config: LeanInstallConfig, stop: &AtomicBool) -> Result<Self, InstallError> {
        let root = resolved(&config.root)?;
        let exporter = resolved(&config.exporter)?;
        let Some(exporter_dir) = exporter.parent().map(Path::to_owned) else {
            return refuse("the exporter has no directory");
        };
        // Windows would load a library that lies next to the program.
        let neighbours = fs::read_dir(&exporter_dir)
            .map_err(|error| InstallError(format!("directory of the exporter: {error}")))?
            .count();
        if neighbours != 1 {
            return refuse("the exporter is not alone in its directory");
        }
        let mut identity = Fields::new(b"pmev-lean-install-v1");
        identity.add(config.toolchain.as_bytes());

        let mut native = BTreeMap::new();
        walk(&root, "", 0, &mut |relative, path| {
            if is_native(relative) {
                native.insert(relative.to_owned(), path.to_owned());
            }
            Ok(())
        })?;
        if let Some(missing) = config
            .native
            .keys()
            .find(|name| !native.contains_key(*name))
        {
            return refuse(format!("{missing} is missing"));
        }
        for (relative, path) in &native {
            let Some(expected) = config.native.get(relative) else {
                return refuse(format!("{relative} is not listed"));
            };
            check_sha256(path, relative, expected, stop)?;
            identity.add(relative.as_bytes());
            identity.add(expected.as_bytes());
        }
        check_sha256(&exporter, "the exporter", &config.exporter_sha256, stop)?;
        identity.add(config.exporter_sha256.as_bytes());

        let lean = root
            .join("bin")
            .join(format!("lean{}", std::env::consts::EXE_SUFFIX));
        if !lean.is_file() {
            return refuse("there is no bin/lean");
        }
        let mut dirs = Vec::with_capacity(config.library.len());
        let mut roots = Vec::with_capacity(config.library.len());
        for library in config.library {
            let dir = resolved(&library.dir)?;
            identity.add(b"root");
            identity.add(&check_compiled_code(&dir, &library.packs, stop)?);
            dirs.push(dir.clone());
            roots.push(BaseRoot {
                dir,
                packs: library.packs,
            });
        }
        if !dirs.contains(&root.join("lib").join("lean")) {
            return refuse("the library of the toolchain has no manifest");
        }
        // Also refuses other toolchains, doubled modules and unusable paths.
        BaseInventory::new(&config.toolchain, roots)
            .and_then(|base| base.verify(stop))
            .map_err(|error| InstallError(error.to_string()))?;
        let lean_path = std::env::join_paths(&dirs)
            .map_err(|_| InstallError("a search path cannot be joined".into()))?;

        let mut compile_reads = vec![root.clone()];
        compile_reads.extend(dirs.into_iter().filter(|dir| !dir.starts_with(&root)));
        Ok(Self {
            lean,
            exporter,
            lean_path,
            compile_reads,
            exporter_dir,
            identity: identity.finish(),
        })
    }

    /// Lowercase hex digest of every verified toolchain, exporter and library file.
    pub fn identity_hex(&self) -> String {
        hex::encode(self.identity)
    }

    pub(crate) fn lean(&self) -> &Path {
        &self.lean
    }

    pub(crate) fn lean_path(&self) -> &OsStr {
        &self.lean_path
    }

    pub(crate) fn compile_reads(&self) -> &[PathBuf] {
        &self.compile_reads
    }

    pub(crate) fn exporter(&self) -> &Path {
        &self.exporter
    }

    pub(crate) fn exporter_dir(&self) -> &Path {
        &self.exporter_dir
    }
}

/// Follows links once, so that the checked file and the one that runs are the same.
fn resolved(path: &Path) -> Result<PathBuf, InstallError> {
    if !path.is_absolute() {
        return refuse(format!("{} is not absolute", path.display()));
    }
    let real = fs::canonicalize(path)
        .map_err(|error| InstallError(format!("{}: {error}", path.display())))?;
    // Windows answers with a verbatim prefix, which Lean does not understand.
    Ok(
        match real.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
            Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
            _ => real,
        },
    )
}

/// Whether the system could load this file as code.
fn is_native(relative: &str) -> bool {
    let name = relative.to_ascii_lowercase();
    let file = name.rsplit('/').next().unwrap_or(&name);
    name.starts_with("bin/")
        || [".exe", ".dll", ".so", ".dylib"]
            .iter()
            .any(|extension| file.ends_with(extension))
        || file.contains(".so.")
}

/// Calls `visit` for everything that is not a directory. Linked directories are refused.
fn walk(
    dir: &Path,
    prefix: &str,
    depth: usize,
    visit: &mut dyn FnMut(&str, &Path) -> Result<(), InstallError>,
) -> Result<(), InstallError> {
    let io = |error: io::Error| InstallError(format!("{}: {error}", dir.display()));
    if depth > MAX_DEPTH {
        return refuse(format!("{prefix} is nested too deep"));
    }
    for entry in fs::read_dir(dir).map_err(io)? {
        let entry = entry.map_err(io)?;
        let path = entry.path();
        let relative = format!("{prefix}{}", entry.file_name().to_string_lossy());
        let kind = entry.file_type().map_err(io)?;
        if kind.is_symlink() && path.is_dir() {
            return refuse(format!("{relative} is a linked directory"));
        }
        if kind.is_dir() {
            walk(&path, &format!("{relative}/"), depth + 1, visit)?;
        } else {
            visit(&relative, &path)?;
        }
    }
    Ok(())
}

fn check_sha256(
    path: &Path,
    name: &str,
    expected: &str,
    stop: &AtomicBool,
) -> Result<(), InstallError> {
    if stop.load(Ordering::Relaxed) {
        return refuse("shutting down");
    }
    let mut hasher = Sha256::new();
    File::open(path)
        .and_then(|mut file| io::copy(&mut file, &mut hasher))
        .map_err(|error| InstallError(format!("{name}: {error}")))?;
    if hex::encode(hasher.finalize()) != expected {
        return refuse(format!("{name} has the wrong content"));
    }
    Ok(())
}

/// Checks the `.ir` files, which hold the code that elaboration runs. The kernels do not load
/// them, so [`BaseInventory`] leaves them out. Returns a digest over all files of the root.
fn check_compiled_code(
    dir: &Path,
    packs: &[VerifiedManifest],
    stop: &AtomicBool,
) -> Result<[u8; 32], InstallError> {
    let mut listed = BTreeMap::new();
    for module in packs.iter().flat_map(|pack| &pack.modules) {
        for file in &module.files {
            listed.insert(module.relative_path(file.kind), file);
        }
    }
    walk(dir, "", 0, &mut |relative, _| {
        let name = relative.to_ascii_lowercase();
        let code = name.ends_with(".ir") || name.ends_with(".ir.sig");
        if code && !listed.contains_key(relative) {
            return refuse(format!("{relative} is not listed"));
        }
        Ok(())
    })?;
    let mut identity = Fields::new(b"pmev-lean-root-v1");
    for (relative, file) in &listed {
        identity.add(relative.as_bytes());
        identity.add(file.hash.as_bytes());
        if !matches!(file.kind, FileKind::Ir | FileKind::IrSig) {
            continue;
        }
        if stop.load(Ordering::Relaxed) {
            return refuse("shutting down");
        }
        let mut hasher = blake3::Hasher::new();
        File::open(dir.join(relative))
            .and_then(|open| hasher.update_reader(open).map(|_| ()))
            .map_err(|error| InstallError(format!("{relative}: {error}")))?;
        if hasher.finalize() != file.hash {
            return refuse(format!("{relative} has the wrong content"));
        }
    }
    Ok(identity.finish())
}

/// SHA-256 over fields that cannot run into each other.
struct Fields(Sha256);

impl Fields {
    fn new(domain: &[u8]) -> Self {
        let mut fields = Self(Sha256::new());
        fields.add(domain);
        fields
    }

    fn add(&mut self, bytes: &[u8]) {
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }

    fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

// ------------------------------------------------------------------ sandbox

/// Runs one program in isolation. The tests replace it.
pub(crate) trait Runner: Send + Sync {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError>;
}

#[cfg(target_os = "linux")]
pub(crate) mod platform {
    use super::*;
    pub use pmev_sandbox::linux_ns::Sandbox;

    pub const MEASURES_PRESSURE: bool = true;

    pub fn environment(_scratch: &Path) -> Result<BTreeMap<OsString, OsString>, SandboxError> {
        Ok(BTreeMap::from([("LANG".into(), "C.UTF-8".into())]))
    }

    pub fn allow_reading(_dir: &Path) -> Result<(), SandboxError> {
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) mod platform {
    pub use pmev_sandbox::windows_job::{
        base_environment as environment, grant_read_only as allow_reading, Sandbox,
    };

    /// Windows has no such metric, and the sandbox refuses a limit it cannot measure.
    pub const MEASURES_PRESSURE: bool = false;
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(crate) mod platform {
    use super::*;

    fn unsupported<T>() -> Result<T, SandboxError> {
        Err(SandboxError::Unsupported {
            capability: "sandbox",
            detail: "this system has no sandbox".into(),
        })
    }

    pub struct Sandbox(());

    impl Sandbox {
        pub fn new() -> Result<Self, SandboxError> {
            unsupported()
        }
        pub fn run(
            &self,
            _: &ExecSpec,
            _: &Limits,
            _: &AtomicBool,
        ) -> Result<ExecReport, SandboxError> {
            unsupported()
        }
    }

    pub const MEASURES_PRESSURE: bool = false;

    pub fn environment(_: &Path) -> Result<BTreeMap<OsString, OsString>, SandboxError> {
        unsupported()
    }

    pub fn allow_reading(_: &Path) -> Result<(), SandboxError> {
        unsupported()
    }
}

impl Runner for platform::Sandbox {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        platform::Sandbox::run(self, spec, limits, cancel)
    }
}

// ------------------------------------------------------------------ compiler

#[derive(Debug, Clone)]
pub struct CompilerLimits {
    /// Hard OS sandbox budget. Lean also counts shared, mapped library pages.
    pub memory_bytes: u64,
    pub threads: u16,
    pub compile_timeout: Duration,
    pub export_timeout: Duration,
    /// Largest `.olean` and `.kproof` of a frozen statement.
    pub max_output_bytes: u64,
    /// Statements compiled at the same time.
    pub parallel: usize,
    /// How long a statement may wait for its turn.
    pub queue_timeout: Duration,
    pub cache_bytes: usize,
    /// Maximum number of exact-import-header Lean `--incr-header-save` snapshots kept on disk
    /// (`0` disables incremental header reuse). Default `4` caps full-Mathlib tmpfs footprint
    /// at ~1.0-1.2 GiB while capturing >80% of clean eligible corpus hits.
    pub max_header_snapshots: usize,
}

impl Default for CompilerLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 4096 * MIB,
            threads: 1,
            compile_timeout: Duration::from_secs(120),
            export_timeout: Duration::from_secs(60),
            max_output_bytes: 128 * MIB,
            parallel: 1,
            queue_timeout: Duration::from_secs(300),
            cache_bytes: 256 * MIB as usize,
            max_header_snapshots: 4,
        }
    }
}

/// Shared concurrency gate coordinating heavy sandboxed `lean` compilations across
/// `CenterCompiler` (live Formal statement compilation) and `CenterCanaryChecker` (background
/// canary forging) so cold Mathlib compiler spikes never stack on top of each other.
pub(crate) struct CompileGate {
    limit: usize,
    running: Mutex<usize>,
    turn: Condvar,
}

pub(crate) struct CompilePermit {
    gate: Arc<CompileGate>,
}

impl CompileGate {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.max(1),
            running: Mutex::new(0),
            turn: Condvar::new(),
        })
    }

    pub(crate) fn acquire(
        self: &Arc<Self>,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<CompilePermit, String> {
        let ends = Instant::now() + timeout;
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        while *running >= self.limit {
            if stop.load(Ordering::Relaxed) {
                return Err("the server is shutting down".into());
            }
            let left = ends.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("no free slot to compile the frozen statement".into());
            }
            // Short enough to notice `stop`.
            let nap = left.min(Duration::from_millis(100));
            running = self
                .turn
                .wait_timeout(running, nap)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        *running += 1;
        Ok(CompilePermit {
            gate: Arc::clone(self),
        })
    }

    /// Non-blocking acquisition for low-priority background work (`CenterCanaryChecker`).
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<CompilePermit> {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if *running >= self.limit {
            return None;
        }
        *running += 1;
        Some(CompilePermit {
            gate: Arc::clone(self),
        })
    }
}

impl Drop for CompilePermit {
    fn drop(&mut self) {
        let mut running = self
            .gate
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *running = running.saturating_sub(1);
        self.gate.turn.notify_one();
    }
}

pub struct CenterCompiler {
    installs: BTreeMap<String, Arc<LeanInstall>>,
    work: PathBuf,
    header_dir: PathBuf,
    header_seq: AtomicU64,
    limits: CompilerLimits,
    sandbox: Box<dyn Runner>,
    stop: Arc<AtomicBool>,
    gate: Arc<CompileGate>,
    cache: Mutex<Cache>,
    header_cache: Mutex<HeaderSnapshotCache>,
}

impl CenterCompiler {
    /// `installs` maps environment ids to installations. `work` belongs to this process alone
    /// and is cleared of what a killed predecessor left. Setting `stop` ends running programs.
    pub fn start(
        installs: BTreeMap<String, Arc<LeanInstall>>,
        work: &Path,
        limits: CompilerLimits,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let sandbox = platform::Sandbox::new().map_err(|error| error.to_string())?;
        for install in installs.values() {
            for dir in install.compile_reads.iter().chain([&install.exporter_dir]) {
                platform::allow_reading(dir).map_err(|error| error.to_string())?;
            }
        }
        Self::with_runner(installs, work, limits, stop, Box::new(sandbox))
    }

    fn with_runner(
        installs: BTreeMap<String, Arc<LeanInstall>>,
        work: &Path,
        limits: CompilerLimits,
        stop: Arc<AtomicBool>,
        sandbox: Box<dyn Runner>,
    ) -> Result<Self, String> {
        if installs.is_empty() || limits.parallel == 0 || limits.threads == 0 {
            return Err("the statement compiler needs an installation and a thread".into());
        }
        let work = prepare_work(work).map_err(|error| format!("work directory: {error}"))?;
        let header_dir = work.join(HEADER_DIR);
        // Remove any stale snapshots left by a crashed predecessor; the directory itself is
        // created lazily on the first published snapshot so idle/no-import runs stay clean.
        let _ = fs::remove_dir_all(&header_dir);
        Ok(Self {
            installs,
            work,
            header_dir,
            header_seq: AtomicU64::new(0),
            cache: Mutex::new(Cache::new(limits.cache_bytes)),
            header_cache: Mutex::new(HeaderSnapshotCache::new(limits.max_header_snapshots)),
            gate: CompileGate::new(limits.parallel),
            limits,
            sandbox,
            stop,
        })
    }

    /// Returns the shared concurrency gate so background sandboxed Lean callers
    /// (`CenterCanaryChecker`) coordinate with live statement compilation.
    pub(crate) fn compile_gate(&self) -> Arc<CompileGate> {
        Arc::clone(&self.gate)
    }

    /// Pre-build and cache an incremental header snapshot for a clean import header
    /// (for example `"import Mathlib\n"` at startup) so the first matching job gets a warm hit.
    pub fn prewarm_header(&self, environment_id: &str, import_header: &str) -> Result<(), String> {
        if self.limits.max_header_snapshots == 0 {
            return Ok(());
        }
        let Some(install) = self.installs.get(environment_id) else {
            return Err("the center has no Lean installation for this environment".into());
        };
        let Some(canonical) = extract_import_header(import_header) else {
            return Err("header is not eligible for incremental snapshot prewarming".into());
        };
        let _turn = self.wait_for_turn()?;
        let key = self.header_key(install, environment_id, &canonical);
        {
            let mut cache = self
                .header_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if cache.entries.contains_key(&key) || !cache.in_flight.insert(key) {
                return Ok(());
            }
        }
        let guard = InFlightGuard::new(&self.header_cache, key);
        let handle = self.build_header_snapshot(install, &key, &canonical)?;
        guard.complete(Some(handle));
        Ok(())
    }

    fn lean_args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = LEAN_OPTIONS.iter().map(Into::into).collect();
        args.extend([
            "-M".into(),
            pmev_sandbox::limits::lean_rss_limit_mb(self.limits.memory_bytes / MIB)
                .to_string()
                .into(),
            "-j".into(),
            self.limits.threads.to_string().into(),
            "--stdin".into(),
            "--json".into(),
            "-o".into(),
            OLEAN.into(),
        ]);
        args
    }

    fn key(&self, install: &LeanInstall, environment_id: &str, source: &str) -> [u8; 32] {
        let mut key = Fields::new(b"pmev-frozen-statement-v1");
        key.add(&install.identity);
        key.add(environment_id.as_bytes());
        key.add(SUBMISSION_MODULE.as_bytes());
        key.add(&self.limits.memory_bytes.to_le_bytes());
        for arg in self.lean_args() {
            key.add(arg.as_encoded_bytes());
        }
        // Set apart from the arguments, whose number may change.
        key.add(b"source");
        key.add(source.as_bytes());
        key.finish()
    }

    fn cached(&self, key: &[u8; 32]) -> Option<KProof> {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
    }

    fn wait_for_turn(&self) -> Result<CompilePermit, String> {
        self.gate.acquire(self.limits.queue_timeout, &self.stop)
    }

    /// Key covering every input that Lean's `--incr-header-save` / `--incr-load` fast-path
    /// freezes inside `cmdState.scopes[0].opts`. Because Lean reuses baked-in `.snap` options
    /// instead of re-applying `-D...` flags on `--incr-load`, `self.lean_args()` MUST match
    /// verbatim between `build_header_snapshot` and `build`, and MUST be included in this key.
    fn header_key(
        &self,
        install: &LeanInstall,
        environment_id: &str,
        import_header: &str,
    ) -> [u8; 32] {
        let mut key = Fields::new(b"pmev-frozen-header-v2");
        key.add(&install.identity);
        key.add(environment_id.as_bytes());
        key.add(SUBMISSION_MODULE.as_bytes());
        // As for a full statement, different sandbox budgets can produce the same Lean -M.
        key.add(&self.limits.memory_bytes.to_le_bytes());
        for arg in self.lean_args() {
            key.add(arg.as_encoded_bytes());
        }
        key.add(b"imports");
        key.add(import_header.as_bytes());
        key.finish()
    }

    fn header_snapshot_for(
        &self,
        install: &LeanInstall,
        environment_id: &str,
        source: &str,
    ) -> Option<([u8; 32], Arc<HeaderSnapHandle>)> {
        if self.limits.max_header_snapshots == 0 {
            return None;
        }
        let header_block = extract_import_header(source)?;
        let key = self.header_key(install, environment_id, &header_block);
        let action = self
            .header_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lookup_or_claim(key);
        match action {
            LookupAction::Hit(handle) => {
                if handle.snap_path.is_file() && handle.deps_path.is_file() {
                    return Some((key, handle));
                }
                self.header_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .invalidate(&key, &handle);
                None
            }
            LookupAction::Skip => None,
            LookupAction::Build => {
                let guard = InFlightGuard::new(&self.header_cache, key);
                // Build from the center-extracted pure-import header using the exact same
                // `self.lean_args()` (including all `-D` flags in `LEAN_OPTIONS`) so zero
                // untrusted user terms enter `.snap` and baked-in Lean options match verbatim.
                let Ok(handle) = self.build_header_snapshot(install, &key, &header_block) else {
                    return None;
                };
                guard.complete(Some(Arc::clone(&handle)));
                Some((key, handle))
            }
        }
    }

    fn build_header_snapshot(
        &self,
        install: &LeanInstall,
        key: &[u8; 32],
        header_block: &str,
    ) -> Result<Arc<HeaderSnapHandle>, String> {
        let io = |error: io::Error| format!("header snapshot io: {error}");
        let job = tempfile::Builder::new()
            .prefix(WORK_PREFIX)
            .tempdir_in(&self.work)
            .map_err(io)?;
        let mut args = self.lean_args();
        args.push(format!("--incr-header-save={HEADER_SNAP}").into());
        let mut spec = ExecSpec {
            program: install.lean.clone(),
            args,
            env: BTreeMap::from([("LEAN_PATH".into(), install.lean_path.clone())]),
            read_only: install.compile_reads.clone(),
            scratch: job.path().to_owned(),
            outputs: vec![OLEAN.into(), HEADER_SNAP.into(), HEADER_DEPS.into()],
            stdin: header_block.as_bytes().to_vec(),
        };
        spec.env.extend(
            platform::environment(&spec.scratch)
                .map_err(|e| format!("header snapshot env: {e}"))?,
        );
        let mut limits = Limits::new(self.limits.memory_bytes, self.limits.compile_timeout);
        limits.max_file_bytes = MAX_HEADER_SNAP_BYTES;
        limits.scratch_bytes = MAX_HEADER_SNAP_BYTES
            .saturating_add(MAX_HEADER_DEPS_BYTES)
            .saturating_add(64 * MIB);
        if !platform::MEASURES_PRESSURE {
            limits.watchdog.pressure = None;
        }
        let report = self
            .sandbox
            .run(&spec, &limits, &self.stop)
            .map_err(|e| format!("header snapshot sandbox: {e}"))?;
        if !report.success() {
            return Err("header snapshot build failed".into());
        }
        let snap_out = PathBuf::from(HEADER_SNAP);
        let deps_out = PathBuf::from(HEADER_DEPS);
        if !report.outputs.contains(&snap_out) || !report.outputs.contains(&deps_out) {
            return Err("header snapshot outputs not reported by sandbox".into());
        }

        // Lazily create and grant read access to `header_dir` BEFORE creating snapshot files
        // inside it: on Windows, objects created inside `header_dir` inherit its AppContainer
        // read capability ACL (`windows_job::grant_read_only`); on Unix, explicit `0o755` dir
        // + `0o444` file modes guarantee readability across sandbox UIDs without allowing writes.
        fs::create_dir_all(&self.header_dir).map_err(io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.header_dir, fs::Permissions::from_mode(0o755)).map_err(io)?;
        }
        platform::allow_reading(&self.header_dir)
            .map_err(|e| format!("header snapshot dir acl: {e}"))?;

        let seq = self.header_seq.fetch_add(1, Ordering::Relaxed);
        let stem = format!("{}.{seq}", hex::encode(key));
        let dst_deps = self.header_dir.join(format!("{stem}.snap.deps"));
        let dst_snap = self.header_dir.join(format!("{stem}.snap"));
        let tmp_deps = self.header_dir.join(format!(".{stem}.snap.deps.tmp"));
        let tmp_snap = self.header_dir.join(format!(".{stem}.snap.tmp"));

        // Stream-copy with `O_NOFOLLOW` + regular-file + size-cap checks, fsync, and publish
        // `.snap.deps` BEFORE `.snap` so no reader can ever observe a truncated or torn pair.
        copy_regular_atomic_readonly(
            &job.path().join(HEADER_DEPS),
            &tmp_deps,
            &dst_deps,
            MAX_HEADER_DEPS_BYTES,
        )
        .map_err(io)?;
        if let Err(err) = copy_regular_atomic_readonly(
            &job.path().join(HEADER_SNAP),
            &tmp_snap,
            &dst_snap,
            MAX_HEADER_SNAP_BYTES,
        ) {
            let _ = fs::remove_file(&dst_deps);
            return Err(io(err));
        }

        Ok(Arc::new(HeaderSnapHandle {
            snap_path: dst_snap,
            deps_path: dst_deps,
        }))
    }

    fn build(
        &self,
        install: &LeanInstall,
        environment_id: &str,
        source: &str,
    ) -> Result<KProof, String> {
        let io = |error: io::Error| {
            tracing::warn!(%error, "cannot prepare a frozen statement");
            "cannot prepare the compilation of the frozen statement".to_owned()
        };
        let header_snap = self.header_snapshot_for(install, environment_id, source);
        let job = tempfile::Builder::new()
            .prefix(WORK_PREFIX)
            .tempdir_in(&self.work)
            .map_err(io)?;
        let dir = |name: &str| {
            let path = job.path().join(name);
            fs::create_dir(&path).map(|()| path)
        };
        let compile_dir = dir("compile").map_err(io)?;
        let handover = dir("handover").map_err(io)?;
        let export_dir = dir("export").map_err(io)?;

        let olean = if let Some((snap_key, handle)) = header_snap {
            let mut args = self.lean_args();
            let mut flag = OsString::from("--incr-load=");
            flag.push(&handle.snap_path);
            args.push(flag);
            let mut read_only = install.compile_reads.clone();
            read_only.push(self.header_dir.clone());
            match self.run(
                "compiler",
                ExecSpec {
                    program: install.lean.clone(),
                    args,
                    env: BTreeMap::from([("LEAN_PATH".into(), install.lean_path.clone())]),
                    read_only,
                    scratch: compile_dir,
                    outputs: vec![OLEAN.into()],
                    stdin: source.into(),
                },
                self.limits.compile_timeout,
            ) {
                Ok(bytes) => bytes,
                Err(err) if self.stop.load(Ordering::Relaxed) => return Err(err),
                Err(err) => {
                    // Corrupted/stale `.snap` can crash Lean `--incr-load` (e.g. SIGSEGV);
                    // evict the snapshot and transparently retry once cold without `--incr-load`.
                    tracing::warn!(
                        %err,
                        "incremental header load failed; invalidating snapshot and retrying cold"
                    );
                    self.header_cache
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .invalidate(&snap_key, &handle);
                    drop(handle);
                    let cold_dir = dir("compile-cold").map_err(io)?;
                    self.run(
                        "compiler",
                        ExecSpec {
                            program: install.lean.clone(),
                            args: self.lean_args(),
                            env: BTreeMap::from([("LEAN_PATH".into(), install.lean_path.clone())]),
                            read_only: install.compile_reads.clone(),
                            scratch: cold_dir,
                            outputs: vec![OLEAN.into()],
                            stdin: source.into(),
                        },
                        self.limits.compile_timeout,
                    )?
                }
            }
        } else {
            self.run(
                "compiler",
                ExecSpec {
                    program: install.lean.clone(),
                    args: self.lean_args(),
                    env: BTreeMap::from([("LEAN_PATH".into(), install.lean_path.clone())]),
                    read_only: install.compile_reads.clone(),
                    scratch: compile_dir,
                    outputs: vec![OLEAN.into()],
                    stdin: source.into(),
                },
                self.limits.compile_timeout,
            )?
        };

        // Files inherit the permission of the directory when they are created in it.
        platform::allow_reading(&handover).map_err(|error| {
            tracing::warn!(%error, "cannot open the handover directory");
            "cannot prepare the export of the frozen statement".to_owned()
        })?;
        let input = handover.join(OLEAN);
        fs::write(&input, olean).map_err(io)?;
        let kproof = self.run(
            "exporter",
            ExecSpec {
                program: install.exporter.clone(),
                args: vec![SUBMISSION_MODULE.into(), input.into(), KPROOF.into()],
                env: BTreeMap::from([("LEAN_ABORT_ON_PANIC".into(), "1".into())]),
                read_only: vec![install.exporter_dir.clone(), handover],
                scratch: export_dir,
                outputs: vec![KPROOF.into()],
                stdin: Vec::new(),
            },
            self.limits.export_timeout,
        )?;
        KProof::from_bytes(kproof).map_err(|error| {
            tracing::warn!(%error, "the exporter wrote an unusable file");
            "the exporter wrote an unusable file".to_owned()
        })
    }

    /// Runs one program and returns its only output file.
    fn run(&self, what: &str, mut spec: ExecSpec, wall: Duration) -> Result<Vec<u8>, String> {
        let unavailable = |error: SandboxError| {
            tracing::warn!(%error, what, "sandbox failure on a frozen statement");
            format!("the sandbox could not run the {what} for the frozen statement")
        };
        spec.env
            .extend(platform::environment(&spec.scratch).map_err(unavailable)?);
        let mut limits = Limits::new(self.limits.memory_bytes, wall);
        limits.max_file_bytes = self.limits.max_output_bytes;
        limits.scratch_bytes = self.limits.max_output_bytes.saturating_add(MIB);
        if !platform::MEASURES_PRESSURE {
            limits.watchdog.pressure = None;
        }
        let report = self
            .sandbox
            .run(&spec, &limits, &self.stop)
            .map_err(unavailable)?;
        if !report.success() {
            tracing::warn!(
                what,
                termination = ?report.termination,
                stdout = %head(&report.stdout.bytes),
                stderr = %head(&report.stderr.bytes),
                "no export of a frozen statement"
            );
            return Err(match report.termination {
                Termination::Killed(KillReason::WallTimeout) => {
                    format!("the {what} exceeded its time limit on the frozen statement")
                }
                Termination::Killed(KillReason::Cancelled) => "the server is shutting down".into(),
                _ if report.resource_limited() => {
                    format!("the {what} exceeded a resource limit on the frozen statement")
                }
                _ => format!("the {what} refused the frozen statement"),
            });
        }
        let output = &spec.outputs[0];
        if !report.outputs.contains(output) {
            return Err(format!("the {what} wrote nothing for the frozen statement"));
        }
        read_regular(&spec.scratch.join(output), self.limits.max_output_bytes).map_err(|error| {
            tracing::warn!(%error, what, "cannot read an output");
            format!("the {what} left an unreadable file for the frozen statement")
        })
    }
}

impl StatementCompiler for CenterCompiler {
    fn compile(
        &self,
        environment_id: &str,
        module: &str,
        frozen: &FrozenStatement,
    ) -> Result<KProof, String> {
        // Lean gives a file read from stdin this name and no other.
        if module != SUBMISSION_MODULE {
            return Err("the frozen statement cannot be compiled under this module name".into());
        }
        let Some(install) = self.installs.get(environment_id) else {
            return Err("the center has no Lean installation for this environment".into());
        };
        let key = self.key(install, environment_id, &frozen.source);
        if let Some(found) = self.cached(&key) {
            return Ok(found);
        }
        let _turn = self.wait_for_turn()?;
        // Another thread may have finished the same statement in the meantime.
        if let Some(found) = self.cached(&key) {
            return Ok(found);
        }
        let proof = self.build(install, environment_id, &frozen.source)?;
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, proof.clone());
        Ok(proof)
    }
}

/// Reference-counted on-disk handle for one `--incr-header-save` snapshot pair.
/// Unlinks `.snap` and `.snap.deps` only when the last `Arc` drops (after eviction AND after
/// every active compilation reading it has exited), eliminating TOCTOU use-after-delete races.
struct HeaderSnapHandle {
    snap_path: PathBuf,
    deps_path: PathBuf,
}

impl Drop for HeaderSnapHandle {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.snap_path);
        let _ = fs::remove_file(&self.deps_path);
    }
}

enum LookupAction {
    Hit(Arc<HeaderSnapHandle>),
    Build,
    Skip,
}

/// Bounded LRU + single-flight cache of verified center-built `--incr-header-save` snapshots,
/// keyed by install identity, environment, module, sandbox budget, Lean arguments and exact imports.
struct HeaderSnapshotCache {
    limit: usize,
    clock: u64,
    /// Bounded 2-hit admission table (`key -> (count, last_clock)`), capped at `MAX_HEADER_SEEN_KEYS`.
    seen_hits: HashMap<[u8; 32], (u32, u64)>,
    /// Keys currently being compiled into a snapshot (single-flight deduplication).
    in_flight: HashSet<[u8; 32]>,
    entries: HashMap<[u8; 32], (Arc<HeaderSnapHandle>, u64)>,
}

impl HeaderSnapshotCache {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            clock: 0,
            seen_hits: HashMap::new(),
            in_flight: HashSet::new(),
            entries: HashMap::new(),
        }
    }

    fn lookup_or_claim(&mut self, key: [u8; 32]) -> LookupAction {
        if self.limit == 0 {
            return LookupAction::Skip;
        }
        self.clock += 1;
        if let Some((handle, used)) = self.entries.get_mut(&key) {
            *used = self.clock;
            return LookupAction::Hit(Arc::clone(handle));
        }
        if self.in_flight.contains(&key) {
            return LookupAction::Skip;
        }
        if !self.seen_hits.contains_key(&key) && self.seen_hits.len() >= MAX_HEADER_SEEN_KEYS {
            if let Some(oldest) = self
                .seen_hits
                .iter()
                .min_by_key(|(_, (_, last))| *last)
                .map(|(k, _)| *k)
            {
                self.seen_hits.remove(&oldest);
            }
        }
        let (count, last) = self.seen_hits.entry(key).or_insert((0, 0));
        *count = count.saturating_add(1);
        *last = self.clock;
        if *count >= 2 {
            self.in_flight.insert(key);
            LookupAction::Build
        } else {
            LookupAction::Skip
        }
    }

    fn finish_build(&mut self, key: [u8; 32], built: Option<Arc<HeaderSnapHandle>>) {
        self.in_flight.remove(&key);
        let Some(handle) = built else {
            return;
        };
        if self.limit == 0 || self.entries.contains_key(&key) {
            return;
        }
        while self.entries.len() >= self.limit {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| *k);
            let Some(oldest) = oldest else { break };
            self.entries.remove(&oldest);
        }
        self.clock += 1;
        self.entries.insert(key, (handle, self.clock));
    }

    fn invalidate(&mut self, key: &[u8; 32], failed: &Arc<HeaderSnapHandle>) {
        if let Some((existing, _)) = self.entries.get(key) {
            if Arc::ptr_eq(existing, failed) {
                self.entries.remove(key);
                self.seen_hits.remove(key);
            }
        }
    }
}

/// RAII guard guaranteeing `HeaderSnapshotCache::in_flight` is always cleared on error or panic.
struct InFlightGuard<'a> {
    cache: &'a Mutex<HeaderSnapshotCache>,
    key: [u8; 32],
    active: bool,
}

impl<'a> InFlightGuard<'a> {
    fn new(cache: &'a Mutex<HeaderSnapshotCache>, key: [u8; 32]) -> Self {
        Self {
            cache,
            key,
            active: true,
        }
    }

    fn complete(mut self, built: Option<Arc<HeaderSnapHandle>>) {
        self.active = false;
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finish_build(self.key, built);
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .finish_build(self.key, None);
        }
    }
}

fn is_plain_lean_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|seg| {
            let mut chars = seg.chars();
            let Some(first) = chars.next() else {
                return false;
            };
            (first.is_ascii_alphabetic() || first == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'')
        })
}

/// Masks Lean `--` line comments, nested `/- ... -/` block comments, and `"..."` string literals
/// with spaces (preserving `\n`) so Phase 2 can reliably detect any post-header `import` directive
/// without false positives from commented-out text. Returns `None` on unbalanced block comments.
fn mask_lean_comments_and_strings(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
                continue;
            }
            if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
                continue;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push_str("  ");
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            in_line_comment = true;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            block_depth = 1;
            // In Lean 4, `/--` (docstring opener) consumes 3 bytes so `/--/` is NOT closed.
            if i + 2 < bytes.len() && bytes[i + 2] == b'-' {
                out.push_str("   ");
                i += 3;
            } else {
                out.push_str("  ");
                i += 2;
            }
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(' ');
            i += 1;
            continue;
        }
        let ch = text[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    (block_depth == 0).then_some(out)
}

/// Strictly extracts a pure, contiguous leading `import <Module>` header eligible for Lean 4.36.0
/// `--incr-load` fast-path reuse (zero fallback penalty).
///
/// Lean 4.36.0's incremental header reuse requires byte-exact header trivia matching the `.snap`:
/// leading BOM, leading blank lines or comments, `prelude`/`module`, blank lines or comments
/// between imports, duplicate imports, or non-plain modifiers (`public`/`meta`/`all`) trigger a
/// silent fallback that is ~1.8x slower and uses ~2x RAM. All such inputs safely return `None`
/// (plain cold compile), and Phase 2 scans the comment-masked tail to reject any split `import`
/// header (preventing truncated-prefix mismatch).
fn extract_import_header(source: &str) -> Option<String> {
    if source.is_empty() || source.starts_with('\u{feff}') {
        return None;
    }
    let mut header = String::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut count = 0usize;
    let mut body_offset = source.len();
    let mut offset = 0usize;

    for raw_line in source.split_inclusive('\n') {
        let line = raw_line
            .strip_suffix('\n')
            .unwrap_or(raw_line)
            .strip_suffix('\r')
            .unwrap_or_else(|| raw_line.strip_suffix('\n').unwrap_or(raw_line));
        if let Some(rest) = line.strip_prefix("import ") {
            if !is_plain_lean_module_name(rest) || !seen.insert(rest) {
                return None;
            }
            header.push_str("import ");
            header.push_str(rest);
            header.push('\n');
            count += 1;
            offset += raw_line.len();
        } else {
            body_offset = offset;
            break;
        }
    }
    if count == 0 {
        return None;
    }

    // Phase 2: Verify no further top-level `import` directive appears after a blank line or
    // comment (which would mean this header was truncated and would mismatch a clean `.snap`).
    let tail = &source[body_offset..];
    let masked_tail = mask_lean_comments_and_strings(tail)?;
    for line in masked_tail.split('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("import ")
            || trimmed.starts_with("import\t")
            || trimmed == "import"
            || trimmed.starts_with("public import")
            || trimmed.starts_with("meta import")
        {
            return None;
        }
    }

    Some(header)
}

/// Opens a sandbox-written file with `O_NOFOLLOW` / regular-file checks, streams at most `limit`
/// non-empty bytes into `tmp`, makes it read-only, fsyncs it, and atomically renames `tmp -> dst`.
fn copy_regular_atomic_readonly(src: &Path, tmp: &Path, dst: &Path, limit: u64) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if !fs::symlink_metadata(src)?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let src_file = options.open(src)?;
    if !src_file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }

    let _ = fs::remove_file(tmp);
    let write_res: io::Result<()> = (|| {
        let mut dst_file = OpenOptions::new().write(true).create_new(true).open(tmp)?;
        let copied = io::copy(&mut src_file.take(limit.saturating_add(1)), &mut dst_file)?;
        if copied == 0 || copied > limit {
            return Err(io::Error::other("header snapshot file size out of bounds"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            dst_file.set_permissions(fs::Permissions::from_mode(0o444))?;
        }
        dst_file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(tmp, dst) {
        let _ = fs::remove_file(tmp);
        return Err(err);
    }
    Ok(())
}

/// Successful exports, bounded by their total size. Failures are not kept.
struct Cache {
    entries: HashMap<[u8; 32], (KProof, u64)>,
    bytes: usize,
    limit: usize,
    clock: u64,
}

impl Cache {
    /// Charged on top of the bytes, so that tiny entries cannot pile up either.
    const OVERHEAD: usize = 256;

    fn new(limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            limit,
            clock: 0,
        }
    }

    fn cost(proof: &KProof) -> usize {
        proof.bytes().len().saturating_add(Self::OVERHEAD)
    }

    fn get(&mut self, key: &[u8; 32]) -> Option<KProof> {
        self.clock += 1;
        let (proof, used) = self.entries.get_mut(key)?;
        *used = self.clock;
        Some(proof.clone())
    }

    fn insert(&mut self, key: [u8; 32], proof: KProof) {
        let cost = Self::cost(&proof);
        if cost > self.limit || self.entries.contains_key(&key) {
            return;
        }
        while self.bytes.saturating_add(cost) > self.limit {
            let oldest = self.entries.iter().min_by_key(|(_, (_, used))| *used);
            let Some(oldest) = oldest.map(|(key, _)| *key) else {
                break;
            };
            if let Some((gone, _)) = self.entries.remove(&oldest) {
                self.bytes -= Self::cost(&gone);
            }
        }
        self.clock += 1;
        self.bytes += cost;
        self.entries.insert(key, (proof, self.clock));
    }
}

fn head(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_LOGGED_BYTES)]).into_owned()
}

/// Creates the directory if needed and removes leftovers with `prefix`.
pub(crate) fn prepare_work_dir(work: &Path, prefix: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(work)?;
    let work = resolved(work).map_err(io::Error::other)?;
    for entry in fs::read_dir(&work)? {
        let entry = entry?;
        let ours = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(prefix));
        if ours && entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(work)
}

/// Creates the directory if needed and removes leftovers of this module.
fn prepare_work(work: &Path) -> io::Result<PathBuf> {
    prepare_work_dir(work, WORK_PREFIX)
}

/// Reads a file that sandboxed code wrote. Links, special and oversized files are refused.
fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // Elsewhere there is no O_NOFOLLOW, so look at the entry itself first.
    #[cfg(not(unix))]
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("file is too large"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
