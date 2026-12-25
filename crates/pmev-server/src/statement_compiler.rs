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

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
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
const OLEAN: &str = "statement.olean";
const KPROOF: &str = "statement.kproof";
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
    /// Also given to Lean itself as `-M`.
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
        }
    }
}

pub struct CenterCompiler {
    installs: BTreeMap<String, Arc<LeanInstall>>,
    work: PathBuf,
    limits: CompilerLimits,
    sandbox: Box<dyn Runner>,
    stop: Arc<AtomicBool>,
    running: Mutex<usize>,
    turn: Condvar,
    cache: Mutex<Cache>,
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
        Ok(Self {
            installs,
            work,
            cache: Mutex::new(Cache::new(limits.cache_bytes)),
            limits,
            sandbox,
            stop,
            running: Mutex::new(0),
            turn: Condvar::new(),
        })
    }

    fn lean_args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = LEAN_OPTIONS.iter().map(Into::into).collect();
        args.extend([
            "-M".into(),
            (self.limits.memory_bytes / MIB).to_string().into(),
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

    fn wait_for_turn(&self) -> Result<Turn<'_>, String> {
        let ends = Instant::now() + self.limits.queue_timeout;
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        while *running >= self.limits.parallel {
            if self.stop.load(Ordering::Relaxed) {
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
        Ok(Turn(self))
    }

    fn build(&self, install: &LeanInstall, source: &str) -> Result<KProof, String> {
        let io = |error: io::Error| {
            tracing::warn!(%error, "cannot prepare a frozen statement");
            "cannot prepare the compilation of the frozen statement".to_owned()
        };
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

        let olean = self.run(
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
        )?;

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
        let proof = self.build(install, &frozen.source)?;
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, proof.clone());
        Ok(proof)
    }
}

struct Turn<'a>(&'a CenterCompiler);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut running = self
            .0
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *running -= 1;
        self.0.turn.notify_one();
    }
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
