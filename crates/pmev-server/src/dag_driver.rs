//! DAG-L2 center compiler, D39 full-closure reviewer, and crash-safe auto-driver.
//!
//! Closes items 1, 2, 4, and 7 of `docs/DAG_L2.md` in accordance with decisions D28, D29,
//! D30, and D39:
//!
//! - [`SandboxDagCompiler`] compiles `definitions` modules, `axiom`-only proof seals, and
//!   frozen statements inside the center sandbox with read-only upstream `.olean` paths in
//!   `LEAN_PATH`, exporting raw `.kproof` bytes via `kproof-export` and verifying that every
//!   seal's exported type digests match the verified proof theorems.
//! - [`ArbiterDagClosureReviewer`] enforces D39: synthesizes an axiom-free full closure via
//!   `pmev_arbiter::dag_closure::{assemble, merge}`, enforces the 256 MiB center review
//!   ceiling (`MAX_KPROOF_BYTES`), builds the statement lock strictly from center-compiled
//!   raw definition `.kproof` files (`Frozen::from_kproofs`, never from the synthesized
//!   closure), and requires both `sieve` and official `kproof-replay` to accept the exact
//!   locked bytes with an empty `assumed` set and only standard kernel axioms.
//! - [`DagDriver`] drives open `lean4:dag-l2` jobs from persisted `Progress` and atomic
//!   on-disk artifacts (`<state_dir>/dag/<lane>/<request_sha256>/`), preserving crash-safe
//!   write ordering (`artifacts -> seal -> save_dag -> conclude_dag_module`), enforcing D29
//!   overall deadlines from the first started module, and signing receipts exclusively for
//!   `lean4:dag-l2` (never for internal `lean4:dag-module` jobs).

mod dispatch;

use crate::edge_api::certificate_dir;
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::metrics::Metrics;
use crate::now_ms;
use crate::statement_compiler::{
    platform, prepare_work_dir, CompileGate, CompilerLimits, LeanInstall, Runner,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pmev_arbiter::dag_closure::{assemble, merge, ClosureError, ClosureModule, ModuleKind};
use pmev_arbiter::guard_v2::{guard, GuardInput, ALLOWED_AXIOMS, LEAN_OPTIONS};
use pmev_arbiter::kernel_pool::{
    KProof, KProofError, KernelFailure, KernelFailureKind, KernelPool, StagedProof, Staging,
};
use pmev_arbiter::official_replay::{ReplayFailure, ReplayPool};
use pmev_arbiter::receipt_signer::{receipt_worker_id, ReceiptSigner, SignerError};
use pmev_arbiter::statement_lock::{Frozen, LockError};
use pmev_contract::edge_v2::{SourceModule, MAX_EDGE_SOURCE_BYTES};
use pmev_contract::kproof_meta::dag::{Constant, KproofDag, Name};
use pmev_contract::kproof_meta::{MAX_KPROOF_BYTES, SUBMISSION_MODULE};
use pmev_contract::lane::valid_module_name;
use pmev_contract::pm_v1::{
    is_valid_identifier, is_valid_sha256_hex, is_valid_worker_id, sanitize_detail, FailureClass,
    InternalJobState, LeanPayload, Outcome, Receipt, Request,
};
use pmev_contract::tier::MemoryTier;
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{ExecReport, KillReason, SandboxError, Termination};
use pmev_scheduler::dag_l2::{
    module_payload, module_task_id, Certificate, DagOutcome, Module, Order, Plan, Progress,
    ProgressError, Role, DAG_CAPABILITY, MODULE_CAPABILITY,
};
use pmev_store::{
    CentralAttempt, CompletionStatus, JobRecord, JobSchedule, LeaseRecord, LeaseState, NewJob,
    Store, StoreError, SubmitOutcome, Verdict,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{watch, Notify};

/// Default overall DAG deadline from the first started module (24 hours, per D29).
pub const DEFAULT_DAG_DEADLINE_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum open DAGs inspected per pass by default.
pub const DEFAULT_MAX_OPEN_DAGS_PER_PASS: u32 = 64;
/// Default poll interval used by [`DagDriver::run`].
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Default canonical worker identity used when settling `lean4:dag-l2` receipts.
pub const DEFAULT_CANONICAL_WORKER_ID: &str = "dag-center";

const WORK_PREFIX: &str = "pmev-dag-compile-";
const OLEAN_OUT: &str = "module.olean";
const OLEAN_SERVER_OUT: &str = "module.olean.server";
const OLEAN_PRIVATE_OUT: &str = "module.olean.private";
const KPROOF_OUT: &str = "module.kproof";
const MAX_LOGGED_BYTES: usize = 2_000;
const MAX_SAVED_SAMPLES: usize = 32;
const MAX_DIR_DEPTH: usize = 32;
const MAX_META_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EDGE_SOURCE_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_REJECTIONS: usize = 1_024;
const ZSTD_LEVEL: i32 = 3;
const CLOSURE_LIMIT_DETAIL: &str = "closure exceeds 256 MiB center review limit";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

/// Strictly partitioned center compilation errors (`docs/DAG_L2.md` §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// Lean deterministically rejected the source (clean exit 1 with elaboration errors).
    SourceRejected(String),
    /// Sandbox or Lean hit memory, output-size, scratch, heartbeat, recursion, or time limit.
    ResourceLimit(String),
    /// No deterministic answer was obtained (missing install, sandbox error, import failure,
    /// exporter failure, seal digest mismatch, or crash).
    Inconclusive(String),
    /// The server is shutting down; callers must stop cleanly without mutating durable state.
    Shutdown,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceRejected(detail) => write!(f, "source rejected: {detail}"),
            Self::ResourceLimit(detail) => write!(f, "resource limit: {detail}"),
            Self::Inconclusive(detail) => write!(f, "inconclusive compilation: {detail}"),
            Self::Shutdown => write!(f, "server is shutting down"),
        }
    }
}

impl std::error::Error for CompileError {}

#[derive(Debug)]
pub enum DagDriverError {
    Config(&'static str),
    Store(StoreError),
    Signer(SignerError),
    Io(String, io::Error),
    CorruptArtifact(String),
}

impl fmt::Display for DagDriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(why) => write!(f, "invalid DAG driver configuration: {why}"),
            Self::Store(err) => write!(f, "DAG store error: {err}"),
            Self::Signer(err) => write!(f, "DAG receipt signer error: {err}"),
            Self::Io(context, err) => write!(f, "{context}: {err}"),
            Self::CorruptArtifact(why) => write!(f, "corrupt DAG artifact: {why}"),
        }
    }
}

impl std::error::Error for DagDriverError {}

impl From<StoreError> for DagDriverError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<SignerError> for DagDriverError {
    fn from(err: SignerError) -> Self {
        Self::Signer(err)
    }
}

// ---------------------------------------------------------------------------
// Part 1: Center DAG compiler (`DagCompiler` + `SandboxDagCompiler`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DefinitionCompileRequest {
    pub environment_id: String,
    pub module_name: String,
    /// Complete Lean source with manifest-generated `import` header.
    pub assembled_source: String,
    /// Read-only directories holding center-compiled upstream `.olean` trees.
    pub upstream_olean_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledModule {
    /// Relative module paths (e.g. `Big/Defs.olean` and optional `.olean.server`/`.olean.private`)
    /// mapped to their exact compiled bytes.
    pub olean_files: BTreeMap<String, Vec<u8>>,
    /// Lowercase hex BLAKE3 digest of the primary public `.olean` file.
    pub public_olean_blake3: String,
    /// Raw `.kproof` exported directly from the center-compiled `.olean`.
    pub raw_kproof_bytes: Vec<u8>,
    /// Complete Lean source to ship to downstream edge workers via [`SourceModule`].
    pub source_for_edge: String,
}

impl CompiledModule {
    /// Encodes the compiled definition source as an `edge_v2` [`SourceModule`].
    pub fn to_source_module(&self, module_name: &str) -> Result<SourceModule, String> {
        encode_source_module(
            module_name,
            &self.source_for_edge,
            &self.public_olean_blake3,
        )
    }
}

#[derive(Debug, Clone)]
pub struct SealCompileRequest {
    pub environment_id: String,
    pub module_name: String,
    pub imports: BTreeSet<String>,
    pub deps: Vec<String>,
    pub signatures: Vec<String>,
    /// Verified theorem type digests (`constant_name -> 64-hex SHA-256`) from D39 review.
    pub expected_theorem_type_digests: BTreeMap<String, String>,
    /// Read-only directories holding center-compiled upstream `.olean` trees.
    pub upstream_olean_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSeal {
    /// Relative module paths (e.g. `Big/A.olean` and optional sidecars) mapped to bytes.
    pub olean_files: BTreeMap<String, Vec<u8>>,
    /// Lowercase hex BLAKE3 digest of the primary public `.olean` file.
    pub public_olean_blake3: String,
    /// Raw `.kproof` exported from the center-compiled seal `.olean`, used by
    /// `dag_closure::assemble` for downstream proof modules.
    pub seal_kproof_bytes: Vec<u8>,
    /// Axiom-only Lean source shipped to downstream edge workers via [`SourceModule`].
    pub seal_source: String,
    /// Verified theorem signature digests extracted from `seal_kproof_bytes`.
    pub theorem_type_digests: BTreeMap<String, String>,
}

impl CompiledSeal {
    /// Encodes the generated seal source as an `edge_v2` [`SourceModule`].
    pub fn to_source_module(&self, module_name: &str) -> Result<SourceModule, String> {
        encode_source_module(module_name, &self.seal_source, &self.public_olean_blake3)
    }
}

#[derive(Debug, Clone)]
pub struct StatementCompileRequest {
    pub environment_id: String,
    /// The same Lean module path used for the edge proof, from the center's plan.
    pub module_name: String,
    /// Complete frozen statement source (`FrozenStatement::source`).
    pub frozen_source: String,
    /// Read-only directories holding center-compiled upstream `.olean` trees.
    pub upstream_olean_dirs: Vec<PathBuf>,
}

/// Compiles DAG `definitions` modules, `axiom`-only proof seals, and frozen statements at
/// the center. Implementations run in the sandbox in production and can be replaced by
/// deterministic fakes in unit/integration tests.
pub trait DagCompiler: Send + Sync {
    fn compile_definition(
        &self,
        req: DefinitionCompileRequest,
    ) -> Result<CompiledModule, CompileError>;

    fn compile_seal(&self, req: SealCompileRequest) -> Result<CompiledSeal, CompileError>;

    fn compile_statement(&self, req: StatementCompileRequest) -> Result<Vec<u8>, CompileError>;
}

/// Center-side sandboxed Lean compiler & `kproof-export` runner for DAG-L2 modules.
pub struct SandboxDagCompiler {
    installs: BTreeMap<String, Arc<LeanInstall>>,
    work: PathBuf,
    limits: CompilerLimits,
    sandbox: Box<dyn Runner>,
    stop: Arc<AtomicBool>,
    gate: Arc<CompileGate>,
}

struct ExportedBuild {
    olean_files: BTreeMap<String, Vec<u8>>,
    public_olean_blake3: String,
    raw_kproof_bytes: Vec<u8>,
}

impl SandboxDagCompiler {
    pub fn start(
        installs: BTreeMap<String, Arc<LeanInstall>>,
        work: &Path,
        limits: CompilerLimits,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let sandbox = platform::Sandbox::new().map_err(|err| err.to_string())?;
        for install in installs.values() {
            for dir in install
                .compile_reads()
                .iter()
                .chain([&install.exporter_dir().to_path_buf()])
            {
                platform::allow_reading(dir).map_err(|err| err.to_string())?;
            }
        }
        Self::with_runner(installs, work, limits, stop, Box::new(sandbox))
    }

    pub(crate) fn with_runner(
        installs: BTreeMap<String, Arc<LeanInstall>>,
        work: &Path,
        limits: CompilerLimits,
        stop: Arc<AtomicBool>,
        sandbox: Box<dyn Runner>,
    ) -> Result<Self, String> {
        if installs.is_empty() || limits.parallel == 0 || limits.threads == 0 {
            return Err("the DAG compiler needs an installation, slot, and thread".into());
        }
        let work = prepare_work_dir(work, WORK_PREFIX)
            .map_err(|err| format!("DAG compiler work directory: {err}"))?;
        Ok(Self {
            installs,
            work,
            gate: CompileGate::new(limits.parallel),
            limits,
            sandbox,
            stop,
        })
    }

    fn lean_args(&self, named_source: Option<(&Path, &Path)>) -> Vec<OsString> {
        let mut args: Vec<OsString> = LEAN_OPTIONS.iter().map(Into::into).collect();
        args.extend([
            "-M".into(),
            pmev_sandbox::limits::lean_rss_limit_mb(self.limits.memory_bytes / MIB)
                .to_string()
                .into(),
            "-j".into(),
            self.limits.threads.to_string().into(),
        ]);
        if let Some((src_root, src_file)) = named_source {
            // Audit MEDIUM #12: compile named DAG modules from `<src_root>/<rel_base>.lean`
            // with `-R <src_root>` so private helper names are scoped to the module name
            // (`_private.<Module>.0.*`) instead of colliding under `_private._stdin.0.*`.
            args.extend([
                "-R".into(),
                src_root.as_os_str().to_os_string(),
                "--json".into(),
                "-o".into(),
                OLEAN_OUT.into(),
                src_file.as_os_str().to_os_string(),
            ]);
        } else {
            args.extend([
                "--stdin".into(),
                "--json".into(),
                "-o".into(),
                OLEAN_OUT.into(),
            ]);
        }
        args
    }

    /// Share the memory budget with statement compilation and canary generation.
    pub(crate) fn with_compile_gate(mut self, gate: Arc<CompileGate>) -> Self {
        self.gate = gate;
        self
    }

    /// Compiles `source` in the sandbox with `upstream_olean_dirs` staged read-only in
    /// `LEAN_PATH`, then runs `kproof-export` in a second sandbox.
    ///
    /// When `named_module` is `Some((module_name, rel_base))`, Lean compiles from a read-only
    /// `<src>/<rel_base>.lean` with `-R <src>` and exports under `module_name` so private
    /// helpers across distinct `definitions` modules never collide under `_stdin`.
    fn compile_and_export(
        &self,
        environment_id: &str,
        named_module: Option<(&str, &str)>,
        source: &str,
        upstream_olean_dirs: &[PathBuf],
        forbid_sorry: bool,
    ) -> Result<ExportedBuild, CompileError> {
        let Some(install) = self.installs.get(environment_id) else {
            return Err(CompileError::Inconclusive(
                "the center has no Lean installation for this environment".into(),
            ));
        };
        if self.stop.load(Ordering::Relaxed) {
            return Err(CompileError::Shutdown);
        }
        let _turn = self
            .gate
            .acquire(self.limits.queue_timeout, &self.stop)
            .map_err(|_| {
                if self.stop.load(Ordering::Relaxed) {
                    CompileError::Shutdown
                } else {
                    CompileError::ResourceLimit(
                        "no free center compilation slot before queue timeout".into(),
                    )
                }
            })?;
        let io_err = |what: &str, err: io::Error| {
            tracing::warn!(%err, what, "DAG center compiler workspace error");
            CompileError::Inconclusive(format!("cannot prepare {what}"))
        };
        let job = tempfile::Builder::new()
            .prefix(WORK_PREFIX)
            .tempdir_in(&self.work)
            .map_err(|err| io_err("compile workspace", err))?;
        let mk = |name: &str| {
            let path = job.path().join(name);
            fs::create_dir(&path).map(|()| path)
        };
        let compile_dir = mk("compile").map_err(|err| io_err("compile directory", err))?;
        let handover = mk("handover").map_err(|err| io_err("handover directory", err))?;
        let export_dir = mk("export").map_err(|err| io_err("export directory", err))?;

        let mut read_only = install.compile_reads().to_vec();
        let lean_path = if upstream_olean_dirs.is_empty() {
            install.lean_path().to_os_string()
        } else {
            let upstream_view = mk("upstream").map_err(|err| io_err("upstream directory", err))?;
            stage_upstream_oleans(
                &upstream_view,
                upstream_olean_dirs,
                self.limits.max_output_bytes,
            )?;
            platform::allow_reading(&upstream_view).map_err(|err| {
                tracing::warn!(%err, "cannot grant read-only access to upstream olean view");
                CompileError::Inconclusive("cannot mount upstream artifacts read-only".into())
            })?;
            read_only.push(upstream_view.clone());
            join_lean_path(&upstream_view, install.lean_path())?
        };

        let (named_source, stdin) = if let Some((_, rel_base)) = named_module {
            let src_dir = mk("src").map_err(|err| io_err("source directory", err))?;
            let rel_lean = format!("{rel_base}.lean");
            validate_rel_path(&rel_lean)
                .map_err(|err| CompileError::Inconclusive(format!("invalid source path: {err}")))?;
            let src_file = src_dir.join(&rel_lean);
            write_atomic_nested(&src_dir, &src_file, source.as_bytes())
                .map_err(|err| io_err("module source file", err))?;
            platform::allow_reading(&src_dir).map_err(|err| {
                tracing::warn!(%err, "cannot grant read-only access to module source dir");
                CompileError::Inconclusive("cannot mount module source read-only".into())
            })?;
            read_only.push(src_dir.clone());
            (Some((src_dir, src_file)), Vec::new())
        } else {
            (None, source.as_bytes().to_vec())
        };

        let mut compile_env = platform::environment(&compile_dir).map_err(|err| {
            tracing::warn!(%err, "sandbox environment setup failed");
            CompileError::Inconclusive("cannot build sandbox environment for Lean".into())
        })?;
        compile_env.insert("LEAN_PATH".into(), lean_path);

        let lean_args = self.lean_args(
            named_source
                .as_ref()
                .map(|(root, file)| (root.as_path(), file.as_path())),
        );
        let compile_spec = ExecSpec {
            program: install.lean().to_path_buf(),
            args: lean_args,
            env: compile_env,
            read_only,
            scratch: compile_dir.clone(),
            outputs: vec![
                OLEAN_OUT.into(),
                OLEAN_SERVER_OUT.into(),
                OLEAN_PRIVATE_OUT.into(),
            ],
            stdin,
        };
        let compile_report =
            self.run_sandbox("compiler", &compile_spec, self.limits.compile_timeout)?;
        classify_lean_report(&compile_report, forbid_sorry)?;

        let primary_path = PathBuf::from(OLEAN_OUT);
        if !compile_report.outputs.contains(&primary_path) {
            return Err(CompileError::Inconclusive(
                "Lean produced no .olean output".into(),
            ));
        }
        let max_bytes = self.limits.max_output_bytes;
        let primary_olean = read_regular(&compile_dir.join(OLEAN_OUT), max_bytes)
            .map_err(|err| map_output_read_error("compiler .olean", err))?;
        let public_olean_blake3 = blake3::hash(&primary_olean).to_hex().to_string();

        let mut olean_files = BTreeMap::new();
        let base_key = named_module.map_or("module", |(_, rel_base)| rel_base);
        olean_files.insert(format!("{base_key}.olean"), primary_olean.clone());

        platform::allow_reading(&handover).map_err(|err| {
            tracing::warn!(%err, "cannot grant read-only access to handover directory");
            CompileError::Inconclusive("cannot prepare export handover".into())
        })?;
        let handover_olean = handover.join(OLEAN_OUT);
        fs::write(&handover_olean, &primary_olean).map_err(|err| io_err("handover .olean", err))?;

        for (out_name, suffix) in [
            (OLEAN_SERVER_OUT, ".olean.server"),
            (OLEAN_PRIVATE_OUT, ".olean.private"),
        ] {
            if compile_report.outputs.contains(&PathBuf::from(out_name)) {
                let sidecar = read_regular(&compile_dir.join(out_name), max_bytes)
                    .map_err(|err| map_output_read_error(out_name, err))?;
                fs::write(handover.join(out_name), &sidecar)
                    .map_err(|err| io_err(out_name, err))?;
                olean_files.insert(format!("{base_key}{suffix}"), sidecar);
            }
        }

        let mut export_env = platform::environment(&export_dir).map_err(|err| {
            tracing::warn!(%err, "sandbox environment setup failed for exporter");
            CompileError::Inconclusive("cannot build sandbox environment for exporter".into())
        })?;
        export_env.insert("LEAN_ABORT_ON_PANIC".into(), "1".into());
        let export_module_name = named_module.map_or(SUBMISSION_MODULE, |(name, _)| name);
        let export_spec = ExecSpec {
            program: install.exporter().to_path_buf(),
            args: vec![
                export_module_name.into(),
                handover_olean.into(),
                KPROOF_OUT.into(),
            ],
            env: export_env,
            read_only: vec![install.exporter_dir().to_path_buf(), handover],
            scratch: export_dir.clone(),
            outputs: vec![KPROOF_OUT.into()],
            stdin: Vec::new(),
        };
        let export_report =
            self.run_sandbox("exporter", &export_spec, self.limits.export_timeout)?;
        classify_exporter_report(&export_report)?;
        if !export_report.outputs.contains(&PathBuf::from(KPROOF_OUT)) {
            return Err(CompileError::Inconclusive(
                "kproof-export wrote no output file".into(),
            ));
        }
        let kproof_limit = self.limits.max_output_bytes.min(MAX_KPROOF_BYTES);
        let raw_kproof_bytes = read_regular(&export_dir.join(KPROOF_OUT), kproof_limit)
            .map_err(|err| map_output_read_error("exported .kproof", err))?;
        KProof::from_bytes(raw_kproof_bytes.clone()).map_err(|err| {
            tracing::warn!(%err, "kproof-export wrote an invalid .kproof");
            CompileError::Inconclusive(format!("exporter wrote an unusable .kproof: {err}"))
        })?;
        Ok(ExportedBuild {
            olean_files,
            public_olean_blake3,
            raw_kproof_bytes,
        })
    }

    fn run_sandbox(
        &self,
        what: &str,
        spec: &ExecSpec,
        wall: Duration,
    ) -> Result<ExecReport, CompileError> {
        let mut limits = Limits::new(self.limits.memory_bytes, wall);
        limits.max_file_bytes = self.limits.max_output_bytes;
        limits.scratch_bytes = self.limits.max_output_bytes.saturating_add(MIB);
        if !platform::MEASURES_PRESSURE {
            limits.watchdog.pressure = None;
        }
        self.sandbox.run(spec, &limits, &self.stop).map_err(|err| {
            tracing::warn!(%err, what, "sandbox failure during DAG compilation");
            match err {
                SandboxError::InsufficientMemory { .. } => {
                    CompileError::ResourceLimit(format!("insufficient memory to run {what}"))
                }
                _ => CompileError::Inconclusive(format!("sandbox could not run {what}")),
            }
        })
    }
}

impl DagCompiler for SandboxDagCompiler {
    fn compile_definition(
        &self,
        req: DefinitionCompileRequest,
    ) -> Result<CompiledModule, CompileError> {
        let rel_base = module_relative_base(&req.module_name)?;
        let built = self.compile_and_export(
            &req.environment_id,
            Some((&req.module_name, &rel_base)),
            &req.assembled_source,
            &req.upstream_olean_dirs,
            true,
        )?;
        // Definitions modules must not declare axioms, unsafe/partial defs, or use sorry.
        verify_definitions_kproof(&built.raw_kproof_bytes)?;
        Ok(CompiledModule {
            olean_files: built.olean_files,
            public_olean_blake3: built.public_olean_blake3,
            raw_kproof_bytes: built.raw_kproof_bytes,
            source_for_edge: req.assembled_source,
        })
    }

    fn compile_seal(&self, req: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
        let rel_base = module_relative_base(&req.module_name)?;
        let seal_source = generate_seal_source(&req.imports, &req.deps, &req.signatures)?;
        let built = self.compile_and_export(
            &req.environment_id,
            Some((&req.module_name, &rel_base)),
            &seal_source,
            &req.upstream_olean_dirs,
            true,
        )?;
        // D30 / D39: seal axioms must match every verified proof theorem's exact type digest.
        let theorem_type_digests =
            verify_seal_kproof(&built.raw_kproof_bytes, &req.expected_theorem_type_digests)?;
        Ok(CompiledSeal {
            olean_files: built.olean_files,
            public_olean_blake3: built.public_olean_blake3,
            seal_kproof_bytes: built.raw_kproof_bytes,
            seal_source,
            theorem_type_digests,
        })
    }

    fn compile_statement(&self, req: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
        let rel_base = module_relative_base(&req.module_name)?;
        let built = self.compile_and_export(
            &req.environment_id,
            Some((&req.module_name, &rel_base)),
            &req.frozen_source,
            &req.upstream_olean_dirs,
            true,
        )?;
        Ok(built.raw_kproof_bytes)
    }
}

/// Converts a validated Lean module name (`Big.A.Sub`) to its slash-separated relative stem
/// (`Big/A/Sub`).
pub fn module_relative_base(module_name: &str) -> Result<String, CompileError> {
    if !valid_module_name(module_name) {
        return Err(CompileError::Inconclusive(format!(
            "invalid module name: {module_name}"
        )));
    }
    Ok(module_name.replace('.', "/"))
}

/// Extracts the fully-qualified theorem constant name from a manifest signature.
pub fn signature_constant_name(signature: &str) -> Option<&str> {
    let rest = signature.strip_prefix("theorem ")?.trim_start();
    let end = rest.find(|c: char| c.is_whitespace() || "({[⦃:".contains(c))?;
    let name = &rest[..end];
    let valid = name.len() <= 256
        && name.split('.').all(|part| {
            let mut bytes = part.bytes();
            bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'\'')
        });
    valid.then_some(name)
}

/// Generates an `axiom`-only seal Lean source for a verified proof module (`docs/DAG_L2.md`).
pub fn generate_seal_source(
    imports: &BTreeSet<String>,
    deps: &[String],
    signatures: &[String],
) -> Result<String, CompileError> {
    let mut header_names = BTreeSet::new();
    for name in imports.iter().chain(deps) {
        if !valid_module_name(name) {
            return Err(CompileError::Inconclusive(format!(
                "invalid import in seal module: {name}"
            )));
        }
        header_names.insert(name.as_str());
    }
    if header_names.is_empty() {
        return Err(CompileError::Inconclusive(
            "seal module has no imports or dependencies".into(),
        ));
    }
    if signatures.is_empty() {
        return Err(CompileError::Inconclusive(
            "seal module has no signatures".into(),
        ));
    }
    let mut out = String::new();
    for name in header_names {
        out.push_str("import ");
        out.push_str(name);
        out.push('\n');
    }
    for sig in signatures {
        let Some(rest) = sig.strip_prefix("theorem ") else {
            return Err(CompileError::Inconclusive(
                "seal signature does not start with theorem".into(),
            ));
        };
        if signature_constant_name(sig).is_none() {
            return Err(CompileError::Inconclusive(
                "seal signature has an invalid theorem name".into(),
            ));
        }
        out.push_str("axiom ");
        out.push_str(rest);
        out.push('\n');
    }
    Ok(out)
}

/// Verifies that a compiled `definitions` `.kproof` has no axioms, unsafe declarations, or `sorry`.
fn verify_definitions_kproof(bytes: &[u8]) -> Result<(), CompileError> {
    let dag = KproofDag::parse(bytes)
        .map_err(|err| CompileError::Inconclusive(format!("definitions .kproof invalid: {err}")))?;
    for constant in dag.constants() {
        if constant.is_axiom() {
            return Err(CompileError::SourceRejected(format!(
                "definitions module declares axiom {}",
                dag.display(constant.name)
            )));
        }
        if !constant.is_safe() {
            return Err(CompileError::SourceRejected(format!(
                "definitions module declares unsafe or partial {}",
                dag.display(constant.name)
            )));
        }
    }
    if let Some(sorry) = dag.find_name(&[Name::Str(0, "sorryAx")]) {
        if dag.referenced_names().contains(&sorry) {
            return Err(CompileError::SourceRejected(
                "definitions module uses sorry".into(),
            ));
        }
    }
    Ok(())
}

/// Verifies that a compiled seal `.kproof` declares every expected theorem as a safe `axiom`
/// with the exact signature digest produced by D39 review (and declares no extra axioms).
pub fn verify_seal_kproof(
    seal_kproof_bytes: &[u8],
    expected_digests: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, CompileError> {
    if expected_digests.is_empty() {
        return Err(CompileError::Inconclusive(
            "seal verification requires at least one expected theorem digest".into(),
        ));
    }
    let dag = KproofDag::parse(seal_kproof_bytes)
        .map_err(|err| CompileError::Inconclusive(format!("seal .kproof invalid: {err}")))?;
    if let Some(sorry) = dag.find_name(&[Name::Str(0, "sorryAx")]) {
        if dag.referenced_names().contains(&sorry) {
            return Err(CompileError::Inconclusive(
                "compiled seal unexpectedly references sorryAx".into(),
            ));
        }
    }
    let digests = dag.digests();
    let mut matched_names = HashSet::new();
    let mut verified = BTreeMap::new();
    for (theorem, expected) in expected_digests {
        if !is_valid_sha256_hex(expected) {
            return Err(CompileError::Inconclusive(format!(
                "invalid expected digest for theorem {theorem}"
            )));
        }
        let Some(constant) = find_exact_constant(&dag, theorem) else {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal is missing axiom {theorem}"
            )));
        };
        if !constant.is_axiom() || !constant.is_safe() {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal declaration {theorem} is not a safe axiom"
            )));
        }
        let actual = hex::encode(digests.signature(constant));
        if actual != *expected {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal type digest mismatch for {theorem}"
            )));
        }
        matched_names.insert(constant.name);
        verified.insert(theorem.clone(), actual);
    }
    for constant in dag.constants() {
        if !constant.is_safe() {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal contains unsafe declaration {}",
                dag.display(constant.name)
            )));
        }
        if constant.is_axiom() && !matched_names.contains(&constant.name) {
            return Err(CompileError::Inconclusive(format!(
                "compiled seal contains unexpected axiom {}",
                dag.display(constant.name)
            )));
        }
    }
    Ok(verified)
}

fn find_exact_constant<'a>(dag: &'a KproofDag<'_>, dotted: &str) -> Option<&'a Constant> {
    let parts: Vec<Name<'_>> = dotted.split('.').map(|part| Name::Str(0, part)).collect();
    let id = dag.find_name(&parts)?;
    dag.constants().iter().find(|c| c.name == id)
}

#[derive(Deserialize, PartialEq, Eq)]
struct DiagnosticPos {
    line: u32,
    column: u32,
}

#[derive(Deserialize)]
struct LeanDiagnostic {
    severity: String,
    data: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    pos: Option<DiagnosticPos>,
    #[serde(rename = "endPos", default)]
    end_pos: Option<DiagnosticPos>,
}

impl LeanDiagnostic {
    fn is_error(&self) -> bool {
        self.severity == "error"
    }

    fn is_import_failure(&self) -> bool {
        if !self.is_error() {
            return false;
        }
        let at_header =
            self.pos == Some(DiagnosticPos { line: 1, column: 0 }) && self.end_pos.is_none();
        let lower = self.data.to_ascii_lowercase();
        at_header
            || lower.contains("unknown module prefix ")
            || lower.contains("object file ")
            || lower.contains("failed to open")
            || lower.contains("failed to read")
            || lower.starts_with("import ")
    }

    fn is_resource_limit(&self) -> bool {
        let lower = self.data.to_ascii_lowercase();
        [
            "excessive memory consumption detected",
            "(deterministic) timeout",
            "maximum number of heartbeats",
            "maximum recursion depth",
            "lean::memory_exception",
            "std::bad_alloc",
            "stack overflow",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    }

    fn is_internal_error(&self) -> bool {
        let lower = self.data.to_ascii_lowercase();
        lower.contains("system error") || lower.contains("internal exception")
    }

    fn uses_sorry(&self) -> bool {
        self.kind == "hasSorry"
            || self.data.contains("declaration uses 'sorry'")
            || self.data.contains("declaration uses `sorry`")
    }
}

fn parse_lean_diagnostics(stdout: &[u8]) -> Vec<LeanDiagnostic> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<LeanDiagnostic>(line).ok())
        .collect()
}

fn stderr_resource_limited(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        line.contains("lean::memory_exception")
            || line.contains("std::bad_alloc")
            || line.contains("excessive memory consumption detected")
    })
}

fn classify_lean_report(report: &ExecReport, forbid_sorry: bool) -> Result<(), CompileError> {
    if matches!(
        report.termination,
        Termination::Killed(KillReason::Cancelled)
    ) {
        return Err(CompileError::Shutdown);
    }
    if matches!(
        report.termination,
        Termination::Killed(KillReason::WallTimeout)
    ) {
        return Err(CompileError::ResourceLimit(
            "Lean compilation exceeded wall time limit".into(),
        ));
    }
    if report.resource_limited() {
        return Err(CompileError::ResourceLimit(
            "Lean compilation exceeded sandbox resource limit".into(),
        ));
    }
    if report.stdout.truncated || report.stderr.truncated {
        return Err(CompileError::ResourceLimit(
            "Lean compiler diagnostics exceeded output limit".into(),
        ));
    }
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    if stderr_resource_limited(&stderr) {
        return Err(CompileError::ResourceLimit(
            "Lean aborted due to memory exhaustion".into(),
        ));
    }
    let diagnostics = parse_lean_diagnostics(&report.stdout.bytes);
    if let Some(res) = diagnostics.iter().find(|d| d.is_resource_limit()) {
        return Err(CompileError::ResourceLimit(
            sanitize_detail(res.data.trim()).unwrap_or_else(|| "Lean resource limit".into()),
        ));
    }
    if let Some(imp) = diagnostics
        .iter()
        .find(|d| d.is_import_failure() || d.is_internal_error())
    {
        return Err(CompileError::Inconclusive(
            sanitize_detail(imp.data.trim()).unwrap_or_else(|| "Lean import/system error".into()),
        ));
    }
    match report.termination {
        Termination::Exited(0) => {
            if let Some(err) = diagnostics.iter().find(|d| d.is_error()) {
                return Err(CompileError::Inconclusive(
                    sanitize_detail(err.data.trim())
                        .unwrap_or_else(|| "Lean exited 0 with error diagnostics".into()),
                ));
            }
            if forbid_sorry && diagnostics.iter().any(LeanDiagnostic::uses_sorry) {
                return Err(CompileError::SourceRejected("module contains sorry".into()));
            }
            Ok(())
        }
        Termination::Exited(1) => {
            let errors: Vec<&str> = diagnostics
                .iter()
                .filter(|d| d.is_error())
                .map(|d| d.data.trim())
                .filter(|text| !text.is_empty())
                .collect();
            if errors.is_empty() {
                tracing::warn!(
                    stdout = %head(&report.stdout.bytes),
                    stderr = %head(&report.stderr.bytes),
                    "Lean exited 1 without parseable diagnostics"
                );
                Err(CompileError::Inconclusive(
                    "Lean exited 1 without structured diagnostics".into(),
                ))
            } else {
                let joined = errors.join("\n");
                Err(CompileError::SourceRejected(
                    sanitize_detail(&joined)
                        .unwrap_or_else(|| "Lean rejected module source".into()),
                ))
            }
        }
        other => {
            tracing::warn!(
                termination = ?other,
                stdout = %head(&report.stdout.bytes),
                stderr = %head(&report.stderr.bytes),
                "unexpected Lean termination during DAG compilation"
            );
            Err(CompileError::Inconclusive(format!(
                "Lean terminated unexpectedly: {other:?}"
            )))
        }
    }
}

fn classify_exporter_report(report: &ExecReport) -> Result<(), CompileError> {
    if report.success() {
        return Ok(());
    }
    tracing::warn!(
        termination = ?report.termination,
        stdout = %head(&report.stdout.bytes),
        stderr = %head(&report.stderr.bytes),
        "kproof-export did not succeed"
    );
    match report.termination {
        Termination::Killed(KillReason::Cancelled) => Err(CompileError::Shutdown),
        Termination::Killed(KillReason::WallTimeout) => Err(CompileError::ResourceLimit(
            "kproof-export exceeded wall time limit".into(),
        )),
        _ if report.resource_limited() => Err(CompileError::ResourceLimit(
            "kproof-export exceeded resource limit".into(),
        )),
        _ => Err(CompileError::Inconclusive(
            "kproof-export failed to export compiled module".into(),
        )),
    }
}

fn map_output_read_error(what: &str, err: io::Error) -> CompileError {
    if err.kind() == io::ErrorKind::FileTooLarge || err.to_string().contains("too large") {
        CompileError::ResourceLimit(format!("{what} exceeded size limit"))
    } else {
        tracing::warn!(%err, what, "cannot read sandbox output");
        CompileError::Inconclusive(format!("cannot read {what}"))
    }
}

fn stage_upstream_oleans(
    dest: &Path,
    dirs: &[PathBuf],
    max_file_bytes: u64,
) -> Result<(), CompileError> {
    for dir in dirs {
        let meta = fs::symlink_metadata(dir).map_err(|err| {
            CompileError::Inconclusive(format!("cannot inspect upstream olean dir: {err}"))
        })?;
        if !meta.is_dir() {
            return Err(CompileError::Inconclusive(
                "upstream olean path is not a regular directory".into(),
            ));
        }
        copy_olean_tree(dir, dir, dest, 0, max_file_bytes)?;
    }
    Ok(())
}

fn copy_olean_tree(
    root: &Path,
    current: &Path,
    dest: &Path,
    depth: usize,
    max_file_bytes: u64,
) -> Result<(), CompileError> {
    if depth > MAX_DIR_DEPTH {
        return Err(CompileError::Inconclusive(
            "upstream olean directory is nested too deep".into(),
        ));
    }
    let entries = fs::read_dir(current).map_err(|err| {
        CompileError::Inconclusive(format!("cannot read upstream olean directory: {err}"))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            CompileError::Inconclusive(format!("cannot list upstream olean entry: {err}"))
        })?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|err| {
            CompileError::Inconclusive(format!("cannot inspect upstream olean entry: {err}"))
        })?;
        if file_type.is_symlink() {
            return Err(CompileError::Inconclusive(
                "refusing symlink in upstream olean directory".into(),
            ));
        }
        if file_type.is_dir() {
            copy_olean_tree(root, &path, dest, depth + 1, max_file_bytes)?;
        } else if file_type.is_file() {
            let file_name = entry.file_name();
            let is_olean = file_name.to_str().is_some_and(|name| {
                name.ends_with(".olean")
                    || name.ends_with(".olean.server")
                    || name.ends_with(".olean.private")
            });
            if !is_olean {
                continue;
            }
            let rel = path.strip_prefix(root).map_err(|_| {
                CompileError::Inconclusive("upstream olean path escaped its root".into())
            })?;
            let bytes = read_regular(&path, max_file_bytes)
                .map_err(|err| map_output_read_error("upstream olean", err))?;
            let target = dest.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|err| {
                    CompileError::Inconclusive(format!(
                        "cannot create upstream olean parent: {err}"
                    ))
                })?;
            }
            if target.exists() {
                let existing = read_regular(&target, max_file_bytes)
                    .map_err(|err| map_output_read_error("staged upstream olean", err))?;
                if existing != bytes {
                    return Err(CompileError::Inconclusive(
                        "conflicting upstream olean artifact for the same module".into(),
                    ));
                }
            } else {
                fs::write(&target, &bytes).map_err(|err| {
                    CompileError::Inconclusive(format!("cannot stage upstream olean: {err}"))
                })?;
            }
        }
    }
    Ok(())
}

fn join_lean_path(extra: &Path, base: &std::ffi::OsStr) -> Result<OsString, CompileError> {
    let mut paths = vec![extra.to_path_buf()];
    paths.extend(std::env::split_paths(base));
    std::env::join_paths(paths)
        .map_err(|_| CompileError::Inconclusive("cannot join LEAN_PATH".into()))
}

fn encode_source_module(
    module_name: &str,
    source: &str,
    expected_public_olean_blake3: &str,
) -> Result<SourceModule, String> {
    if !valid_module_name(module_name) {
        return Err("invalid module name".into());
    }
    if !is_valid_sha256_hex(expected_public_olean_blake3) {
        return Err("invalid expected_public_olean_blake3".into());
    }
    if source.len() > MAX_EDGE_SOURCE_BYTES {
        return Err("module source exceeds MAX_EDGE_SOURCE_BYTES".into());
    }
    let compressed = zstd::bulk::compress(source.as_bytes(), ZSTD_LEVEL)
        .map_err(|err| format!("zstd compress failed: {err}"))?;
    if compressed.len() > MAX_EDGE_SOURCE_BYTES {
        return Err("compressed module source exceeds MAX_EDGE_SOURCE_BYTES".into());
    }
    Ok(SourceModule {
        module: module_name.to_owned(),
        source_zst_b64: STANDARD.encode(compressed),
        expected_public_olean_blake3: expected_public_olean_blake3.to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Part 2: D39 Closure Reviewer (`DagClosureReviewer` + `ArbiterDagClosureReviewer`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct UpstreamDefinition {
    pub module_name: String,
    pub deps: Vec<String>,
    pub imports: BTreeSet<String>,
    /// Center-compiled raw `.kproof` bytes (never synthesized/merged).
    pub raw_kproof_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct UpstreamProof {
    pub module_name: String,
    pub deps: Vec<String>,
    pub imports: BTreeSet<String>,
    pub theorems: Vec<String>,
    /// Verified raw `.kproof` exported by the edge worker (never merged/locked).
    pub raw_kproof_bytes: Vec<u8>,
    /// Center-compiled seal `.kproof` exported by [`DagCompiler::compile_seal`].
    pub seal_kproof_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ClosureReviewRequest {
    pub environment_id: String,
    pub parent_request_id: String,
    pub module_name: String,
    /// Authoritative module payload reconstructed by the center from `Plan` + stored source.
    pub module_payload: LeanPayload,
    pub worker_id: String,
    /// Path to the edge-submitted raw `.kproof` in `certificate_dir(state_dir)`.
    pub submitted_kproof_path: PathBuf,
    pub submitted_kproof_sha256: String,
    /// Direct dependencies of `module_name` within the DAG manifest.
    pub direct_deps: Vec<String>,
    /// External base library imports of `module_name` from the DAG manifest.
    pub external_imports: BTreeSet<String>,
    /// Transitive upstream `definitions` modules in topological order.
    pub upstream_definitions: Vec<UpstreamDefinition>,
    /// Transitive upstream verified `proof` modules in topological order.
    pub upstream_proofs: Vec<UpstreamProof>,
    /// Read-only `.olean` directories of all transitive upstream modules (for compiling the
    /// frozen statement at the center).
    pub upstream_olean_dirs: Vec<PathBuf>,
    /// Expected theorem signature digests of all transitive upstream proof modules
    /// (`Progress::assumptions`).
    pub expected_upstream_theorems: BTreeMap<String, String>,
}

/// Verdict of a D39 full-closure review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureVerdict {
    Passed {
        closure_sha256: String,
        theorem_type_digests: BTreeMap<String, String>,
        raw_module_kproof_sha256: String,
    },
    /// Center text guard deterministically rejected the authoritative module source
    /// (independent of any worker `.kproof`; requires no second member).
    SourceGuardRejected {
        detail: String,
    },
    /// Both kernels refused the submitted closure with matching rejection kind.
    /// Untrusted edge submissions require confirmation by a second distinct member or center
    /// (decisions D33 / D41).
    Rejected {
        detail: String,
    },
    /// Submitted `.kproof` failed integrity, closure synthesis, or statement-lock checks
    /// (bars the submitting member via `reject_evidence` and retries another member).
    InvalidCertificate {
        detail: String,
    },
    ResourceLimit {
        detail: String,
    },
    Inconclusive {
        detail: String,
    },
    /// Server is shutting down; leave lease pending without consuming attempts.
    Shutdown,
}

/// D39 full-closure verifier for DAG proof modules.
pub trait DagClosureReviewer: Send + Sync {
    fn review_closure(&self, req: ClosureReviewRequest) -> ClosureVerdict;
}

/// Configuration for [`ArbiterDagClosureReviewer`].
#[derive(Debug, Clone)]
pub struct ArbiterDagClosureReviewerConfig {
    pub environment_id: String,
    /// Directory where kernel disagreement `.kproof` samples are persisted atomically.
    pub samples_dir: PathBuf,
    /// Maximum allowed closure `.kproof` size in bytes (always capped at [`MAX_KPROOF_BYTES`]).
    pub max_closure_bytes: u64,
}

impl ArbiterDagClosureReviewerConfig {
    pub fn new(environment_id: impl Into<String>, samples_dir: PathBuf) -> Self {
        Self {
            environment_id: environment_id.into(),
            samples_dir,
            max_closure_bytes: MAX_KPROOF_BYTES,
        }
    }

    fn effective_limit(&self) -> u64 {
        self.max_closure_bytes.clamp(1, MAX_KPROOF_BYTES)
    }
}

/// Internal normalized acceptance returned by [`ClosureKernels::check`].
/// Private to this module so external code can only construct verdicts via real
/// [`KernelPool`] + [`ReplayPool`] instances.
struct SieveVerdict {
    sha256: String,
    roots: Vec<String>,
    used_axioms: Vec<String>,
}

/// Internal normalized acceptance returned by [`ClosureKernels::replay`].
struct OfficialVerdict {
    sha256: String,
    roots: Vec<String>,
}

/// Kernel execution boundary, abstracting over optional secondary `KernelPool` + mandatory
/// official `ReplayPool` so unit tests can exercise real synthesis + real statement locking
/// with controllable kernels (D39, D46).
trait ClosureKernels: Send + Sync {
    /// Optional independent secondary kernel (e.g., `sieve`). `None` means official-only mode (D46).
    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Option<Result<SieveVerdict, KernelFailure>>;

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<OfficialVerdict, ReplayFailure>;
}

struct PoolClosureKernels {
    secondary: Option<Arc<KernelPool>>,
    official: Arc<ReplayPool>,
}

impl ClosureKernels for PoolClosureKernels {
    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Option<Result<SieveVerdict, KernelFailure>> {
        let secondary = self.secondary.as_ref()?;
        let res = match secondary.check(proof, roots) {
            Err(failure)
                if failure.kind == KernelFailureKind::MissingDependency
                    && secondary.needs_oneshot(imports) =>
            {
                secondary.check_oneshot(proof, roots, imports)
            }
            other => other,
        };
        Some(res.map(|accepted| SieveVerdict {
            sha256: accepted.sha256().to_owned(),
            roots: accepted.roots().to_vec(),
            used_axioms: accepted.used_axioms().to_vec(),
        }))
    }

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<OfficialVerdict, ReplayFailure> {
        let accepted = match self.official.replay(proof, roots) {
            Err(ReplayFailure::Refused(failure))
                if failure.kind == KernelFailureKind::MissingDependency
                    && self.official.needs_oneshot(imports) =>
            {
                self.official.replay_oneshot(proof, roots, imports)?
            }
            other => other?,
        };
        Ok(OfficialVerdict {
            sha256: accepted.sha256().to_owned(),
            roots: accepted.roots().to_vec(),
        })
    }
}

/// Production D39 closure reviewer wired to `dag_closure::{assemble, merge}`,
/// `statement_lock::Frozen::from_kproofs`, `sieve` (`KernelPool`), and official `kproof-replay`
/// (`ReplayPool`).
pub struct ArbiterDagClosureReviewer {
    config: ArbiterDagClosureReviewerConfig,
    compiler: Arc<dyn DagCompiler>,
    kernels: Box<dyn ClosureKernels>,
    staging: Arc<Staging>,
    metrics: Arc<Metrics>,
    saving: Mutex<()>,
}

impl ArbiterDagClosureReviewer {
    pub fn new(
        config: ArbiterDagClosureReviewerConfig,
        compiler: Arc<dyn DagCompiler>,
        sieve: Arc<KernelPool>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::with_optional_secondary(config, compiler, Some(sieve), official, staging, metrics)
    }

    /// Official-only D39 closure reviewer (decision D46): runs full-closure synthesis,
    /// `Frozen::from_kproofs` statement lock, and official Lean 4.36.0 `kproof-replay`.
    pub fn new_official_only(
        config: ArbiterDagClosureReviewerConfig,
        compiler: Arc<dyn DagCompiler>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::with_optional_secondary(config, compiler, None, official, staging, metrics)
    }

    pub fn with_optional_secondary(
        config: ArbiterDagClosureReviewerConfig,
        compiler: Arc<dyn DagCompiler>,
        secondary: Option<Arc<KernelPool>>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::with_kernels(
            config,
            compiler,
            Box::new(PoolClosureKernels {
                secondary,
                official,
            }),
            staging,
            metrics,
        )
    }

    fn with_kernels(
        config: ArbiterDagClosureReviewerConfig,
        compiler: Arc<dyn DagCompiler>,
        kernels: Box<dyn ClosureKernels>,
        staging: Arc<Staging>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            config,
            compiler,
            kernels,
            staging,
            metrics,
            saving: Mutex::new(()),
        }
    }

    fn save_disagreement_sample(
        &self,
        proof: &KProof,
        req: &ClosureReviewRequest,
        sieve: &str,
        official: &str,
    ) -> Result<PathBuf, String> {
        let _guard = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        fs::create_dir_all(&self.config.samples_dir).map_err(|err| err.to_string())?;
        let path = self
            .config
            .samples_dir
            .join(format!("{}.kproof", proof.sha256()));
        if fs::symlink_metadata(&path).is_ok() {
            return Ok(path);
        }
        let kept = fs::read_dir(&self.config.samples_dir)
            .map_err(|err| err.to_string())?
            .filter_map(Result::ok)
            .filter(|entry| Path::new(&entry.file_name()).extension() == Some("kproof".as_ref()))
            .count();
        if kept >= MAX_SAVED_SAMPLES {
            return Err("the disagreement sample directory is full".into());
        }
        let note = json!({
            "parent_request_id": req.parent_request_id,
            "module_name": req.module_name,
            "worker_id": req.worker_id,
            "sieve": sieve,
            "official": official,
        });
        write_atomic(&path.with_extension("json"), note.to_string().as_bytes())
            .map_err(|err| err.to_string())?;
        write_atomic(&path, proof.bytes()).map_err(|err| err.to_string())?;
        Ok(path)
    }

    fn record_disagreement(
        &self,
        proof: &KProof,
        req: &ClosureReviewRequest,
        sieve: &str,
        official: &str,
    ) -> ClosureVerdict {
        self.metrics.kernel_disagreements.add(1);
        let sample = match self.save_disagreement_sample(proof, req, sieve, official) {
            Ok(path) => path.display().to_string(),
            Err(why) => format!("not kept: {why}"),
        };
        tracing::error!(
            parent_request_id = %req.parent_request_id,
            module = %req.module_name,
            kproof_sha256 = %proof.sha256(),
            sieve,
            official,
            %sample,
            "DAG closure kernels disagree; one of them is wrong"
        );
        ClosureVerdict::Inconclusive {
            detail: sanitize_detail(&format!(
                "the kernels disagree on DAG closure; sieve: {sieve}; official: {official}"
            ))
            .unwrap_or_else(|| "the kernels disagree on DAG closure".into()),
        }
    }
}

impl DagClosureReviewer for ArbiterDagClosureReviewer {
    fn review_closure(&self, req: ClosureReviewRequest) -> ClosureVerdict {
        let limit = self.config.effective_limit();
        if req.environment_id != self.config.environment_id
            || req.module_payload.request.environment_id != self.config.environment_id
        {
            return ClosureVerdict::Inconclusive {
                detail: "module belongs to another environment".into(),
            };
        }
        if let Err(err) = req.module_payload.validate() {
            return ClosureVerdict::Inconclusive {
                detail: format!("invalid module payload: {err}"),
            };
        }

        // 1. Run text guard on the center's authoritative module payload to obtain the
        //    frozen statement and target constants. Because this depends strictly on the
        //    center's stored source (never on the worker's `.kproof`), a `ProofRejected`
        //    result is deterministic for all workers.
        let guarded = match guard(&GuardInput::from_payload(&req.module_payload)) {
            Ok(guarded) => guarded,
            Err(rejection) if rejection.class == FailureClass::ProofRejected => {
                return ClosureVerdict::SourceGuardRejected {
                    detail: rejection.detail,
                };
            }
            Err(rejection) => {
                return ClosureVerdict::Inconclusive {
                    detail: rejection.detail,
                };
            }
        };
        let frozen_stmt = match guarded.frozen_statement() {
            Ok(frozen) => frozen,
            Err(err) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("cannot freeze module statements: {}", err.detail),
                };
            }
        };

        // 2. Open and hash-verify the submitted raw module `.kproof` (O_NOFOLLOW | O_NONBLOCK).
        let submitted = match KProof::open(&req.submitted_kproof_path, &req.submitted_kproof_sha256)
        {
            Ok(proof) => proof,
            Err(KProofError::Io(_, err))
                if err.kind() == io::ErrorKind::FileTooLarge
                    || err.to_string().contains("too large") =>
            {
                return ClosureVerdict::ResourceLimit {
                    detail: CLOSURE_LIMIT_DETAIL.into(),
                };
            }
            Err(KProofError::Malformed(why)) => {
                return ClosureVerdict::InvalidCertificate {
                    detail: sanitize_detail(&format!(
                        "submitted module .kproof is malformed: {why}"
                    ))
                    .unwrap_or_else(|| "submitted module .kproof is malformed".into()),
                };
            }
            Err(KProofError::WrongDigest) => {
                return ClosureVerdict::InvalidCertificate {
                    detail: "submitted module .kproof differs from announced digest".into(),
                };
            }
            Err(err) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("cannot read submitted module .kproof: {err}"),
                };
            }
        };
        if submitted.bytes().len() as u64 > limit {
            return ClosureVerdict::ResourceLimit {
                detail: CLOSURE_LIMIT_DETAIL.into(),
            };
        }

        // 3. Defense-in-depth D39 check: verify every upstream proof's raw & seal exports match
        //    the previously reviewed theorem signature digests.
        if let Err(detail) =
            verify_upstream_theorem_digests(&req.upstream_proofs, &req.expected_upstream_theorems)
        {
            return ClosureVerdict::Inconclusive { detail };
        }

        // 4. Assemble each proof module with its exact transitive upstream center exports
        //    (definitions raw `.kproof` + upstream proof seal `.kproof`) and synthesize the
        //    axiom-free full closure via `pmev_arbiter::dag_closure::merge`.
        let merged = match synthesize_closure(&req, submitted.bytes(), &guarded.target_constants) {
            Ok(bytes) => bytes,
            Err(ClosureError::TooLarge(_)) => {
                return ClosureVerdict::ResourceLimit {
                    detail: CLOSURE_LIMIT_DETAIL.into(),
                };
            }
            Err(err) => {
                tracing::warn!(
                    parent_request_id = %req.parent_request_id,
                    module = %req.module_name,
                    %err,
                    "DAG closure synthesis failed"
                );
                return ClosureVerdict::InvalidCertificate {
                    detail: sanitize_detail(&format!("closure synthesis failed: {err}"))
                        .unwrap_or_else(|| "closure synthesis failed".into()),
                };
            }
        };
        if merged.len() as u64 > limit {
            return ClosureVerdict::ResourceLimit {
                detail: CLOSURE_LIMIT_DETAIL.into(),
            };
        }

        // 5. Compile the module's frozen statement at the center with upstream `.olean`s
        //    read-only in `LEAN_PATH`.
        let statement_kproof = match self.compiler.compile_statement(StatementCompileRequest {
            environment_id: req.environment_id.clone(),
            module_name: req.module_name.clone(),
            frozen_source: frozen_stmt.source.clone(),
            upstream_olean_dirs: req.upstream_olean_dirs.clone(),
        }) {
            Ok(bytes) => bytes,
            Err(CompileError::Shutdown) => return ClosureVerdict::Shutdown,
            Err(CompileError::ResourceLimit(detail)) => {
                return ClosureVerdict::ResourceLimit { detail };
            }
            Err(CompileError::SourceRejected(detail) | CompileError::Inconclusive(detail)) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("center statement compilation failed: {detail}"),
                };
            }
        };

        // 6. Statement lock (D16 + D39): `Frozen::from_kproofs` reads ONLY the center-compiled
        //    statement `.kproof` and center-compiled RAW definition `.kproof` files — NEVER the
        //    synthesized closure!
        let center_def_kproofs: Vec<&[u8]> = req
            .upstream_definitions
            .iter()
            .map(|d| d.raw_kproof_bytes.as_slice())
            .collect();
        let frozen_lock = match Frozen::from_module_kproofs(
            &statement_kproof,
            &center_def_kproofs,
            &frozen_stmt.targets,
            &req.module_name,
        ) {
            Ok(frozen) => frozen,
            Err(LockError::Unconfirmed(why) | LockError::Refused(why)) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("cannot build DAG statement lock: {why}"),
                };
            }
        };
        let locked = match frozen_lock.lock(&merged) {
            Ok(locked) => locked,
            Err(LockError::Refused(why)) => {
                return ClosureVerdict::InvalidCertificate {
                    detail: sanitize_detail(&format!("closure failed statement lock: {why}"))
                        .unwrap_or_else(|| "closure failed statement lock".into()),
                };
            }
            Err(LockError::Unconfirmed(why)) => {
                return ClosureVerdict::Inconclusive {
                    detail: sanitize_detail(&format!("statement lock unconfirmed: {why}"))
                        .unwrap_or_else(|| "statement lock unconfirmed".into()),
                };
            }
        };
        if locked.kernel_bytes.len() as u64 > limit {
            return ClosureVerdict::ResourceLimit {
                detail: CLOSURE_LIMIT_DETAIL.into(),
            };
        }
        let merged_sha: [u8; 32] = Sha256::digest(&merged).into();
        if locked.source_sha256 != merged_sha
            || !guarded
                .target_constants
                .iter()
                .all(|target| locked.roots.contains(target))
        {
            return ClosureVerdict::Inconclusive {
                detail: "statement lock answered for another closure".into(),
            };
        }

        // 7. Stage the locked axiom-free closure and run BOTH kernels (`sieve` and official
        //    `kproof-replay`) on the exact same bytes with empty `assumed` set and only
        //    standard axioms.
        let kernel_kproof = match KProof::from_bytes(locked.kernel_bytes) {
            Ok(proof) => proof,
            Err(err) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("locked closure is unusable: {err}"),
                };
            }
        };
        let staged = match self.staging.stage(&kernel_kproof) {
            Ok(staged) => staged,
            Err(err) => {
                return ClosureVerdict::Inconclusive {
                    detail: format!("cannot stage DAG closure for kernels: {err}"),
                };
            }
        };
        let external_imports = collect_external_imports(&req);

        let refutes = |kind| {
            matches!(
                kind,
                KernelFailureKind::ProofRejected | KernelFailureKind::NotAllowed
            )
        };
        let sieve = self
            .kernels
            .check(&staged, &locked.roots, &external_imports);
        let Some(sieve) = sieve else {
            // Official-only mode (D46): `official_replay` enforces `ALLOWED_AXIOMS` on every
            // accepted reply; verify exact staged bytes, roots, and target theorem digests.
            return match self
                .kernels
                .replay(&staged, &locked.roots, &external_imports)
            {
                Ok(second) => {
                    let bytes_sha = kernel_kproof.sha256();
                    if second.sha256 != bytes_sha || second.roots != locked.roots {
                        return ClosureVerdict::Inconclusive {
                            detail: "official kernel confirmation does not match staged closure"
                                .into(),
                        };
                    }
                    match extract_theorem_digests(kernel_kproof.bytes(), &guarded.target_constants)
                    {
                        Ok(theorem_type_digests) => ClosureVerdict::Passed {
                            closure_sha256: bytes_sha.to_owned(),
                            theorem_type_digests,
                            raw_module_kproof_sha256: req.submitted_kproof_sha256,
                        },
                        Err(detail) => ClosureVerdict::Inconclusive { detail },
                    }
                }
                Err(ReplayFailure::NotChecked(failure)) => {
                    classify_single_kernel_failure("official", &failure)
                }
                Err(ReplayFailure::Refused(failure)) if refutes(failure.kind) => {
                    if !req.upstream_proofs.is_empty() {
                        tracing::warn!(
                            parent_request_id = %req.parent_request_id,
                            module = %req.module_name,
                            official = %failure,
                            "DAG module rejected in official-only closure after upstream passed"
                        );
                    }
                    let detail = sanitize_detail(&format!("official: {failure}"))
                        .unwrap_or_else(|| "official kernel rejected closure".into());
                    ClosureVerdict::Rejected { detail }
                }
                Err(ReplayFailure::Refused(failure)) => {
                    classify_single_kernel_failure("official", &failure)
                }
            };
        };
        if let Err(failure) = &sieve {
            if !refutes(failure.kind) {
                return classify_single_kernel_failure("sieve", failure);
            }
        }
        let official = self
            .kernels
            .replay(&staged, &locked.roots, &external_imports);

        match (&sieve, &official) {
            (_, Err(ReplayFailure::NotChecked(failure))) => {
                classify_single_kernel_failure("official", failure)
            }
            (Ok(first), Ok(second)) => {
                let bytes_sha = kernel_kproof.sha256();
                let axioms_ok = first
                    .used_axioms
                    .iter()
                    .all(|axiom| ALLOWED_AXIOMS.contains(&axiom.as_str()));
                let consistent = first.sha256 == bytes_sha
                    && second.sha256 == bytes_sha
                    && first.roots == locked.roots
                    && second.roots == locked.roots
                    && axioms_ok;
                if !consistent {
                    return ClosureVerdict::Inconclusive {
                        detail: "kernel confirmations do not match the staged closure".into(),
                    };
                }
                match extract_theorem_digests(kernel_kproof.bytes(), &guarded.target_constants) {
                    Ok(theorem_type_digests) => ClosureVerdict::Passed {
                        closure_sha256: bytes_sha.to_owned(),
                        theorem_type_digests,
                        raw_module_kproof_sha256: req.submitted_kproof_sha256,
                    },
                    Err(detail) => ClosureVerdict::Inconclusive { detail },
                }
            }
            (Err(first), Err(ReplayFailure::Refused(second))) => {
                if first.kind == second.kind {
                    if !req.upstream_proofs.is_empty() {
                        tracing::warn!(
                            parent_request_id = %req.parent_request_id,
                            module = %req.module_name,
                            sieve = %first,
                            official = %second,
                            "DAG module rejected in full closure after upstream modules passed"
                        );
                    }
                    let detail = sanitize_detail(&format!("sieve: {first}; official: {second}"))
                        .unwrap_or_else(|| "both kernels rejected closure".into());
                    ClosureVerdict::Rejected { detail }
                } else {
                    let detail = sanitize_detail(&format!(
                        "kernels disagreed on rejection reason; sieve: {first}; official: {second}"
                    ))
                    .unwrap_or_else(|| "inconclusive kernel refusal".into());
                    ClosureVerdict::Inconclusive { detail }
                }
            }
            (Ok(_), Err(ReplayFailure::Refused(second))) => {
                self.record_disagreement(&kernel_kproof, &req, "accepted", &second.to_string())
            }
            (Err(first), Ok(_)) => {
                self.record_disagreement(&kernel_kproof, &req, &first.to_string(), "accepted")
            }
        }
    }
}

fn classify_single_kernel_failure(kernel: &str, failure: &KernelFailure) -> ClosureVerdict {
    let detail = sanitize_detail(&format!("{kernel}: {failure}"))
        .unwrap_or_else(|| format!("{kernel} failed"));
    if failure.kind == KernelFailureKind::Memory {
        ClosureVerdict::ResourceLimit { detail }
    } else {
        ClosureVerdict::Inconclusive { detail }
    }
}

fn collect_external_imports(req: &ClosureReviewRequest) -> Vec<String> {
    let mut imports = req.external_imports.clone();
    for def in &req.upstream_definitions {
        imports.extend(def.imports.iter().cloned());
    }
    for proof in &req.upstream_proofs {
        imports.extend(proof.imports.iter().cloned());
    }
    imports.into_iter().collect()
}

fn verify_upstream_theorem_digests(
    upstream_proofs: &[UpstreamProof],
    expected_upstream_theorems: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for proof in upstream_proofs {
        let seal_dag = KproofDag::parse(&proof.seal_kproof_bytes).map_err(|err| {
            format!(
                "upstream seal .kproof of {} is unreadable: {err}",
                proof.module_name
            )
        })?;
        let raw_dag = KproofDag::parse(&proof.raw_kproof_bytes).map_err(|err| {
            format!(
                "upstream raw .kproof of {} is unreadable: {err}",
                proof.module_name
            )
        })?;
        let seal_digests = seal_dag.digests();
        let raw_digests = raw_dag.digests();
        for theorem in &proof.theorems {
            let Some(expected) = expected_upstream_theorems.get(theorem) else {
                return Err(format!(
                    "upstream theorem {theorem} missing from expected assumptions"
                ));
            };
            let seal_const = find_exact_constant(&seal_dag, theorem).ok_or_else(|| {
                format!(
                    "upstream seal {} missing axiom {theorem}",
                    proof.module_name
                )
            })?;
            if !seal_const.is_axiom() || !seal_const.is_safe() {
                return Err(format!(
                    "upstream seal {} declaration {theorem} is not a safe axiom",
                    proof.module_name
                ));
            }
            if hex::encode(seal_digests.signature(seal_const)) != *expected {
                return Err(format!(
                    "upstream seal {} type digest mismatch for {theorem}",
                    proof.module_name
                ));
            }
            let raw_const = find_exact_constant(&raw_dag, theorem).ok_or_else(|| {
                format!(
                    "upstream raw proof {} missing theorem {theorem}",
                    proof.module_name
                )
            })?;
            if !raw_const.is_theorem() {
                return Err(format!(
                    "upstream raw proof {} declaration {theorem} is not a theorem",
                    proof.module_name
                ));
            }
            if hex::encode(raw_digests.signature(raw_const)) != *expected {
                return Err(format!(
                    "upstream raw proof {} type digest mismatch for {theorem}",
                    proof.module_name
                ));
            }
            seen.insert(theorem.as_str());
        }
    }
    if seen.len() != expected_upstream_theorems.len() {
        return Err("upstream proof set does not match expected upstream theorems".into());
    }
    Ok(())
}

/// Assembles every proof module with its exact transitive upstream center exports and merges
/// the full DAG closure for `req.module_name` into a single axiom-free `.kproof`.
fn synthesize_closure(
    req: &ClosureReviewRequest,
    submitted_raw: &[u8],
    target_theorems: &[String],
) -> Result<Vec<u8>, ClosureError> {
    // Map each upstream module name to its direct deps and its center export (raw defs or seal).
    let mut deps_map: HashMap<&str, &[String]> = HashMap::new();
    let mut center_export: HashMap<&str, &[u8]> = HashMap::new();
    let mut topo_names: Vec<&str> = Vec::new();
    for def in &req.upstream_definitions {
        deps_map.insert(def.module_name.as_str(), &def.deps);
        center_export.insert(def.module_name.as_str(), def.raw_kproof_bytes.as_slice());
        topo_names.push(def.module_name.as_str());
    }
    for proof in &req.upstream_proofs {
        deps_map.insert(proof.module_name.as_str(), &proof.deps);
        center_export.insert(
            proof.module_name.as_str(),
            proof.seal_kproof_bytes.as_slice(),
        );
        topo_names.push(proof.module_name.as_str());
    }

    let transitive_exports = |direct: &[String]| -> Result<Vec<&[u8]>, ClosureError> {
        let mut needed: HashSet<&str> = HashSet::new();
        let mut stack: Vec<&str> = direct.iter().map(String::as_str).collect();
        while let Some(name) = stack.pop() {
            if needed.insert(name) {
                let Some(next) = deps_map.get(name) else {
                    return Err(ClosureError::Graph(format!(
                        "missing upstream dependency {name}"
                    )));
                };
                stack.extend(next.iter().map(String::as_str));
            }
        }
        let mut out = Vec::with_capacity(needed.len());
        for name in &topo_names {
            if needed.contains(name) {
                if let Some(&bytes) = center_export.get(name) {
                    out.push(bytes);
                }
            }
        }
        Ok(out)
    };

    let mut assembled_upstream: Vec<Vec<u8>> = Vec::with_capacity(req.upstream_proofs.len());
    for proof in &req.upstream_proofs {
        let upstream_slices = transitive_exports(&proof.deps)?;
        assembled_upstream.push(assemble(&proof.raw_kproof_bytes, &upstream_slices)?);
    }
    let target_upstream_slices = transitive_exports(&req.direct_deps)?;
    let assembled_target = assemble(submitted_raw, &target_upstream_slices)?;

    let mut modules: Vec<ClosureModule<'_>> =
        Vec::with_capacity(req.upstream_definitions.len() + req.upstream_proofs.len() + 1);
    for def in &req.upstream_definitions {
        modules.push(ClosureModule {
            name: def.module_name.as_str(),
            deps: def.deps.iter().map(String::as_str).collect(),
            kind: ModuleKind::Definitions,
            kproof: def.raw_kproof_bytes.as_slice(),
        });
    }
    for (proof, assembled) in req.upstream_proofs.iter().zip(&assembled_upstream) {
        modules.push(ClosureModule {
            name: proof.module_name.as_str(),
            deps: proof.deps.iter().map(String::as_str).collect(),
            kind: ModuleKind::Proof {
                theorems: proof.theorems.iter().map(String::as_str).collect(),
            },
            kproof: assembled.as_slice(),
        });
    }
    modules.push(ClosureModule {
        name: req.module_name.as_str(),
        deps: req.direct_deps.iter().map(String::as_str).collect(),
        kind: ModuleKind::Proof {
            theorems: target_theorems.iter().map(String::as_str).collect(),
        },
        kproof: assembled_target.as_slice(),
    });
    merge(&modules, &req.module_name)
}

/// Extracts signature digests for all `targets` from a kernel-verified `.kproof`, confirming
/// that every target is a `Theorem` (never an `Axiom`).
pub fn extract_theorem_digests(
    kproof_bytes: &[u8],
    targets: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let dag =
        KproofDag::parse(kproof_bytes).map_err(|err| format!("cannot parse closure: {err}"))?;
    let digests = dag.digests();
    let mut out = BTreeMap::new();
    for target in targets {
        let Some(constant) = find_exact_constant(&dag, target) else {
            return Err(format!("verified closure is missing target {target}"));
        };
        if !constant.is_theorem() {
            return Err(format!("verified closure target {target} is not a theorem"));
        }
        out.insert(target.clone(), hex::encode(digests.signature(constant)));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Part 3: Persisted DAG artifacts & dispatch metadata (atomic, no symlinks)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleArtifactMeta {
    module_name: String,
    role: Role,
    artifact_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_olean_blake3: Option<String>,
    raw_kproof_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seal_kproof_sha256: Option<String>,
    #[serde(default)]
    olean_rel_paths: Vec<String>,
    #[serde(default)]
    olean_digests: BTreeMap<String, String>,
}

/// Persisted dependency payload for edge workers claiming a `lean4:dag-module` job
/// (`docs/DAG_L2.md` §3). Ready for `edge_api/assign.rs` integration without protocol changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchBundle {
    pub parent_request_id: String,
    pub module_name: String,
    /// Ordered topologically so every module only imports earlier entries.
    pub source_modules: Vec<SourceModule>,
}

// ---------------------------------------------------------------------------
// Part 4: Crash-safe durable `DagDriver`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DagDriverConfig {
    /// Toolchain and immutable base roots configured for edge execution.
    pub dispatch_scope: Option<String>,
    pub lane_id: String,
    pub environment_id: String,
    pub canonical_worker_id: String,
    /// Overall deadline from the first started module (default 24h per D29).
    pub deadline_ms: u64,
    pub max_open_dags_per_pass: u32,
    pub poll_interval: Duration,
    /// Lowercase IDs of members running center-owned workers (decisions D33 / D41).
    /// Dual-kernel rejections / resource limits on certificates from these members settle
    /// directly without waiting for a second member.
    pub central_members: BTreeSet<String>,
}

impl DagDriverConfig {
    pub fn new(lane_id: impl Into<String>, environment_id: impl Into<String>) -> Self {
        Self {
            lane_id: lane_id.into(),
            dispatch_scope: None,
            environment_id: environment_id.into(),
            canonical_worker_id: DEFAULT_CANONICAL_WORKER_ID.into(),
            deadline_ms: DEFAULT_DAG_DEADLINE_MS,
            max_open_dags_per_pass: DEFAULT_MAX_OPEN_DAGS_PER_PASS,
            poll_interval: DEFAULT_POLL_INTERVAL,
            central_members: BTreeSet::new(),
        }
    }

    fn validate(&self) -> Result<(), DagDriverError> {
        if !is_valid_identifier(&self.lane_id) {
            return Err(DagDriverError::Config("invalid lane_id"));
        }
        if !is_valid_identifier(&self.environment_id) {
            return Err(DagDriverError::Config("invalid environment_id"));
        }
        if !is_valid_worker_id(&self.canonical_worker_id) {
            return Err(DagDriverError::Config("invalid canonical_worker_id"));
        }
        if self.deadline_ms == 0 || self.max_open_dags_per_pass == 0 {
            return Err(DagDriverError::Config(
                "deadline_ms and max_open_dags_per_pass must be >= 1",
            ));
        }
        Ok(())
    }
}

/// Bounded in-memory confirmation tracker for untrusted edge submissions on `lean4:dag-module`
/// jobs (mirrors `CentralReview::rejections` per decisions D33 / D40 / D41).
#[derive(Default)]
struct ConfirmationState {
    /// By `mod_req_id`: first non-central member (lowercase) whose `.kproof` both kernels
    /// refused with matching rejection kind.
    rejections: HashMap<String, String>,
    /// By `mod_req_id`: first non-central member (lowercase) whose `.kproof` hit
    /// `ResourceLimit` (>256 MiB / kernel OOM), preventing single-worker DoS.
    resource_limits: HashMap<String, String>,
    /// By `mod_req_id`: first non-central member (lowercase) whose `.kproof` failed
    /// integrity / synthesis / statement-lock validation (`InvalidCertificate`).
    invalid_certificates: HashMap<String, String>,
}

impl ConfirmationState {
    fn clear(&mut self, mod_req_id: &str) {
        self.rejections.remove(mod_req_id);
        self.resource_limits.remove(mod_req_id);
        self.invalid_certificates.remove(mod_req_id);
    }

    fn record_bounded(map: &mut HashMap<String, String>, mod_req_id: &str, member_lower: String) {
        if map.len() >= MAX_REJECTIONS && !map.contains_key(mod_req_id) {
            if let Some(old) = map.keys().next().cloned() {
                map.remove(&old);
            }
        }
        map.insert(mod_req_id.to_owned(), member_lower);
    }
}

type CenterCanRunFn = Arc<dyn Fn(&str, MemoryTier) -> bool + Send + Sync>;

pub struct DagDriver {
    config: DagDriverConfig,
    store: Store,
    signer: ReceiptSigner,
    state_dir: PathBuf,
    compiler: Arc<dyn DagCompiler>,
    reviewer: Arc<dyn DagClosureReviewer>,
    metrics: Arc<Metrics>,
    wake: Arc<Notify>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    center_can_run: Option<CenterCanRunFn>,
    open_cursor: Mutex<Option<String>>,
    confirmations: Mutex<ConfirmationState>,
}

impl DagDriver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: DagDriverConfig,
        store: Store,
        signer: ReceiptSigner,
        state_dir: PathBuf,
        compiler: Arc<dyn DagCompiler>,
        reviewer: Arc<dyn DagClosureReviewer>,
        metrics: Arc<Metrics>,
        wake: Arc<Notify>,
    ) -> Result<Self, DagDriverError> {
        config.validate()?;
        let base = state_dir.join("dag").join(safe_segment(&config.lane_id));
        ensure_dir_no_symlink(&state_dir.join("dag"))?;
        ensure_dir_no_symlink(&base)?;
        let mut config = config;
        config.central_members = config
            .central_members
            .into_iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        Ok(Self {
            config,
            store,
            signer,
            state_dir,
            compiler,
            reviewer,
            metrics,
            wake,
            clock: Arc::new(now_ms),
            center_can_run: None,
            open_cursor: Mutex::new(None),
            confirmations: Mutex::default(),
        })
    }

    /// Overrides the wall clock (useful in deterministic deadline and recovery tests).
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Registers a callback answering whether a center machine can currently run jobs for
    /// `(environment_id, min_memory_tier)` (decision D41). When `true`, two independent
    /// untrusted member rejections route the module to `center_only` instead of immediately
    /// failing the DAG.
    pub fn with_center_can_run(mut self, can_run: CenterCanRunFn) -> Self {
        self.center_can_run = Some(can_run);
        self
    }

    pub fn lane_id(&self) -> &str {
        &self.config.lane_id
    }

    pub fn environment_id(&self) -> &str {
        &self.config.environment_id
    }

    /// Check every unfinished order before serving claims. In particular an environment
    /// change on restart must not leave earlier orders silently skipped by `drive_one`.
    pub fn check_recovery(&self) -> Result<(), DagDriverError> {
        let mut cursor = None;
        loop {
            let page = self.store.open_dags_after(
                self.lane_id(),
                cursor.as_deref(),
                self.config.max_open_dags_per_pass,
            )?;
            for request_id in &page {
                let Some(dag) = self.store.dag(self.lane_id(), request_id)? else {
                    return Err(DagDriverError::Config("cannot reload unfinished DAG"));
                };
                if dag.payload.request.capability != DAG_CAPABILITY
                    || dag.payload.request.environment_id != self.environment_id()
                {
                    return Err(DagDriverError::Config(
                        "unfinished DAG has a different scope",
                    ));
                }
                self.check_order_scope(&dag.payload, dag.revision, false)?;
                // Reapply current admission rules to orders persisted by earlier binaries.
                let plan = Plan::parse(&dag.payload.source)
                    .map_err(|_| DagDriverError::Config("invalid pending DAG manifest"))?;
                Progress::from_json(&plan, &dag.progress)
                    .map_err(|_| DagDriverError::Config("invalid pending DAG progress"))?;
                let mut sources = BTreeMap::new();
                for module in plan.modules() {
                    let digest = &module.source_sha256;
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        sources.entry(digest.clone())
                    {
                        let raw = self.store.dag_source(self.lane_id(), request_id, digest)?;
                        entry.insert(raw);
                    }
                }
                plan.check_sources(&sources)
                    .map_err(|_| DagDriverError::Config("invalid pending DAG sources"))?;
                crate::dag_api::mode_m::check(&plan, &sources).map_err(|_| {
                    DagDriverError::Config("pending DAG violates current module policy")
                })?;
            }
            if page.len() < self.config.max_open_dags_per_pass as usize {
                return Ok(());
            }
            cursor = page.into_iter().last();
        }
    }

    /// Artifact root directory for a specific DAG request:
    /// `<state_dir>/dag/<lane>/<request_sha256>/`.
    pub fn dag_dir(&self, request_id: &str) -> PathBuf {
        self.state_dir
            .join("dag")
            .join(safe_segment(&self.config.lane_id))
            .join(sha256_hex(request_id.as_bytes()))
    }

    /// Loads the persisted edge dispatch bundle (`SourceModule` list) for a `lean4:dag-module`
    /// job, if present.
    pub fn load_dispatch_bundle(
        &self,
        parent_request_id: &str,
        module_request_id: &str,
    ) -> Result<Option<DispatchBundle>, DagDriverError> {
        let path = self
            .dag_dir(parent_request_id)
            .join("dispatch")
            .join(format!("{}.json", sha256_hex(module_request_id.as_bytes())));
        if fs::symlink_metadata(&path).is_err() {
            return Ok(None);
        }
        let bytes = read_regular(&path, MAX_META_BYTES)
            .map_err(|err| DagDriverError::Io("read dispatch bundle".into(), err))?;
        let bundle = serde_json::from_slice(&bytes)
            .map_err(|err| DagDriverError::CorruptArtifact(format!("dispatch bundle: {err}")))?;
        Ok(Some(bundle))
    }

    /// Drives up to `config.max_open_dags_per_pass` open DAGs for the configured lane using
    /// a rotating pagination cursor so more than `max_open_dags_per_pass` open DAGs never
    /// suffer head-of-line starvation (Audit MEDIUM #11).
    /// Returns the number of open DAGs inspected during this pass.
    pub fn pass(&self) -> Result<usize, DagDriverError> {
        let limit = self.config.max_open_dags_per_pass;
        let after = self
            .open_cursor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut open = self
            .store
            .open_dags_after(&self.config.lane_id, after.as_deref(), limit)?;
        if open.is_empty() && after.is_some() {
            open = self
                .store
                .open_dags_after(&self.config.lane_id, None, limit)?;
        }
        let next_cursor = if open.len() == limit as usize {
            open.last().cloned()
        } else {
            None
        };
        *self
            .open_cursor
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = next_cursor;

        let count = open.len();
        for request_id in open {
            match self.drive_one(&request_id) {
                Ok(()) => {}
                // Concurrent writer won CAS or DAG already settled; reload on next pass.
                Err(DagDriverError::Store(
                    StoreError::RevisionConflict | StoreError::AlreadySettled,
                )) => {}
                // Stop immediately on database corruption (D33).
                Err(err @ DagDriverError::Store(StoreError::DatabaseCorrupt(_))) => {
                    return Err(err);
                }
                Err(err) => {
                    tracing::error!(
                        lane = %self.config.lane_id,
                        request_id = %request_id,
                        %err,
                        "error advancing open DAG"
                    );
                }
            }
        }
        Ok(count)
    }

    /// Runs [`Self::pass`] periodically on a blocking worker gate until `shutdown` fires.
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        let interval = self.config.poll_interval;
        loop {
            let driver = self.clone();
            let _: Result<_, ApiError> = gate
                .run(move || {
                    if let Err(err) = driver.pass() {
                        tracing::error!(lane = %driver.config.lane_id, %err, "DAG driver pass failed");
                    }
                    Ok(())
                })
                .await;
            tokio::select! {
                () = stopped(&mut shutdown) => return,
                () = tokio::time::sleep(interval) => {}
            }
        }
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    fn drive_one(&self, request_id: &str) -> Result<(), DagDriverError> {
        let now = self.now();
        let Some(mut record) = self.store.dag(&self.config.lane_id, request_id)? else {
            return Ok(());
        };
        if matches!(
            record.state,
            InternalJobState::Completed | InternalJobState::Exhausted
        ) {
            return Ok(());
        }
        if record.payload.request.capability != DAG_CAPABILITY
            || record.payload.request.environment_id != self.config.environment_id
        {
            return Ok(());
        }

        // 1. Parse Plan & Progress; on corrupt stored state, settle cleanly as InfraFault/Environment.
        let plan = match Plan::parse(&record.payload.source) {
            Ok(plan) => plan,
            Err(err) => {
                tracing::error!(
                    lane = %self.config.lane_id,
                    request_id,
                    %err,
                    "stored DAG manifest is unreadable"
                );
                return self.settle_corrupt(
                    &record.payload.request,
                    "stored DAG manifest is unreadable",
                    now,
                );
            }
        };
        let mut progress = match Progress::from_json(&plan, &record.progress) {
            Ok(progress) => progress,
            Err(err) => {
                tracing::error!(
                    lane = %self.config.lane_id,
                    request_id,
                    %err,
                    "stored DAG progress is corrupt"
                );
                return self.settle_corrupt(
                    &record.payload.request,
                    "stored DAG progress is corrupt",
                    now,
                );
            }
        };

        self.check_order_scope(&record.payload, record.revision, true)?;

        // If already decided before a crash, finish settlement immediately.
        if progress.outcome(&plan).is_some() {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, now);
        }

        // 2. Enforce overall D29 deadline from first started module.
        if self.check_and_expire_deadline(
            request_id,
            &plan,
            &mut progress,
            &mut record.revision,
            now,
        )? {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, now);
        }

        // 3. Process ready & previously interrupted `definitions` modules at the center.
        self.process_definitions(request_id, &plan, &mut progress, &mut record.revision)?;
        if progress.outcome(&plan).is_some() {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, self.now());
        }

        // 4. Inspect running `proof` module jobs in `Store`.
        self.inspect_running_proofs(
            request_id,
            &record.payload,
            &plan,
            &mut progress,
            &mut record.revision,
        )?;
        if progress.outcome(&plan).is_some() {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, self.now());
        }

        // Re-check deadline if a running proof module just started the D29 clock.
        let now = self.now();
        if self.check_and_expire_deadline(
            request_id,
            &plan,
            &mut progress,
            &mut record.revision,
            now,
        )? {
            return self.finish_dag(request_id, &record.payload, &plan, &progress, now);
        }

        // 5. Dispatch newly ready `proof` modules to edge workers.
        self.dispatch_ready_proofs(
            request_id,
            &record.payload,
            &plan,
            &mut progress,
            &mut record.revision,
            self.now(),
        )?;

        // 6. Final settlement check.
        if progress.outcome(&plan).is_some() {
            self.finish_dag(request_id, &record.payload, &plan, &progress, self.now())?;
        }
        Ok(())
    }

    fn check_and_expire_deadline(
        &self,
        request_id: &str,
        plan: &Plan,
        progress: &mut Progress,
        revision: &mut u64,
        now: u64,
    ) -> Result<bool, DagDriverError> {
        let Some(started_at) = progress.started_at_ms() else {
            return Ok(false);
        };
        if now.saturating_sub(started_at) < self.config.deadline_ms {
            return Ok(false);
        }
        progress.expire(plan);
        *revision = self.save_progress(request_id, *revision, progress, now)?;
        Ok(true)
    }

    fn process_definitions(
        &self,
        request_id: &str,
        plan: &Plan,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let max_steps = plan.modules().count();
        for _ in 0..max_steps {
            if progress.outcome(plan).is_some() {
                return Ok(());
            }
            let now = self.now();
            // Pick interrupted (Building) definitions first, then newly ready ones.
            let next_def: Option<String> = progress
                .running(plan)
                .into_iter()
                .chain(progress.ready(plan))
                .find(|name| {
                    plan.module(name)
                        .is_some_and(|m| m.role == Role::Definitions)
                })
                .map(str::to_owned);
            let Some(module_name) = next_def else {
                return Ok(());
            };
            let Some(module) = plan.module(&module_name) else {
                continue;
            };
            let Some(order) = progress.order(plan, &module_name) else {
                continue;
            };

            if progress.start(plan, &module_name).is_err() {
                continue;
            }
            progress.start_clock(now);
            let has_attempt = progress
                .begin_compile(plan, &module_name)
                .unwrap_or_default();
            if !has_attempt {
                let _ = progress.fail(
                    plan,
                    &module_name,
                    FailureClass::Environment,
                    "center definition compile attempts exhausted",
                );
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                continue;
            }
            // Persist `Building` + incremented `central_attempts` BEFORE invoking the compiler
            // so a process crash during compilation is accounted for on restart.
            *revision = self.save_progress(request_id, *revision, progress, now)?;

            let raw_source =
                match self
                    .store
                    .dag_source(&self.config.lane_id, request_id, &module.source_sha256)
                {
                    Ok(src) => src,
                    Err(StoreError::DatabaseCorrupt(msg)) => {
                        return Err(DagDriverError::Store(StoreError::DatabaseCorrupt(msg)));
                    }
                    Err(err) => {
                        let _ = progress.fail(
                            plan,
                            &module_name,
                            FailureClass::Environment,
                            &format!("cannot load definitions source: {err}"),
                        );
                        *revision = self.save_progress(request_id, *revision, progress, now)?;
                        continue;
                    }
                };
            let Some(assembled_source) = plan.assemble(&module_name, &raw_source) else {
                let _ = progress.fail(
                    plan,
                    &module_name,
                    FailureClass::Environment,
                    "cannot assemble definitions source",
                );
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                continue;
            };
            let upstream_olean_dirs = match self.upstream_olean_dirs(request_id, plan, &module_name)
            {
                Ok(dirs) => dirs,
                Err(err) => {
                    let _ = progress.fail(
                        plan,
                        &module_name,
                        FailureClass::Environment,
                        &format!("missing upstream artifacts: {err}"),
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    continue;
                }
            };

            let compile_result = self.compiler.compile_definition(DefinitionCompileRequest {
                environment_id: self.config.environment_id.clone(),
                module_name: module_name.clone(),
                assembled_source,
                upstream_olean_dirs,
            });
            let after_compile = self.now();
            match compile_result {
                Ok(compiled) => {
                    let artifact_sha256 = sha256_hex(&compiled.raw_kproof_bytes);
                    if !is_valid_sha256_hex(&compiled.public_olean_blake3) {
                        let _ = progress.fail(
                            plan,
                            &module_name,
                            FailureClass::Environment,
                            "compiler returned invalid public_olean_blake3",
                        );
                        *revision =
                            self.save_progress(request_id, *revision, progress, after_compile)?;
                        continue;
                    }
                    self.persist_definition_artifact(
                        request_id,
                        &module_name,
                        &artifact_sha256,
                        &compiled,
                    )?;
                    let cert = Certificate {
                        module_name: module_name.clone(),
                        artifact_sha256,
                        dependencies: order.dependencies,
                        theorems: BTreeMap::new(),
                        axioms: BTreeSet::new(),
                        assumed: BTreeMap::new(),
                    };
                    if let Err(err) = progress.seal(plan, &cert) {
                        let _ = progress.fail(
                            plan,
                            &module_name,
                            FailureClass::Environment,
                            &format!("failed to seal definitions module: {err}"),
                        );
                    }
                    *revision =
                        self.save_progress(request_id, *revision, progress, after_compile)?;
                }
                Err(CompileError::SourceRejected(detail)) => {
                    let _ = progress.fail(plan, &module_name, FailureClass::ProofRejected, &detail);
                    *revision =
                        self.save_progress(request_id, *revision, progress, after_compile)?;
                }
                Err(CompileError::ResourceLimit(detail)) => {
                    let _ = progress.fail(plan, &module_name, FailureClass::ResourceLimit, &detail);
                    *revision =
                        self.save_progress(request_id, *revision, progress, after_compile)?;
                }
                Err(CompileError::Shutdown) => {
                    // Audit HIGH #6: stop cleanly without failing the DAG on graceful shutdown.
                    return Ok(());
                }
                Err(CompileError::Inconclusive(detail)) => {
                    // Audit HIGH #6: leave the module `Building` with the attempt already
                    // recorded by `begin_compile` so subsequent passes retry up to
                    // `MAX_CENTRAL_ATTEMPTS` before exhausting.
                    tracing::warn!(
                        lane = %self.config.lane_id,
                        request_id,
                        module = %module_name,
                        %detail,
                        "inconclusive definitions compilation; will retry on next pass"
                    );
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn inspect_running_proofs(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let running: Vec<String> = progress
            .running(plan)
            .into_iter()
            .filter(|name| plan.module(name).is_some_and(|m| m.role == Role::Proof))
            .map(str::to_owned)
            .collect();

        for module_name in running {
            if progress.outcome(plan).is_some() {
                break;
            }
            let now = self.now();
            let Some(module) = plan.module(&module_name) else {
                continue;
            };
            let Some(order) = progress.order(plan, &module_name) else {
                continue;
            };
            let mod_req_id = module_task_id(parent, &order);
            let Some(mod_job) = self.store.job(&self.config.lane_id, &mod_req_id)? else {
                // Crash happened after `save_dag` marked `Building` but before `store.enqueue`.
                if !progress.ready(plan).is_empty() || progress.outcome(plan).is_none() {
                    self.persist_dispatch_bundle(request_id, plan, &module_name, &mod_req_id)?;
                    self.enqueue_proof_module(request_id, parent, plan, module, &order, now)?;
                }
                continue;
            };

            // Start the D29 clock once any module job has actually been started by a worker.
            if let Some(started) = mod_job.first_started_at_ms {
                if progress.started_at_ms().is_none() {
                    progress.start_clock(started);
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                }
            }

            match mod_job.state {
                InternalJobState::Queued | InternalJobState::Leased => {}
                InternalJobState::Exhausted => {
                    let leases = self
                        .store
                        .lease_history(&self.config.lane_id, &mod_req_id)?;
                    let (class, detail) = classify_exhausted_module(&leases);
                    let _ = progress.fail(plan, &module_name, class, &detail);
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ = self
                        .store
                        .conclude_dag_module(&self.config.lane_id, &mod_req_id, now);
                }
                InternalJobState::AwaitingQuorum => {
                    // Per D28/D30, a quorum never settles a DAG proof module.
                    let _ = progress.fail(
                        plan,
                        &module_name,
                        FailureClass::ResourceLimit,
                        "quorum verification is not permitted for DAG modules",
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ = self
                        .store
                        .conclude_dag_module(&self.config.lane_id, &mod_req_id, now);
                }
                InternalJobState::Completed => {
                    tracing::error!(
                        lane = %self.config.lane_id,
                        request_id,
                        module = %module_name,
                        "unexpected completed state on internal lean4:dag-module job"
                    );
                    let _ = progress.fail(
                        plan,
                        &module_name,
                        FailureClass::Environment,
                        "internal module job settled unexpectedly",
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                }
                InternalJobState::VerifyingCentral => {
                    let leases = self
                        .store
                        .lease_history(&self.config.lane_id, &mod_req_id)?;
                    let Some(submitted_lease) = find_submitted_lease(&leases) else {
                        continue;
                    };
                    self.handle_submitted_proof(
                        request_id,
                        parent,
                        plan,
                        module,
                        &order,
                        &mod_req_id,
                        &mod_job,
                        submitted_lease,
                        progress,
                        revision,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn center_decides(&self, mod_job: &JobRecord, refused: [&str; 2]) -> bool {
        let Some(can_run) = &self.center_can_run else {
            return false;
        };
        if refused.into_iter().any(|m| {
            self.config
                .central_members
                .contains(&m.to_ascii_lowercase())
        }) {
            return false;
        }
        can_run(
            &mod_job.request.environment_id,
            mod_job.schedule.min_memory_tier,
        )
    }

    fn clear_module_confirmations(&self, mod_req_id: &str) {
        self.confirmations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear(mod_req_id);
    }

    /// Requeues a disputed module certificate to another member per D40; settles the module
    /// failure in `Progress` only once `Store::dispute_evidence` returns `NeedsReceipt`
    /// (second distinct member disputed or attempts exhausted).
    #[allow(clippy::too_many_arguments)]
    fn dispute_module_or_fail(
        &self,
        request_id: &str,
        plan: &Plan,
        module_name: &str,
        mod_req_id: &str,
        lease_ref: &pmev_contract::edge_v2::LeaseRef,
        worker_id: &str,
        fault_class: FailureClass,
        detail: &str,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let now = self.now();
        match self
            .store
            .dispute_evidence(lease_ref, worker_id, detail, now)
        {
            Ok(SubmitOutcome::NeedsReceipt { .. }) => {
                self.clear_module_confirmations(mod_req_id);
                let _ = progress.fail(plan, module_name, fault_class, detail);
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                let _ = self
                    .store
                    .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
                self.metrics.reviewed("unfinished");
                Ok(())
            }
            Ok(_) => {
                self.metrics.reviewed("unfinished");
                self.wake.notify_waiters();
                Ok(())
            }
            Err(StoreError::StaleLease(_)) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_submitted_proof(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        module: &Module,
        order: &Order,
        mod_req_id: &str,
        mod_job: &JobRecord,
        lease: &LeaseRecord,
        progress: &mut Progress,
        revision: &mut u64,
    ) -> Result<(), DagDriverError> {
        let now = self.now();
        let module_name = &module.module_name;
        let lease_ref = lease.lease.lease_ref();
        let worker_id = &lease.lease.worker_id;
        match lease.reported_outcome {
            Some(Outcome::Failed) => {
                // `Store::submit` only moves `WorkerReport::Failed` into `VerifyingCentral`
                // once confirmation thresholds (D33 / D41) are satisfied.
                let detail = lease
                    .reported_detail
                    .as_deref()
                    .unwrap_or("edge proof rejected");
                self.clear_module_confirmations(mod_req_id);
                let _ = progress.fail(plan, module_name, FailureClass::ProofRejected, detail);
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                let _ = self
                    .store
                    .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
            }
            Some(Outcome::InfraFault) => {
                let class = lease
                    .reported_failure_class
                    .unwrap_or(FailureClass::Environment);
                let detail = lease
                    .reported_detail
                    .as_deref()
                    .unwrap_or("module execution failed");
                self.clear_module_confirmations(mod_req_id);
                let _ = progress.fail(plan, module_name, class, detail);
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                let _ = self
                    .store
                    .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
            }
            Some(Outcome::Passed) => {
                let Some(kproof_sha256) = lease.kproof_sha256.as_deref() else {
                    let _ = progress.fail(
                        plan,
                        module_name,
                        FailureClass::Environment,
                        "submitted pass is missing kproof_sha256",
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ =
                        self.store
                            .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
                    return Ok(());
                };
                if !is_valid_sha256_hex(kproof_sha256) {
                    let _ = progress.fail(
                        plan,
                        module_name,
                        FailureClass::Environment,
                        "submitted kproof_sha256 is malformed",
                    );
                    *revision = self.save_progress(request_id, *revision, progress, now)?;
                    let _ =
                        self.store
                            .conclude_dag_module(&self.config.lane_id, mod_req_id, now)?;
                    return Ok(());
                }

                // Count the central review attempt BEFORE invoking kernels so a crashing
                // certificate cannot trigger an infinite crash loop (mirrors `CentralReview`).
                match self.store.begin_verification(&lease_ref, worker_id, now) {
                    Ok(CentralAttempt::Begun { .. }) => {}
                    Ok(CentralAttempt::GaveUp) => {
                        return self.dispute_module_or_fail(
                            request_id,
                            plan,
                            module_name,
                            mod_req_id,
                            &lease_ref,
                            worker_id,
                            FailureClass::Environment,
                            "the center could not review the DAG module certificate",
                            progress,
                            revision,
                        );
                    }
                    Err(StoreError::StaleLease(_)) => return Ok(()),
                    Err(err) => return Err(err.into()),
                }

                let review_req = match self.build_closure_review_request(
                    request_id,
                    parent,
                    plan,
                    module,
                    order,
                    progress,
                    worker_id,
                    kproof_sha256,
                ) {
                    Ok(req) => req,
                    Err(err) => {
                        let _ = progress.fail(
                            plan,
                            module_name,
                            FailureClass::Environment,
                            &format!("cannot prepare closure review: {err}"),
                        );
                        *revision = self.save_progress(request_id, *revision, progress, now)?;
                        let _ = self.store.conclude_dag_module(
                            &self.config.lane_id,
                            mod_req_id,
                            now,
                        )?;
                        return Ok(());
                    }
                };
                let submitted_path = review_req.submitted_kproof_path.clone();
                let upstream_olean_dirs = review_req.upstream_olean_dirs.clone();
                let member_lower = lease.member_id.to_ascii_lowercase();
                let is_central = self.config.central_members.contains(&member_lower);

                let verdict = self.reviewer.review_closure(review_req);
                let now = self.now();
                match verdict {
                    ClosureVerdict::Shutdown => {
                        let _ = self.store.postpone_verification(
                            &lease_ref,
                            worker_id,
                            "server is shutting down",
                            now,
                        );
                        return Ok(());
                    }
                    ClosureVerdict::Passed {
                        closure_sha256,
                        theorem_type_digests,
                        raw_module_kproof_sha256,
                    } => {
                        if !is_valid_sha256_hex(&closure_sha256)
                            || raw_module_kproof_sha256 != kproof_sha256
                        {
                            let _ = progress.fail(
                                plan,
                                module_name,
                                FailureClass::Environment,
                                "closure reviewer returned inconsistent digest",
                            );
                            *revision = self.save_progress(request_id, *revision, progress, now)?;
                            let _ = self.store.conclude_dag_module(
                                &self.config.lane_id,
                                mod_req_id,
                                now,
                            )?;
                            return Ok(());
                        }
                        // Strict crash-safe order (`docs/DAG_L2.md` §4):
                        // 1. Read & verify submitted raw `.kproof` and persist atomically to disk.
                        let raw_bytes = match read_verified_kproof(&submitted_path, kproof_sha256) {
                            Ok(bytes) => bytes,
                            Err(detail) => {
                                let _ = progress.fail(
                                    plan,
                                    module_name,
                                    FailureClass::Environment,
                                    &detail,
                                );
                                *revision =
                                    self.save_progress(request_id, *revision, progress, now)?;
                                let _ = self.store.conclude_dag_module(
                                    &self.config.lane_id,
                                    mod_req_id,
                                    now,
                                )?;
                                return Ok(());
                            }
                        };

                        let is_root = module_name == &plan.root().module_name;
                        let artifact_sha256 = if is_root {
                            // D39: root module's full-closure review closes the DAG directly.
                            self.persist_root_proof_artifact(
                                request_id,
                                module_name,
                                &closure_sha256,
                                &raw_module_kproof_sha256,
                                &raw_bytes,
                            )?;
                            closure_sha256.clone()
                        } else {
                            // 2. Non-root proof: compile axiom-only seal module at the center
                            //    and persist its artifacts atomically before `save_dag`.
                            let seal_res = self.compiler.compile_seal(SealCompileRequest {
                                environment_id: self.config.environment_id.clone(),
                                module_name: module_name.clone(),
                                imports: module.imports.clone(),
                                deps: module.deps.clone(),
                                signatures: module.signatures.clone(),
                                expected_theorem_type_digests: theorem_type_digests.clone(),
                                upstream_olean_dirs,
                            });
                            let after_seal = self.now();
                            let seal = match seal_res {
                                Ok(seal) => seal,
                                Err(CompileError::Shutdown) => {
                                    // Audit HIGH #6: stop cleanly without mutating Progress or
                                    // consuming a verification attempt.
                                    let _ = self.store.postpone_verification(
                                        &lease_ref,
                                        worker_id,
                                        "server is shutting down",
                                        after_seal,
                                    );
                                    return Ok(());
                                }
                                Err(CompileError::Inconclusive(detail)) => {
                                    // Leave in `VerifyingCentral` so subsequent passes retry
                                    // until `begin_verification` returns `GaveUp`.
                                    tracing::warn!(
                                        lane = %self.config.lane_id,
                                        request_id,
                                        module = %module_name,
                                        %detail,
                                        "inconclusive seal compilation; will retry on next pass"
                                    );
                                    return Ok(());
                                }
                                Err(CompileError::ResourceLimit(detail)) => {
                                    self.clear_module_confirmations(mod_req_id);
                                    let _ = progress.fail(
                                        plan,
                                        module_name,
                                        FailureClass::ResourceLimit,
                                        &detail,
                                    );
                                    *revision = self.save_progress(
                                        request_id, *revision, progress, after_seal,
                                    )?;
                                    let _ = self.store.conclude_dag_module(
                                        &self.config.lane_id,
                                        mod_req_id,
                                        after_seal,
                                    )?;
                                    return Ok(());
                                }
                                Err(CompileError::SourceRejected(detail)) => {
                                    // A seal is center-generated for a verified proof; never blame
                                    // the submitter if center sealing fails.
                                    self.clear_module_confirmations(mod_req_id);
                                    let _ = progress.fail(
                                        plan,
                                        module_name,
                                        FailureClass::Environment,
                                        &format!("center seal compilation failed: {detail}"),
                                    );
                                    *revision = self.save_progress(
                                        request_id, *revision, progress, after_seal,
                                    )?;
                                    let _ = self.store.conclude_dag_module(
                                        &self.config.lane_id,
                                        mod_req_id,
                                        after_seal,
                                    )?;
                                    return Ok(());
                                }
                            };
                            if seal.theorem_type_digests != theorem_type_digests
                                || !is_valid_sha256_hex(&seal.public_olean_blake3)
                            {
                                self.clear_module_confirmations(mod_req_id);
                                let _ = progress.fail(
                                    plan,
                                    module_name,
                                    FailureClass::Environment,
                                    "compiled seal theorem digests do not match verified proof",
                                );
                                *revision = self
                                    .save_progress(request_id, *revision, progress, after_seal)?;
                                let _ = self.store.conclude_dag_module(
                                    &self.config.lane_id,
                                    mod_req_id,
                                    after_seal,
                                )?;
                                return Ok(());
                            }
                            let seal_artifact_sha = sha256_hex(&seal.seal_kproof_bytes);
                            self.persist_proof_seal_artifact(
                                request_id,
                                module_name,
                                &seal_artifact_sha,
                                &raw_module_kproof_sha256,
                                &raw_bytes,
                                &seal,
                            )?;
                            seal_artifact_sha
                        };

                        // 3. Record sealed proof in `Progress` (`assumed` strictly empty per D39)
                        //    and commit `store.save_dag` BEFORE retiring the module job!
                        let done_at = self.now();
                        let cert = Certificate {
                            module_name: module_name.clone(),
                            artifact_sha256,
                            dependencies: order.dependencies.clone(),
                            theorems: theorem_type_digests,
                            axioms: BTreeSet::new(),
                            assumed: BTreeMap::new(),
                        };
                        match progress.seal(plan, &cert) {
                            Ok(()) => {
                                if is_root && progress.awaits_closure() {
                                    let _ = progress.close_from_root(plan, &cert);
                                }
                                self.metrics.reviewed("passed");
                            }
                            Err(ProgressError::Conflict) => {}
                            Err(err) => {
                                let _ = progress.fail(
                                    plan,
                                    module_name,
                                    FailureClass::Environment,
                                    &format!("cannot record sealed module: {err}"),
                                );
                            }
                        }
                        self.clear_module_confirmations(mod_req_id);
                        *revision = self.save_progress(request_id, *revision, progress, done_at)?;
                        // 4. Retire the internal `lean4:dag-module` job only AFTER `save_dag`.
                        let _ = self.store.conclude_dag_module(
                            &self.config.lane_id,
                            mod_req_id,
                            done_at,
                        )?;
                    }
                    ClosureVerdict::SourceGuardRejected { detail } => {
                        self.clear_module_confirmations(mod_req_id);
                        let _ =
                            progress.fail(plan, module_name, FailureClass::ProofRejected, &detail);
                        *revision = self.save_progress(request_id, *revision, progress, now)?;
                        let _ = self.store.conclude_dag_module(
                            &self.config.lane_id,
                            mod_req_id,
                            now,
                        )?;
                        self.metrics.reviewed("rejected");
                    }
                    ClosureVerdict::Rejected { detail } => {
                        // Audit CRITICAL #1 (D33 / D41): a single untrusted worker submitting a
                        // forged or invalid `.kproof` MUST NEVER fail the DAG! Require either a
                        // central member or two distinct members (and hand off to `center_only`
                        // when a center machine can run the job).
                        let second_member = if is_central {
                            None
                        } else {
                            let conf = self
                                .confirmations
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            conf.rejections
                                .get(mod_req_id)
                                .filter(|first| !first.eq_ignore_ascii_case(&member_lower))
                                .cloned()
                        };
                        if is_central {
                            self.clear_module_confirmations(mod_req_id);
                            let _ = progress.fail(
                                plan,
                                module_name,
                                FailureClass::ProofRejected,
                                &detail,
                            );
                            *revision = self.save_progress(request_id, *revision, progress, now)?;
                            let _ = self.store.conclude_dag_module(
                                &self.config.lane_id,
                                mod_req_id,
                                now,
                            )?;
                            self.metrics.reviewed("rejected");
                        } else if let Some(first_member) = second_member {
                            if self.center_decides(mod_job, [&first_member, &member_lower]) {
                                match self
                                    .store
                                    .reject_evidence_for_center(&lease_ref, worker_id, &detail, now)
                                {
                                    Ok(()) => {
                                        self.metrics.reviewed("invalid");
                                        self.wake.notify_waiters();
                                    }
                                    Err(StoreError::StaleLease(_)) => {}
                                    Err(err) => return Err(err.into()),
                                }
                            } else {
                                self.clear_module_confirmations(mod_req_id);
                                let _ = progress.fail(
                                    plan,
                                    module_name,
                                    FailureClass::ProofRejected,
                                    &detail,
                                );
                                *revision =
                                    self.save_progress(request_id, *revision, progress, now)?;
                                let _ = self.store.conclude_dag_module(
                                    &self.config.lane_id,
                                    mod_req_id,
                                    now,
                                )?;
                                self.metrics.reviewed("rejected");
                            }
                        } else {
                            match self
                                .store
                                .reject_evidence(&lease_ref, worker_id, &detail, now)
                            {
                                Ok(()) => {
                                    let mut conf = self
                                        .confirmations
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    ConfirmationState::record_bounded(
                                        &mut conf.rejections,
                                        mod_req_id,
                                        member_lower,
                                    );
                                    self.metrics.reviewed("invalid");
                                    self.wake.notify_waiters();
                                }
                                Err(StoreError::StaleLease(_)) => {}
                                Err(err) => return Err(err.into()),
                            }
                        }
                    }
                    ClosureVerdict::InvalidCertificate { detail } => {
                        // Audit CRITICAL #1: malformed / wrong-statement / sorry `.kproof` from
                        // an untrusted worker bars that member and requeues the module. Two
                        // distinct members (or a central member) settle as Environment fault
                        // (or route to `center_only` if center can run).
                        let second_member = if is_central {
                            None
                        } else {
                            let conf = self
                                .confirmations
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            conf.invalid_certificates
                                .get(mod_req_id)
                                .filter(|first| !first.eq_ignore_ascii_case(&member_lower))
                                .cloned()
                        };
                        if is_central {
                            self.clear_module_confirmations(mod_req_id);
                            let _ = progress.fail(
                                plan,
                                module_name,
                                FailureClass::Environment,
                                &detail,
                            );
                            *revision = self.save_progress(request_id, *revision, progress, now)?;
                            let _ = self.store.conclude_dag_module(
                                &self.config.lane_id,
                                mod_req_id,
                                now,
                            )?;
                            self.metrics.reviewed("invalid");
                        } else if let Some(first_member) = second_member {
                            if self.center_decides(mod_job, [&first_member, &member_lower]) {
                                match self
                                    .store
                                    .reject_evidence_for_center(&lease_ref, worker_id, &detail, now)
                                {
                                    Ok(()) => {
                                        self.metrics.reviewed("invalid");
                                        self.wake.notify_waiters();
                                    }
                                    Err(StoreError::StaleLease(_)) => {}
                                    Err(err) => return Err(err.into()),
                                }
                            } else {
                                self.clear_module_confirmations(mod_req_id);
                                let _ = progress.fail(
                                    plan,
                                    module_name,
                                    FailureClass::Environment,
                                    &detail,
                                );
                                *revision =
                                    self.save_progress(request_id, *revision, progress, now)?;
                                let _ = self.store.conclude_dag_module(
                                    &self.config.lane_id,
                                    mod_req_id,
                                    now,
                                )?;
                                self.metrics.reviewed("invalid");
                            }
                        } else {
                            match self
                                .store
                                .reject_evidence(&lease_ref, worker_id, &detail, now)
                            {
                                Ok(()) => {
                                    let mut conf = self
                                        .confirmations
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    ConfirmationState::record_bounded(
                                        &mut conf.invalid_certificates,
                                        mod_req_id,
                                        member_lower,
                                    );
                                    self.metrics.reviewed("invalid");
                                    self.wake.notify_waiters();
                                }
                                Err(StoreError::StaleLease(_)) => {}
                                Err(err) => return Err(err.into()),
                            }
                        }
                    }
                    ClosureVerdict::ResourceLimit { detail } => {
                        // Audit CRITICAL #1 anti-DoS: a single untrusted worker inflating a
                        // `.kproof` past 256 MiB / kernel OOM cannot kill the DAG alone.
                        let confirmed = is_central || {
                            let conf = self
                                .confirmations
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            conf.resource_limits
                                .get(mod_req_id)
                                .is_some_and(|first| !first.eq_ignore_ascii_case(&member_lower))
                        };
                        if confirmed {
                            self.clear_module_confirmations(mod_req_id);
                            let _ = progress.fail(
                                plan,
                                module_name,
                                FailureClass::ResourceLimit,
                                &detail,
                            );
                            *revision = self.save_progress(request_id, *revision, progress, now)?;
                            let _ = self.store.conclude_dag_module(
                                &self.config.lane_id,
                                mod_req_id,
                                now,
                            )?;
                            self.metrics.reviewed("unfinished");
                        } else {
                            {
                                let mut conf = self
                                    .confirmations
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                ConfirmationState::record_bounded(
                                    &mut conf.resource_limits,
                                    mod_req_id,
                                    member_lower,
                                );
                            }
                            self.dispute_module_or_fail(
                                request_id,
                                plan,
                                module_name,
                                mod_req_id,
                                &lease_ref,
                                worker_id,
                                FailureClass::ResourceLimit,
                                &detail,
                                progress,
                                revision,
                            )?;
                        }
                    }
                    ClosureVerdict::Inconclusive { detail } => {
                        // Audit CRITICAL #1 (D40): dispute & requeue to another member on first
                        // occurrence; only fail the DAG once `dispute_evidence` settles
                        // (second distinct member disputed or attempts exhausted).
                        self.dispute_module_or_fail(
                            request_id,
                            plan,
                            module_name,
                            mod_req_id,
                            &lease_ref,
                            worker_id,
                            FailureClass::Environment,
                            &detail,
                            progress,
                            revision,
                        )?;
                    }
                }
            }
            Some(Outcome::NotRun) | None => {}
        }
        Ok(())
    }

    fn dispatch_ready_proofs(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        progress: &mut Progress,
        revision: &mut u64,
        now: u64,
    ) -> Result<(), DagDriverError> {
        let ready: Vec<String> = progress
            .ready(plan)
            .into_iter()
            .filter(|name| plan.module(name).is_some_and(|m| m.role == Role::Proof))
            .map(str::to_owned)
            .collect();

        for module_name in ready {
            if progress.outcome(plan).is_some() {
                break;
            }
            let Some(module) = plan.module(&module_name) else {
                continue;
            };
            let Some(order) = progress.order(plan, &module_name) else {
                continue;
            };
            // Persist `DispatchBundle` and mark `Building` in `Progress` BEFORE `store.enqueue`
            // so a crash at any point either resumes cleanly or replays idempotently.
            let mod_req_id = module_task_id(parent, &order);
            if let Err(err) =
                self.persist_dispatch_bundle(request_id, plan, &module_name, &mod_req_id)
            {
                let _ = progress.fail(
                    plan,
                    &module_name,
                    FailureClass::Environment,
                    &format!("cannot prepare edge dependencies: {err}"),
                );
                *revision = self.save_progress(request_id, *revision, progress, now)?;
                continue;
            }
            if progress.start(plan, &module_name).is_err() {
                continue;
            }
            *revision = self.save_progress(request_id, *revision, progress, now)?;
            self.enqueue_proof_module(request_id, parent, plan, module, &order, now)?;
        }
        Ok(())
    }

    fn enqueue_proof_module(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        module: &Module,
        order: &Order,
        now: u64,
    ) -> Result<(), DagDriverError> {
        let raw_source =
            self.store
                .dag_source(&self.config.lane_id, request_id, &module.source_sha256)?;
        let Some(payload) = module_payload(plan, parent, order, &raw_source) else {
            return Err(DagDriverError::CorruptArtifact(format!(
                "cannot build module_payload for {}",
                module.module_name
            )));
        };
        debug_assert_eq!(payload.request.capability, MODULE_CAPABILITY);
        let new_job = NewJob {
            lane_id: self.config.lane_id.clone(),
            payload,
            request_envelope: None,
            schedule: JobSchedule::default(),
        };
        self.store.enqueue(new_job, now)?;
        self.wake.notify_waiters();
        Ok(())
    }

    fn finish_dag(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        progress: &Progress,
        now: u64,
    ) -> Result<(), DagDriverError> {
        let Some(outcome) = progress.outcome(plan) else {
            return Ok(());
        };
        // Never sign anything other than the outer `lean4:dag-l2` job.
        if parent.request.capability != DAG_CAPABILITY {
            return Err(DagDriverError::Config(
                "refusing to sign non-DAG capability",
            ));
        }
        let lease = self.store.settle_dag(
            &self.config.lane_id,
            request_id,
            &self.config.canonical_worker_id,
            now,
        )?;
        let mut exec_lease = lease.execution_lease();
        exec_lease.worker_id = receipt_worker_id(
            &parent.request.capability,
            &lease.worker_id,
            &self.config.canonical_worker_id,
        )
        .to_owned();

        match outcome {
            DagOutcome::Complete => {
                if let Some(closure_sha256) = progress
                    .closure_sha256(plan)
                    .filter(|s| is_valid_sha256_hex(s))
                {
                    let receipt = Receipt::from_request_and_lease(
                        &parent.request,
                        &exec_lease,
                        Outcome::Passed,
                        None,
                        true,
                        None,
                    );
                    let signed = self.signer.issue(&receipt)?;
                    self.signer.persist(&signed)?;
                    match self.store.complete_dag_passed(
                        &lease.lease_ref(),
                        &lease.worker_id,
                        signed,
                        closure_sha256,
                        now,
                    ) {
                        Ok(CompletionStatus::Completed | CompletionStatus::Replayed)
                        | Err(StoreError::AlreadySettled) => {}
                        Err(err) => return Err(DagDriverError::Store(err)),
                    }
                } else {
                    let receipt = Receipt::from_request_and_lease(
                        &parent.request,
                        &exec_lease,
                        Outcome::InfraFault,
                        Some(FailureClass::Environment),
                        false,
                        Some("missing verified full-closure certificate digest".into()),
                    );
                    let signed = self.signer.issue(&receipt)?;
                    self.signer.persist(&signed)?;
                    complete_non_passed(&self.store, &lease, signed, now)?;
                }
            }
            DagOutcome::Rejected { module } => {
                let detail = match progress.detail(plan, &module) {
                    Some(reason) => sanitize_detail(&format!("module {module} rejected: {reason}")),
                    None => sanitize_detail(&format!("module {module} was rejected")),
                };
                let receipt = Receipt::from_request_and_lease(
                    &parent.request,
                    &exec_lease,
                    Outcome::Failed,
                    Some(FailureClass::ProofRejected),
                    true,
                    detail,
                );
                let signed = self.signer.issue(&receipt)?;
                self.signer.persist(&signed)?;
                complete_non_passed(&self.store, &lease, signed, now)?;
            }
            DagOutcome::Fault { module, class } => {
                let raw_detail = match module {
                    Some(ref m) => match progress.detail(plan, m) {
                        Some(reason) => format!("module {m} fault: {reason}"),
                        None => format!("module {m} failed ({class:?})"),
                    },
                    None if class == FailureClass::Timeout => {
                        "DAG overall deadline exceeded".into()
                    }
                    None => format!("DAG closure review fault ({class:?})"),
                };
                let receipt = Receipt::from_request_and_lease(
                    &parent.request,
                    &exec_lease,
                    Outcome::InfraFault,
                    Some(class),
                    false,
                    sanitize_detail(&raw_detail),
                );
                let signed = self.signer.issue(&receipt)?;
                self.signer.persist(&signed)?;
                complete_non_passed(&self.store, &lease, signed, now)?;
            }
        }

        // Retire every proof module job ever dispatched for this DAG (idempotent).
        self.retire_all_modules(parent, plan, progress, now);
        Ok(())
    }

    fn settle_corrupt(
        &self,
        request: &Request,
        detail: &str,
        now: u64,
    ) -> Result<(), DagDriverError> {
        if request.capability != DAG_CAPABILITY {
            return Err(DagDriverError::Config(
                "refusing to sign non-DAG capability",
            ));
        }
        let lease = self.store.settle_dag(
            &self.config.lane_id,
            &request.request_id,
            &self.config.canonical_worker_id,
            now,
        )?;
        let mut exec_lease = lease.execution_lease();
        exec_lease.worker_id = receipt_worker_id(
            &request.capability,
            &lease.worker_id,
            &self.config.canonical_worker_id,
        )
        .to_owned();
        let receipt = Receipt::from_request_and_lease(
            request,
            &exec_lease,
            Outcome::InfraFault,
            Some(FailureClass::Environment),
            false,
            sanitize_detail(detail),
        );
        let signed = self.signer.issue(&receipt)?;
        self.signer.persist(&signed)?;
        complete_non_passed(&self.store, &lease, signed, now)?;
        Ok(())
    }

    fn retire_all_modules(&self, parent: &LeanPayload, plan: &Plan, progress: &Progress, now: u64) {
        for module in plan.modules() {
            if module.role != Role::Proof {
                continue;
            }
            let Some(order) = progress.order(plan, &module.module_name) else {
                continue;
            };
            let mod_req_id = module_task_id(parent, &order);
            if let Err(err) = self
                .store
                .conclude_dag_module(&self.config.lane_id, &mod_req_id, now)
            {
                if !matches!(err, StoreError::UnknownJob) {
                    tracing::warn!(
                        lane = %self.config.lane_id,
                        module = %module.module_name,
                        %err,
                        "could not retire DAG module job"
                    );
                }
            }
        }
    }

    fn save_progress(
        &self,
        request_id: &str,
        expected_revision: u64,
        progress: &Progress,
        now: u64,
    ) -> Result<u64, DagDriverError> {
        Ok(self.store.save_dag(
            &self.config.lane_id,
            request_id,
            expected_revision,
            progress.to_json(),
            now,
        )?)
    }

    // -----------------------------------------------------------------------
    // Artifact persistence helpers
    // -----------------------------------------------------------------------

    fn module_dir(&self, request_id: &str, module_name: &str) -> PathBuf {
        self.dag_dir(request_id)
            .join("modules")
            .join(sha256_hex(module_name.as_bytes()))
    }

    fn persist_definition_artifact(
        &self,
        request_id: &str,
        module_name: &str,
        artifact_sha256: &str,
        compiled: &CompiledModule,
    ) -> Result<(), DagDriverError> {
        let dir = self.module_dir(request_id, module_name);
        let olean_dir = dir.join("olean");
        ensure_dir_no_symlink(&self.dag_dir(request_id))?;
        ensure_dir_no_symlink(&self.dag_dir(request_id).join("modules"))?;
        ensure_dir_no_symlink(&dir)?;
        ensure_dir_no_symlink(&olean_dir)?;

        let mut olean_rel_paths = Vec::with_capacity(compiled.olean_files.len());
        for (rel, bytes) in &compiled.olean_files {
            validate_rel_path(rel)?;
            let target = olean_dir.join(rel);
            write_atomic_nested(&olean_dir, &target, bytes)
                .map_err(|err| DagDriverError::Io(format!("write definition {rel}"), err))?;
            olean_rel_paths.push(rel.clone());
        }
        write_atomic(&dir.join("raw.kproof"), &compiled.raw_kproof_bytes)
            .map_err(|err| DagDriverError::Io("write definition raw.kproof".into(), err))?;
        write_atomic(
            &dir.join("edge_source.lean"),
            compiled.source_for_edge.as_bytes(),
        )
        .map_err(|err| DagDriverError::Io("write definition edge_source.lean".into(), err))?;

        let meta = ModuleArtifactMeta {
            module_name: module_name.to_owned(),
            role: Role::Definitions,
            artifact_sha256: artifact_sha256.to_owned(),
            public_olean_blake3: Some(compiled.public_olean_blake3.clone()),
            raw_kproof_sha256: sha256_hex(&compiled.raw_kproof_bytes),
            seal_kproof_sha256: None,
            olean_digests: dispatch::digests(&compiled.olean_files),
            olean_rel_paths,
        };
        let meta_bytes = serde_json::to_vec(&meta)
            .map_err(|err| DagDriverError::CorruptArtifact(err.to_string()))?;
        write_atomic(&dir.join("meta.json"), &meta_bytes)
            .map_err(|err| DagDriverError::Io("write definition meta.json".into(), err))?;
        Ok(())
    }

    fn persist_proof_seal_artifact(
        &self,
        request_id: &str,
        module_name: &str,
        artifact_sha256: &str,
        raw_kproof_sha256: &str,
        raw_kproof_bytes: &[u8],
        seal: &CompiledSeal,
    ) -> Result<(), DagDriverError> {
        let dir = self.module_dir(request_id, module_name);
        let olean_dir = dir.join("olean");
        ensure_dir_no_symlink(&self.dag_dir(request_id))?;
        ensure_dir_no_symlink(&self.dag_dir(request_id).join("modules"))?;
        ensure_dir_no_symlink(&dir)?;
        ensure_dir_no_symlink(&olean_dir)?;

        let mut olean_rel_paths = Vec::with_capacity(seal.olean_files.len());
        for (rel, bytes) in &seal.olean_files {
            validate_rel_path(rel)?;
            let target = olean_dir.join(rel);
            write_atomic_nested(&olean_dir, &target, bytes)
                .map_err(|err| DagDriverError::Io(format!("write seal {rel}"), err))?;
            olean_rel_paths.push(rel.clone());
        }
        write_atomic(&dir.join("raw.kproof"), raw_kproof_bytes)
            .map_err(|err| DagDriverError::Io("write proof raw.kproof".into(), err))?;
        write_atomic(&dir.join("seal.kproof"), &seal.seal_kproof_bytes)
            .map_err(|err| DagDriverError::Io("write proof seal.kproof".into(), err))?;
        write_atomic(&dir.join("edge_source.lean"), seal.seal_source.as_bytes())
            .map_err(|err| DagDriverError::Io("write seal edge_source.lean".into(), err))?;

        let meta = ModuleArtifactMeta {
            module_name: module_name.to_owned(),
            role: Role::Proof,
            artifact_sha256: artifact_sha256.to_owned(),
            public_olean_blake3: Some(seal.public_olean_blake3.clone()),
            raw_kproof_sha256: raw_kproof_sha256.to_owned(),
            seal_kproof_sha256: Some(sha256_hex(&seal.seal_kproof_bytes)),
            olean_digests: dispatch::digests(&seal.olean_files),
            olean_rel_paths,
        };
        let meta_bytes = serde_json::to_vec(&meta)
            .map_err(|err| DagDriverError::CorruptArtifact(err.to_string()))?;
        write_atomic(&dir.join("meta.json"), &meta_bytes)
            .map_err(|err| DagDriverError::Io("write proof meta.json".into(), err))?;
        Ok(())
    }

    fn persist_root_proof_artifact(
        &self,
        request_id: &str,
        module_name: &str,
        closure_sha256: &str,
        raw_kproof_sha256: &str,
        raw_kproof_bytes: &[u8],
    ) -> Result<(), DagDriverError> {
        let dir = self.module_dir(request_id, module_name);
        ensure_dir_no_symlink(&self.dag_dir(request_id))?;
        ensure_dir_no_symlink(&self.dag_dir(request_id).join("modules"))?;
        ensure_dir_no_symlink(&dir)?;

        write_atomic(&dir.join("raw.kproof"), raw_kproof_bytes)
            .map_err(|err| DagDriverError::Io("write root raw.kproof".into(), err))?;
        let meta = ModuleArtifactMeta {
            module_name: module_name.to_owned(),
            role: Role::Proof,
            artifact_sha256: closure_sha256.to_owned(),
            public_olean_blake3: None,
            raw_kproof_sha256: raw_kproof_sha256.to_owned(),
            seal_kproof_sha256: None,
            olean_rel_paths: Vec::new(),
            olean_digests: BTreeMap::new(),
        };
        let meta_bytes = serde_json::to_vec(&meta)
            .map_err(|err| DagDriverError::CorruptArtifact(err.to_string()))?;
        write_atomic(&dir.join("meta.json"), &meta_bytes)
            .map_err(|err| DagDriverError::Io("write root meta.json".into(), err))?;
        Ok(())
    }

    fn load_module_meta(
        &self,
        request_id: &str,
        module_name: &str,
    ) -> Result<ModuleArtifactMeta, DagDriverError> {
        let path = self.module_dir(request_id, module_name).join("meta.json");
        let bytes = read_regular(&path, MAX_META_BYTES)
            .map_err(|err| DagDriverError::Io(format!("read meta.json of {module_name}"), err))?;
        let meta: ModuleArtifactMeta = serde_json::from_slice(&bytes).map_err(|err| {
            DagDriverError::CorruptArtifact(format!("meta.json of {module_name}: {err}"))
        })?;
        if meta.module_name != module_name {
            return Err(DagDriverError::CorruptArtifact(format!(
                "meta.json module mismatch for {module_name}"
            )));
        }
        Ok(meta)
    }

    fn upstream_olean_dirs(
        &self,
        request_id: &str,
        plan: &Plan,
        module_name: &str,
    ) -> Result<Vec<PathBuf>, DagDriverError> {
        let mut dirs = Vec::new();
        for upstream in transitive_upstream_modules(plan, module_name) {
            let olean_dir = self
                .module_dir(request_id, &upstream.module_name)
                .join("olean");
            let meta = fs::symlink_metadata(&olean_dir).map_err(|err| {
                DagDriverError::Io(
                    format!("inspect upstream olean dir for {}", upstream.module_name),
                    err,
                )
            })?;
            if !meta.is_dir() {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "upstream olean dir for {} is not a regular directory",
                    upstream.module_name
                )));
            }
            let artifact = self.load_module_meta(request_id, &upstream.module_name)?;
            dispatch::verify_tree(&olean_dir, &artifact)?;
            dirs.push(olean_dir);
        }
        Ok(dirs)
    }

    fn persist_dispatch_bundle(
        &self,
        request_id: &str,
        plan: &Plan,
        module_name: &str,
        module_request_id: &str,
    ) -> Result<(), DagDriverError> {
        let mut source_modules = Vec::new();
        for upstream in transitive_upstream_modules(plan, module_name) {
            let meta = self.load_module_meta(request_id, &upstream.module_name)?;
            let Some(blake3) = meta.public_olean_blake3 else {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "upstream {} has no public_olean_blake3",
                    upstream.module_name
                )));
            };
            let source_path = self
                .module_dir(request_id, &upstream.module_name)
                .join("edge_source.lean");
            let source_bytes =
                read_regular(&source_path, MAX_EDGE_SOURCE_FILE_BYTES).map_err(|err| {
                    DagDriverError::Io(
                        format!("read edge_source.lean for {}", upstream.module_name),
                        err,
                    )
                })?;
            let source = String::from_utf8(source_bytes).map_err(|_| {
                DagDriverError::CorruptArtifact(format!(
                    "edge_source.lean for {} is not UTF-8",
                    upstream.module_name
                ))
            })?;
            let sm = encode_source_module(&upstream.module_name, &source, &blake3)
                .map_err(DagDriverError::CorruptArtifact)?;
            source_modules.push(sm);
        }
        let bundle = DispatchBundle {
            parent_request_id: request_id.to_owned(),
            module_name: module_name.to_owned(),
            source_modules,
        };
        let dispatch_dir = self.dag_dir(request_id).join("dispatch");
        ensure_dir_no_symlink(&self.dag_dir(request_id))?;
        ensure_dir_no_symlink(&dispatch_dir)?;
        let bytes = serde_json::to_vec(&bundle)
            .map_err(|err| DagDriverError::CorruptArtifact(err.to_string()))?;
        let path = dispatch_dir.join(format!("{}.json", sha256_hex(module_request_id.as_bytes())));
        write_atomic(&path, &bytes)
            .map_err(|err| DagDriverError::Io("write dispatch bundle".into(), err))?;
        self.bind_dispatch(request_id, module_request_id, &bytes)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_closure_review_request(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        module: &Module,
        order: &Order,
        progress: &Progress,
        worker_id: &str,
        submitted_kproof_sha256: &str,
    ) -> Result<ClosureReviewRequest, DagDriverError> {
        let raw_source =
            self.store
                .dag_source(&self.config.lane_id, request_id, &module.source_sha256)?;
        let Some(mod_payload) = module_payload(plan, parent, order, &raw_source) else {
            return Err(DagDriverError::CorruptArtifact(format!(
                "cannot reconstruct payload for {}",
                module.module_name
            )));
        };
        let expected_upstream_theorems: BTreeMap<String, String> = progress
            .assumptions(plan, &module.module_name)
            .ok_or_else(|| {
                DagDriverError::CorruptArtifact(format!(
                    "upstream assumptions unavailable for {}",
                    module.module_name
                ))
            })?
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();

        let mut upstream_definitions = Vec::new();
        let mut upstream_proofs = Vec::new();
        let mut upstream_olean_dirs = Vec::new();
        for upstream in transitive_upstream_modules(plan, &module.module_name) {
            let dir = self.module_dir(request_id, &upstream.module_name);
            let meta = self.load_module_meta(request_id, &upstream.module_name)?;
            // The driver may have restarted since dispatch. A local file and its
            // metadata can agree with each other but belong to a different order.
            let artifact = match upstream.role {
                Role::Definitions => Some(&meta.raw_kproof_sha256),
                Role::Proof => meta.seal_kproof_sha256.as_ref(),
            };
            if meta.role != upstream.role
                || artifact != Some(&meta.artifact_sha256)
                || order.dependencies.get(&upstream.module_name) != Some(&meta.artifact_sha256)
            {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "upstream revision mismatch for {}",
                    upstream.module_name
                )));
            }
            dispatch::verify_tree(&dir.join("olean"), &meta)?;
            let raw_kproof_bytes =
                read_verified_kproof(&dir.join("raw.kproof"), &meta.raw_kproof_sha256)
                    .map_err(DagDriverError::CorruptArtifact)?;
            let olean_dir = dir.join("olean");
            let olean_meta = fs::symlink_metadata(&olean_dir).map_err(|err| {
                DagDriverError::Io(
                    format!("inspect olean dir of {}", upstream.module_name),
                    err,
                )
            })?;
            if !olean_meta.is_dir() {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "upstream olean dir of {} is not a directory",
                    upstream.module_name
                )));
            }
            upstream_olean_dirs.push(olean_dir);
            match upstream.role {
                Role::Definitions => {
                    upstream_definitions.push(UpstreamDefinition {
                        module_name: upstream.module_name.clone(),
                        deps: upstream.deps.clone(),
                        imports: upstream.imports.clone(),
                        raw_kproof_bytes,
                    });
                }
                Role::Proof => {
                    let seal_sha = meta.seal_kproof_sha256.ok_or_else(|| {
                        DagDriverError::CorruptArtifact(format!(
                            "upstream proof {} is missing seal_kproof_sha256",
                            upstream.module_name
                        ))
                    })?;
                    let seal_kproof_bytes =
                        read_verified_kproof(&dir.join("seal.kproof"), &seal_sha)
                            .map_err(DagDriverError::CorruptArtifact)?;
                    let theorems: Vec<String> = upstream
                        .signatures
                        .iter()
                        .filter_map(|sig| signature_constant_name(sig).map(str::to_owned))
                        .collect();
                    upstream_proofs.push(UpstreamProof {
                        module_name: upstream.module_name.clone(),
                        deps: upstream.deps.clone(),
                        imports: upstream.imports.clone(),
                        theorems,
                        raw_kproof_bytes,
                        seal_kproof_bytes,
                    });
                }
            }
        }

        Ok(ClosureReviewRequest {
            environment_id: self.config.environment_id.clone(),
            parent_request_id: request_id.to_owned(),
            module_name: module.module_name.clone(),
            module_payload: mod_payload,
            worker_id: worker_id.to_owned(),
            submitted_kproof_path: certificate_dir(&self.state_dir).join(submitted_kproof_sha256),
            submitted_kproof_sha256: submitted_kproof_sha256.to_owned(),
            direct_deps: module.deps.clone(),
            external_imports: module.imports.clone(),
            upstream_definitions,
            upstream_proofs,
            upstream_olean_dirs,
            expected_upstream_theorems,
        })
    }
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

fn complete_non_passed(
    store: &Store,
    lease: &pmev_store::JobLease,
    signed: pmev_contract::pm_v1::SignedReceipt,
    now: u64,
) -> Result<(), DagDriverError> {
    match store.complete(
        &lease.lease_ref(),
        &lease.worker_id,
        Verdict::Signed(signed),
        now,
    ) {
        Ok(CompletionStatus::Completed | CompletionStatus::Replayed)
        | Err(StoreError::AlreadySettled) => Ok(()),
        Err(err) => Err(DagDriverError::Store(err)),
    }
}

/// Returns all transitive upstream modules of `module_name` in deterministic topological order.
fn transitive_upstream_modules<'a>(plan: &'a Plan, module_name: &str) -> Vec<&'a Module> {
    let Some(start) = plan.module(module_name) else {
        return Vec::new();
    };
    let mut needed: HashSet<&str> = HashSet::new();
    let mut stack: Vec<&str> = start.deps.iter().map(String::as_str).collect();
    while let Some(name) = stack.pop() {
        if needed.insert(name) {
            if let Some(m) = plan.module(name) {
                stack.extend(m.deps.iter().map(String::as_str));
            }
        }
    }
    plan.modules()
        .filter(|m| needed.contains(m.module_name.as_str()))
        .collect()
}

fn find_submitted_lease(leases: &[LeaseRecord]) -> Option<&LeaseRecord> {
    leases
        .iter()
        .rev()
        .find(|l| l.active && l.state == LeaseState::Submitted && l.reported_outcome.is_some())
}

fn classify_exhausted_module(leases: &[LeaseRecord]) -> (FailureClass, String) {
    if let Some(last) = leases.last() {
        if let Some(class) = last.reported_failure_class {
            let detail = last
                .reported_detail
                .clone()
                .unwrap_or_else(|| format!("module attempts exhausted ({class:?})"));
            return (class, detail);
        }
        if last.state == LeaseState::Expired {
            return (
                FailureClass::Timeout,
                "module execution attempts exhausted due to lease expiry".into(),
            );
        }
    }
    (
        FailureClass::Environment,
        "module execution attempts exhausted".into(),
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn head(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_LOGGED_BYTES)]).into_owned()
}

fn safe_segment(value: &str) -> String {
    let safe = (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if safe {
        value.to_owned()
    } else {
        sha256_hex(value.as_bytes())
    }
}

fn validate_rel_path(rel: &str) -> Result<(), DagDriverError> {
    let path = Path::new(rel);
    if path.is_absolute()
        || path.components().next().is_none()
        || !path.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(DagDriverError::CorruptArtifact(format!(
            "unsafe relative artifact path: {rel}"
        )));
    }
    Ok(())
}

fn ensure_dir_no_symlink(dir: &Path) -> Result<(), DagDriverError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "refusing symlink or non-directory at {}",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                if !parent.as_os_str().is_empty() && fs::symlink_metadata(parent).is_err() {
                    ensure_dir_no_symlink(parent)?;
                }
            }
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let mut builder = builder;
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(dir) {
                Ok(()) => Ok(()),
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(dir)
                        .map_err(|e| DagDriverError::Io(format!("inspect {}", dir.display()), e))?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(DagDriverError::CorruptArtifact(format!(
                            "refusing symlink or non-directory at {}",
                            dir.display()
                        )));
                    }
                    Ok(())
                }
                Err(create_err) => Err(DagDriverError::Io(
                    format!("create directory {}", dir.display()),
                    create_err,
                )),
            }
        }
        Err(err) => Err(DagDriverError::Io(
            format!("inspect {}", dir.display()),
            err,
        )),
    }
}

fn write_atomic_nested(base_dir: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        let mut cursor = base_dir.to_path_buf();
        let rel = parent
            .strip_prefix(base_dir)
            .map_err(|_| io::Error::other("nested artifact escaped base directory"))?;
        for component in rel.components() {
            match component {
                Component::Normal(part) => {
                    cursor.push(part);
                    ensure_dir_no_symlink(&cursor).map_err(io::Error::other)?;
                }
                _ => return Err(io::Error::other("invalid nested artifact component")),
            }
        }
    }
    write_atomic(target, bytes)
}

/// Atomically writes `bytes` to `target` via a same-directory temp file + `sync_all` + `rename`,
/// refusing symlinks on Unix (`O_NOFOLLOW | O_NONBLOCK`) and non-Unix.
fn write_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("artifact path has no parent directory"))?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::other("artifact path has invalid filename"))?;
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(io::Error::other(
                "refusing to overwrite symlink or directory",
            ));
        }
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(&tmp)?;
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, target) {
        // On Windows, `rename` may fail if another reader holds the destination open and
        // it already has identical bytes; otherwise propagate the error.
        let same = cfg!(windows)
            && read_regular(target, (bytes.len() as u64).saturating_add(1))
                .is_ok_and(|existing| existing == bytes);
        let _ = fs::remove_file(&tmp);
        if !same {
            return Err(err);
        }
    }
    #[cfg(unix)]
    {
        if let Ok(dir_file) = File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    Ok(())
}

/// Reads a regular file safely, refusing symlinks, special files, and oversized files.
fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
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

fn read_verified_kproof(path: &Path, expected_sha256: &str) -> Result<Vec<u8>, String> {
    let bytes = read_regular(path, MAX_KPROOF_BYTES)
        .map_err(|err| format!("cannot read .kproof {}: {err}", path.display()))?;
    if sha256_hex(&bytes) != expected_sha256 {
        return Err("persisted .kproof digest mismatch".into());
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Unit tests (real `.kproof` fixtures for D39 closure reviewer & sandbox compiler)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement_compiler::{LeanInstallConfig, LibraryRoot};
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::{
        sign_manifest, Codec, ExpectedPack, FileEntry, FileKind, Manifest as PackManifest,
        ModuleEntry, ModuleLayout, TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest,
        BASE_NAMESPACES,
    };
    use pmev_contract::pm_v1::Request;
    use pmev_sandbox::outcome::Captured;
    use std::collections::VecDeque;

    const SAMPLE_DEFS: &[u8] =
        include_bytes!("../../pmev-arbiter/src/dag_closure/samples/center_defs.kproof.bin");
    const SAMPLE_SEAL_A: &[u8] =
        include_bytes!("../../pmev-arbiter/src/dag_closure/samples/center_a.kproof.bin");
    const SAMPLE_SEAL_B: &[u8] =
        include_bytes!("../../pmev-arbiter/src/dag_closure/samples/center_b.kproof.bin");
    const SAMPLE_STATEMENT: &[u8] =
        include_bytes!("../../pmev-arbiter/src/dag_closure/samples/center_statement.kproof.bin");
    const SAMPLE_A: &[u8] =
        include_bytes!("../../pmev-arbiter/src/dag_closure/samples/a.kproof.bin");
    const SAMPLE_A_OTHER: &[u8] =
        include_bytes!("../../pmev-arbiter/src/dag_closure/samples/a_other_type.kproof.bin");
    const SAMPLE_A_SORRY: &[u8] =
        include_bytes!("../../pmev-arbiter/src/dag_closure/samples/a_sorry.kproof.bin");
    const SAMPLE_B: &[u8] =
        include_bytes!("../../pmev-arbiter/src/dag_closure/samples/b.kproof.bin");
    const SAMPLE_ROOT: &[u8] =
        include_bytes!("../../pmev-arbiter/src/dag_closure/samples/root.kproof.bin");

    fn digest_of_constant(bytes: &[u8], name: &str) -> String {
        let dag = KproofDag::parse(bytes).unwrap();
        let constant = find_exact_constant(&dag, name).unwrap();
        hex::encode(dag.digests().signature(constant))
    }

    struct StubCompiler {
        statement_kproof: Vec<u8>,
    }

    impl DagCompiler for StubCompiler {
        fn compile_definition(
            &self,
            _: DefinitionCompileRequest,
        ) -> Result<CompiledModule, CompileError> {
            unreachable!()
        }

        fn compile_seal(&self, _: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
            unreachable!()
        }

        fn compile_statement(&self, _: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
            Ok(self.statement_kproof.clone())
        }
    }

    #[derive(Clone)]
    enum FakeKernelOutcome {
        Accept(Vec<&'static str>),
        Refuse(KernelFailureKind, &'static str),
        NotChecked(KernelFailureKind, &'static str),
    }

    struct FakeClosureKernels {
        sieve: Option<FakeKernelOutcome>,
        official: FakeKernelOutcome,
    }

    impl ClosureKernels for FakeClosureKernels {
        fn check(
            &self,
            proof: &StagedProof,
            roots: &[String],
            _: &[String],
        ) -> Option<Result<SieveVerdict, KernelFailure>> {
            Some(match self.sieve.as_ref()? {
                FakeKernelOutcome::Accept(axioms) => Ok(SieveVerdict {
                    sha256: proof.sha256().to_owned(),
                    roots: roots.to_vec(),
                    used_axioms: axioms.iter().map(|s| (*s).to_owned()).collect(),
                }),
                FakeKernelOutcome::Refuse(kind, msg) | FakeKernelOutcome::NotChecked(kind, msg) => {
                    Err(KernelFailure {
                        kind: *kind,
                        detail: (*msg).into(),
                    })
                }
            })
        }

        fn replay(
            &self,
            proof: &StagedProof,
            roots: &[String],
            _: &[String],
        ) -> Result<OfficialVerdict, ReplayFailure> {
            match &self.official {
                FakeKernelOutcome::Accept(_) => Ok(OfficialVerdict {
                    sha256: proof.sha256().to_owned(),
                    roots: roots.to_vec(),
                }),
                FakeKernelOutcome::Refuse(kind, msg) => {
                    Err(ReplayFailure::Refused(KernelFailure {
                        kind: *kind,
                        detail: (*msg).into(),
                    }))
                }
                FakeKernelOutcome::NotChecked(kind, msg) => {
                    Err(ReplayFailure::NotChecked(KernelFailure {
                        kind: *kind,
                        detail: (*msg).into(),
                    }))
                }
            }
        }
    }

    fn root_closure_request(dir: &Path, a_bytes: &[u8], root_bytes: &[u8]) -> ClosureReviewRequest {
        let root_sha = sha256_hex(root_bytes);
        let submitted_path = dir.join(&root_sha);
        fs::write(&submitted_path, root_bytes).unwrap();
        let source = "import Big.Defs\nimport Big.A\nimport Big.B\n\
                      theorem Big.Main.goal (t : Big.Tree) : 0 < Big.size (.node t t) := by\n  \
                      exact Big.B.main t t\n";
        let payload = LeanPayload {
            request: Request {
                schema_version: 1,
                request_id: "dag-mod-root".into(),
                project_id: "proj".into(),
                bench_id: "lean4".into(),
                manifest_version: "m1".into(),
                work_id: "w1".into(),
                work_version: 1,
                delivery_id: "d1".into(),
                capability: MODULE_CAPABILITY.into(),
                environment_id: "env-dag".into(),
                content_sha256: sha256_hex(source.as_bytes()),
            },
            source: source.into(),
            signatures: vec![
                "theorem Big.Main.goal (t : Big.Tree) : 0 < Big.size (.node t t)".into(),
            ],
            allowed_imports: Some(BTreeSet::from([
                "Big.Defs".into(),
                "Big.A".into(),
                "Big.B".into(),
            ])),
            required_modules: BTreeSet::new(),
            target_module: Some("Big.Main".into()),
            allow_sorry: false,
            submitter_member_id: Some("member-sub".into()),
        };
        let expected_upstream = BTreeMap::from([
            (
                "Big.A.main".into(),
                digest_of_constant(SAMPLE_SEAL_A, "Big.A.main"),
            ),
            (
                "Big.B.main".into(),
                digest_of_constant(SAMPLE_SEAL_B, "Big.B.main"),
            ),
        ]);
        ClosureReviewRequest {
            environment_id: "env-dag".into(),
            parent_request_id: "dag-parent-1".into(),
            // The pinned closure samples were exported by Lean --stdin. This
            // identifier is the root module of that fixture, not its namespace.
            module_name: SUBMISSION_MODULE.into(),
            module_payload: payload,
            worker_id: "draft-0123456789ab".into(),
            submitted_kproof_path: submitted_path,
            submitted_kproof_sha256: root_sha,
            direct_deps: vec!["Big.A".into(), "Big.B".into()],
            external_imports: BTreeSet::from(["Init".into()]),
            upstream_definitions: vec![UpstreamDefinition {
                module_name: "Big.Defs".into(),
                deps: vec![],
                imports: BTreeSet::from(["Init".into()]),
                raw_kproof_bytes: SAMPLE_DEFS.to_vec(),
            }],
            upstream_proofs: vec![
                UpstreamProof {
                    module_name: "Big.A".into(),
                    deps: vec!["Big.Defs".into()],
                    imports: BTreeSet::from(["Init".into()]),
                    theorems: vec!["Big.A.main".into()],
                    raw_kproof_bytes: a_bytes.to_vec(),
                    seal_kproof_bytes: SAMPLE_SEAL_A.to_vec(),
                },
                UpstreamProof {
                    module_name: "Big.B".into(),
                    deps: vec!["Big.A".into()],
                    imports: BTreeSet::from(["Init".into()]),
                    theorems: vec!["Big.B.main".into()],
                    raw_kproof_bytes: SAMPLE_B.to_vec(),
                    seal_kproof_bytes: SAMPLE_SEAL_B.to_vec(),
                },
            ],
            upstream_olean_dirs: vec![],
            expected_upstream_theorems: expected_upstream,
        }
    }

    #[test]
    fn seal_source_generation_and_digest_verification_work_on_real_kproofs() {
        let source = generate_seal_source(
            &BTreeSet::from(["Init".into()]),
            &["Big.Defs".into()],
            &["theorem Big.A.main (t : Big.Tree) : 0 < Big.size t".into()],
        )
        .unwrap();
        assert_eq!(
            source,
            "import Big.Defs\nimport Init\naxiom Big.A.main (t : Big.Tree) : 0 < Big.size t\n"
        );

        let a_digest = digest_of_constant(SAMPLE_A, "Big.A.main");
        let verified = verify_seal_kproof(
            SAMPLE_SEAL_A,
            &BTreeMap::from([("Big.A.main".into(), a_digest.clone())]),
        )
        .unwrap();
        assert_eq!(verified.get("Big.A.main"), Some(&a_digest));

        // Mismatched type digest (`a_other_type` vs `center_a`) MUST be refused!
        let wrong_digest = digest_of_constant(SAMPLE_A_OTHER, "Big.A.main");
        let err = verify_seal_kproof(
            SAMPLE_SEAL_A,
            &BTreeMap::from([("Big.A.main".into(), wrong_digest)]),
        )
        .unwrap_err();
        assert!(matches!(err, CompileError::Inconclusive(_)), "{err}");
    }

    #[test]
    fn arbiter_closure_reviewer_enforces_size_limit_lock_and_dual_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let staging = Staging::open(&dir.path().join("staging")).unwrap();
        let metrics = Arc::new(Metrics::default());
        let compiler = Arc::new(StubCompiler {
            statement_kproof: SAMPLE_STATEMENT.to_vec(),
        });

        // 0. Real 4-module synthesis + statement lock + both kernels accept -> Passed!
        let passing = ArbiterDagClosureReviewer::with_kernels(
            ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
            compiler.clone(),
            Box::new(FakeClosureKernels {
                sieve: Some(FakeKernelOutcome::Accept(vec![
                    "propext",
                    "Classical.choice",
                ])),
                official: FakeKernelOutcome::Accept(vec![]),
            }),
            staging.clone(),
            metrics.clone(),
        );
        let verdict =
            passing.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
        match verdict {
            ClosureVerdict::Passed {
                closure_sha256,
                theorem_type_digests,
                raw_module_kproof_sha256,
            } => {
                assert!(is_valid_sha256_hex(&closure_sha256));
                assert_eq!(raw_module_kproof_sha256, sha256_hex(SAMPLE_ROOT));
                assert_eq!(
                    theorem_type_digests.get("Big.Main.goal"),
                    Some(&digest_of_constant(SAMPLE_ROOT, "Big.Main.goal"))
                );
            }
            other => panic!("expected Passed, got {other:?}"),
        }

        // 0a. Official-only mode (D46, sieve = None): valid 4-module closure passes, refusal -> Rejected,
        //     and sorry still fails statement lock as InvalidCertificate!
        let official_only_pass = ArbiterDagClosureReviewer::with_kernels(
            ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
            compiler.clone(),
            Box::new(FakeClosureKernels {
                sieve: None,
                official: FakeKernelOutcome::Accept(vec![]),
            }),
            staging.clone(),
            metrics.clone(),
        );
        assert!(matches!(
            official_only_pass.review_closure(root_closure_request(
                dir.path(),
                SAMPLE_A,
                SAMPLE_ROOT
            )),
            ClosureVerdict::Passed { .. }
        ));
        assert!(matches!(
            official_only_pass.review_closure(root_closure_request(
                dir.path(),
                SAMPLE_A_SORRY,
                SAMPLE_ROOT
            )),
            ClosureVerdict::InvalidCertificate { .. }
        ));
        let official_only_refuse = ArbiterDagClosureReviewer::with_kernels(
            ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
            compiler.clone(),
            Box::new(FakeClosureKernels {
                sieve: None,
                official: FakeKernelOutcome::Refuse(KernelFailureKind::ProofRejected, "invalid"),
            }),
            staging.clone(),
            metrics.clone(),
        );
        assert!(matches!(
            official_only_refuse.review_closure(root_closure_request(
                dir.path(),
                SAMPLE_A,
                SAMPLE_ROOT
            )),
            ClosureVerdict::Rejected { .. }
        ));

        // 0b. Disallowed axiom in sieve verdict MUST NOT pass!
        let bad_axiom = ArbiterDagClosureReviewer::with_kernels(
            ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
            compiler.clone(),
            Box::new(FakeClosureKernels {
                sieve: Some(FakeKernelOutcome::Accept(vec!["Big.A.main"])),
                official: FakeKernelOutcome::Accept(vec![]),
            }),
            staging.clone(),
            metrics.clone(),
        );
        let verdict =
            bad_axiom.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
        assert!(
            matches!(verdict, ClosureVerdict::Inconclusive { .. }),
            "{verdict:?}"
        );

        // 0c. Kernel disagreement (sieve accepts, official refuses) -> Inconclusive + alert + sample!
        let samples_dir = dir.path().join("samples-disagree");
        let disagree = ArbiterDagClosureReviewer::with_kernels(
            ArbiterDagClosureReviewerConfig::new("env-dag", samples_dir.clone()),
            compiler.clone(),
            Box::new(FakeClosureKernels {
                sieve: Some(FakeKernelOutcome::Accept(vec!["propext"])),
                official: FakeKernelOutcome::Refuse(
                    KernelFailureKind::ProofRejected,
                    "nested index gap",
                ),
            }),
            staging.clone(),
            metrics.clone(),
        );
        let before = metrics.kernel_disagreements.get();
        let verdict =
            disagree.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
        assert!(
            matches!(verdict, ClosureVerdict::Inconclusive { .. }),
            "{verdict:?}"
        );
        assert_eq!(metrics.kernel_disagreements.get(), before + 1);
        let saved_kproofs = fs::read_dir(&samples_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| Path::new(&e.file_name()).extension() == Some("kproof".as_ref()))
            .count();
        assert_eq!(saved_kproofs, 1);

        // 1. Real 4-module synthesis + statement lock reaches both kernels; matching
        //    ProofRejected from both kernels produces `ClosureVerdict::Rejected`.
        let reviewer = ArbiterDagClosureReviewer::with_kernels(
            ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
            compiler.clone(),
            Box::new(FakeClosureKernels {
                sieve: Some(FakeKernelOutcome::Refuse(
                    KernelFailureKind::ProofRejected,
                    "bad proof",
                )),
                official: FakeKernelOutcome::Refuse(KernelFailureKind::ProofRejected, "invalid"),
            }),
            staging.clone(),
            metrics.clone(),
        );
        let verdict =
            reviewer.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
        assert!(
            matches!(verdict, ClosureVerdict::Rejected { .. }),
            "{verdict:?}"
        );

        // 2. Mismatched rejection kinds (D22) MUST be Inconclusive, never Rejected!
        let mismatched = ArbiterDagClosureReviewer::with_kernels(
            ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
            compiler.clone(),
            Box::new(FakeClosureKernels {
                sieve: Some(FakeKernelOutcome::Refuse(
                    KernelFailureKind::ProofRejected,
                    "bad proof",
                )),
                official: FakeKernelOutcome::Refuse(KernelFailureKind::NotAllowed, "axiom"),
            }),
            staging.clone(),
            metrics.clone(),
        );
        let verdict =
            mismatched.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
        assert!(
            matches!(verdict, ClosureVerdict::Inconclusive { .. }),
            "{verdict:?}"
        );

        // 3. Closure exceeding max_closure_bytes ceiling MUST return ResourceLimit!
        let mut small_cfg =
            ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples"));
        small_cfg.max_closure_bytes = 512;
        let tiny = ArbiterDagClosureReviewer::with_kernels(
            small_cfg,
            compiler.clone(),
            Box::new(FakeClosureKernels {
                sieve: Some(FakeKernelOutcome::Refuse(
                    KernelFailureKind::ProofRejected,
                    "unused",
                )),
                official: FakeKernelOutcome::Refuse(KernelFailureKind::ProofRejected, "unused"),
            }),
            staging.clone(),
            metrics.clone(),
        );
        let verdict = tiny.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
        assert_eq!(
            verdict,
            ClosureVerdict::ResourceLimit {
                detail: CLOSURE_LIMIT_DETAIL.into()
            }
        );

        // 4. Upstream type mismatch (`a_other_type`) is refused as Inconclusive (never Passed).
        let verdict = reviewer.review_closure(root_closure_request(
            dir.path(),
            SAMPLE_A_OTHER,
            SAMPLE_ROOT,
        ));
        assert!(
            matches!(verdict, ClosureVerdict::Inconclusive { .. }),
            "{verdict:?}"
        );

        // 5. Upstream sorry (`a_sorry`) is caught by the statement lock -> InvalidCertificate.
        let verdict = reviewer.review_closure(root_closure_request(
            dir.path(),
            SAMPLE_A_SORRY,
            SAMPLE_ROOT,
        ));
        assert!(
            matches!(verdict, ClosureVerdict::InvalidCertificate { .. }),
            "{verdict:?}"
        );

        // 6. Official kernel OOM (`NotChecked(Memory)`) -> ResourceLimit; timeout -> Inconclusive.
        let oom_official = ArbiterDagClosureReviewer::with_kernels(
            ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
            compiler.clone(),
            Box::new(FakeClosureKernels {
                sieve: Some(FakeKernelOutcome::Accept(vec![])),
                official: FakeKernelOutcome::NotChecked(KernelFailureKind::Memory, "oom"),
            }),
            staging.clone(),
            metrics.clone(),
        );
        assert!(matches!(
            oom_official.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT)),
            ClosureVerdict::ResourceLimit { .. }
        ));
        let timeout_official = ArbiterDagClosureReviewer::with_kernels(
            ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
            compiler,
            Box::new(FakeClosureKernels {
                sieve: Some(FakeKernelOutcome::Accept(vec![])),
                official: FakeKernelOutcome::NotChecked(KernelFailureKind::Timeout, "timeout"),
            }),
            staging,
            metrics,
        );
        assert!(matches!(
            timeout_official.review_closure(root_closure_request(
                dir.path(),
                SAMPLE_A,
                SAMPLE_ROOT
            )),
            ClosureVerdict::Inconclusive { .. }
        ));
    }

    // --- SandboxDagCompiler unit tests with deterministic Runner double ---

    const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";

    fn sign_single_module(dir: &Path, name: &str, data: &[u8]) -> VerifiedManifest {
        let key = SigningKey::from_bytes(&[9; 32]);
        let manifest = PackManifest {
            pack_id: "test-init".into(),
            toolchain: TOOLCHAIN.into(),
            epoch: 1,
            lcas_len: 4_096,
            lcas_root: blake3::hash(b"test"),
            dictionary: None,
            modules: vec![ModuleEntry {
                name: name.into(),
                layout: ModuleLayout::Plain,
                files: vec![FileEntry {
                    kind: FileKind::Olean,
                    codec: Codec::Raw,
                    offset: 0,
                    stored_len: data.len() as u64,
                    raw_len: data.len() as u64,
                    hash: blake3::hash(data),
                    target_base_addr: 0x10_0000_0000,
                }],
            }],
        };
        let root = TrustRoot::new(TrustRootSpec {
            version: 1,
            base_keys: vec![key.verifying_key().to_bytes()],
            base_threshold: 1,
            extension_keys: Vec::new(),
            extension_threshold: 1,
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap();
        let signed = sign_manifest(&manifest, &[key]).unwrap();
        let expected = ExpectedPack {
            pack_id: &manifest.pack_id,
            bao_root: manifest.lcas_root,
            lcas_len: manifest.lcas_len,
            toolchain: TOOLCHAIN,
            modules: &[],
        };
        let path = dir.join(format!("{name}.olean"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
        TrustStore::new(root)
            .verify_manifest(&signed, &expected)
            .unwrap()
    }

    fn toy_install() -> (tempfile::TempDir, Arc<LeanInstall>) {
        let dir = tempfile::tempdir().unwrap();
        let lean_rel = format!("bin/lean{}", std::env::consts::EXE_SUFFIX);
        let lean_path = dir.path().join("lean").join(&lean_rel);
        fs::create_dir_all(lean_path.parent().unwrap()).unwrap();
        fs::write(&lean_path, b"lean-bin").unwrap();
        let lib_dir = dir.path().join("lean").join("lib").join("lean");
        let pack = sign_single_module(&lib_dir, "Init", b"init-olean");
        let exp_dir = dir.path().join("exporter");
        fs::create_dir_all(&exp_dir).unwrap();
        let exp_path = exp_dir.join(format!("kproof-export{}", std::env::consts::EXE_SUFFIX));
        fs::write(&exp_path, b"exporter-bin").unwrap();

        let install = LeanInstall::verify(
            LeanInstallConfig {
                toolchain: TOOLCHAIN.into(),
                root: dir.path().join("lean"),
                native: BTreeMap::from([(lean_rel, sha256_hex(b"lean-bin"))]),
                exporter: exp_path,
                exporter_sha256: sha256_hex(b"exporter-bin"),
                library: vec![LibraryRoot {
                    dir: lib_dir,
                    packs: vec![pack],
                }],
            },
            &AtomicBool::new(false),
        )
        .unwrap();
        (dir, Arc::new(install))
    }

    type StepFn = Box<dyn FnMut(&ExecSpec, &Limits) -> Result<ExecReport, SandboxError> + Send>;

    struct ScriptedRunner {
        steps: Mutex<VecDeque<StepFn>>,
    }

    impl ScriptedRunner {
        fn new(steps: Vec<StepFn>) -> Self {
            Self {
                steps: Mutex::new(steps.into()),
            }
        }
    }

    impl Runner for ScriptedRunner {
        fn run(
            &self,
            spec: &ExecSpec,
            limits: &Limits,
            _: &AtomicBool,
        ) -> Result<ExecReport, SandboxError> {
            let mut step = self
                .steps
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected sandbox invocation");
            step(spec, limits)
        }
    }

    fn report_ok(outputs: Vec<PathBuf>) -> ExecReport {
        ExecReport {
            termination: Termination::Exited(0),
            stdout: Captured::default(),
            stderr: Captured::default(),
            wall_time: Duration::from_millis(5),
            peak_memory_bytes: 1024,
            memory_limit_bytes: 64 * MIB,
            process_limit_hits: 0,
            scratch_exhausted: false,
            outputs,
        }
    }

    fn assert_dag_lean_limits(spec: &ExecSpec, limits: &Limits, hard_mb: u64, linux_rss_mb: u64) {
        let rss = if cfg!(target_os = "linux") {
            linux_rss_mb
        } else {
            hard_mb
        };
        let flags = ["-M", &rss.to_string(), "-j", "1"].map(OsString::from);
        assert!(spec.args[LEAN_OPTIONS.len()..].starts_with(&flags));
        assert_eq!(spec.args.iter().filter(|arg| *arg == "-M").count(), 1);
        assert_eq!(limits.memory_bytes, hard_mb * MIB);
        assert_eq!(limits.swap_bytes, 0);
    }

    #[test]
    fn sandbox_dag_compiler_compiles_definitions_seals_and_classifies_errors() {
        let (_inst_dir, install) = toy_install();
        let work = tempfile::tempdir().unwrap();
        let fake_olean = b"compiled-olean-bytes".to_vec();
        let expected_blake3 = blake3::hash(&fake_olean).to_hex().to_string();

        // 1. Definition compile + export success, then Seal compile + export success.
        let olean_1 = fake_olean.clone();
        let olean_2 = fake_olean.clone();
        let runner =
            ScriptedRunner::new(vec![
                Box::new(move |spec, limits| {
                    assert_dag_lean_limits(spec, limits, 4096, 12_288);
                    // Audit MEDIUM #12: named definitions compile from `-R <src>` `<src>/Big/Defs.lean`.
                    assert!(spec.args.iter().any(|a| a == "-R"));
                    assert!(spec.args.iter().all(|a| a != "--stdin"));
                    assert!(spec.stdin.is_empty());
                    assert!(spec.args.last().and_then(|a| a.to_str()).is_some_and(|p| p
                        .ends_with("Big/Defs.lean")
                        || p.ends_with("Big\\Defs.lean")));
                    fs::write(spec.scratch.join(OLEAN_OUT), &olean_1).unwrap();
                    Ok(report_ok(vec![OLEAN_OUT.into()]))
                }),
                Box::new(|spec, limits| {
                    // Named definitions export under `Big.Defs`, never `_stdin`.
                    assert_eq!(limits.memory_bytes, 4096 * MIB);
                    assert_eq!(spec.args[0], "Big.Defs");
                    fs::write(spec.scratch.join(KPROOF_OUT), SAMPLE_DEFS).unwrap();
                    Ok(report_ok(vec![KPROOF_OUT.into()]))
                }),
                Box::new(move |spec, limits| {
                    assert_dag_lean_limits(spec, limits, 4096, 12_288);
                    // Verify upstream `.olean` was staged read-only and added to `LEAN_PATH`.
                    let lean_path = spec.env.get(std::ffi::OsStr::new("LEAN_PATH")).unwrap();
                    let first_dir = std::env::split_paths(lean_path).next().unwrap();
                    assert!(first_dir.join("Big/Defs.olean").is_file());
                    assert!(spec.args.iter().any(|a| a == "-R"));
                    assert!(spec.args.iter().all(|a| a != "--stdin"));
                    fs::write(spec.scratch.join(OLEAN_OUT), &olean_2).unwrap();
                    Ok(report_ok(vec![OLEAN_OUT.into()]))
                }),
                Box::new(|spec, limits| {
                    assert_eq!(limits.memory_bytes, 4096 * MIB);
                    assert_eq!(spec.args[0], "Big.A");
                    fs::write(spec.scratch.join(KPROOF_OUT), SAMPLE_SEAL_A).unwrap();
                    Ok(report_ok(vec![KPROOF_OUT.into()]))
                }),
            ]);
        let compiler = SandboxDagCompiler::with_runner(
            BTreeMap::from([("env-dag".into(), install.clone())]),
            work.path(),
            CompilerLimits::default(),
            Arc::new(AtomicBool::new(false)),
            Box::new(runner),
        )
        .unwrap();

        let defs = compiler
            .compile_definition(DefinitionCompileRequest {
                environment_id: "env-dag".into(),
                module_name: "Big.Defs".into(),
                assembled_source: "import Init\ndef Big.two : Nat := 2\n".into(),
                upstream_olean_dirs: vec![],
            })
            .unwrap();
        assert_eq!(defs.public_olean_blake3, expected_blake3);
        assert_eq!(defs.raw_kproof_bytes, SAMPLE_DEFS);
        assert!(defs.olean_files.contains_key("Big/Defs.olean"));

        // Stage definitions `.olean` to pass as upstream read-only dir into `compile_seal`.
        let upstream_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(upstream_dir.path().join("Big")).unwrap();
        fs::write(
            upstream_dir.path().join("Big/Defs.olean"),
            &defs.olean_files["Big/Defs.olean"],
        )
        .unwrap();

        let a_digest = digest_of_constant(SAMPLE_A, "Big.A.main");
        let seal = compiler
            .compile_seal(SealCompileRequest {
                environment_id: "env-dag".into(),
                module_name: "Big.A".into(),
                imports: BTreeSet::from(["Init".into()]),
                deps: vec!["Big.Defs".into()],
                signatures: vec!["theorem Big.A.main (t : Big.Tree) : 0 < Big.size t".into()],
                expected_theorem_type_digests: BTreeMap::from([(
                    "Big.A.main".into(),
                    a_digest.clone(),
                )]),
                upstream_olean_dirs: vec![upstream_dir.path().to_path_buf()],
            })
            .unwrap();
        assert_eq!(seal.public_olean_blake3, expected_blake3);
        assert_eq!(seal.seal_kproof_bytes, SAMPLE_SEAL_A);
        assert_eq!(seal.theorem_type_digests.get("Big.A.main"), Some(&a_digest));
        assert!(seal.to_source_module("Big.A").is_ok());

        // 2. Strict 3-way error classification: SourceRejected, ResourceLimit, Inconclusive.
        let err_runner = ScriptedRunner::new(vec![
            Box::new(|_, _| {
                Ok(ExecReport {
                    termination: Termination::Exited(1),
                    stdout: Captured {
                        bytes: br#"{"severity":"error","data":"type mismatch"}"#.to_vec(),
                        truncated: false,
                    },
                    stderr: Captured::default(),
                    wall_time: Duration::from_millis(5),
                    peak_memory_bytes: 1024,
                    memory_limit_bytes: 64 * MIB,
                    process_limit_hits: 0,
                    scratch_exhausted: false,
                    outputs: vec![],
                })
            }),
            Box::new(|_, _| {
                Ok(ExecReport {
                    termination: Termination::Killed(KillReason::MemoryLimit),
                    stdout: Captured::default(),
                    stderr: Captured::default(),
                    wall_time: Duration::from_millis(5),
                    peak_memory_bytes: 1024,
                    memory_limit_bytes: 64 * MIB,
                    process_limit_hits: 0,
                    scratch_exhausted: false,
                    outputs: vec![],
                })
            }),
            Box::new(|_, _| {
                Ok(ExecReport {
                    termination: Termination::Exited(1),
                    stdout: Captured {
                        bytes: br#"{"severity":"error","data":"unknown module prefix 'Big'"}"#
                            .to_vec(),
                        truncated: false,
                    },
                    stderr: Captured::default(),
                    wall_time: Duration::from_millis(5),
                    peak_memory_bytes: 1024,
                    memory_limit_bytes: 64 * MIB,
                    process_limit_hits: 0,
                    scratch_exhausted: false,
                    outputs: vec![],
                })
            }),
        ]);
        let err_work = tempfile::tempdir().unwrap();
        let err_compiler = SandboxDagCompiler::with_runner(
            BTreeMap::from([("env-dag".into(), install)]),
            err_work.path(),
            CompilerLimits::default(),
            Arc::new(AtomicBool::new(false)),
            Box::new(err_runner),
        )
        .unwrap();
        let req = DefinitionCompileRequest {
            environment_id: "env-dag".into(),
            module_name: "Big.Defs".into(),
            assembled_source: "import Init\ndef Big.bad : Nat := \"no\"\n".into(),
            upstream_olean_dirs: vec![],
        };
        assert!(matches!(
            err_compiler.compile_definition(req.clone()),
            Err(CompileError::SourceRejected(_))
        ));
        assert!(matches!(
            err_compiler.compile_definition(req.clone()),
            Err(CompileError::ResourceLimit(_))
        ));
        assert!(matches!(
            err_compiler.compile_definition(req),
            Err(CompileError::Inconclusive(_))
        ));
    }

    #[test]
    fn sandbox_dag_compiler_binds_the_frozen_statement_to_the_named_proof_module() {
        const SOURCE: &str = "import Init\naxiom statement : True\n";
        let (_inst_dir, install) = toy_install();
        let work = tempfile::tempdir().unwrap();
        let runner = ScriptedRunner::new(vec![
            Box::new(|spec, limits| {
                assert_dag_lean_limits(spec, limits, 3072, 11_264);
                assert!(spec.args.iter().any(|arg| arg == "-R"));
                assert!(spec.args.iter().all(|arg| arg != "--stdin"));
                assert!(spec.stdin.is_empty());
                let file = Path::new(spec.args.last().unwrap());
                assert!(file.ends_with("Big/Root.lean"));
                assert_eq!(fs::read(file).unwrap(), SOURCE.as_bytes());
                fs::write(spec.scratch.join(OLEAN_OUT), b"statement-olean").unwrap();
                Ok(report_ok(vec![OLEAN_OUT.into()]))
            }),
            Box::new(|spec, limits| {
                assert_eq!(limits.memory_bytes, 3072 * MIB);
                assert_eq!(spec.args[0], "Big.Root");
                fs::write(spec.scratch.join(KPROOF_OUT), SAMPLE_STATEMENT).unwrap();
                Ok(report_ok(vec![KPROOF_OUT.into()]))
            }),
        ]);
        let compiler = SandboxDagCompiler::with_runner(
            BTreeMap::from([("env-dag".into(), install)]),
            work.path(),
            CompilerLimits {
                memory_bytes: 3072 * MIB,
                ..CompilerLimits::default()
            },
            Arc::new(AtomicBool::new(false)),
            Box::new(runner),
        )
        .unwrap();
        let statement = compiler
            .compile_statement(StatementCompileRequest {
                environment_id: "env-dag".into(),
                module_name: "Big.Root".into(),
                frozen_source: SOURCE.into(),
                upstream_olean_dirs: vec![],
            })
            .unwrap();
        assert_eq!(statement, SAMPLE_STATEMENT);
    }
}
