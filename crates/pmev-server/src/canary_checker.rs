//! Trusted central checker for stealth canaries (docs/DECISIONS.md D19).
//!
//! Runs the exact submission guard and official `lean --stdin --json` inside the center
//! sandbox against a verified [`LeanInstall`]. Only clean, deterministic error diagnostics
//! count as [`CheckVerdict::Rejected`]; any timeout, memory exhaustion, kill, truncation,
//! sandbox error, or unparseable non-zero exit maps to [`CheckVerdict::Inconclusive`] so an
//! infrastructure fault can never mint a canary that frames honest nodes.

use crate::statement_compiler::{platform, prepare_work_dir, CompileGate, LeanInstall, Runner};
use pmev_arbiter::guard_v2::{guard, GuardInput, LEAN_OPTIONS};
use pmev_contract::pm_v1::LeanPayload;
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{ExecReport, Termination};
use pmev_scheduler::stealth_canary::{CheckVerdict, EdgeTask, TrustedChecker};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const WORK_PREFIX: &str = "pmev-canary-";

#[derive(Debug, Clone)]
pub struct CanaryCheckerLimits {
    /// Hard OS sandbox budget, independent of the Lean process RSS check.
    pub memory_bytes: u64,
    pub threads: u16,
    pub wall_timeout: Duration,
    pub max_output_bytes: u64,
}

impl Default for CanaryCheckerLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 4096 * MIB,
            threads: 1,
            wall_timeout: Duration::from_secs(120),
            max_output_bytes: 64 * MIB,
        }
    }
}

/// Runs Lean in the center sandbox to verify baselines and confirm canary candidates.
pub struct CenterCanaryChecker {
    install: Arc<LeanInstall>,
    work: PathBuf,
    limits: CanaryCheckerLimits,
    sandbox: Box<dyn Runner>,
    stop: Arc<AtomicBool>,
    compile_gate: Option<Arc<CompileGate>>,
}

impl CenterCanaryChecker {
    /// Uses the platform sandbox and shares a verified [`LeanInstall`]. `work` belongs to
    /// this checker alone and is cleared of leftovers from an earlier process.
    pub fn start(
        install: Arc<LeanInstall>,
        work: &Path,
        limits: CanaryCheckerLimits,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let sandbox = platform::Sandbox::new().map_err(|error| error.to_string())?;
        for dir in install.compile_reads() {
            platform::allow_reading(dir).map_err(|error| error.to_string())?;
        }
        Self::with_runner(install, work, limits, stop, Box::new(sandbox))
    }

    pub(crate) fn with_runner(
        install: Arc<LeanInstall>,
        work: &Path,
        limits: CanaryCheckerLimits,
        stop: Arc<AtomicBool>,
        sandbox: Box<dyn Runner>,
    ) -> Result<Self, String> {
        if limits.threads == 0 || limits.memory_bytes < MIB || limits.wall_timeout.is_zero() {
            return Err("the canary checker needs valid resource limits".into());
        }
        let work = prepare_work_dir(work, WORK_PREFIX)
            .map_err(|error| format!("canary work directory: {error}"))?;
        Ok(Self {
            install,
            work,
            limits,
            sandbox,
            stop,
            compile_gate: None,
        })
    }

    /// Coordinate sandboxed canary Lean runs with `CenterCompiler` so background canary
    /// forging yields (`Inconclusive`) instead of stacking a concurrent cold Mathlib `lean`
    /// peak on top of active Formal statement compilation.
    pub(crate) fn with_compile_gate(mut self, gate: Arc<CompileGate>) -> Self {
        self.compile_gate = Some(gate);
        self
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
        ]);
        args
    }
}

impl TrustedChecker for CenterCanaryChecker {
    fn environment_fingerprint(&self) -> String {
        self.install.identity_hex()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if self.stop.load(Ordering::Relaxed) || !task.required_modules.is_empty() {
            return CheckVerdict::Inconclusive;
        }
        let payload = LeanPayload {
            request: task.request.clone(),
            source: task.source.clone(),
            signatures: task.signatures.clone(),
            allowed_imports: task.allowed_imports.clone(),
            required_modules: task.required_modules.clone(),
            target_module: task.target_module.clone(),
            allow_sorry: task.allow_sorry,
            submitter_member_id: None,
        };
        // A mutation that trips the text guard is not a valid canary (LaneCanaries::insert
        // would drop it); mark inconclusive so `forge()` keeps trying other variants.
        let Ok(guarded) = guard(&GuardInput::from_payload(&payload)) else {
            return CheckVerdict::Inconclusive;
        };
        let _compile_permit = match &self.compile_gate {
            Some(gate) => match gate.try_acquire() {
                Some(permit) => Some(permit),
                None => {
                    tracing::debug!(
                        "deferring background canary check while statement compiler gate is busy"
                    );
                    return CheckVerdict::Inconclusive;
                }
            },
            None => None,
        };
        let scratch = match tempfile::Builder::new()
            .prefix(WORK_PREFIX)
            .tempdir_in(&self.work)
        {
            Ok(dir) => dir,
            Err(error) => {
                tracing::warn!(%error, "cannot create scratch directory for canary check");
                return CheckVerdict::Inconclusive;
            }
        };
        let mut env = match platform::environment(scratch.path()) {
            Ok(env) => env,
            Err(error) => {
                tracing::warn!(%error, "cannot prepare sandbox environment for canary check");
                return CheckVerdict::Inconclusive;
            }
        };
        env.extend(BTreeMap::from([(
            OsString::from("LEAN_PATH"),
            self.install.lean_path().to_os_string(),
        )]));
        let spec = ExecSpec {
            program: self.install.lean().to_path_buf(),
            args: self.lean_args(),
            env,
            read_only: self.install.compile_reads().to_vec(),
            scratch: scratch.path().to_path_buf(),
            outputs: Vec::new(),
            stdin: guarded.assembled.into_bytes(),
        };
        let mut limits = Limits::new(self.limits.memory_bytes, self.limits.wall_timeout);
        limits.max_file_bytes = self.limits.max_output_bytes;
        limits.scratch_bytes = self.limits.max_output_bytes.saturating_add(MIB);
        if !platform::MEASURES_PRESSURE {
            limits.watchdog.pressure = None;
        }
        let report = match self.sandbox.run(&spec, &limits, &self.stop) {
            Ok(report) => report,
            Err(error) => {
                tracing::warn!(%error, "sandbox failure during canary check");
                return CheckVerdict::Inconclusive;
            }
        };
        classify_report(&report, task.allow_sorry)
    }
}

const SELFCHECK_PREFIX: &str = "ProofMeshSelfcheckLean:";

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

    fn is_resource_or_internal(&self) -> bool {
        let lower = self.data.to_ascii_lowercase();
        [
            "excessive memory consumption detected",
            "(deterministic) timeout",
            "maximum number of heartbeats",
            "maximum recursion depth",
            "lean::memory_exception",
            "std::bad_alloc",
            "stack overflow",
            "system error",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    }

    fn uses_sorry(&self) -> bool {
        self.kind == "hasSorry"
            || self.data.contains("declaration uses 'sorry'")
            || self.data.contains("declaration uses `sorry`")
    }
}

fn parse_diagnostics(stdout: &[u8]) -> Vec<LeanDiagnostic> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<LeanDiagnostic>(line).ok())
        .collect()
}

fn has_selfcheck_marker(stdout: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stdout);
    let Some(last) = text.lines().rev().find(|line| !line.trim().is_empty()) else {
        return false;
    };
    if last.starts_with(SELFCHECK_PREFIX) {
        return true;
    }
    serde_json::from_str::<LeanDiagnostic>(last)
        .ok()
        .is_some_and(|msg| msg.data.starts_with(SELFCHECK_PREFIX))
}

fn aborted_for_memory(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        line.contains("uncaught exception of type lean::memory_exception")
            || line.contains("instance of 'lean::memory_exception'")
            || line.contains("uncaught exception of type std::bad_alloc")
            || line.contains("instance of 'std::bad_alloc'")
            || line.contains("excessive memory consumption detected")
    })
}

fn classify_report(report: &ExecReport, allow_sorry: bool) -> CheckVerdict {
    if report.stdout.truncated || report.stderr.truncated || report.resource_limited() {
        return CheckVerdict::Inconclusive;
    }
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    if aborted_for_memory(&stderr) {
        return CheckVerdict::Inconclusive;
    }
    let diagnostics = parse_diagnostics(&report.stdout.bytes);
    if diagnostics
        .iter()
        .any(|msg| msg.is_import_failure() || msg.is_resource_or_internal())
    {
        return CheckVerdict::Inconclusive;
    }
    match report.termination {
        Termination::Exited(0) => {
            let has_error = diagnostics.iter().any(LeanDiagnostic::is_error);
            let bad_sorry = !allow_sorry && diagnostics.iter().any(LeanDiagnostic::uses_sorry);
            if !has_error && !bad_sorry && has_selfcheck_marker(&report.stdout.bytes) {
                CheckVerdict::Accepted
            } else {
                CheckVerdict::Inconclusive
            }
        }
        // Only a clean Lean elaboration failure (`Exited(1)`) proves a deterministic rejection;
        // crashes or other exit codes (e.g. Windows NTSTATUS codes) must remain inconclusive.
        Termination::Exited(1) => {
            let errors: Vec<String> = diagnostics
                .into_iter()
                .filter(LeanDiagnostic::is_error)
                .map(|msg| msg.data.trim().to_owned())
                .filter(|text| !text.is_empty())
                .collect();
            if errors.is_empty() {
                CheckVerdict::Inconclusive
            } else {
                CheckVerdict::Rejected { errors }
            }
        }
        Termination::Exited(_) | Termination::Killed(_) | Termination::Signaled(_) => {
            CheckVerdict::Inconclusive
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement_compiler::{LeanInstallConfig, LibraryRoot};
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::{
        sign_manifest, Codec, ExpectedPack, FileEntry, FileKind, Manifest, ModuleEntry,
        ModuleLayout, TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_NAMESPACES,
    };
    use pmev_contract::pm_v1::Request;
    use pmev_sandbox::outcome::{Captured, KillReason, SandboxError};
    use pmev_scheduler::stealth_canary::{forge, RandomSource, TaskSnapshot};
    use sha2::{Digest, Sha256};
    use std::collections::VecDeque;
    use std::fs;
    use std::sync::Mutex;

    const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
    const GOOD_SOURCE: &str =
        "theorem Demo.ok : 1 + 1 = 2 := by\n  have h : 1 + 1 = 2 := rfl\n  exact h\n";
    const GOOD_SIG: &str = "theorem Demo.ok : 1 + 1 = 2";

    fn sha256_bytes(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn sign_single_module(dir: &Path, name: &str, data: &[u8]) -> VerifiedManifest {
        let key = SigningKey::from_bytes(&[7; 32]);
        let manifest = Manifest {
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

    struct ToyInstall {
        dir: tempfile::TempDir,
        lean_rel: String,
    }

    impl ToyInstall {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let lean_rel = format!("bin/lean{}", std::env::consts::EXE_SUFFIX);
            let lean_path = dir.path().join("lean").join(&lean_rel);
            fs::create_dir_all(lean_path.parent().unwrap()).unwrap();
            fs::write(&lean_path, b"lean-binary-v1").unwrap();
            let exporter = dir.path().join("export").join("kproof-export");
            fs::create_dir_all(exporter.parent().unwrap()).unwrap();
            fs::write(&exporter, b"exporter-v1").unwrap();
            Self { dir, lean_rel }
        }

        fn verify_with(&self, init_bytes: &[u8]) -> Arc<LeanInstall> {
            let root = self.dir.path().join("lean");
            let lib = root.join("lib").join("lean");
            let manifest = sign_single_module(&lib, "Init", init_bytes);
            let lean_bytes = fs::read(root.join(&self.lean_rel)).unwrap();
            let exporter = self.dir.path().join("export").join("kproof-export");
            let exporter_bytes = fs::read(&exporter).unwrap();
            let config = LeanInstallConfig {
                toolchain: TOOLCHAIN.into(),
                root,
                native: BTreeMap::from([(self.lean_rel.clone(), sha256_bytes(&lean_bytes))]),
                exporter,
                exporter_sha256: sha256_bytes(&exporter_bytes),
                library: vec![LibraryRoot {
                    dir: lib,
                    packs: vec![manifest],
                }],
            };
            Arc::new(LeanInstall::verify(config, &AtomicBool::new(false)).unwrap())
        }
    }

    type Step = Box<dyn FnOnce(&ExecSpec, &Limits) -> Result<ExecReport, SandboxError> + Send>;

    #[derive(Clone, Default)]
    struct FakeRunner {
        steps: Arc<Mutex<VecDeque<Step>>>,
        specs: Arc<Mutex<Vec<ExecSpec>>>,
    }

    impl FakeRunner {
        fn push(
            &self,
            step: impl FnOnce(&ExecSpec, &Limits) -> Result<ExecReport, SandboxError> + Send + 'static,
        ) {
            self.steps.lock().unwrap().push_back(Box::new(step));
        }

        fn calls(&self) -> usize {
            self.specs.lock().unwrap().len()
        }
    }

    impl Runner for FakeRunner {
        fn run(
            &self,
            spec: &ExecSpec,
            limits: &Limits,
            _cancel: &AtomicBool,
        ) -> Result<ExecReport, SandboxError> {
            self.specs.lock().unwrap().push(spec.clone());
            self.steps
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected runner call")(spec, limits)
        }
    }

    fn exec_report(termination: Termination, stdout: &[u8], stderr: &[u8]) -> ExecReport {
        ExecReport {
            termination,
            stdout: Captured {
                bytes: stdout.to_vec(),
                truncated: false,
            },
            stderr: Captured {
                bytes: stderr.to_vec(),
                truncated: false,
            },
            outputs: Vec::new(),
            wall_time: Duration::from_millis(5),
            memory_limit_bytes: 4096 * MIB,
            peak_memory_bytes: 32 * MIB,
            process_limit_hits: 0,
            scratch_exhausted: false,
        }
    }

    fn task(source: &str, signatures: &[&str]) -> EdgeTask {
        EdgeTask {
            request: Request {
                schema_version: 1,
                request_id: "pmjob-0123456789abcdef".into(),
                project_id: "project-1".into(),
                bench_id: "lean4".into(),
                manifest_version: "m1".into(),
                work_id: "work-1".into(),
                work_version: 1,
                delivery_id: "vj_0123456789abcdef".into(),
                capability: "lean4:l1".into(),
                environment_id: "env-v1".into(),
                content_sha256: sha256_bytes(source.as_bytes()),
            },
            source: source.into(),
            signatures: signatures.iter().map(|s| (*s).to_owned()).collect(),
            allowed_imports: None,
            required_modules: Default::default(),
            target_module: None,
            allow_sorry: false,
        }
    }

    #[test]
    fn accepted_run_invokes_lean_with_stdin_json_and_no_olean_output() {
        let toy = ToyInstall::new();
        let install = toy.verify_with(b"init-v1");
        let runner = FakeRunner::default();
        runner.push(|spec, limits| {
            let args: Vec<_> = spec.args.iter().map(|arg| arg.to_str().unwrap()).collect();
            let mut expected = LEAN_OPTIONS.to_vec();
            let rss = if cfg!(target_os = "linux") {
                "12288"
            } else {
                "4096"
            };
            expected.extend(["-M", rss, "-j", "1", "--stdin", "--json"]);
            assert_eq!(args, expected);
            assert_eq!(limits.memory_bytes, 4096 * MIB);
            assert_eq!(limits.swap_bytes, 0);
            assert!(spec.outputs.is_empty());
            assert!(spec.env.contains_key(&OsString::from("LEAN_PATH")));
            let stdin = String::from_utf8_lossy(&spec.stdin);
            assert!(stdin.contains("proofMeshExecutorExpectedType_0"));
            let stdout = concat!(
                "{\"severity\":\"information\",\"data\":\"'Demo.ok' does not depend on any axioms\"}\n",
                "ProofMeshSelfcheckLean:4.36.0\n"
            );
            Ok(exec_report(Termination::Exited(0), stdout.as_bytes(), b""))
        });

        let mut checker = CenterCanaryChecker::with_runner(
            install,
            &toy.dir.path().join("work"),
            CanaryCheckerLimits::default(),
            Arc::default(),
            Box::new(runner.clone()),
        )
        .unwrap();

        assert_eq!(
            checker.check(&task(GOOD_SOURCE, &[GOOD_SIG])),
            CheckVerdict::Accepted
        );
        assert_eq!(runner.calls(), 1);
    }

    #[test]
    fn deterministic_json_error_diagnostics_map_to_rejected_and_forge_canary() {
        let toy = ToyInstall::new();
        let install = toy.verify_with(b"init-v1");
        let runner = FakeRunner::default();
        // Direct rejection check + baseline accepted + mutated candidate rejected during forge.
        let rejection_stdout = concat!(
            "{\"severity\":\"warning\",\"data\":\"unused variable\"}\n",
            "{\"severity\":\"error\",\"data\":\"tactic 'decide' proved that the proposition\\n  1 + 2 = 2\\nis false\",\"pos\":{\"line\":2,\"column\":10}}\n"
        );
        runner.push(move |_, _| {
            Ok(exec_report(
                Termination::Exited(1),
                rejection_stdout.as_bytes(),
                b"",
            ))
        });
        runner.push(|_, _| {
            Ok(exec_report(
                Termination::Exited(0),
                b"ProofMeshSelfcheckLean:4.36.0\n",
                b"",
            ))
        });
        runner.push(move |_, _| {
            Ok(exec_report(
                Termination::Exited(1),
                rejection_stdout.as_bytes(),
                b"",
            ))
        });

        let mut checker = CenterCanaryChecker::with_runner(
            install.clone(),
            &toy.dir.path().join("work"),
            CanaryCheckerLimits::default(),
            Arc::default(),
            Box::new(runner),
        )
        .unwrap();

        let direct = checker.check(&task(GOOD_SOURCE, &[GOOD_SIG]));
        assert_eq!(
            direct,
            CheckVerdict::Rejected {
                errors: vec![
                    "tactic 'decide' proved that the proposition\n  1 + 2 = 2\nis false".into()
                ]
            }
        );

        struct FixedRng(u64);
        impl RandomSource for FixedRng {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                self.0
            }
        }

        let origin = TaskSnapshot {
            task: task(GOOD_SOURCE, &[GOOD_SIG]),
            submitter_member_id: Some("member-orig".into()),
        };
        let confirmed = forge(&origin, &mut checker, &mut FixedRng(42), 1_000, 4).unwrap();
        assert_eq!(
            confirmed.record().environment_fingerprint,
            install.identity_hex()
        );
    }

    #[test]
    fn guard_rejection_and_required_modules_map_to_inconclusive_without_running_sandbox() {
        let toy = ToyInstall::new();
        let install = toy.verify_with(b"init-v1");
        let runner = FakeRunner::default();
        let mut checker = CenterCanaryChecker::with_runner(
            install,
            &toy.dir.path().join("work"),
            CanaryCheckerLimits::default(),
            Arc::default(),
            Box::new(runner.clone()),
        )
        .unwrap();

        let bad = task("theorem Demo.ok : 1 + 1 = 2 := by sorry\n", &[GOOD_SIG]);
        assert_eq!(checker.check(&bad), CheckVerdict::Inconclusive);

        let mut with_req = task(GOOD_SOURCE, &[GOOD_SIG]);
        with_req.required_modules.insert("Conjectures.A".into());
        assert_eq!(checker.check(&with_req), CheckVerdict::Inconclusive);
        assert_eq!(runner.calls(), 0);
    }

    #[test]
    fn infra_kills_oom_sandbox_errors_and_empty_diagnostics_are_inconclusive() {
        let toy = ToyInstall::new();
        let install = toy.verify_with(b"init-v1");
        let runner = FakeRunner::default();
        let error_json = b"{\"severity\":\"error\",\"data\":\"type mismatch\"}\n";

        let cases: Vec<Result<ExecReport, SandboxError>> = vec![
            // Timeout kill
            Ok(exec_report(
                Termination::Killed(KillReason::WallTimeout),
                error_json,
                b"",
            )),
            // Hard memory kill
            Ok(exec_report(
                Termination::Killed(KillReason::MemoryLimit),
                error_json,
                b"",
            )),
            // Cancelled
            Ok(exec_report(
                Termination::Killed(KillReason::Cancelled),
                error_json,
                b"",
            )),
            // Signal kill
            Ok(exec_report(Termination::Signaled(9), error_json, b"")),
            // Sandbox failure
            Err(SandboxError::InsufficientMemory {
                allowed_bytes: 100,
                required_bytes: 200,
            }),
            // Lean C++ OOM exception on stderr even with non-zero exit + JSON error
            Ok(exec_report(
                Termination::Exited(1),
                error_json,
                b"uncaught exception of type lean::memory_exception",
            )),
            // Non-zero exit with empty stdout
            Ok(exec_report(Termination::Exited(1), b"", b"segfault")),
            // Non-zero exit with unparseable stdout
            Ok(exec_report(
                Termination::Exited(1),
                b"not json at all\n",
                b"",
            )),
            // Non-zero exit with only warning/info diagnostics
            Ok(exec_report(
                Termination::Exited(1),
                b"{\"severity\":\"warning\",\"data\":\"unused\"}\n",
                b"",
            )),
            // Truncated stdout
            Ok(ExecReport {
                stdout: Captured {
                    bytes: error_json.to_vec(),
                    truncated: true,
                },
                ..exec_report(Termination::Exited(1), b"", b"")
            }),
            // Exit 0 contradicting error diagnostic
            Ok(exec_report(Termination::Exited(0), error_json, b"")),
            // Resource limit hit (scratch exhausted)
            Ok(ExecReport {
                scratch_exhausted: true,
                ..exec_report(Termination::Exited(1), error_json, b"")
            }),
            // Non-1 exit code (e.g. crash / Windows NTSTATUS)
            Ok(exec_report(Termination::Exited(2), error_json, b"")),
            // libstdc++ lean::memory_exception on stderr
            Ok(exec_report(
                Termination::Exited(1),
                error_json,
                b"terminate called after throwing an instance of 'lean::memory_exception'",
            )),
            // Import / header environment error at (line 1, col 0)
            Ok(exec_report(
                Termination::Exited(1),
                b"{\"severity\":\"error\",\"data\":\"unknown module prefix 'Mathlib'\",\"pos\":{\"line\":1,\"column\":0},\"endPos\":null}\n",
                b"",
            )),
            // Resource exhaustion reported as JSON error diagnostic
            Ok(exec_report(
                Termination::Exited(1),
                b"{\"severity\":\"error\",\"data\":\"excessive memory consumption detected at 'whnf'\",\"pos\":{\"line\":2,\"column\":2}}\n",
                b"",
            )),
            // Exit 0 without ProofMeshSelfcheckLean marker
            Ok(exec_report(Termination::Exited(0), b"", b"")),
            // Exit 0 with sorry warning on a non-draft task
            Ok(exec_report(
                Termination::Exited(0),
                b"{\"severity\":\"warning\",\"kind\":\"hasSorry\",\"data\":\"declaration uses 'sorry'\"}\nProofMeshSelfcheckLean:4.36.0\n",
                b"",
            )),
        ];
        let count = cases.len();
        for case in cases {
            runner.push(move |_, _| case);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let mut checker = CenterCanaryChecker::with_runner(
            install,
            &toy.dir.path().join("work"),
            CanaryCheckerLimits::default(),
            stop.clone(),
            Box::new(runner.clone()),
        )
        .unwrap();

        let valid = task(GOOD_SOURCE, &[GOOD_SIG]);
        for idx in 0..count {
            assert_eq!(
                checker.check(&valid),
                CheckVerdict::Inconclusive,
                "case {idx} must be inconclusive"
            );
        }
        assert_eq!(runner.calls(), count);

        // Stop flag already set -> Inconclusive without running sandbox.
        stop.store(true, Ordering::Relaxed);
        assert_eq!(checker.check(&valid), CheckVerdict::Inconclusive);
        assert_eq!(runner.calls(), count);
    }

    #[test]
    fn fingerprint_changes_when_lean_install_identity_changes() {
        let toy = ToyInstall::new();
        let first = toy.verify_with(b"init-v1");
        let second = toy.verify_with(b"init-v2");

        let make = |install: Arc<LeanInstall>| {
            CenterCanaryChecker::with_runner(
                install,
                &toy.dir.path().join("work"),
                CanaryCheckerLimits::default(),
                Arc::default(),
                Box::new(FakeRunner::default()),
            )
            .unwrap()
        };

        let c1 = make(first.clone());
        let c2 = make(second.clone());
        assert_eq!(c1.environment_fingerprint(), first.identity_hex());
        assert_eq!(c2.environment_fingerprint(), second.identity_hex());
        assert_ne!(c1.environment_fingerprint(), c2.environment_fingerprint());
    }

    #[test]
    fn canary_checker_defers_non_blocking_when_compile_gate_is_busy() {
        let toy = ToyInstall::new();
        let install = toy.verify_with(b"init-v1");
        let runner = FakeRunner::default();
        runner.push(|_, _| {
            Ok(exec_report(
                Termination::Exited(0),
                b"ProofMeshSelfcheckLean:4.36.0\n",
                b"",
            ))
        });

        let gate = CompileGate::new(1);
        let mut checker = CenterCanaryChecker::with_runner(
            install,
            &toy.dir.path().join("work"),
            CanaryCheckerLimits::default(),
            Arc::default(),
            Box::new(runner.clone()),
        )
        .unwrap()
        .with_compile_gate(gate.clone());

        let held = gate
            .acquire(Duration::from_secs(1), &AtomicBool::new(false))
            .unwrap();
        // While CenterCompiler holds the gate, canary check yields immediately without spawning.
        assert_eq!(
            checker.check(&task(GOOD_SOURCE, &[GOOD_SIG])),
            CheckVerdict::Inconclusive
        );
        assert_eq!(runner.calls(), 0);

        drop(held);
        assert_eq!(
            checker.check(&task(GOOD_SOURCE, &[GOOD_SIG])),
            CheckVerdict::Accepted
        );
        assert_eq!(runner.calls(), 1);
    }
}
