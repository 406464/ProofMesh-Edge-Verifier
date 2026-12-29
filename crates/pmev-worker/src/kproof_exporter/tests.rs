//! 用假沙箱检查两次运行的参数和产物交接；末尾的真机测试需要 Lean 和导出程序。

use super::*;
use crate::lean_engine::Toolchain;
use crate::loop_runner::tests::TOOLCHAIN;
use pmev_contract::kproof_meta::dag::KproofDag;
use pmev_sandbox::limits::{Limits, GIB};
use pmev_sandbox::outcome::{Captured, ExecReport, KillReason, Termination};
use pmev_sandbox::workspace_asm::{CrossVolume, JobWorkspace};
use std::ffi::OsString;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

const SOURCE: &[u8] = b"theorem t : True := trivial";

type Respond = dyn Fn(&ExecSpec) -> Termination + Send + Sync;

struct FakeSandbox {
    respond: Box<Respond>,
    runs: Mutex<Vec<(ExecSpec, Limits)>>,
}

impl FakeSandbox {
    fn new(respond: impl Fn(&ExecSpec) -> Termination + Send + Sync + 'static) -> Self {
        Self {
            respond: Box::new(respond),
            runs: Mutex::default(),
        }
    }
}

impl SandboxRunner for FakeSandbox {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        _: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        spec.validate().unwrap();
        limits.validate().unwrap();
        assert_eq!(fs::read_dir(&spec.scratch).unwrap().count(), 0);
        self.runs
            .lock()
            .unwrap()
            .push((spec.clone(), limits.clone()));
        let termination = (self.respond)(spec);
        let present = |output: &&PathBuf| spec.scratch.join(output).is_file();
        Ok(ExecReport {
            termination,
            stdout: Captured::default(),
            stderr: Captured::default(),
            outputs: spec.outputs.iter().filter(present).cloned().collect(),
            wall_time: Duration::ZERO,
            memory_limit_bytes: GIB,
            peak_memory_bytes: 0,
            process_limit_hits: 0,
            scratch_exhausted: false,
        })
    }
}

struct Bench {
    workspace: JobWorkspace,
    toolchain: Toolchain,
    tool: ExportTool,
    base: PathBuf,
    _dir: tempfile::TempDir,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let base = simplified(fs::canonicalize(dir.path()).unwrap());
        let lean = if cfg!(windows) { "lean.exe" } else { "lean" };
        fs::create_dir_all(base.join("toolchain/bin")).unwrap();
        fs::write(base.join("toolchain/bin").join(lean), "").unwrap();
        fs::create_dir(base.join("tool")).unwrap();
        let program = base.join("tool/kproof-export.exe");
        fs::write(&program, "tool").unwrap();
        let digest = hex::encode(Sha256::digest(b"tool"));
        Self {
            workspace: workspace(&base, "unit"),
            toolchain: Toolchain::locate(TOOLCHAIN, &base.join("toolchain")).unwrap(),
            tool: ExportTool::locate(&program, &digest, "4.36.0").unwrap(),
            base,
            _dir: dir,
        }
    }

    fn export(&self, sandbox: &dyn SandboxRunner) -> Result<ExportOutcome, SandboxError> {
        export(
            &self.tool,
            &self.toolchain,
            &self.workspace,
            SOURCE,
            sandbox,
        )
    }
}

fn workspace(base: &Path, name: &str) -> JobWorkspace {
    let (cas, jobs) = (base.join("cas"), base.join("jobs"));
    fs::create_dir_all(&cas).unwrap();
    fs::create_dir_all(&jobs).unwrap();
    JobWorkspace::assemble(&cas, &jobs, name, &[], CrossVolume::Reject).unwrap()
}

fn export(
    tool: &ExportTool,
    toolchain: &Toolchain,
    workspace: &JobWorkspace,
    source: &[u8],
    sandbox: &dyn SandboxRunner,
) -> Result<ExportOutcome, SandboxError> {
    let mut limits = Limits::new(2 * GIB, Duration::from_secs(120));
    if cfg!(windows) {
        limits.watchdog.pressure = None;
    }
    let lean_args = ["-DautoImplicit=false", "--json"].map(OsString::from);
    let request = ExportRequest {
        toolchain,
        workspace,
        named_source: None,
        base_lib: None,
        source,
        lean_args: &lean_args,
        limits,
        extra_read_only: &[],
        extra_env: &[],
    };
    let control = JobControl::new(Instant::now() + Duration::from_secs(600));
    tool.export(&request, sandbox, &control)
}

/// 像真程序那样，把标准输入或输入文件变成第一个声明的产物。
fn write_output(spec: &ExecSpec) {
    let content = if spec.stdin.is_empty() {
        let olean = fs::read(Path::new(&spec.args[1])).unwrap();
        [b"KPRF:", olean.as_slice()].concat()
    } else {
        [b"olean:", spec.stdin.as_slice()].concat()
    };
    fs::write(spec.scratch.join(&spec.outputs[0]), content).unwrap();
}

#[test]
fn the_compiled_module_is_handed_to_the_export_program() {
    let bench = Bench::new();
    let sandbox = FakeSandbox::new(|spec| {
        write_output(spec);
        Termination::Exited(0)
    });
    let outcome = bench.export(&sandbox).unwrap();
    let Some(Certificate::Written(path)) = outcome.certificate else {
        panic!("no certificate");
    };
    assert_eq!(fs::read(path).unwrap(), [b"KPRF:olean:", SOURCE].concat());

    let runs = sandbox.runs.lock().unwrap();
    let [(compile, whole), (export, rest)] = runs.as_slice() else {
        panic!("{} runs", runs.len());
    };
    let args = [
        "-DautoImplicit=false",
        "--json",
        "--stdin",
        "-o",
        "_stdin.olean",
    ];
    assert_eq!(compile.args, args.map(OsString::from));
    assert_eq!(compile.program, bench.toolchain.lean);
    assert_eq!(compile.stdin, SOURCE);
    assert_eq!(
        compile.env[&OsString::from("LEAN_PATH")],
        bench.workspace.lib_dir()
    );
    assert_eq!(export.program, bench.base.join("tool/kproof-export.exe"));
    assert_eq!(export.args[0], "_stdin");
    assert_eq!(export.env[&OsString::from("LEAN_ABORT_ON_PANIC")], "1");
    // 导出程序看不到工具链、依赖和源码之外的东西，用时从同一份时限里扣。
    assert_eq!(
        export.read_only,
        [bench.base.join("tool"), bench.workspace.src_dir()]
    );
    assert!(rest.wall_time < whole.wall_time);
    assert_eq!(rest.memory_bytes, whole.memory_bytes);
}

#[test]
fn nothing_is_exported_unless_the_compiler_succeeds_and_writes_a_module() {
    for (termination, writes) in [
        (Termination::Exited(1), true),
        (Termination::Killed(KillReason::MemoryLimit), true),
        (Termination::Exited(0), false),
    ] {
        let bench = Bench::new();
        let sandbox = FakeSandbox::new(move |spec| {
            if writes {
                write_output(spec);
            }
            termination
        });
        let outcome = bench.export(&sandbox).unwrap();
        assert!(outcome.certificate.is_none());
        assert_eq!(outcome.compile.termination, termination);
        assert_eq!(sandbox.runs.lock().unwrap().len(), 1);
    }
}

#[test]
fn a_failed_export_is_reported_as_such() {
    for (termination, writes) in [
        (Termination::Exited(1), true),
        (Termination::Exited(0), false),
    ] {
        let bench = Bench::new();
        let sandbox = FakeSandbox::new(move |spec| {
            let compiling = !spec.stdin.is_empty();
            if compiling || writes {
                write_output(spec);
            }
            if compiling {
                Termination::Exited(0)
            } else {
                termination
            }
        });
        let outcome = bench.export(&sandbox).unwrap();
        assert!(outcome.compile.success());
        let Some(Certificate::Failed(report)) = outcome.certificate else {
            panic!("expected a failed export");
        };
        assert_eq!(report.termination, termination);
    }
}

#[test]
fn a_tool_is_bound_to_its_digest_and_lean_version() {
    let mut bench = Bench::new();
    let program = bench.base.join("tool/kproof-export.exe");
    assert!(ExportTool::locate(&program, &"0".repeat(64), "4.36.0").is_err());
    assert!(ExportTool::locate(&bench.base.join("missing"), "", "4.36.0").is_err());
    bench.toolchain.version = "4.37.0".into();
    let sandbox = FakeSandbox::new(|_| unreachable!());
    assert!(matches!(
        bench.export(&sandbox),
        Err(SandboxError::Unsupported { .. })
    ));
}

#[test]
fn exporter_digest_covers_the_final_short_block() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("exporter");
    let mut bytes = vec![42; 2 * 64 * 1024 + 17];
    let digest = hex::encode_upper(Sha256::digest(&bytes));
    fs::write(&program, &bytes).unwrap();
    ExportTool::locate(&program, &digest, "4.36.0").unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&program, &bytes).unwrap();
    assert!(ExportTool::locate(&program, &digest, "4.36.0").is_err());
    assert!(program_digest(dir.path()).is_err());
}

// ---------------------------------------------------------------- 真机

/// 编译之后改坏 olean，再交给导出程序。
struct Corrupting<'a>(&'a dyn SandboxRunner);

impl SandboxRunner for Corrupting<'_> {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        let report = self.0.run(spec, limits, cancel)?;
        if !spec.stdin.is_empty() {
            let path = spec.scratch.join(&spec.outputs[0]);
            let mut bytes = fs::read(&path).unwrap();
            bytes[64..].fill(0xff);
            fs::write(&path, bytes).unwrap();
        }
        Ok(report)
    }
}

/// 真实沙箱、真实 Lean、真实导出程序。会给两个目录加沙箱读权限（仅 Windows），
/// 所以请指向专用的副本。
#[test]
#[ignore = "set PMEV_TEST_LEAN and PMEV_TEST_EXPORT to private copies of Lean 4.36.0 and kproof-export"]
fn real_programs_export_a_certificate_from_the_sandbox() {
    let path = |name: &str| PathBuf::from(std::env::var_os(name).expect(name));
    let toolchain = Toolchain::locate(TOOLCHAIN, &path("PMEV_TEST_LEAN")).unwrap();
    let program = path("PMEV_TEST_EXPORT");
    let digest = hex::encode(Sha256::digest(fs::read(&program).unwrap()));
    let tool = ExportTool::locate(&program, &digest, "4.36.0").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let base = simplified(fs::canonicalize(dir.path()).unwrap());
    crate::host::allow_toolchain(&toolchain.root).unwrap();
    crate::host::allow_toolchain(tool.dir()).unwrap();
    let sandbox = crate::host::Sandbox::new().unwrap();
    let run = |name: &str, source: &str, sandbox: &dyn SandboxRunner| {
        let workspace = workspace(&base, name);
        let outcome = export(&tool, &toolchain, &workspace, source.as_bytes(), sandbox).unwrap();
        let bytes = match &outcome.certificate {
            Some(Certificate::Written(path)) => Some(fs::read(path).unwrap()),
            _ => None,
        };
        println!(
            "{name}: compile {:?} in {:?}, certificate {:?} bytes",
            outcome.compile.termination,
            outcome.compile.wall_time,
            bytes.as_ref().map(Vec::len)
        );
        (outcome, bytes)
    };

    // 良基递归会留下 partial 的 `_unsafe_rec`，导出时必须略去。
    let source = "def lg (n : Nat) : Nat := if n < 2 then 0 else lg (n / 2) + 1\n\
                  termination_by n\ndecreasing_by omega\n\
                  theorem t : lg 0 = 0 := by unfold lg; rfl\n";
    let (_, first) = run("first", source, &sandbox);
    let (_, second) = run("second", source, &sandbox);
    let first = first.expect("certificate");
    assert_eq!(Some(&first), second.as_ref());
    let dag = KproofDag::parse(&first).unwrap();
    let names: Vec<String> = dag
        .constants()
        .iter()
        .map(|constant| dag.display(constant.name))
        .collect();
    assert!(names.contains(&"t".into()) && names.contains(&"lg".into()));
    assert!(dag.constants().iter().all(|constant| constant.is_safe()));

    let (failed, _) = run("wrong", "theorem t : 1 = 2 := rfl", &sandbox);
    assert_eq!(failed.compile.termination, Termination::Exited(1));
    assert!(failed.certificate.is_none());
    let (left, _) = run("exit", "#eval (IO.Process.exit 0 : IO Unit)", &sandbox);
    assert!(left.compile.success() && left.certificate.is_none());
    let (broken, _) = run("corrupt", source, &Corrupting(&sandbox));
    assert!(matches!(broken.certificate, Some(Certificate::Failed(_))));
}
