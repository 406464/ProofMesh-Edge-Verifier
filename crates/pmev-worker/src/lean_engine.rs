//! 真实的执行引擎：取依赖、拼工作区、在沙箱里运行 Lean。
//!
//! 正式档需要 `.kproof` 导出器（[`KproofExporter`]）。没有接入时不声明正式档能力，
//! 因而不会领到这类任务；万一收到也只会拒单或报环境故障，不会报通过。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use pmev_cas::local_store::{LocalStore, ResolvedFile, StoreError};
use pmev_cas::packfile::{
    ExpectedPack, FileKind, TrustRoot, TrustRootLedger, TrustRootSpec, TrustStore, BASE_NAMESPACES,
};
use pmev_cas::r2_fetcher::{FetchError, FetchErrorKind, HttpFetcher};
use pmev_cas::Hash;
use pmev_contract::edge_v2::*;
use pmev_contract::kproof_meta::{KPROOF_MAGIC, MAX_KPROOF_BYTES};
use pmev_contract::pm_v1::{FailureClass, DRAFT_CAPABILITY};
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{ExecReport, SandboxError, Termination};
use pmev_sandbox::workspace_asm::{CrossVolume, JobWorkspace, WorkspaceEntry};
use sha2::{Digest, Sha256};

use crate::config::{ConfigError, PackTrustRoot};
use crate::host::{base_environment, usable_swap, SandboxRunner, MEASURES_PRESSURE};
use crate::log;
use crate::loop_runner::{infra_fault, JobControl, JobEngine, Submission};
use crate::p2p::WorkerP2p;
use crate::verdict::{classify, rejected, stopped_by_limits, Expectation, Redactor, Verdict};

/// 正式档能力，只有接入导出器后才声明。
const FORMAL_CAPABILITIES: [&str; 2] = ["lean4:l1", "lean4:l1-glue"];
const JOB_PREFIX: &str = "pmev-job-";
const PROBE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REMEMBERED_BUILDS: usize = 4_096;

/// 导出请求。工作区的 `lib` 已含全部依赖，`scratch` 是空目录。
pub struct ExportRequest<'a> {
    pub toolchain: &'a Toolchain,
    pub workspace: &'a JobWorkspace,
    /// 中心装配好的源码，不得增删内容。
    pub source: &'a [u8],
    /// `lean` 的公共参数（`-M`、`-j`、`--json` 等）。编译时必须原样带上，否则无法归类。
    pub lean_args: &'a [OsString],
    /// 两次沙箱运行合计的上限。
    pub limits: Limits,
}

pub struct ExportOutcome {
    /// 第一次运行 `lean -o` 的报告，由引擎归类。
    pub compile: ExecReport,
    /// 编译没有成功时为 `None`。
    pub certificate: Option<Certificate>,
}

pub enum Certificate {
    /// 沙箱留下的 `.kproof` 文件。
    Written(PathBuf),
    /// 导出程序没有成功，附它的运行报告。
    Failed(ExecReport),
}

/// 编译源码并导出 `KPRF\x01` 凭证。只管运行，不判断证明对错，也不脱敏。
///
/// 实现必须在给定的沙箱里运行，并把 `control` 的取消标志交给它。
pub trait KproofExporter: Send + Sync {
    fn export(
        &self,
        request: &ExportRequest<'_>,
        sandbox: &dyn SandboxRunner,
        control: &JobControl,
    ) -> Result<ExportOutcome, SandboxError>;
}

// ---------------------------------------------------------------- 工具链

#[derive(Debug, Clone)]
pub struct Toolchain {
    pub root: PathBuf,
    pub lean: PathBuf,
    /// 例如 `4.36.0`。
    pub version: String,
}

impl Toolchain {
    pub fn locate(name: &str, root: &Path) -> Result<Self, String> {
        let version = name
            .rsplit_once(":v")
            .map(|(_, version)| version.to_owned())
            .ok_or("toolchain name has no version")?;
        // 沙箱按绝对路径核对，链接会让两边看到的位置不同。
        let root =
            fs::canonicalize(root).map_err(|error| format!("toolchain directory: {error}"))?;
        let root = simplified(root);
        let lean = root
            .join("bin")
            .join(if cfg!(windows) { "lean.exe" } else { "lean" });
        if !lean.is_file() {
            return Err("toolchain has no bin/lean".into());
        }
        Ok(Self {
            root,
            lean,
            version,
        })
    }

    /// 在沙箱里运行 `lean --version`，同时证明隔离可用、版本相符。
    pub fn probe(&self, sandbox: &dyn SandboxRunner, scratch: &Path) -> Result<(), String> {
        fresh_dir(scratch).map_err(|error| format!("probe directory: {error}"))?;
        let spec = ExecSpec {
            program: self.lean.clone(),
            args: vec!["--version".into()],
            env: base_environment(scratch).map_err(|error| error.to_string())?,
            read_only: vec![self.root.clone()],
            scratch: scratch.to_owned(),
            ..ExecSpec::default()
        };
        let limits = sandbox_limits(1024 * MIB, 0, PROBE_TIMEOUT, 64);
        let report = sandbox
            .run(&spec, &limits, &std::sync::atomic::AtomicBool::new(false))
            .map_err(|error| error.to_string())?;
        let stdout = String::from_utf8_lossy(&report.stdout.bytes);
        if report.success() && stdout.starts_with(&format!("Lean (version {},", self.version)) {
            Ok(())
        } else {
            Err(format!(
                "unexpected answer to --version ({:?}): {}",
                report.termination,
                stdout.chars().take(200).collect::<String>()
            ))
        }
    }
}

impl Toolchain {
    /// 编译一段固定的小程序，供 `benchmark` 子命令报告耗时与峰值内存。
    pub fn benchmark(
        &self,
        sandbox: &dyn SandboxRunner,
        scratch: &Path,
        threads: u16,
    ) -> Result<ExecReport, String> {
        const SOURCE: &str = "import Lean\nexample : (List.range 2000).foldl (· + ·) 0 = 1999000 := by decide +kernel\n";
        fresh_dir(scratch).map_err(|error| format!("probe directory: {error}"))?;
        let spec = ExecSpec {
            program: self.lean.clone(),
            args: vec!["-j".into(), threads.to_string().into(), "--stdin".into()],
            env: base_environment(scratch).map_err(|error| error.to_string())?,
            read_only: vec![self.root.clone()],
            scratch: scratch.to_owned(),
            stdin: SOURCE.into(),
            ..ExecSpec::default()
        };
        let limits = sandbox_limits(4096 * MIB, 0, PROBE_TIMEOUT, 64);
        let report = sandbox
            .run(&spec, &limits, &std::sync::atomic::AtomicBool::new(false))
            .map_err(|error| error.to_string())?;
        if report.success() {
            Ok(report)
        } else {
            Err(format!("the test program failed: {:?}", report.termination))
        }
    }
}

/// Windows 的 `canonicalize` 返回 `\\?\` 前缀，Lean 不认识这种路径。
pub(crate) fn simplified(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => path,
    }
}

fn sandbox_limits(memory: u64, swap: u64, wall: Duration, fsize_mb: u32) -> Limits {
    let mut limits = Limits::new(memory, wall);
    limits.swap_bytes = swap;
    limits.max_file_bytes = u64::from(fsize_mb) * MIB;
    if !MEASURES_PRESSURE {
        limits.watchdog.pressure = None;
    }
    limits
}

// ---------------------------------------------------------------- 信任根

pub fn trust_root(config: &PackTrustRoot) -> Result<TrustRoot, ConfigError> {
    let bad = |message: String| ConfigError::Invalid(format!("pack_trust_root: {message}"));
    let keys = |keys: &[String]| -> Result<Vec<[u8; 32]>, ConfigError> {
        keys.iter()
            .map(|key| {
                let mut bytes = [0; 32];
                hex::decode_to_slice(key, &mut bytes)
                    .map(|()| bytes)
                    .map_err(|_| bad("a key is not 64 hex digits".into()))
            })
            .collect()
    };
    let mut reserved: BTreeSet<String> =
        BASE_NAMESPACES.iter().map(|name| (*name).into()).collect();
    reserved.extend(config.reserved_namespaces.iter().cloned());
    TrustRoot::new(TrustRootSpec {
        version: config.version,
        base_keys: keys(&config.base_keys)?,
        base_threshold: config.base_threshold,
        extension_keys: keys(&config.extension_keys)?,
        extension_threshold: config.extension_threshold,
        reserved_namespaces: reserved.into_iter().collect(),
    })
    .map_err(|error| bad(error.to_string()))
}

// ---------------------------------------------------------------- 引擎

pub struct EngineConfig {
    pub toolchains: BTreeMap<String, Toolchain>,
    pub store: LocalStore,
    /// 必须与 `store` 在同一个卷上，才能硬链接。
    pub jobs_root: PathBuf,
    pub fetcher: HttpFetcher,
    /// 持久化的信任根账本；没有信任根时，凡是需要依赖包的任务一律拒绝。
    pub trust: Option<TrustRootLedger>,
    /// 可选的信任根轮转基地址（未配置时仍可采信中心在认证心跳里下发的地址）。
    pub trust_root_base_url: Option<String>,
    pub threads: u16,
    pub home: Option<PathBuf>,
}

pub struct LeanEngine {
    toolchains: BTreeMap<String, Toolchain>,
    store: LocalStore,
    jobs_root: PathBuf,
    fetcher: HttpFetcher,
    /// Persisted ledger locked only by rotation updates.
    trust: Option<Mutex<TrustRootLedger>>,
    /// Fast in-memory TrustStore snapshot read by `fetch()` and heartbeats without ever
    /// blocking on rotation network I/O.
    trust_snapshot: Option<Mutex<TrustStore>>,
    trust_root_base_url: Option<String>,
    threads: u16,
    home: Option<PathBuf>,
    sandbox: Box<dyn SandboxRunner>,
    exporter: Option<Box<dyn KproofExporter>>,
    p2p: WorkerP2p,
    /// 本机从源码编译过的模块：键为模块名和公开 olean 的哈希，值为整组产物。
    builds: Mutex<HashMap<(String, Hash), BuiltFiles>>,
}

type BuiltFiles = Vec<(FileKind, Hash)>;

/// 已解码、待编译的依赖。
struct SourceBuild {
    module: String,
    source: Vec<u8>,
    expected: Hash,
}

/// 字段按声明顺序丢弃：先删工作区，再放开 CAS 对象。
pub struct PreparedJob {
    workspace: JobWorkspace,
    files: Vec<ResolvedFile>,
    builds: Vec<SourceBuild>,
    source: Vec<u8>,
}

impl LeanEngine {
    /// 同时清掉上次崩溃留下的工作区。调用方持有 `store`，它对目录的独占锁保证
    /// 没有别的 worker 正在使用这些工作区。
    pub fn new(config: EngineConfig, sandbox: Box<dyn SandboxRunner>) -> io::Result<Self> {
        crate::config::create_private_dir(&config.jobs_root)?;
        let removed = remove_stale_jobs(&config.jobs_root)?;
        if removed > 0 {
            log!("removed {removed} leftover job directories");
        }
        let trust_snapshot = config
            .trust
            .as_ref()
            .map(|ledger| Mutex::new(ledger.store().clone()));
        Ok(Self {
            toolchains: config.toolchains,
            store: config.store,
            jobs_root: config.jobs_root,
            fetcher: config.fetcher,
            trust: config.trust.map(Mutex::new),
            trust_snapshot,
            trust_root_base_url: config.trust_root_base_url,
            threads: config.threads,
            home: config.home,
            sandbox,
            exporter: None,
            p2p: WorkerP2p::disabled(),
            builds: Mutex::default(),
        })
    }

    /// 接入已启动的 P2P 节点；若已配置信任根，立即在后台刷新可分享列表。
    pub fn enable_p2p(&mut self, p2p: WorkerP2p) {
        if let Some(trust) = self.trust_store_snapshot() {
            p2p.refresh_shared(trust);
        }
        self.p2p = p2p;
    }

    /// 停止 P2P 节点并中止进行中的上传。
    pub fn shutdown_p2p(&self) {
        self.p2p.shutdown();
    }

    #[cfg(all(test, feature = "p2p"))]
    pub(crate) fn wait_p2p_refresh_idle(&self) {
        self.p2p.wait_refresh_idle();
    }

    fn trust_store_snapshot(&self) -> Option<TrustStore> {
        self.trust_snapshot.as_ref().map(|snapshot| {
            snapshot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }

    /// 用每个工具链实际导出一次小证明，全部成功才声明正式档能力。
    ///
    /// 领单时能力与工具链是分开上报的，说不出“只有某个版本能做正式档”，
    /// 所以有一个工具链导不出就整体不接正式档，免得接到做不了的任务。
    pub fn enable_export(&mut self, exporter: Box<dyn KproofExporter>) -> Result<(), String> {
        for (name, toolchain) in &self.toolchains {
            self.probe_export(&*exporter, toolchain)
                .map_err(|error| format!("{name}: {error}"))?;
        }
        self.exporter = Some(exporter);
        Ok(())
    }

    fn probe_export(
        &self,
        exporter: &dyn KproofExporter,
        toolchain: &Toolchain,
    ) -> Result<(), String> {
        let workspace = JobWorkspace::assemble(
            self.store.root(),
            &self.jobs_root,
            "probe",
            &[],
            CrossVolume::Reject,
        )
        .map_err(|error| error.to_string())?;
        let request = ExportRequest {
            toolchain,
            workspace: &workspace,
            source: b"theorem t : True := trivial\n",
            lean_args: &["--json".into()],
            limits: sandbox_limits(2048 * MIB, 0, PROBE_TIMEOUT, 64),
        };
        let control = JobControl::new(Instant::now() + 2 * PROBE_TIMEOUT);
        let outcome = exporter
            .export(&request, &*self.sandbox, &control)
            .map_err(|error| error.to_string())?;
        match outcome.certificate {
            Some(Certificate::Written(path)) => match upload(&path) {
                Ok(_) => Ok(()),
                Err(_) => Err("the export program wrote no usable certificate".into()),
            },
            Some(Certificate::Failed(report)) => {
                Err(format!("export failed: {:?}", report.termination))
            }
            None => Err(format!(
                "the test source did not compile: {:?}",
                outcome.compile.termination
            )),
        }
    }

    fn decode_source(encoded: &str) -> Option<Vec<u8>> {
        let compressed = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
        let decoder = zstd::stream::read::Decoder::new(&compressed[..]).ok()?;
        let mut source = Vec::new();
        decoder
            .take(MAX_EDGE_SOURCE_BYTES as u64 + 1)
            .read_to_end(&mut source)
            .ok()?;
        (source.len() <= MAX_EDGE_SOURCE_BYTES && std::str::from_utf8(&source).is_ok())
            .then_some(source)
    }

    /// 取齐计划中的全部预编译文件，返回时每个文件都已校验并固定。
    fn fetch(
        &self,
        plan: &DependencyPlan,
        toolchain: &str,
        control: &JobControl,
    ) -> Result<Vec<ResolvedFile>, FetchFailure> {
        // 同一个包可能被多个模块引用，合并后一次取完。`None` 表示整个包。
        let mut wanted: BTreeMap<&str, (&PackRef, Option<BTreeSet<&str>>)> = BTreeMap::new();
        for pack in &plan.base_packs {
            wanted.insert(&pack.pack_id, (pack, None));
        }
        for module in &plan.precompiled_modules {
            let entry = wanted
                .entry(&module.pack.pack_id)
                .or_insert_with(|| (&module.pack, Some(BTreeSet::new())));
            if entry.0.bao_root != module.pack.bao_root || entry.0.size != module.pack.size {
                return Err(FetchFailure::Conflict);
            }
            if let Some(names) = &mut entry.1 {
                names.insert(&module.module);
            }
        }
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        let trust = self
            .trust_store_snapshot()
            .ok_or(FetchFailure::NoTrustRoot)?;
        let base_fetcher = self.fetcher.with_cancel(Arc::clone(control.cancel_flag()));
        let store = &self.store;
        let mut files: Vec<ResolvedFile> = Vec::new();
        for (pack, names) in wanted.into_values() {
            let fetcher = match self.p2p.source_for(pack) {
                Some(source) => base_fetcher.with_source(source),
                None => base_fetcher.clone(),
            };
            let all;
            let names: Vec<&str> = match &names {
                Some(names) => names.iter().copied().collect(),
                None => {
                    all = whole_pack(&fetcher, pack, toolchain, &trust, store)?;
                    all.iter().map(String::as_str).collect()
                }
            };
            for module in fetcher.install_pack(pack, toolchain, &names, &trust, store)? {
                files.extend(module.files);
            }
            if self.p2p.is_enabled() {
                // Re-read the latest trust root snapshot so a concurrent O1 key revocation
                // cannot be overwritten by the pre-download snapshot (Audit HIGH #3).
                if let Some(latest) = self.trust_store_snapshot() {
                    self.p2p.refresh_shared(latest);
                }
            }
        }
        // 两个包给出同一路径而内容不同时，无法判断该信哪个。
        let mut seen: HashMap<String, Hash> = HashMap::new();
        let mut unique = Vec::with_capacity(files.len());
        for file in files {
            match seen.insert(file.target.clone(), file.file.hash()) {
                None => unique.push(file),
                Some(hash) if hash == file.file.hash() => {}
                Some(_) => return Err(FetchFailure::Conflict),
            }
        }
        Ok(unique)
    }

    fn assemble(&self, name: &str, files: &[ResolvedFile]) -> Result<JobWorkspace, SandboxError> {
        JobWorkspace::assemble(
            self.store.root(),
            &self.jobs_root,
            name,
            &entries(files),
            CrossVolume::Reject,
        )
    }

    fn redactor(&self, workspace: &JobWorkspace, toolchain: &Toolchain) -> Redactor {
        let mut redact = Redactor::default();
        redact.add(workspace.root(), "<job>");
        redact.add(&toolchain.root, "<toolchain>");
        redact.add(self.store.root(), "<cache>");
        if let Some(home) = &self.home {
            redact.add(home, "<home>");
        }
        redact
    }

    fn environment(
        &self,
        workspace: &JobWorkspace,
    ) -> Result<BTreeMap<OsString, OsString>, SandboxError> {
        let mut env = base_environment(&workspace.scratch_dir())?;
        env.insert("LEAN_PATH".into(), workspace.lib_dir().into());
        Ok(env)
    }

    fn lean_args_with(
        &self,
        spec: &ExecutionSpec,
        threads: u16,
        disable_async: bool,
    ) -> Vec<OsString> {
        let mut args = vec![
            "-M".to_owned(),
            spec.memory_cap_mb.to_string(),
            "-j".to_owned(),
            threads.to_string(),
            format!("-DmaxHeartbeats={}", spec.max_heartbeats),
            "-DautoImplicit=false".to_owned(),
            "--json".to_owned(),
        ];
        if disable_async {
            args.push("-DElab.async=false".to_owned());
        }
        args.into_iter().map(Into::into).collect()
    }

    fn lean_args(&self, spec: &ExecutionSpec) -> Vec<OsString> {
        self.lean_args_with(spec, self.threads, false)
    }

    fn serial_lean_args(&self, spec: &ExecutionSpec) -> Vec<OsString> {
        self.lean_args_with(spec, 1, true)
    }

    fn can_retry_serial(&self, run: &Run<'_>, report: &ExecReport) -> bool {
        hit_process_limit(report) && run.remaining() >= MIN_PID_RETRY_TIME
    }

    /// 从源码编译一个依赖，核对公开 olean 的哈希，把整组产物放进 CAS。
    fn build_dependency(
        &self,
        build: &SourceBuild,
        run: &Run<'_>,
        workspace: &JobWorkspace,
    ) -> Result<Vec<ResolvedFile>, Submission> {
        const STEM: &str = "module";
        let environment = |detail: &str| infra_fault(FailureClass::Environment, detail);
        let relative = build.module.replace('.', "/");
        let key = (build.module.clone(), build.expected);
        if let Some(files) = self.remembered(&key, &relative) {
            return Ok(files);
        }
        let path = workspace
            .write_source(&format!("{relative}.lean"), &build.source)
            .map_err(|error| run.sandbox_fault(&error))?;
        let extra_args: Vec<OsString> = vec![
            "-R".into(),
            workspace.src_dir().into(),
            "-o".into(),
            format!("{STEM}.olean").into(),
            path.into(),
        ];
        let outputs = FileKind::ALL
            .iter()
            .map(|kind| format!("{STEM}{}", kind.extension()).into())
            .collect();
        let report =
            self.run_lean_with_pid_retry(run, workspace, &extra_args, Vec::new(), outputs, true)?;
        if let Some(Verdict::Fault(fault)) = stopped_by_limits(&report, run.memory_bytes()) {
            return Err(fault);
        }
        if report.termination != Termination::Exited(0) {
            // 中心保证这些依赖能编译，所以失败不能算到提交者头上。
            return Err(environment("a dependency failed to compile from source"));
        }
        let mut files = Vec::new();
        for kind in FileKind::ALL {
            let name = PathBuf::from(format!("{STEM}{}", kind.extension()));
            if !report.outputs.contains(&name) {
                continue;
            }
            let output = workspace.scratch_dir().join(name);
            let bytes = read_output(&output, u64::from(run.spec.fsize_cap_mb) * MIB)
                .map_err(|_| environment("cannot read a compiled dependency"))?;
            // 下一次运行要求暂存目录为空。
            fs::remove_file(&output)
                .map_err(|_| environment("cannot clean up a compiled dependency"))?;
            let hash = blake3::hash(&bytes);
            if kind == FileKind::Olean && hash != build.expected {
                return Err(environment(
                    "a compiled dependency differs from the expected module",
                ));
            }
            let file = self.store.put_bytes(hash, &bytes).map_err(|error| {
                let class = match error {
                    StoreError::CapacityExceeded { .. } => FailureClass::ResourceLimit,
                    _ => FailureClass::Environment,
                };
                infra_fault(class, "cannot store a compiled dependency")
            })?;
            files.push(ResolvedFile {
                kind,
                target: format!("{relative}{}", kind.extension()),
                file,
            });
        }
        if files
            .first()
            .is_none_or(|file| file.kind != FileKind::Olean)
        {
            return Err(environment("a dependency produced no olean"));
        }
        let mut builds = self.builds.lock().unwrap_or_else(PoisonError::into_inner);
        if builds.len() >= MAX_REMEMBERED_BUILDS {
            builds.clear();
        }
        builds.insert(
            key,
            files
                .iter()
                .map(|file| (file.kind, file.file.hash()))
                .collect(),
        );
        Ok(files)
    }

    /// 编译过且整组文件仍在 CAS 中时直接复用。
    fn remembered(&self, key: &(String, Hash), relative: &str) -> Option<Vec<ResolvedFile>> {
        let kinds = self
            .builds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)?
            .clone();
        kinds
            .into_iter()
            .map(|(kind, hash)| {
                Some(ResolvedFile {
                    kind,
                    target: format!("{relative}{}", kind.extension()),
                    file: self.store.get(&hash)?,
                })
            })
            .collect()
    }

    fn run_lean(
        &self,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        args: Vec<OsString>,
        stdin: Vec<u8>,
        outputs: Vec<PathBuf>,
        with_sources: bool,
    ) -> Result<(ExecReport, Vec<u8>), Submission> {
        let fault = |error: SandboxError| run.sandbox_fault(&error);
        let limits = run.limits()?;
        // 沙箱要求临时目录为空，上一步的产物已经收走。
        fresh_dir(&workspace.scratch_dir())
            .map_err(|error| fault(SandboxError::io("reset scratch")(error)))?;
        let mut read_only = vec![run.toolchain.root.clone(), workspace.lib_dir()];
        if with_sources {
            read_only.push(workspace.src_dir());
        }
        let spec = ExecSpec {
            program: run.toolchain.lean.clone(),
            args,
            env: self.environment(workspace).map_err(fault)?,
            read_only,
            scratch: workspace.scratch_dir(),
            outputs,
            stdin,
        };
        let report = self
            .sandbox
            .run(&spec, &limits, run.control.cancel_flag())
            .map_err(fault)?;
        Ok((report, spec.stdin))
    }

    fn run_lean_with_pid_retry(
        &self,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        extra_args: &[OsString],
        stdin: Vec<u8>,
        outputs: Vec<PathBuf>,
        with_sources: bool,
    ) -> Result<ExecReport, Submission> {
        let mut args = self.lean_args(run.spec);
        args.extend(extra_args.iter().cloned());
        let (report, stdin) =
            self.run_lean(run, workspace, args, stdin, outputs.clone(), with_sources)?;
        if self.can_retry_serial(run, &report) {
            log!(
                "lean hit process limit (pids_hits={}); retrying serially with -j 1 -DElab.async=false",
                report.process_limit_hits
            );
            let mut serial = self.serial_lean_args(run.spec);
            serial.extend(extra_args.iter().cloned());
            let (retry, _) = self.run_lean(run, workspace, serial, stdin, outputs, with_sources)?;
            return Ok(retry);
        }
        Ok(report)
    }

    fn execute_inner(
        &self,
        mut prepared: PreparedJob,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<Submission, Submission> {
        let spec = &job.execution_spec;
        let toolchain = self.toolchains.get(&spec.toolchain).ok_or_else(|| {
            infra_fault(FailureClass::Environment, "the toolchain is not installed")
        })?;
        let run = Run {
            spec,
            toolchain,
            control,
            ends: Instant::now() + Duration::from_secs(spec.timeout_secs.into()),
            swap: usable_swap().min(u64::from(spec.zram_cap_mb) * MIB),
            redact: self.redactor(&prepared.workspace, toolchain),
        };

        if !prepared.builds.is_empty() {
            control.set_phase(ExecutionPhase::CompilingLocalDeps);
        }
        for build in std::mem::take(&mut prepared.builds) {
            let files = self.build_dependency(&build, &run, &prepared.workspace)?;
            prepared
                .workspace
                .add_library_files(self.store.root(), &entries(&files), CrossVolume::Reject)
                .map_err(|error| run.sandbox_fault(&error))?;
            prepared.files.extend(files);
        }

        control.set_phase(ExecutionPhase::ElaboratingTarget);
        let formal = spec.delivery_mode != DeliveryMode::DraftDiagnostics;
        let (compile, certificate) = if formal {
            self.compile_and_export(&run, &prepared)?
        } else {
            let extra_args: [OsString; 1] = ["--stdin".into()];
            let source = std::mem::take(&mut prepared.source);
            let workspace = &prepared.workspace;
            let report = self.run_lean_with_pid_retry(
                &run,
                workspace,
                &extra_args,
                source,
                Vec::new(),
                false,
            )?;
            (report, None)
        };
        let want = Expectation {
            memory_bytes: run.memory_bytes(),
            lean_version: &toolchain.version,
            allow_sorry: spec.allow_sorry,
            targets: &job.target_payload.target_constants,
        };
        let diagnostics = match classify(&compile, &want, &run.redact) {
            Verdict::Passed(diagnostics) => diagnostics,
            Verdict::Rejected(diagnostics) => return Ok(rejected(diagnostics)),
            Verdict::Fault(fault) => return Err(fault),
        };
        if !formal {
            return Ok(EdgeResult::DraftPassed(DraftPassedReport { diagnostics }).into());
        }
        match certificate {
            Some(Certificate::Written(path)) => upload(&path),
            // 源码已经编译通过，导出失败不能说成证明有错。
            Some(Certificate::Failed(report)) => {
                Err(match stopped_by_limits(&report, run.memory_bytes()) {
                    Some(Verdict::Fault(fault)) => fault,
                    _ => infra_fault(
                        FailureClass::Environment,
                        &run.redact.clean(&format!(
                            "certificate export failed ({:?})\n{}",
                            report.termination,
                            String::from_utf8_lossy(&report.stderr.bytes).trim()
                        )),
                    ),
                })
            }
            None => Err(infra_fault(
                FailureClass::Environment,
                "the exporter produced no certificate",
            )),
        }
    }

    fn compile_and_export(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
    ) -> Result<(ExecReport, Option<Certificate>), Submission> {
        let exporter = self.exporter.as_ref().ok_or_else(|| {
            infra_fault(
                FailureClass::Environment,
                "this worker cannot export certificates",
            )
        })?;
        fresh_dir(&prepared.workspace.scratch_dir())
            .map_err(|error| run.sandbox_fault(&SandboxError::io("reset scratch")(error)))?;
        let lean_args = self.lean_args(run.spec);
        let request = ExportRequest {
            toolchain: run.toolchain,
            workspace: &prepared.workspace,
            source: &prepared.source,
            lean_args: &lean_args,
            limits: run.limits()?,
        };
        let outcome = exporter
            .export(&request, &*self.sandbox, run.control)
            .map_err(|error| run.sandbox_fault(&error))?;
        if outcome.certificate.is_none() && self.can_retry_serial(run, &outcome.compile) {
            log!(
                "formal compile hit process limit (pids_hits={}); retrying serially with -j 1 -DElab.async=false",
                outcome.compile.process_limit_hits
            );
            fresh_dir(&prepared.workspace.scratch_dir())
                .map_err(|error| run.sandbox_fault(&SandboxError::io("reset scratch")(error)))?;
            let serial_args = self.serial_lean_args(run.spec);
            let retry_request = ExportRequest {
                toolchain: run.toolchain,
                workspace: &prepared.workspace,
                source: &prepared.source,
                lean_args: &serial_args,
                limits: run.limits()?,
            };
            let retry = exporter
                .export(&retry_request, &*self.sandbox, run.control)
                .map_err(|error| run.sandbox_fault(&error))?;
            return Ok((retry.compile, retry.certificate));
        }
        Ok((outcome.compile, outcome.certificate))
    }
}

/// 进程/线程上限触顶后，仅在剩余预算充足时做一次 `-j 1 -DElab.async=false` 串行重试。
const MIN_PID_RETRY_TIME: Duration = Duration::from_secs(5);

fn hit_process_limit(report: &ExecReport) -> bool {
    if report.success()
        || report.scratch_exhausted
        || matches!(report.termination, Termination::Killed(_))
    {
        return false;
    }
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    if stderr.contains("lean::memory_exception") || stderr.contains("std::bad_alloc") {
        return false;
    }
    if report.process_limit_hits > 0 {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    [
        "resource temporarily unavailable",
        "pthread_create",
        "failed to spawn thread",
        "can't create thread",
        "cannot fork",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// 一次执行中不变的部分。
struct Run<'a> {
    spec: &'a ExecutionSpec,
    toolchain: &'a Toolchain,
    control: &'a JobControl,
    /// 依赖编译与目标编译共用一个总时限。
    ends: Instant,
    swap: u64,
    redact: Redactor,
}

impl Run<'_> {
    fn memory_bytes(&self) -> u64 {
        u64::from(self.spec.memory_cap_mb) * MIB
    }

    fn remaining(&self) -> Duration {
        self.ends.saturating_duration_since(Instant::now())
    }

    fn limits(&self) -> Result<Limits, Submission> {
        let left = self.remaining();
        if left.is_zero() {
            return Err(infra_fault(
                FailureClass::Timeout,
                "the job exceeded its time limit",
            ));
        }
        Ok(sandbox_limits(
            self.memory_bytes(),
            self.swap,
            left,
            self.spec.fsize_cap_mb,
        ))
    }

    /// 沙箱没能运行，与证明无关。
    fn sandbox_fault(&self, error: &SandboxError) -> Submission {
        let class = match error {
            SandboxError::InsufficientMemory { .. } => FailureClass::ResourceLimit,
            _ => FailureClass::Environment,
        };
        infra_fault(class, &self.redact.clean(&format!("sandbox: {error}")))
    }
}

impl JobEngine for LeanEngine {
    type Prepared = PreparedJob;

    fn capabilities(&self) -> BTreeSet<String> {
        if self.toolchains.is_empty() {
            return BTreeSet::new();
        }
        let formal = self.exporter.as_ref().map(|_| FORMAL_CAPABILITIES);
        formal
            .into_iter()
            .flatten()
            .chain([DRAFT_CAPABILITY])
            .map(Into::into)
            .collect()
    }

    fn toolchains(&self) -> BTreeSet<String> {
        self.toolchains.keys().cloned().collect()
    }

    fn p2p_status(&self) -> P2pStatus {
        self.p2p.status()
    }

    fn trust_root_version(&self) -> Option<u64> {
        self.trust_snapshot.as_ref().map(|snapshot| {
            snapshot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .root()
                .version()
        })
    }

    fn sync_trust_root(
        &self,
        min_version: u64,
        announced_base_url: Option<&str>,
        cancel: &Arc<AtomicBool>,
    ) -> Result<u64, String> {
        let Some(ledger) = &self.trust else {
            return Err("no pack_trust_root configured".to_owned());
        };
        if let Some(current) = self.trust_root_version() {
            if current >= min_version {
                return Ok(current);
            }
        }
        let mut candidates: Vec<&str> = Vec::with_capacity(2);
        if let Some(configured) = self.trust_root_base_url.as_deref() {
            candidates.push(configured);
        }
        if let Some(announced) = announced_base_url {
            if !candidates.contains(&announced) {
                candidates.push(announced);
            }
        }
        if candidates.is_empty() {
            return Err("no trust_root_base_url configured or announced".to_owned());
        }
        let fetcher = self.fetcher.with_cancel(Arc::clone(cancel));
        let mut guard = ledger.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.version() >= min_version {
            return Ok(guard.version());
        }
        let mut last_error: Option<String> = None;
        for base_url in candidates {
            let before = guard.version();
            let result = fetcher.rotate_ledger(base_url, min_version, &mut guard);
            if guard.version() > before {
                let updated = guard.store().clone();
                if let Some(snapshot) = &self.trust_snapshot {
                    *snapshot.lock().unwrap_or_else(PoisonError::into_inner) = updated.clone();
                }
                self.p2p.refresh_shared(updated);
            }
            match result {
                Ok(version) if version >= min_version => return Ok(version),
                Ok(version) => {
                    last_error = Some(format!(
                        "trust root reached v{version}, still below required v{min_version}"
                    ));
                }
                Err(error) => {
                    last_error = Some(error.to_string());
                }
            }
        }
        if guard.version() >= min_version {
            Ok(guard.version())
        } else {
            Err(last_error.unwrap_or_else(|| "trust root rotation failed".to_owned()))
        }
    }

    fn prepare(
        &self,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<PreparedJob, DeclineReason> {
        let spec = &job.execution_spec;
        let lease = &job.lease.lease_id;
        if !self.toolchains.contains_key(&spec.toolchain) {
            log!("{lease}: toolchain {} is not installed", spec.toolchain);
            return Err(DeclineReason::UnsupportedEnvironment);
        }
        // 只交回执要在本机复核凭证，尚未实现。
        if spec.delivery_mode == DeliveryMode::QuorumReceipt {
            log!("{lease}: quorum receipts are not supported");
            return Err(DeclineReason::UnsupportedEnvironment);
        }
        let decode = |encoded: &str| {
            Self::decode_source(encoded).ok_or_else(|| {
                log!("{lease}: a source in the assignment cannot be decoded");
                DeclineReason::UnsupportedEnvironment
            })
        };
        let source = decode(&job.target_payload.assembled_lean_source_zst_b64)?;
        let builds = job
            .dependency_plan
            .compile_from_source_modules
            .iter()
            .map(|module| {
                Ok(SourceBuild {
                    module: module.module.clone(),
                    source: decode(&module.source_zst_b64)?,
                    expected: Hash::from_hex(&module.expected_public_olean_blake3)
                        .map_err(|_| DeclineReason::UnsupportedEnvironment)?,
                })
            })
            .collect::<Result<Vec<_>, DeclineReason>>()?;
        let files = self
            .fetch(&job.dependency_plan, &spec.toolchain, control)
            .map_err(|failure| {
                log!("{lease}: dependencies unavailable: {failure}");
                failure.reason()
            })?;
        let workspace = self.assemble(lease, &files).map_err(|error| {
            log!("{lease}: cannot assemble the workspace: {error}");
            match error {
                SandboxError::Io { source, .. } if source.kind() == io::ErrorKind::StorageFull => {
                    DeclineReason::InsufficientDisk
                }
                _ => DeclineReason::DependencyUnavailable,
            }
        })?;
        Ok(PreparedJob {
            workspace,
            files,
            builds,
            source,
        })
    }

    fn execute(
        &self,
        prepared: PreparedJob,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Submission {
        let (Ok(submission) | Err(submission)) = self.execute_inner(prepared, job, control);
        submission
    }

    fn store(&self) -> Option<&LocalStore> {
        Some(&self.store)
    }
}

// ---------------------------------------------------------------- 辅助

#[derive(Debug, thiserror::Error)]
enum FetchFailure {
    #[error("no pack trust root is configured")]
    NoTrustRoot,
    #[error("the dependency plan contradicts itself")]
    Conflict,
    #[error(transparent)]
    Fetch(#[from] FetchError),
}

impl FetchFailure {
    fn reason(&self) -> DeclineReason {
        match self {
            Self::NoTrustRoot => DeclineReason::UnsupportedEnvironment,
            Self::Fetch(error) if error.kind() == FetchErrorKind::StorageFull => {
                DeclineReason::InsufficientDisk
            }
            _ => DeclineReason::DependencyUnavailable,
        }
    }
}

fn entries(files: &[ResolvedFile]) -> Vec<WorkspaceEntry> {
    files
        .iter()
        .map(|file| WorkspaceEntry {
            target: file.target.clone(),
            source: file.file.relative_path(),
        })
        .collect()
}

/// 基座包要整包使用，模块名取自验过签的清单。
fn whole_pack(
    fetcher: &HttpFetcher,
    pack: &PackRef,
    toolchain: &str,
    trust: &TrustStore,
    store: &LocalStore,
) -> Result<Vec<String>, FetchError> {
    use pmev_cas::packfile::PackError;
    // 不要求任何模块时，这一步只取得并核对清单，把它存进缓存。
    fetcher.install_pack(pack, toolchain, &[], trust, store)?;
    let bao_root = Hash::from_hex(&pack.bao_root).map_err(|_| PackError::Mismatch("bao_root"))?;
    let signed = store
        .cached_manifest(&bao_root)
        .ok_or_else(|| StoreError::MissingFile("pack manifest".into()))?;
    let expected = ExpectedPack {
        pack_id: &pack.pack_id,
        bao_root,
        lcas_len: pack.size,
        toolchain,
        modules: &[],
    };
    let manifest = trust.verify_manifest(&signed, &expected)?;
    Ok(manifest
        .modules
        .iter()
        .map(|module| module.name.clone())
        .collect())
}

/// 读取凭证并编码。编码后仍超过直传上限的，由运行器分块发送。
fn upload(path: &Path) -> Result<Submission, Submission> {
    let environment = |detail: &str| infra_fault(FailureClass::Environment, detail);
    let size = fs::symlink_metadata(path)
        .map_err(|_| environment("cannot read the certificate"))?
        .len();
    if size > MAX_KPROOF_BYTES {
        return Err(infra_fault(
            FailureClass::ResourceLimit,
            &format!("the certificate has {size} bytes, more than the center accepts"),
        ));
    }
    let certificate = read_output(path, MAX_KPROOF_BYTES)
        .map_err(|_| environment("cannot read the certificate"))?;
    if !certificate.starts_with(KPROOF_MAGIC) {
        return Err(environment(
            "the exporter wrote something else than a certificate",
        ));
    }
    let kproof_sha256 = hex::encode(Sha256::digest(&certificate));
    let kproof_size_bytes = certificate.len() as u64;
    let packed = zstd::bulk::compress(&certificate, 3)
        .ok()
        .filter(|packed| packed.len() < certificate.len());
    let (encoding, body) = match packed {
        Some(packed) => (BlobEncoding::Zstd, packed),
        None => (BlobEncoding::Identity, certificate),
    };
    let report = KproofReport {
        kproof_sha256,
        kproof_size_bytes,
        encoding,
        encoded_size_bytes: body.len() as u64,
    };
    Ok(Submission {
        result: Box::new(EdgeResult::KproofUploaded(report)),
        attachments: vec![(PART_KPROOF, body)],
    })
}

fn read_output(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("output is not a regular file"));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("output is too large"));
    }
    Ok(bytes)
}

/// 换成一个空目录。
fn fresh_dir(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    fs::create_dir(path)
}

/// 只删本程序命名的目录。`remove_dir_all` 不跟随链接，CAS 原件不受影响。
fn remove_stale_jobs(root: &Path) -> io::Result<usize> {
    let mut removed = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let ours = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(JOB_PREFIX));
        if ours && entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests;
