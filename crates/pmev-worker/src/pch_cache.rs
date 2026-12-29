//! 本机严格隔离的只读 PCH 快照缓存（Lean 4.36.0 `--incr-header-save` / `--incr-load`）。
//!
//! # 红队安全不变量（不可违背）
//! 1. **绝对本地隔离，禁止跨节点分发**：`.snap`（`olean v3` compacted region）内嵌大量
//!    `TAG_CLOSURE` 函数指针重定位表与本机共享库绝对路径，截断或篡改会直接触发 `SIGSEGV` /
//!    `0xC0000005`。因此 `pch_dir` 与 CAS / P2P 彻底隔离，永不上传、下载或跨机共享。
//! 2. **完整选项与环境绑定**：Lean 4.36.0 `--incr-load` 快路径会静默忽略加载时传入的全部
//!    `-D*` 选项、`--setup` 与 `--trust`。缓存键对工具链版本/路径/可执行文件哈希、持久化基座
//!    标识与绝对路径、全部规范化排序的 `-D*` 选项、`--setup` 内容哈希、`--trust` 值与零宽容
//!    规范化 `import` 头做带长度前缀的 BLAKE3。
//! 3. **Single-Flight + 有界热度追踪**：同键并发构建只放行单个 `BuildGuard`（RAII 保证异常/
//!    panic 时必然释放）；`seen_hits` 有严格容量上限，防止长尾唯一头导致内存泄漏。
//! 4. **纯头构建 + 两阶段原子发布**：构建快照只向沙箱喂入经零宽容提取的纯 `import` 头（绝不
//!    执行用户正文），核验 `report.outputs` 并以防跟随符号链接的方式直接新建文件复制到
//!    `pch_dir`（确保 Windows 继承 `grant_read_only` ACL），先原子 `rename` `.deps` 再原子
//!    `rename` `.snap`，并在 Unix 上设为 `0o444` 只读权限。
//! 5. **Drop-only 引用计数淘汰**：淘汰或毒化仅从索引摘除并标记 `evicted`，待所有正在运行
//!    的沙箱释放 `Arc<SnapHandle>` 后由最后一次 `Drop` 删除磁盘文件，消除并发删在跑快照的
//!    TOCTOU；且每次发布使用单调递增代号 `<hex>-<gen>`，新旧快照互不覆盖。
//! 6. **非证明拒绝异常自动毒化冷重试**：`--incr-load` 遇到 `Signaled`、Windows NTSTATUS 崩溃
//!    （如 `0xC0000005`）或非正常证明报错时立即毒化缓存条目并冷编重试一次；正常证明拒绝
//!    （`Exited(1)` + 有效 JSON 错误诊断）与资源超限绝不误毒化健康快照。

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use pmev_cas::Hash;
use pmev_sandbox::limits::{GIB, MIB};
use pmev_sandbox::outcome::{ExecReport, Termination};

use crate::config::create_private_dir;
#[cfg(windows)]
use crate::host::allow_toolchain;
use crate::lean_engine::simplified;
use crate::verdict::{parse_messages, stopped_by_limits};

/// 默认本机 PCH 缓存磁盘上限（2 GiB，可容纳 ~30 份 Stdlib/Lean 或 ~4 份 Mathlib 快照）。
pub const DEFAULT_PCH_MAX_BYTES: u64 = 2 * GIB;
/// 同一规范化头至少命中几次后才触发构建，过滤长尾一次性 import 头。
pub const DEFAULT_PCH_MIN_HITS: u32 = 2;
/// 热度计数表上限，防止海量唯一头造成无界内存增长。
pub const DEFAULT_PCH_MAX_TRACKED_HEADERS: usize = 2_048;
/// 单份快照允许的最大体积（512 MiB），防止异常产物撑爆缓存。
pub const MAX_SINGLE_SNAP_BYTES: u64 = 512 * MIB;

pub const SNAP_OUTPUT_NAME: &str = "header.snap";
pub const DEPS_OUTPUT_NAME: &str = "header.snap.deps";
pub const LEAN_IMPORT_WORKERS_ENV: &str = "LEAN_IMPORT_WORKERS";
pub const DEFAULT_IMPORT_WORKERS: &str = "4";

/// 本机 PCH 缓存配置。
#[derive(Debug, Clone)]
pub struct PchCacheConfig {
    /// 独立于 CAS/P2P 的本机只读快照目录（例如 `<cache>/pch`）。
    pub dir: PathBuf,
    /// 快照总磁盘上限（字节）。
    pub max_bytes: u64,
    /// 触发构建前需要观察到的最小命中次数（`>= 1`）。
    pub min_hits_to_build: u32,
    /// `seen_hits` 热度追踪表条目上限（`>= 1`）。
    pub max_tracked_headers: usize,
}

impl PchCacheConfig {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            max_bytes: DEFAULT_PCH_MAX_BYTES,
            min_hits_to_build: DEFAULT_PCH_MIN_HITS,
            max_tracked_headers: DEFAULT_PCH_MAX_TRACKED_HEADERS,
        }
    }
}

/// 规范化头类型：严格区分传统非 `module` 与 Lean 4.36.0 `module` 头。
///
/// 实测（Wave 4 Part C）：将 `Classic` `.snap` 误用于 `Module` 源码（或反向）不会报错，
/// 而是静默触发慢路径重载并将 PeakWS 推高至 `1,722–1,859 MiB`（`11.0×–13.8×`），因此
/// `HeaderKind` 必须作为独立域标签进入 BLAKE3 缓存键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderKind {
    Classic,
    Module,
}

/// 经零宽容提取器验证的规范化导入头。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalHeader {
    pub kind: HeaderKind,
    pub text: String,
}

/// 持久化只读库作用域：决定当前作业能否安全使用本地 PCH 快照。
///
/// `.snap.deps` 会固化导入 `.olean` 的绝对路径，因此只能绑定到跨作业持久存在的只读库目录
/// （工具链内置库，或 Agent #9 的持久化 `CachedBaseView`），绝不能指向临时 `pmev-job-<lease>/lib`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StableLibScope {
    pub base_view_key: Hash,
    pub stable_lib_dir: Option<PathBuf>,
}

impl StableLibScope {
    /// 纯工具链标准库作用域（无每任务外部依赖）。
    pub fn toolchain_only() -> Self {
        Self {
            base_view_key: Hash::from([0u8; 32]),
            stable_lib_dir: None,
        }
    }

    /// 叠加持久化只读 `CachedBaseView` 时的库作用域（要求真实存在且非符号链接目录）。
    pub fn with_base_view(base_view_key: Hash, lib_dir: PathBuf) -> Option<Self> {
        fs::symlink_metadata(&lib_dir)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
            .then_some(Self {
                base_view_key,
                stable_lib_dir: Some(lib_dir),
            })
    }
}

/// 105 字节 `.olean` v2 二进制 `isModule` 批量探测结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportProbeVerdict {
    /// 头内全部导入模块均已在磁盘定位且 `isModule == 0x01`（兼容已剥离 `.olean.private` 的 1-part 包）。
    AllModule,
    /// 至少一个导入模块为 Classic (`0x00`) 或畸形/截断/符号链接 `.olean`（fail-closed 拒开 T1）。
    HasClassicOrInvalid,
    /// 至少一个导入模块在搜索路径中未找到实体 `.olean`（如单元测试假工具链），交由保守规则兜底。
    Unresolved,
}

/// 零依赖 O(1) 105 字节 `.olean` v2 二进制 `ModuleData.isModule` 探针。
///
/// 通过读取 96 字节头部 + `seek(root_off)` 读 8 字节紧凑根对象头 + `seek(scalar_off)` 读 1 字节
/// 标量标志（`0x00 = Classic`, `0x01 = module`），即便 1-part 包已删除 `.olean.private` 也能在
/// 微秒级 100% 精准识别；对截断、非 v2 魔数、越界指针、符号链接或非法布尔值严格 fail-closed 返回 `Err`。
pub fn probe_olean_is_module(path: &Path) -> io::Result<bool> {
    let invalid = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidData, msg);
    let mut file = open_regular_nofollow(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 112 {
        return Err(invalid("olean shorter than 112-byte minimum header"));
    }
    let mut hdr = [0u8; 96];
    file.read_exact(&mut hdr)?;
    if &hdr[0..5] != b"olean" || hdr[5] != 2 {
        return Err(invalid("not a Lean 4 olean v2 artifact"));
    }
    let base_addr = u64::from_le_bytes(hdr[80..88].try_into().map_err(|_| invalid("base_addr"))?);
    let root_ptr = u64::from_le_bytes(hdr[88..96].try_into().map_err(|_| invalid("root_ptr"))?);
    let root_off = root_ptr
        .checked_sub(base_addr)
        .ok_or_else(|| invalid("root_ptr precedes base_addr"))?;
    if root_off < 88 || root_off.checked_add(16).is_none_or(|end| end > file_len) {
        return Err(invalid("compacted root offset out of bounds"));
    }
    file.seek(SeekFrom::Start(root_off))?;
    let mut obj_hdr = [0u8; 8];
    file.read_exact(&mut obj_hdr)?;
    let rc = u32::from_le_bytes(obj_hdr[0..4].try_into().map_err(|_| invalid("rc"))?);
    let num_objs = u64::from(obj_hdr[6]);
    let tag = obj_hdr[7];
    // Lean 4.36.0 紧凑区 `ModuleData` 构造子：rc == 0, tag == 0, num_objs ∈ [5, 10]。
    if rc != 0 || tag != 0 || !(5..=10).contains(&num_objs) {
        return Err(invalid("unexpected compacted ModuleData header"));
    }
    let scalar_off = root_off
        .checked_add(8)
        .and_then(|o| o.checked_add(num_objs.checked_mul(8)?))
        .ok_or_else(|| invalid("scalar offset overflow"))?;
    if scalar_off.checked_add(1).is_none_or(|end| end > file_len) {
        return Err(invalid("isModule scalar offset out of bounds"));
    }
    file.seek(SeekFrom::Start(scalar_off))?;
    let mut flag = [0u8; 1];
    file.read_exact(&mut flag)?;
    match flag[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("invalid ModuleData.isModule flag byte")),
    }
}

/// 按 `LEAN_PATH` 优先级目录逐一探测 `header_text` 实际导入的全部 `.olean` 是否均为 `module`。
pub fn probe_header_imports_are_module(
    search_roots: &[&Path],
    header_text: &str,
) -> ImportProbeVerdict {
    let mut count = 0usize;
    let mut any_unresolved = false;
    for line in header_text.lines() {
        if line == "module" {
            continue;
        }
        let Some(module) = line.split_whitespace().last() else {
            return ImportProbeVerdict::HasClassicOrInvalid;
        };
        count += 1;
        let rel = format!("{}.olean", module.replace('.', "/"));
        let located = search_roots
            .iter()
            .map(|root| root.join(&rel))
            .find(|candidate| fs::symlink_metadata(candidate).is_ok());
        match located {
            Some(path) => match probe_olean_is_module(&path) {
                Ok(true) => {}
                Ok(false) | Err(_) => return ImportProbeVerdict::HasClassicOrInvalid,
            },
            None => any_unresolved = true,
        }
    }
    if count == 0 {
        ImportProbeVerdict::HasClassicOrInvalid
    } else if any_unresolved {
        ImportProbeVerdict::Unresolved
    } else {
        ImportProbeVerdict::AllModule
    }
}

/// 参与快照键计算的完整安全输入。
pub struct SnapKeyInputs<'a> {
    pub toolchain_version: &'a str,
    pub toolchain_root: &'a Path,
    pub toolchain_exe_hash: Hash,
    pub base_view_key: Hash,
    pub stable_lib_dir: Option<&'a Path>,
    pub lean_d_options: &'a [&'a str],
    pub setup_hash: Option<Hash>,
    pub trust_flag: Option<u32>,
    pub header_kind: HeaderKind,
    pub canonical_header: &'a str,
}

/// 计算带长度前缀的 BLAKE3 本地快照键（`pmev-local-pch-v4`）。
pub fn derive_snap_key(inputs: &SnapKeyInputs<'_>) -> Hash {
    let mut sorted_opts: Vec<&str> = inputs
        .lean_d_options
        .iter()
        .copied()
        .filter(|opt| !opt.is_empty())
        .collect();
    sorted_opts.sort_unstable();
    sorted_opts.dedup();

    let mut hasher = blake3::Hasher::new();
    let feed = |h: &mut blake3::Hasher, part: &[u8]| {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    };

    feed(&mut hasher, b"pmev-local-pch-v4");
    feed(&mut hasher, inputs.toolchain_version.as_bytes());
    feed(
        &mut hasher,
        inputs.toolchain_root.to_string_lossy().as_bytes(),
    );
    hasher.update(inputs.toolchain_exe_hash.as_bytes());
    hasher.update(inputs.base_view_key.as_bytes());
    match inputs.stable_lib_dir {
        Some(dir) => {
            hasher.update(&[1]);
            feed(&mut hasher, dir.to_string_lossy().as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hasher.update(&(sorted_opts.len() as u64).to_le_bytes());
    for opt in sorted_opts {
        feed(&mut hasher, opt.as_bytes());
    }
    match inputs.setup_hash {
        Some(hash) => {
            hasher.update(&[1]);
            hasher.update(hash.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match inputs.trust_flag {
        Some(trust) => {
            hasher.update(&[1]);
            hasher.update(&trust.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    let kind_tag = match inputs.header_kind {
        HeaderKind::Classic => 0u8,
        HeaderKind::Module => 1u8,
    };
    hasher.update(&[kind_tag]);
    feed(&mut hasher, inputs.canonical_header.as_bytes());
    hasher.finalize()
}

/// 从 `lean` 参数切片中提取并规范化全部 `-D*` 选项（支持 `-Dfoo=bar` 与 `-D foo=bar`）。
pub fn extract_d_options(args: &[OsString]) -> Vec<String> {
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_string_lossy();
        if arg == "-D" {
            if let Some(next) = args.get(i + 1) {
                opts.push(format!("-D{}", next.to_string_lossy()));
                i += 2;
                continue;
            }
        } else if arg.starts_with("-D") && arg.len() > 2 {
            opts.push(arg.into_owned());
        }
        i += 1;
    }
    opts.sort_unstable();
    opts.dedup();
    opts
}

/// 从 `lean` 参数切片中提取 `--setup` 内容哈希与 `--trust` / `-t` 级别。
///
/// 遇非法 `--trust` 值或缺失参数时按 fail-closed 返回 `Err`，由调用方安全回退冷编（绝不静默忽略）。
pub fn extract_setup_and_trust(args: &[OsString]) -> io::Result<(Option<Hash>, Option<u32>)> {
    let invalid = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidInput, msg);
    let parse_trust = |raw: &str| {
        raw.parse::<u32>()
            .map_err(|_| invalid("invalid --trust value"))
    };
    let mut setup_hash = None;
    let mut trust_flag = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].to_string_lossy();
        if let Some(path) = arg.strip_prefix("--setup=") {
            setup_hash = Some(hash_regular_file(Path::new(path), 16 * MIB)?);
        } else if arg == "--setup" {
            let next = args
                .get(i + 1)
                .ok_or_else(|| invalid("missing path after --setup"))?;
            setup_hash = Some(hash_regular_file(Path::new(next), 16 * MIB)?);
            i += 2;
            continue;
        } else if let Some(val) = arg.strip_prefix("--trust=") {
            trust_flag = Some(parse_trust(val)?);
        } else if arg == "--trust" || arg == "-t" {
            let next = args
                .get(i + 1)
                .ok_or_else(|| invalid("missing value after --trust/-t"))?;
            trust_flag = Some(parse_trust(&next.to_string_lossy())?);
            i += 2;
            continue;
        } else if let Some(val) = arg.strip_prefix("-t") {
            if !val.is_empty() {
                trust_flag = Some(parse_trust(val)?);
            }
        }
        i += 1;
    }
    Ok((setup_hash, trust_flag))
}

/// 判断一次使用 `--incr-load` 的沙箱运行是否因快照异常而应立即毒化并冷编重试。
///
/// 正常证明通过、资源/超时上限以及有效 JSON 诊断的证明拒绝（`Exited(1)`）绝不触发毒化。
/// 注意：严禁使用过宽前缀 `"failed to "`，以免误伤 Lean 常见的正常证明报错
/// （如 `failed to synthesize ...`、`failed to rewrite`、`failed to prove`）。
pub fn should_poison_pch_and_retry(report: &ExecReport, memory_bytes: u64) -> bool {
    if report.success() || stopped_by_limits(report, memory_bytes).is_some() {
        return false;
    }
    match report.termination {
        Termination::Signaled(_) => true,
        Termination::Killed(_) => false,
        Termination::Exited(code) if code < 0 => true, // Windows NTSTATUS 崩溃码（如 0xC0000005）
        Termination::Exited(_) => {
            let messages = parse_messages(&report.stdout.bytes);
            let has_import_or_snapshot_error = messages.iter().any(|m| {
                m.severity == "error"
                    && [
                        "unknown module prefix ",
                        "object file ",
                        "failed to load ",
                        "failed to read ",
                        "failed to open ",
                        "failed to map ",
                        "failed to import ",
                        "import ",
                        "invalid snapshot",
                    ]
                    .iter()
                    .any(|prefix| m.data.starts_with(prefix))
            });
            if has_import_or_snapshot_error {
                return true;
            }
            let has_proof_error = messages.iter().any(|m| m.severity == "error");
            !has_proof_error
        }
    }
}

/// 一份已原子发布的只读快照句柄。
///
/// 淘汰或毒化仅设置 `evicted = true`；只有当最后一个 `Arc<SnapHandle>` 离开作用域时
/// 才由 `Drop` 删除磁盘文件，彻底杜绝并发删在跑快照的 TOCTOU 竞争。
#[derive(Debug)]
pub struct SnapHandle {
    key: Hash,
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    root: PathBuf,
    snap_path: PathBuf,
    deps_path: PathBuf,
    bytes: u64,
    evicted: AtomicBool,
}

impl SnapHandle {
    pub fn key(&self) -> Hash {
        self.key
    }

    pub fn snap_path(&self) -> &Path {
        &self.snap_path
    }

    #[cfg(test)]
    pub fn deps_path(&self) -> &Path {
        &self.deps_path
    }

    #[cfg(test)]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// 返回应加入 `ExecSpec::read_only` 的只读路径。
    /// - Linux：精确只读绑定 `.snap` 与 `.deps` 两个单文件（最小权限，沙箱不可见其他快照）。
    /// - Windows：传递 `pch_dir` 目录以匹配 `grant_read_only(&pch_dir)` 能力 SID。
    pub fn sandbox_read_only_paths(&self) -> Vec<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            vec![self.snap_path.clone(), self.deps_path.clone()]
        }
        #[cfg(not(target_os = "linux"))]
        {
            vec![self.root.clone()]
        }
    }

    fn mark_evicted(&self) {
        self.evicted.store(true, Ordering::Release);
    }
}

impl Drop for SnapHandle {
    fn drop(&mut self) {
        if self.evicted.load(Ordering::Acquire) {
            remove_cached_file(&self.snap_path);
            remove_cached_file(&self.deps_path);
        }
    }
}

/// 缓存查询结果：直接复用、当前线程独家构建，或跳过（冷编）。
pub enum PchPlan<'a> {
    Use(Arc<SnapHandle>),
    Build(BuildGuard<'a>),
    Skip,
}

/// Single-Flight 构建守卫：无论构建成功、失败或 panic，丢弃时必然清除 `in_flight` 占位。
pub struct BuildGuard<'a> {
    cache: &'a PchCache,
    key: Hash,
    released: bool,
}

impl<'a> BuildGuard<'a> {
    #[cfg(test)]
    pub fn key(&self) -> Hash {
        self.key
    }

    /// 核验沙箱 `report.outputs` 后，将 `scratch` 中的快照经两阶段原子发布进 `PchCache`。
    pub fn publish_from_scratch(
        mut self,
        scratch: &Path,
        report: &ExecReport,
    ) -> io::Result<Arc<SnapHandle>> {
        let snap_rel = Path::new(SNAP_OUTPUT_NAME);
        let deps_rel = Path::new(DEPS_OUTPUT_NAME);
        if !report.success()
            || !report.outputs.iter().any(|p| p == snap_rel)
            || !report.outputs.iter().any(|p| p == deps_rel)
        {
            return Err(io::Error::other(
                "PCH build did not report both header.snap and header.snap.deps in outputs",
            ));
        }

        let max_entry = self.cache.max_bytes.min(MAX_SINGLE_SNAP_BYTES);
        let src_deps = scratch.join(deps_rel);
        let src_snap = scratch.join(snap_rel);

        let generation = self.cache.next_gen.fetch_add(1, Ordering::Relaxed);
        let stem = format!("{}-{generation}", self.key.to_hex());
        let final_deps = self.cache.root.join(format!("{stem}.snap.deps"));
        let final_snap = self.cache.root.join(format!("{stem}.snap"));
        let tmp_deps = self.cache.root.join(format!("{stem}.deps.tmp"));
        let tmp_snap = self.cache.root.join(format!("{stem}.snap.tmp"));

        // 阶段 1：直接新建文件复制到 pch_dir（确保 Windows 继承目录 ACL）并原子 rename .deps。
        let deps_bytes = copy_regular_nofollow(&src_deps, &tmp_deps, max_entry)?;
        if let Err(err) = set_file_read_only(&tmp_deps) {
            remove_cached_file(&tmp_deps);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp_deps, &final_deps) {
            remove_cached_file(&tmp_deps);
            return Err(err);
        }

        // 阶段 2：在 .deps 已就绪且可读后，再复制并原子 rename .snap。
        let snap_limit = max_entry.saturating_sub(deps_bytes);
        let snap_bytes = match copy_regular_nofollow(&src_snap, &tmp_snap, snap_limit) {
            Ok(bytes) => bytes,
            Err(err) => {
                remove_cached_file(&tmp_snap);
                remove_cached_file(&final_deps);
                return Err(err);
            }
        };
        if let Err(err) = set_file_read_only(&tmp_snap) {
            remove_cached_file(&tmp_snap);
            remove_cached_file(&final_deps);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp_snap, &final_snap) {
            remove_cached_file(&tmp_snap);
            remove_cached_file(&final_deps);
            return Err(err);
        }

        let handle = Arc::new(SnapHandle {
            key: self.key,
            root: self.cache.root.clone(),
            snap_path: final_snap,
            deps_path: final_deps,
            bytes: deps_bytes.saturating_add(snap_bytes),
            evicted: AtomicBool::new(false),
        });

        self.cache.commit_handle(self.key, Arc::clone(&handle));
        self.released = true;
        Ok(handle)
    }
}

impl Drop for BuildGuard<'_> {
    fn drop(&mut self) {
        if !self.released {
            let mut state = self
                .cache
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.in_flight.remove(&self.key);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(test)]
pub struct PchCacheStats {
    pub entry_count: usize,
    pub total_bytes: u64,
    pub in_flight_count: usize,
    pub tracked_headers_count: usize,
}

struct CachedEntry {
    handle: Arc<SnapHandle>,
    last_used: u64,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<Hash, CachedEntry>,
    total_bytes: u64,
    tick: u64,
    in_flight: HashSet<Hash>,
    /// `(hit_count, last_tick)`，严格受 `max_tracked_headers` 上限约束。
    seen_hits: HashMap<Hash, (u32, u64)>,
}

/// 进程内线程安全的本地只读 PCH 快照缓存。
pub struct PchCache {
    root: PathBuf,
    max_bytes: u64,
    min_hits_to_build: u32,
    max_tracked_headers: usize,
    next_gen: AtomicU64,
    state: Mutex<CacheState>,
    exe_hashes: Mutex<HashMap<PathBuf, Hash>>,
}

impl PchCache {
    /// 打开或初始化隔离的本机只读 `pch_dir`，清理上次崩溃残留的临时/孤儿文件。
    pub fn open(config: PchCacheConfig) -> io::Result<Self> {
        create_private_dir(&config.dir)?;
        let root = simplified(fs::canonicalize(&config.dir)?);
        #[cfg(windows)]
        allow_toolchain(&root).map_err(|err| io::Error::other(err.to_string()))?;
        clean_stale_files(&root)?;
        Ok(Self {
            root,
            max_bytes: config.max_bytes.max(MIB),
            min_hits_to_build: config.min_hits_to_build.max(1),
            max_tracked_headers: config.max_tracked_headers.max(1),
            next_gen: AtomicU64::new(1),
            state: Mutex::default(),
            exe_hashes: Mutex::default(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 计算并缓存工具链 `lean` 可执行文件的 BLAKE3 哈希。
    pub fn exe_hash(&self, lean_exe: &Path) -> io::Result<Hash> {
        {
            let guard = self
                .exe_hashes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(hash) = guard.get(lean_exe) {
                return Ok(*hash);
            }
        }
        let hash = hash_regular_file(lean_exe, 512 * MIB)?;
        let mut guard = self
            .exe_hashes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(lean_exe.to_path_buf(), hash);
        Ok(hash)
    }

    /// 查询缓存并给出执行计划：命中返回 `Use`，达到热度阈值且无并发构建时返回 `Build`，否则 `Skip`。
    pub fn lookup_or_plan(&self, key: Hash) -> PchPlan<'_> {
        let mut stale_to_drop: Option<Arc<SnapHandle>> = None;
        let plan = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.tick = state.tick.saturating_add(1);
            let now = state.tick;

            if let Some(entry) = state.entries.get_mut(&key) {
                if is_regular_non_symlink(&entry.handle.snap_path)
                    && is_regular_non_symlink(&entry.handle.deps_path)
                {
                    entry.last_used = now;
                    return PchPlan::Use(Arc::clone(&entry.handle));
                }
                if let Some(removed) = state.entries.remove(&key) {
                    state.total_bytes = state.total_bytes.saturating_sub(removed.handle.bytes);
                    removed.handle.mark_evicted();
                    stale_to_drop = Some(removed.handle);
                }
            }

            // 有界热度计数：防止唯一头长尾流量撑爆内存。
            if !state.seen_hits.contains_key(&key)
                && state.seen_hits.len() >= self.max_tracked_headers
            {
                if let Some(oldest_key) = state
                    .seen_hits
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| *k)
                {
                    state.seen_hits.remove(&oldest_key);
                }
            }
            let counter = state.seen_hits.entry(key).or_insert((0, now));
            counter.0 = counter.0.saturating_add(1);
            counter.1 = now;
            let hits = counter.0;

            if hits >= self.min_hits_to_build && state.in_flight.insert(key) {
                PchPlan::Build(BuildGuard {
                    cache: self,
                    key,
                    released: false,
                })
            } else {
                PchPlan::Skip
            }
        };
        drop(stale_to_drop);
        plan
    }

    /// 毒化并摘除指定键对应的快照条目（在锁外释放句柄，触发 Drop-only 删除）。
    pub fn poison(&self, key: &Hash) {
        let dropped = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.seen_hits.remove(key);
            state.entries.remove(key).map(|removed| {
                state.total_bytes = state.total_bytes.saturating_sub(removed.handle.bytes);
                removed.handle.mark_evicted();
                removed.handle
            })
        };
        drop(dropped);
    }

    #[cfg(test)]
    pub fn stats(&self) -> PchCacheStats {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        PchCacheStats {
            entry_count: state.entries.len(),
            total_bytes: state.total_bytes,
            in_flight_count: state.in_flight.len(),
            tracked_headers_count: state.seen_hits.len(),
        }
    }

    fn commit_handle(&self, key: Hash, handle: Arc<SnapHandle>) {
        let mut evicted_handles: Vec<Arc<SnapHandle>> = Vec::new();
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.in_flight.remove(&key);
            state.tick = state.tick.saturating_add(1);
            let now = state.tick;

            if let Some(prev) = state.entries.remove(&key) {
                state.total_bytes = state.total_bytes.saturating_sub(prev.handle.bytes);
                prev.handle.mark_evicted();
                evicted_handles.push(prev.handle);
            }

            let new_bytes = handle.bytes;
            // LRU 淘汰：优先淘汰当前无人持有的空闲条目（strong_count == 1），绝不阻塞活跃沙箱。
            while state.total_bytes.saturating_add(new_bytes) > self.max_bytes
                && !state.entries.is_empty()
            {
                let victim = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| {
                        (Arc::strong_count(&entry.handle) > 1, entry.last_used)
                    })
                    .map(|(k, _)| *k);
                match victim {
                    Some(vk) => {
                        if let Some(removed) = state.entries.remove(&vk) {
                            state.total_bytes =
                                state.total_bytes.saturating_sub(removed.handle.bytes);
                            removed.handle.mark_evicted();
                            evicted_handles.push(removed.handle);
                        }
                    }
                    None => break,
                }
            }

            if state.total_bytes.saturating_add(new_bytes) <= self.max_bytes {
                state.total_bytes = state.total_bytes.saturating_add(new_bytes);
                state.entries.insert(
                    key,
                    CachedEntry {
                        handle,
                        last_used: now,
                    },
                );
            } else {
                // 极端情况下单份快照大于缓存预算：仍返回句柄供本次使用，但释放后立即删除。
                handle.mark_evicted();
            }
        }
        drop(evicted_handles);
    }
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

#[cfg(unix)]
fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = File::options()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("path is not a regular file"));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    if !is_regular_non_symlink(path) {
        return Err(io::Error::other("path is not a regular non-symlink file"));
    }
    File::open(path)
}

fn hash_regular_file(path: &Path, max_bytes: u64) -> io::Result<Hash> {
    let mut file = open_regular_nofollow(path)?;
    let len = file.metadata()?.len();
    if len > max_bytes {
        return Err(io::Error::other("file exceeds maximum allowed hash size"));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(io::Error::other("file grew beyond maximum allowed size"));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn copy_regular_nofollow(src: &Path, dst: &Path, max_bytes: u64) -> io::Result<u64> {
    let input = open_regular_nofollow(src)?;
    let meta = input.metadata()?;
    if meta.len() > max_bytes {
        return Err(io::Error::other("PCH artifact exceeds cache size budget"));
    }
    let mut dst_file = File::create_new(dst)?;
    let copied = io::copy(&mut input.take(max_bytes.saturating_add(1)), &mut dst_file)?;
    if copied > max_bytes {
        drop(dst_file);
        remove_cached_file(dst);
        return Err(io::Error::other(
            "PCH artifact grew beyond cache size budget",
        ));
    }
    dst_file.sync_all()?;
    Ok(copied)
}

fn set_file_read_only(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o444))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn remove_cached_file(path: &Path) {
    #[cfg(not(windows))]
    let _ = fs::remove_file(path);
    #[cfg(windows)]
    if fs::remove_file(path).is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        let mut perms = meta.permissions();
        if meta.is_file() && perms.readonly() {
            // Windows uses a file attribute. Never change Unix mode bits here.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            if fs::set_permissions(path, perms).is_ok() && fs::remove_file(path).is_err() {
                let _ = fs::set_permissions(path, meta.permissions());
            }
        }
    }
}

/// 启动时清理上次进程异常退出残留的 `*.tmp` 与不配对的 `.snap` / `.deps` 文件。
fn clean_stale_files(root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_file() {
            // 本地缓存不跨进程持久化句柄映射，重启后统一清空旧快照文件，避免脏状态残留。
            remove_cached_file(&path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pmev_sandbox::outcome::{Captured, KillReason};
    use std::time::Duration;

    fn ok_report(outputs: Vec<PathBuf>) -> ExecReport {
        ExecReport {
            termination: Termination::Exited(0),
            stdout: Captured::default(),
            stderr: Captured::default(),
            outputs,
            wall_time: Duration::from_millis(10),
            memory_limit_bytes: GIB,
            peak_memory_bytes: 0,
            process_limit_hits: 0,
            scratch_exhausted: false,
        }
    }

    #[test]
    fn key_binds_all_security_invariants() {
        let base_exe = blake3::hash(b"lean-4.36.0-exe");
        let base_view = blake3::hash(b"base-view-v1");
        let setup_a = blake3::hash(b"setup-a");
        let d_opts = ["-DautoImplicit=false", "-DmaxHeartbeats=200000"];
        let d_opts_reordered = ["-DmaxHeartbeats=200000", "-DautoImplicit=false"];

        let base = derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts,
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        });

        // -D 顺序无关。
        let same = derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts_reordered,
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        });
        assert_eq!(base, same);

        // 修改任意一项安全输入（含 HeaderKind::Classic vs Module）都必须改变缓存键。
        let variants = [
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.37.0",
                toolchain_root: Path::new("/opt/lean-4.36.0"),
                toolchain_exe_hash: base_exe,
                base_view_key: base_view,
                stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
                lean_d_options: &d_opts,
                setup_hash: Some(setup_a),
                trust_flag: Some(0),
                header_kind: HeaderKind::Classic,
                canonical_header: "import Mathlib\n",
            }),
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean-4.36.0-alt"),
                toolchain_exe_hash: base_exe,
                base_view_key: base_view,
                stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
                lean_d_options: &d_opts,
                setup_hash: Some(setup_a),
                trust_flag: Some(0),
                header_kind: HeaderKind::Classic,
                canonical_header: "import Mathlib\n",
            }),
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean-4.36.0"),
                toolchain_exe_hash: blake3::hash(b"lean-4.36.0-exe-other"),
                base_view_key: base_view,
                stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
                lean_d_options: &d_opts,
                setup_hash: Some(setup_a),
                trust_flag: Some(0),
                header_kind: HeaderKind::Classic,
                canonical_header: "import Mathlib\n",
            }),
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean-4.36.0"),
                toolchain_exe_hash: base_exe,
                base_view_key: blake3::hash(b"base-view-v2"),
                stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
                lean_d_options: &d_opts,
                setup_hash: Some(setup_a),
                trust_flag: Some(0),
                header_kind: HeaderKind::Classic,
                canonical_header: "import Mathlib\n",
            }),
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean-4.36.0"),
                toolchain_exe_hash: base_exe,
                base_view_key: base_view,
                stable_lib_dir: Some(Path::new("/cache/base-2/lib")),
                lean_d_options: &d_opts,
                setup_hash: Some(setup_a),
                trust_flag: Some(0),
                header_kind: HeaderKind::Classic,
                canonical_header: "import Mathlib\n",
            }),
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean-4.36.0"),
                toolchain_exe_hash: base_exe,
                base_view_key: base_view,
                stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
                lean_d_options: &["-DautoImplicit=true", "-DmaxHeartbeats=200000"],
                setup_hash: Some(setup_a),
                trust_flag: Some(0),
                header_kind: HeaderKind::Classic,
                canonical_header: "import Mathlib\n",
            }),
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean-4.36.0"),
                toolchain_exe_hash: base_exe,
                base_view_key: base_view,
                stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
                lean_d_options: &d_opts,
                setup_hash: None,
                trust_flag: Some(0),
                header_kind: HeaderKind::Classic,
                canonical_header: "import Mathlib\n",
            }),
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean-4.36.0"),
                toolchain_exe_hash: base_exe,
                base_view_key: base_view,
                stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
                lean_d_options: &d_opts,
                setup_hash: Some(setup_a),
                trust_flag: Some(1024),
                header_kind: HeaderKind::Classic,
                canonical_header: "import Mathlib\n",
            }),
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean-4.36.0"),
                toolchain_exe_hash: base_exe,
                base_view_key: base_view,
                stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
                lean_d_options: &d_opts,
                setup_hash: Some(setup_a),
                trust_flag: Some(0),
                header_kind: HeaderKind::Module,
                canonical_header: "import Mathlib\n",
            }),
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean-4.36.0"),
                toolchain_exe_hash: base_exe,
                base_view_key: base_view,
                stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
                lean_d_options: &d_opts,
                setup_hash: Some(setup_a),
                trust_flag: Some(0),
                header_kind: HeaderKind::Classic,
                canonical_header: "import Lean\n",
            }),
        ];
        for (idx, variant) in variants.iter().enumerate() {
            assert_ne!(base, *variant, "security input #{idx} must affect snap key");
        }
    }

    #[test]
    fn single_flight_prevents_duplicate_builds_and_releases_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = PchCacheConfig::new(dir.path().join("pch"));
        cfg.min_hits_to_build = 2;
        let cache = PchCache::open(cfg).unwrap();
        let key = blake3::hash(b"import Lean\n");

        // 第 1 次命中仅计数不构建。
        assert!(matches!(cache.lookup_or_plan(key), PchPlan::Skip));
        assert_eq!(cache.stats().in_flight_count, 0);

        // 第 2 次命中进入 Single-Flight 构建。
        let guard = match cache.lookup_or_plan(key) {
            PchPlan::Build(g) => g,
            _ => panic!("expected Build on 2nd hit"),
        };
        assert_eq!(guard.key(), key);
        assert_eq!(cache.stats().in_flight_count, 1);

        // 并发第 3 次命中不得重复构建。
        assert!(matches!(cache.lookup_or_plan(key), PchPlan::Skip));

        // 放弃构建后守卫 Drop 必须释放 in_flight 占位。
        drop(guard);
        assert_eq!(cache.stats().in_flight_count, 0);
        assert!(matches!(cache.lookup_or_plan(key), PchPlan::Build(_)));
    }

    #[test]
    fn atomic_publish_and_drop_only_lru_eviction_prevent_toctou() {
        let dir = tempfile::tempdir().unwrap();
        let scratch = dir.path().join("scratch");
        fs::create_dir_all(&scratch).unwrap();

        let mut cfg = PchCacheConfig::new(dir.path().join("pch"));
        // 仅允许放得下 1 份 ~700 KiB 快照，确保第 2 份发布触发 LRU 淘汰。
        cfg.max_bytes = MIB;
        cfg.min_hits_to_build = 1;
        let cache = PchCache::open(cfg).unwrap();

        let k1 = blake3::hash(b"header-1");
        let k2 = blake3::hash(b"header-2");

        let g1 = match cache.lookup_or_plan(k1) {
            PchPlan::Build(g) => g,
            _ => panic!("expected Build for k1"),
        };
        fs::write(scratch.join(SNAP_OUTPUT_NAME), vec![b'S'; 700 * 1024]).unwrap();
        fs::write(scratch.join(DEPS_OUTPUT_NAME), b"/opt/lean/Init.olean\n").unwrap();
        // 缺少 deps 报告时必须拒绝发布。
        let bad_rep = ok_report(vec![PathBuf::from(SNAP_OUTPUT_NAME)]);
        assert!(g1.publish_from_scratch(&scratch, &bad_rep).is_err());

        // 完整报告发布成功。
        let g1 = match cache.lookup_or_plan(k1) {
            PchPlan::Build(g) => g,
            _ => panic!("expected Build retry for k1"),
        };
        let good_rep = ok_report(vec![
            PathBuf::from(SNAP_OUTPUT_NAME),
            PathBuf::from(DEPS_OUTPUT_NAME),
        ]);
        let active_h1 = g1.publish_from_scratch(&scratch, &good_rep).unwrap();
        let p1_snap = active_h1.snap_path().to_path_buf();
        let p1_deps = active_h1.deps_path().to_path_buf();
        assert!(p1_snap.is_file() && p1_deps.is_file());
        assert!(active_h1.bytes() > 700 * 1024);

        // 在 active_h1 仍被活跃沙箱持有的同时，发布 k2 挤出 k1。
        let g2 = match cache.lookup_or_plan(k2) {
            PchPlan::Build(g) => g,
            _ => panic!("expected Build for k2"),
        };
        let h2 = g2.publish_from_scratch(&scratch, &good_rep).unwrap();
        assert_eq!(cache.stats().entry_count, 1);

        // Drop-only 保证：只要 active_h1 尚未释放，磁盘上的 k1 文件必须仍可读！
        assert!(p1_snap.is_file() && p1_deps.is_file());
        assert!(h2.snap_path().is_file());

        // 活跃任务结束释放最后一份 Arc 后，文件立即清理。
        drop(active_h1);
        assert!(!p1_snap.exists() && !p1_deps.exists());
        assert!(h2.snap_path().is_file());
    }

    #[test]
    fn seen_hits_tracker_is_strictly_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = PchCacheConfig::new(dir.path().join("pch"));
        cfg.min_hits_to_build = 10;
        cfg.max_tracked_headers = 16;
        let cache = PchCache::open(cfg).unwrap();

        for i in 0u32..200 {
            let key = blake3::hash(&i.to_le_bytes());
            assert!(matches!(cache.lookup_or_plan(key), PchPlan::Skip));
        }
        assert!(cache.stats().tracked_headers_count <= 16);
    }

    #[test]
    fn poison_classifier_distinguishes_crashes_from_user_proof_rejections() {
        let mut report = ok_report(Vec::new());
        assert!(!should_poison_pch_and_retry(&report, GIB));

        // 正常用户证明报错（Exited(1) + JSON error）绝不毒化健康快照。
        report.termination = Termination::Exited(1);
        report.stdout.bytes =
            br#"{"severity":"error","data":"type mismatch","pos":{"line":2,"column":0}}"#.to_vec();
        assert!(!should_poison_pch_and_retry(&report, GIB));

        // 回归护栏：Lean 高频正常证明报错（`failed to synthesize ...` / `failed to rewrite` /
        // `failed to prove`）绝不可误触发快照毒化！
        for normal_err in [
            r#"{"severity":"error","data":"failed to synthesize HAdd Nat String","pos":{"line":4,"column":2}}"#,
            r#"{"severity":"error","data":"failed to rewrite with lemma h","pos":{"line":5,"column":4}}"#,
            r#"{"severity":"error","data":"failed to prove termination","pos":{"line":8,"column":0}}"#,
        ] {
            report.stdout.bytes = normal_err.as_bytes().to_vec();
            assert!(
                !should_poison_pch_and_retry(&report, GIB),
                "normal proof error must never poison PCH: {normal_err}"
            );
        }

        // OOM 资源上限不触发毒化。
        report.termination = Termination::Killed(KillReason::MemoryLimit);
        assert!(!should_poison_pch_and_retry(&report, GIB));

        // Linux SIGSEGV -> 必须毒化冷重试。
        report.termination = Termination::Signaled(11);
        report.stdout.bytes.clear();
        assert!(should_poison_pch_and_retry(&report, GIB));

        // Windows 0xC0000005 (-1073741819) -> 必须毒化冷重试。
        report.termination = Termination::Exited(-1_073_741_819);
        assert!(should_poison_pch_and_retry(&report, GIB));

        // 无有效 JSON 诊断的非零退出 -> 毒化冷重试。
        report.termination = Termination::Exited(1);
        assert!(should_poison_pch_and_retry(&report, GIB));

        // 精确 I/O 与对象文件/快照加载异常 -> 必须毒化冷重试。
        for io_err in [
            r#"{"severity":"error","data":"object file corrupted","pos":{"line":1,"column":0}}"#,
            r#"{"severity":"error","data":"failed to load header.snap","pos":{"line":1,"column":0}}"#,
            r#"{"severity":"error","data":"failed to map compacted region","pos":{"line":1,"column":0}}"#,
        ] {
            report.stdout.bytes = io_err.as_bytes().to_vec();
            assert!(
                should_poison_pch_and_retry(&report, GIB),
                "snapshot/IO error must poison PCH: {io_err}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn cleanup_removes_a_readonly_windows_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.snap");
        fs::write(&path, b"cache").unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms).unwrap();
        remove_cached_file(&path);
        assert!(!path.try_exists().unwrap());
    }

    #[test]
    fn open_cleans_stale_files_and_extractors_parse_cli_flags() {
        let dir = tempfile::tempdir().unwrap();
        let pch_dir = dir.path().join("pch");
        fs::create_dir_all(&pch_dir).unwrap();
        fs::write(pch_dir.join("stale.snap.tmp"), b"junk").unwrap();
        fs::write(pch_dir.join("orphan.snap"), b"junk").unwrap();

        let _cache = PchCache::open(PchCacheConfig::new(pch_dir.clone())).unwrap();
        assert_eq!(fs::read_dir(&pch_dir).unwrap().count(), 0);

        let setup_file = dir.path().join("setup.json");
        fs::write(&setup_file, b"{}").unwrap();
        let args: Vec<OsString> = vec![
            "-DmaxHeartbeats=200000".into(),
            "-D".into(),
            "autoImplicit=false".into(),
            format!("--setup={}", setup_file.display()).into(),
            "--trust=0".into(),
        ];
        assert_eq!(
            extract_d_options(&args),
            vec![
                "-DautoImplicit=false".to_owned(),
                "-DmaxHeartbeats=200000".to_owned(),
            ]
        );
        let (setup_hash, trust) = extract_setup_and_trust(&args).unwrap();
        assert_eq!(setup_hash, Some(blake3::hash(b"{}")));
        assert_eq!(trust, Some(0));

        // 附加短参数 `-t0` 与非法 `--trust` 的 fail-closed 行为。
        let (_, short_trust) = extract_setup_and_trust(&[OsString::from("-t0")]).unwrap();
        assert_eq!(short_trust, Some(0));
        assert!(extract_setup_and_trust(&[OsString::from("--trust=bogus")]).is_err());
        assert!(extract_setup_and_trust(&[OsString::from("-t"), OsString::from("abc")]).is_err());
        assert!(extract_setup_and_trust(&[OsString::from("--trust")]).is_err());
    }

    #[test]
    fn stable_lib_scope_validates_dir_and_differentiates_base_views() {
        let dir = tempfile::tempdir().unwrap();
        let lib_a = dir.path().join("base-a/lib");
        let lib_b = dir.path().join("base-b/lib");
        fs::create_dir_all(&lib_a).unwrap();
        fs::create_dir_all(&lib_b).unwrap();

        let missing = dir.path().join("does-not-exist");
        assert!(StableLibScope::with_base_view(blake3::hash(b"v1"), missing).is_none());

        let scope_tc = StableLibScope::toolchain_only();
        let scope_a = StableLibScope::with_base_view(blake3::hash(b"bv-a"), lib_a).unwrap();
        let scope_b = StableLibScope::with_base_view(blake3::hash(b"bv-b"), lib_b).unwrap();

        let key_for = |scope: &StableLibScope| {
            derive_snap_key(&SnapKeyInputs {
                toolchain_version: "4.36.0",
                toolchain_root: Path::new("/opt/lean"),
                toolchain_exe_hash: blake3::hash(b"lean"),
                base_view_key: scope.base_view_key,
                stable_lib_dir: scope.stable_lib_dir.as_deref(),
                lean_d_options: &["-DautoImplicit=false"],
                setup_hash: None,
                trust_flag: None,
                header_kind: HeaderKind::Module,
                canonical_header: "module\npublic import Mathlib\n",
            })
        };
        assert_ne!(key_for(&scope_tc), key_for(&scope_a));
        assert_ne!(key_for(&scope_a), key_for(&scope_b));
    }

    #[test]
    fn olean_v2_binary_is_module_probe_covers_classic_stripped_module_and_corrupt() {
        let make_olean_v2 = |is_module_byte: u8| -> Vec<u8> {
            let mut buf = vec![0u8; 160];
            buf[0..5].copy_from_slice(b"olean");
            buf[5] = 2;
            let base_addr: u64 = 0x10_0000;
            let root_off: u64 = 96;
            buf[80..88].copy_from_slice(&base_addr.to_le_bytes());
            buf[88..96].copy_from_slice(&(base_addr + root_off).to_le_bytes());
            // Compacted ModuleData header at offset 96: rc=0, cs_sz=56, num_objs=5, tag=0.
            buf[96..100].copy_from_slice(&0u32.to_le_bytes());
            buf[100..102].copy_from_slice(&56u16.to_le_bytes());
            buf[102] = 5;
            buf[103] = 0;
            // First scalar byte at 96 + 8 + 5*8 = 144.
            buf[144] = is_module_byte;
            buf
        };

        let dir = tempfile::tempdir().unwrap();
        let classic = dir.path().join("ClassicMod.olean");
        let stripped_mod = dir.path().join("StrippedMod.olean");
        let truncated = dir.path().join("Truncated.olean");
        let bad_magic = dir.path().join("BadMagic.olean");
        let bad_ver = dir.path().join("BadVer.olean");
        let oob_root = dir.path().join("OobRoot.olean");
        let bad_bool = dir.path().join("BadBool.olean");

        fs::write(&classic, make_olean_v2(0)).unwrap();
        // Stripped 1-part module: NO `.olean.private` sibling exists on disk!
        fs::write(&stripped_mod, make_olean_v2(1)).unwrap();
        fs::write(&truncated, &make_olean_v2(1)[..48]).unwrap();
        let mut bm = make_olean_v2(1);
        bm[0..5].copy_from_slice(b"NOPE!");
        fs::write(&bad_magic, bm).unwrap();
        let mut bv = make_olean_v2(1);
        bv[5] = 3;
        fs::write(&bad_ver, bv).unwrap();
        let mut oob = make_olean_v2(1);
        oob[88..96].copy_from_slice(&0x99_9999u64.to_le_bytes());
        fs::write(&oob_root, oob).unwrap();
        fs::write(&bad_bool, make_olean_v2(2)).unwrap();

        assert!(!probe_olean_is_module(&classic).unwrap());
        assert!(probe_olean_is_module(&stripped_mod).unwrap());
        for corrupt in [&truncated, &bad_magic, &bad_ver, &oob_root, &bad_bool] {
            assert!(
                probe_olean_is_module(corrupt).is_err(),
                "corrupt olean must fail closed: {}",
                corrupt.display()
            );
        }

        let roots = [dir.path()];
        assert_eq!(
            probe_header_imports_are_module(&roots, "import StrippedMod\n"),
            ImportProbeVerdict::AllModule
        );
        assert_eq!(
            probe_header_imports_are_module(&roots, "import StrippedMod\nimport ClassicMod\n"),
            ImportProbeVerdict::HasClassicOrInvalid
        );
        assert_eq!(
            probe_header_imports_are_module(&roots, "import Truncated\n"),
            ImportProbeVerdict::HasClassicOrInvalid
        );
        assert_eq!(
            probe_header_imports_are_module(&roots, "import DoesNotExist\n"),
            ImportProbeVerdict::Unresolved
        );
    }
}
