//! 模块依赖图任务 `lean4:dag-l2` 的纯逻辑：清单校验、拓扑序、就绪推进与失败传播。
//!
//! 设计与信任论证见 `docs/DAG_L2.md` 及决策 D30、D39。要点：
//!
//! - 边缘节点编译出的 `.olean` 不会交给下游。下游只导入中心生成的封口模块，其中只有
//!   冻结的命题；定义模块只由中心从冻结源码编译。
//! - 按决策 D39，每个模块终审时由合成器把封口公理换成上游真实证明，对“该模块加全部上游”
//!   的完整闭包执行题面锁和双内核复核。因此 [`Certificate::assumed`] 必须恒为空，
//!   允许的公理只有三个标准内核公理。
//! - 根模块的终审就是整棵树的完整闭包复核：封口根模块时直接闭环，不再另跑一遍内核。
//!
//! 本模块不做 I/O，也不判断证书真伪：证书只能由中心终审的结果构造，
//! 边缘上报的任何内容都不得直接填进来。

use pmev_contract::{
    lane::valid_module_name,
    pm_v1::{
        is_valid_sha256_hex, FailureClass, LeanPayload, MAX_ALLOWED_IMPORTS, MAX_SIGNATURES,
        MAX_SIGNATURE_BYTES, MAX_SOURCE_BYTES,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet},
    fmt,
};

pub const DAG_CAPABILITY: &str = "lean4:dag-l2";
/// 单个模块的内部任务。它的回执只在上游封口成立的前提下有效。
pub const MODULE_CAPABILITY: &str = "lean4:dag-module";

/// 清单以 `LeanPayload.source` 入库，沿用其上限。
pub const MAX_MANIFEST_BYTES: usize = MAX_SOURCE_BYTES;
pub const MAX_MODULES: usize = 1_024;
pub const MAX_EDGES: usize = 8_192;
/// 整份清单的定理数。进度要为每个定理存类型摘要，由此保证它不超过 2 MiB。
pub const MAX_THEOREMS: usize = 4_096;
pub const MAX_TOTAL_SOURCE_BYTES: usize = 32 * 1_024 * 1_024;

/// 中心自己的崩溃或断电不该立即断送整份提交，也不能让一份输入反复压垮中心。
const MAX_CENTRAL_ATTEMPTS: u32 = 3;
const MAX_DETAIL_BYTES: usize = 256;
const MAX_DETAILS: usize = 64;
const SCHEMA_VERSION: u32 = 1;
const KERNEL_AXIOMS: [&str; 3] = ["Classical.choice", "Quot.sound", "propext"];
const SEAL_CONTEXT: &str = "pm-aegis dag-l2 v1 module seal";
const TASK_CONTEXT: &str = "pm-aegis dag-l2 v1 module task";

/// 已部署的库占用的首段。清单里的模块不得冒用。
const RESERVED_ROOTS: [&str; 20] = [
    "aesop",
    "batteries",
    "cli",
    "conjectures",
    "importgraph",
    "init",
    "lake",
    "lean",
    "leansearchclient",
    "lib",
    "main",
    "mathlib",
    "new",
    "plausible",
    "proofmesh",
    "proofwidgets",
    "qq",
    "researchsupport",
    "statements",
    "std",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    TooLarge,
    Malformed,
    UnsupportedVersion,
    ModuleCount,
    TooManyEdges,
    TooManyTheorems,
    InvalidName,
    /// 与已部署的库或外部 import 同一首段。
    ReservedName(String),
    /// 不区分大小写比较：在 Windows 和 macOS 上会落到同一个文件。
    DuplicateModule(String),
    DuplicateConstant(String),
    InvalidDigest(String),
    InvalidImports(String),
    InvalidSignatures(String),
    /// 列出同一依赖两次，或依赖自己。
    InvalidDependency(String),
    MissingDependency {
        module: String,
        dependency: String,
    },
    /// 定义模块依赖了证明模块。
    DefinitionNeedsProof(String),
    Cycle,
    MissingRoot,
    RootIsNotAProof,
    /// 根模块用不到它。
    Unreachable(String),
    MissingSource(String),
    UnusedSource,
    SourceMismatch,
    SourceTooLarge,
    /// 源码自带 import；头部只能由清单生成。
    ImportInSource(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the manifest is too large"),
            Self::Malformed => f.write_str("the manifest is malformed"),
            Self::UnsupportedVersion => f.write_str("unsupported manifest version"),
            Self::ModuleCount => write!(f, "a manifest holds 1 to {MAX_MODULES} modules"),
            Self::TooManyEdges => write!(f, "more than {MAX_EDGES} dependencies"),
            Self::TooManyTheorems => write!(f, "more than {MAX_THEOREMS} theorems"),
            Self::InvalidName => f.write_str("invalid module name"),
            Self::ReservedName(m) => write!(f, "module {m} uses the name of a library"),
            Self::DuplicateModule(m) => write!(f, "module {m} is listed twice"),
            Self::DuplicateConstant(c) => write!(f, "theorem {c} is already stated elsewhere"),
            Self::InvalidDigest(m) => write!(f, "module {m} has an invalid source digest"),
            Self::InvalidImports(m) => write!(f, "module {m} has invalid imports"),
            Self::InvalidSignatures(m) => write!(f, "module {m} has invalid signatures"),
            Self::InvalidDependency(m) => {
                write!(f, "module {m} repeats a dependency or depends on itself")
            }
            Self::MissingDependency { module, dependency } => {
                write!(f, "module {module} needs {dependency}, which is not listed")
            }
            Self::DefinitionNeedsProof(m) => {
                write!(f, "definitions module {m} depends on a proof module")
            }
            Self::Cycle => f.write_str("the dependencies form a cycle"),
            Self::MissingRoot => f.write_str("the root module is not listed"),
            Self::RootIsNotAProof => f.write_str("the root module must be a proof module"),
            Self::Unreachable(m) => write!(f, "the root does not need module {m}"),
            Self::MissingSource(m) => write!(f, "the source of module {m} is missing"),
            Self::UnusedSource => f.write_str("a source belongs to no module"),
            Self::SourceMismatch => f.write_str("a source does not match its digest"),
            Self::SourceTooLarge => f.write_str("a source is empty or the sources are too large"),
            Self::ImportInSource(m) => {
                write!(f, "the source of module {m} contains the word import")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// 含定义。只由中心编译，产物原样供下游导入。
    Definitions,
    /// 只对外提供签名中的定理。可交给边缘节点编译，封口后供下游导入。
    Proof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub module_name: String,
    pub role: Role,
    pub source_sha256: String,
    /// 清单内的直接依赖。
    #[serde(default)]
    pub deps: Vec<String>,
    /// 清单外、已部署在执行环境中的模块。
    #[serde(default)]
    pub imports: BTreeSet<String>,
    /// 形如 `theorem 全限定名 ...`。定义模块没有签名。
    #[serde(default)]
    pub signatures: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub root: String,
    pub modules: Vec<Module>,
}

/// 校验过的清单。只能由 [`Plan::parse`] 得到。
#[derive(Clone, Debug)]
pub struct Plan {
    manifest: Manifest,
    sha256: String,
    root: usize,
    index: HashMap<String, usize>,
    deps: Vec<Vec<usize>>,
    order: Vec<usize>,
    seals: Vec<[u8; 32]>,
}

fn put(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn first_segment(name: &str) -> String {
    name.split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// 在 Windows 上不能作文件名的段。
fn is_device_name(segment: &str) -> bool {
    let s = segment.to_ascii_lowercase();
    matches!(s.as_str(), "con" | "prn" | "aux" | "nul")
        || (s.len() == 4
            && (s.starts_with("com") || s.starts_with("lpt"))
            && s.ends_with(|c: char| c.is_ascii_digit()))
}

/// 签名声明的全限定定理名。
fn constant_name(signature: &str) -> Option<&str> {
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

/// 与守卫同一条规则：整词出现即算，不论是否在注释里。
fn contains_import(source: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    source.match_indices("import").any(|(start, found)| {
        !source[..start].ends_with(word) && !source[start + found.len()..].starts_with(word)
    })
}

impl Module {
    fn check(&self) -> Result<(), ManifestError> {
        let name = || self.module_name.clone();
        if !is_valid_sha256_hex(&self.source_sha256) {
            return Err(ManifestError::InvalidDigest(name()));
        }
        // 头部不能为空：否则源码开头的 `prelude` 或 `module` 会生效。
        let header = self.imports.len() + self.deps.len();
        if header == 0
            || header > MAX_ALLOWED_IMPORTS
            || !self.imports.iter().all(|m| valid_module_name(m))
        {
            return Err(ManifestError::InvalidImports(name()));
        }
        let count = match self.role {
            Role::Definitions => self.signatures.is_empty(),
            Role::Proof => (1..=MAX_SIGNATURES).contains(&self.signatures.len()),
        };
        let valid = |s: &String| {
            s.len() <= MAX_SIGNATURE_BYTES && !s.contains('\0') && constant_name(s).is_some()
        };
        if !count || !self.signatures.iter().all(valid) {
            return Err(ManifestError::InvalidSignatures(name()));
        }
        Ok(())
    }

    fn constants(&self) -> impl Iterator<Item = &str> {
        self.signatures.iter().filter_map(|s| constant_name(s))
    }

    fn header(&self) -> String {
        let names: BTreeSet<&String> = self.imports.iter().chain(&self.deps).collect();
        names
            .iter()
            .map(|name| format!("import {name}\n"))
            .collect()
    }
}

impl Plan {
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        if text.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge);
        }
        let manifest: Manifest =
            serde_json::from_str(text).map_err(|_| ManifestError::Malformed)?;
        if manifest.schema_version != SCHEMA_VERSION {
            return Err(ManifestError::UnsupportedVersion);
        }
        let modules = &manifest.modules;
        if !(1..=MAX_MODULES).contains(&modules.len()) {
            return Err(ManifestError::ModuleCount);
        }
        if modules.iter().map(|m| m.deps.len()).sum::<usize>() > MAX_EDGES {
            return Err(ManifestError::TooManyEdges);
        }
        if modules.iter().map(|m| m.signatures.len()).sum::<usize>() > MAX_THEOREMS {
            return Err(ManifestError::TooManyTheorems);
        }

        let mut index = HashMap::new();
        let mut folded = HashSet::new();
        let mut constants = HashSet::from(KERNEL_AXIOMS);
        for (i, module) in modules.iter().enumerate() {
            let name = &module.module_name;
            if !valid_module_name(name) || name.split('.').any(is_device_name) {
                return Err(ManifestError::InvalidName);
            }
            if !folded.insert(name.to_ascii_lowercase()) {
                return Err(ManifestError::DuplicateModule(name.clone()));
            }
            index.insert(name.clone(), i);
            module.check()?;
            for constant in module.constants() {
                if !constants.insert(constant) {
                    return Err(ManifestError::DuplicateConstant(constant.to_owned()));
                }
            }
        }
        let external: HashSet<String> = modules
            .iter()
            .flat_map(|m| m.imports.iter().map(|name| first_segment(name)))
            .collect();
        for module in modules {
            let first = first_segment(&module.module_name);
            if RESERVED_ROOTS.contains(&first.as_str()) || external.contains(&first) {
                return Err(ManifestError::ReservedName(module.module_name.clone()));
            }
        }

        let deps = resolve(modules, &index)?;
        let root = *index
            .get(&manifest.root)
            .ok_or(ManifestError::MissingRoot)?;
        if modules[root].role != Role::Proof {
            return Err(ManifestError::RootIsNotAProof);
        }
        let order = topological(&deps).ok_or(ManifestError::Cycle)?;
        let mut needed = closure(&deps, root);
        needed.insert(root);
        if let Some(unused) = (0..modules.len()).find(|i| !needed.contains(i)) {
            return Err(ManifestError::Unreachable(
                modules[unused].module_name.clone(),
            ));
        }
        let seals = seals(modules, &deps, &order);
        Ok(Self {
            sha256: sha256_hex(text.as_bytes()),
            root,
            index,
            deps,
            order,
            seals,
            manifest,
        })
    }

    /// 清单原文的 SHA-256，即整体请求的 `content_sha256`。
    pub fn manifest_sha256(&self) -> &str {
        &self.sha256
    }

    pub fn root(&self) -> &Module {
        &self.manifest.modules[self.root]
    }

    /// 按拓扑序，依赖在前。
    pub fn modules(&self) -> impl Iterator<Item = &Module> {
        self.order.iter().map(|&i| &self.manifest.modules[i])
    }

    pub fn module(&self, name: &str) -> Option<&Module> {
        self.index.get(name).map(|&i| &self.manifest.modules[i])
    }

    /// 模块对外内容的承诺：定义模块含源码，证明模块含签名，并逐层含入上游的承诺。
    /// 根的承诺因此覆盖解释根命题时用到的每一个定义。
    pub fn seal(&self, name: &str) -> Option<String> {
        let &i = self.index.get(name)?;
        Some(blake3::Hash::from_bytes(self.seals[i]).to_hex().to_string())
    }

    /// 源码以 SHA-256 为键。每份都要被用到，且内容与键相符。
    pub fn check_sources(&self, sources: &BTreeMap<String, String>) -> Result<(), ManifestError> {
        let total = sources
            .values()
            .fold(0usize, |sum, s| sum.saturating_add(s.len()));
        if total > MAX_TOTAL_SOURCE_BYTES {
            return Err(ManifestError::SourceTooLarge);
        }
        let mut used = HashSet::new();
        for module in &self.manifest.modules {
            let name = || module.module_name.clone();
            let source = sources
                .get(&module.source_sha256)
                .ok_or_else(|| ManifestError::MissingSource(name()))?;
            let size = module.header().len() + source.len();
            if source.is_empty() || size > MAX_SOURCE_BYTES || source.contains('\0') {
                return Err(ManifestError::SourceTooLarge);
            }
            if used.insert(&module.source_sha256) {
                if sha256_hex(source.as_bytes()) != module.source_sha256 {
                    return Err(ManifestError::SourceMismatch);
                }
                if contains_import(source) {
                    return Err(ManifestError::ImportInSource(name()));
                }
            }
        }
        if used.len() != sources.len() {
            return Err(ManifestError::UnusedSource);
        }
        Ok(())
    }

    /// 可直接编译的完整源码：头部由清单生成。
    pub fn assemble(&self, name: &str, source: &str) -> Option<String> {
        Some(self.module(name)?.header() + source)
    }
}

fn resolve(
    modules: &[Module],
    index: &HashMap<String, usize>,
) -> Result<Vec<Vec<usize>>, ManifestError> {
    let mut out = Vec::with_capacity(modules.len());
    for (i, module) in modules.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for dep in &module.deps {
            // 名字未必合法，回显前先截断。
            let &d = index
                .get(dep)
                .ok_or_else(|| ManifestError::MissingDependency {
                    module: module.module_name.clone(),
                    dependency: if valid_module_name(dep) {
                        dep.clone()
                    } else {
                        "an invalid name".to_owned()
                    },
                })?;
            if d == i || !seen.insert(d) {
                return Err(ManifestError::InvalidDependency(module.module_name.clone()));
            }
            if module.role == Role::Definitions && modules[d].role == Role::Proof {
                return Err(ManifestError::DefinitionNeedsProof(
                    module.module_name.clone(),
                ));
            }
        }
        out.push(seen.into_iter().collect());
    }
    Ok(out)
}

/// 依赖在前；并列时取清单中靠前的。有环时为 `None`。
fn topological(deps: &[Vec<usize>]) -> Option<Vec<usize>> {
    let mut waiting: Vec<usize> = deps.iter().map(Vec::len).collect();
    let mut users = vec![Vec::new(); deps.len()];
    for (i, list) in deps.iter().enumerate() {
        for &d in list {
            users[d].push(i);
        }
    }
    let mut heap: BinaryHeap<Reverse<usize>> = (0..deps.len())
        .filter(|&i| waiting[i] == 0)
        .map(Reverse)
        .collect();
    let mut order = Vec::with_capacity(deps.len());
    while let Some(Reverse(i)) = heap.pop() {
        order.push(i);
        for &user in &users[i] {
            waiting[user] -= 1;
            if waiting[user] == 0 {
                heap.push(Reverse(user));
            }
        }
    }
    (order.len() == deps.len()).then_some(order)
}

/// `start` 的全部上游，不含自身。
fn closure(deps: &[Vec<usize>], start: usize) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    let mut stack = deps[start].clone();
    while let Some(i) = stack.pop() {
        if out.insert(i) {
            stack.extend(&deps[i]);
        }
    }
    out
}

fn seals(modules: &[Module], deps: &[Vec<usize>], order: &[usize]) -> Vec<[u8; 32]> {
    let mut out = vec![[0; 32]; modules.len()];
    for &i in order {
        let module = &modules[i];
        let mut h = blake3::Hasher::new_derive_key(SEAL_CONTEXT);
        put(&mut h, module.module_name.as_bytes());
        match module.role {
            Role::Definitions => put(&mut h, module.source_sha256.as_bytes()),
            Role::Proof => {
                put(&mut h, b"");
                h.update(&(module.signatures.len() as u64).to_le_bytes());
                for signature in &module.signatures {
                    put(&mut h, signature.as_bytes());
                }
            }
        }
        h.update(&(module.imports.len() as u64).to_le_bytes());
        for import in &module.imports {
            put(&mut h, import.as_bytes());
        }
        h.update(&(deps[i].len() as u64).to_le_bytes());
        for &d in &deps[i] {
            h.update(&out[d]);
        }
        out[i] = *h.finalize().as_bytes();
    }
    out
}

// ---------------------------------------------------------------------------
// 进度
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressError {
    UnknownModule,
    /// 上游还没有全部封口，或整体已经失败。
    NotReady,
    NotRunning,
    /// 证书所用的上游产物不是已封口的那些。
    DependencyMismatch,
    /// 用到了不允许的公理，或上游命题的类型与封口时不同。
    UnexpectedAxiom,
    /// 复核到的定理不是清单声明的那些，或根命题的类型变了。
    TheoremMismatch,
    InvalidCertificate,
    /// 同一模块已有不同的结论，保留第一份。
    Conflict,
    /// 存下的进度读不懂，或与清单不符。
    Corrupt,
}

impl fmt::Display for ProgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownModule => "unknown module",
            Self::NotReady => "the module may not start now",
            Self::NotRunning => "the module was not started",
            Self::DependencyMismatch => "the review used other dependencies than the sealed ones",
            Self::UnexpectedAxiom => "the review found an axiom that is not allowed",
            Self::TheoremMismatch => "the reviewed theorems are not the sealed ones",
            Self::InvalidCertificate => "the certificate is malformed",
            Self::Conflict => "the module already has another result",
            Self::Corrupt => "the stored progress is unreadable",
        })
    }
}

impl std::error::Error for ProgressError {}

/// 中心对一个模块的终审结论（决策 D39：完整闭包双内核复核）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub module_name: String,
    /// 中心生成、供下游导入的产物摘要；对根模块而言即完整闭包 `.kproof` 的 SHA-256。
    pub artifact_sha256: String,
    /// 复核时实际装载的清单内产物，含间接上游。
    pub dependencies: BTreeMap<String, String>,
    /// 清单声明的每个定理及其完整类型的摘要，取自内核检查过的环境。
    pub theorems: BTreeMap<String, String>,
    /// 用到的内核公理（只允许三个标准内核公理）。
    pub axioms: BTreeSet<String>,
    /// 按决策 D39 必须恒为空；非空一律以 `UnexpectedAxiom` 拒绝。
    pub assumed: BTreeMap<String, String>,
}

/// 中心对整棵树完整闭包双内核复核的结论。
///
/// 按决策 D39，根模块的终审证书本身即覆盖完整闭包，可经 [`ClosureCertificate::from_root`]
/// 构造而无需第二轮内核复核；[`Progress::seal`] 在封口根模块时亦会直接完成闭环。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosureCertificate {
    pub manifest_sha256: String,
    /// 复核时装载的定义模块产物。
    pub definitions: BTreeMap<String, String>,
    /// 根模块的定理及其完整类型的摘要。
    pub theorems: BTreeMap<String, String>,
    /// 闭包中剩下的全部公理。
    pub axioms: BTreeSet<String>,
}

impl ClosureCertificate {
    /// 从根模块的完整闭包 [`Certificate`] 派生 [`ClosureCertificate`]（决策 D39），
    /// 避免在根模块终审之后再跑第二轮内核。
    pub fn from_root(plan: &Plan, certificate: &Certificate) -> Result<Self, ProgressError> {
        let i = Progress::find(plan, &certificate.module_name)?;
        if i != plan.root {
            return Err(ProgressError::InvalidCertificate);
        }
        if !is_valid_sha256_hex(&certificate.artifact_sha256)
            || !certificate
                .theorems
                .values()
                .all(|t| is_valid_sha256_hex(t))
        {
            return Err(ProgressError::InvalidCertificate);
        }
        if !states(plan.root(), &certificate.theorems) {
            return Err(ProgressError::TheoremMismatch);
        }
        if !only_kernel(&certificate.axioms) || !certificate.assumed.is_empty() {
            return Err(ProgressError::UnexpectedAxiom);
        }
        let mut definitions = BTreeMap::new();
        for module in plan.modules() {
            if module.role != Role::Definitions {
                continue;
            }
            let Some(digest) = certificate.dependencies.get(&module.module_name) else {
                return Err(ProgressError::DependencyMismatch);
            };
            if !is_valid_sha256_hex(digest) {
                return Err(ProgressError::InvalidCertificate);
            }
            definitions.insert(module.module_name.clone(), digest.clone());
        }
        Ok(Self {
            manifest_sha256: plan.sha256.clone(),
            definitions,
            theorems: certificate.theorems.clone(),
            axioms: certificate.axioms.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Waiting,
    Building,
    Sealed {
        artifact: String,
        theorems: BTreeMap<String, String>,
    },
    Failed(FailureClass),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Closure {
    Pending,
    Reviewed,
    Failed(FailureClass),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleStatus {
    Blocked,
    Ready,
    Building,
    Sealed,
    Failed(FailureClass),
    /// 整体已不会成功，不再派发。
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DagOutcome {
    /// 每个模块都已封口，且闭包通过了复核。
    Complete,
    /// 某个模块的证明被拒，整份提交不成立。
    Rejected { module: String },
    /// 没有数学结论。`module` 为空表示故障出在闭包复核，或整体到期。
    Fault {
        module: Option<String>,
        class: FailureClass,
    },
}

/// 交给执行方的一个模块。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub module_name: String,
    /// 必须装载的清单内产物，含间接上游。
    pub dependencies: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    schema_version: u32,
    manifest_sha256: String,
    /// 与清单同序。
    modules: Vec<State>,
    closure: Closure,
    /// 中心对各模块开工的次数，与清单同序。只计中心自己编译的定义模块。
    central_attempts: Vec<u32>,
    closure_attempts: u32,
    /// 第一个模块实际开始执行的时刻，整体期限从此算起（决策 D29）。
    started_at_ms: Option<u64>,
    expired: bool,
    /// 失败模块的说明，按清单中的序号。只留前若干条，进度不会因此超出存储上限。
    details: BTreeMap<usize, String>,
}

impl Progress {
    pub fn new(plan: &Plan) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            manifest_sha256: plan.sha256.clone(),
            modules: vec![State::Waiting; plan.manifest.modules.len()],
            closure: Closure::Pending,
            central_attempts: vec![0; plan.manifest.modules.len()],
            closure_attempts: 0,
            started_at_ms: None,
            expired: false,
            details: BTreeMap::new(),
        }
    }

    pub fn to_json(&self) -> String {
        // 只含整数、字符串和枚举，不会失败；万一失败，空串读回时报 Corrupt。
        serde_json::to_string(self).unwrap_or_default()
    }

    /// 读回时重查不变量，坏数据不会变成“已封口”。
    pub fn from_json(plan: &Plan, text: &str) -> Result<Self, ProgressError> {
        let progress: Self = serde_json::from_str(text).map_err(|_| ProgressError::Corrupt)?;
        let valid = progress.schema_version == SCHEMA_VERSION
            && progress.manifest_sha256 == plan.sha256
            && progress.modules.len() == plan.manifest.modules.len()
            && progress.central_attempts.len() == progress.modules.len()
            && progress.details.len() <= MAX_DETAILS
            && progress.details.iter().all(|(&i, detail)| {
                matches!(progress.modules.get(i), Some(State::Failed(_)))
                    && detail.len() <= MAX_DETAIL_BYTES
            })
            && (progress.closure == Closure::Pending || progress.all_sealed())
            && progress
                .modules
                .iter()
                .enumerate()
                .all(|(i, state)| match state {
                    State::Waiting => true,
                    State::Sealed { artifact, theorems } => {
                        is_valid_sha256_hex(artifact)
                            && states(&plan.manifest.modules[i], theorems)
                            && progress.upstream_sealed(plan, i)
                    }
                    State::Building | State::Failed(_) => progress.upstream_sealed(plan, i),
                });
        valid.then_some(progress).ok_or(ProgressError::Corrupt)
    }

    fn upstream_sealed(&self, plan: &Plan, i: usize) -> bool {
        plan.deps[i]
            .iter()
            .all(|&d| matches!(self.modules[d], State::Sealed { .. }))
    }

    fn all_sealed(&self) -> bool {
        self.modules
            .iter()
            .all(|s| matches!(s, State::Sealed { .. }))
    }

    /// 不再开始新的模块。
    fn stopped(&self) -> bool {
        self.expired || self.modules.iter().any(|s| matches!(s, State::Failed(_)))
    }

    fn find(plan: &Plan, name: &str) -> Result<usize, ProgressError> {
        plan.index
            .get(name)
            .copied()
            .ok_or(ProgressError::UnknownModule)
    }

    fn artifacts(&self, plan: &Plan, i: usize) -> BTreeMap<String, String> {
        closure(&plan.deps, i)
            .into_iter()
            .filter_map(|d| match &self.modules[d] {
                State::Sealed { artifact, .. } => Some((
                    plan.manifest.modules[d].module_name.clone(),
                    artifact.clone(),
                )),
                _ => None,
            })
            .collect()
    }

    fn names<'a>(&self, plan: &'a Plan, wanted: impl Fn(usize) -> bool) -> Vec<&'a str> {
        plan.order
            .iter()
            .filter(|&&i| wanted(i))
            .map(|&i| plan.manifest.modules[i].module_name.as_str())
            .collect()
    }

    /// 可以派发的模块，按拓扑序。出现任何失败或到期后为空。
    pub fn ready<'a>(&self, plan: &'a Plan) -> Vec<&'a str> {
        let failed = self.stopped();
        self.names(plan, |i| {
            !failed && self.modules[i] == State::Waiting && self.upstream_sealed(plan, i)
        })
    }

    /// 已派发、尚无结论的模块。重启后据此重新派发；任务编号不变，重复派发无害。
    /// 整体被拒后，据此取消。
    pub fn running<'a>(&self, plan: &'a Plan) -> Vec<&'a str> {
        self.names(plan, |i| self.modules[i] == State::Building)
    }

    /// 上游还没有全部封口时为 `None`。
    pub fn order(&self, plan: &Plan, name: &str) -> Option<Order> {
        let &i = plan.index.get(name)?;
        self.upstream_sealed(plan, i).then(|| Order {
            module_name: name.to_owned(),
            dependencies: self.artifacts(plan, i),
        })
    }

    /// 供合成器核对的上游封口命题及其完整类型摘要（决策 D39 第 2 条）。
    ///
    /// 这些命题在合成完整闭包时必须被替换为上游真实证明，不得残留在
    /// [`Certificate::assumed`] 中。上游还没有全部封口时为 `None`。
    pub fn assumptions<'a>(
        &'a self,
        plan: &Plan,
        name: &str,
    ) -> Option<BTreeMap<&'a str, &'a str>> {
        let &i = plan.index.get(name)?;
        if !self.upstream_sealed(plan, i) {
            return None;
        }
        let mut out = BTreeMap::new();
        for d in closure(&plan.deps, i) {
            if let State::Sealed { theorems, .. } = &self.modules[d] {
                out.extend(theorems.iter().map(|(n, t)| (n.as_str(), t.as_str())));
            }
        }
        Some(out)
    }

    /// 已在运行的模块可重复调用。
    pub fn start(&mut self, plan: &Plan, name: &str) -> Result<(), ProgressError> {
        let i = Self::find(plan, name)?;
        match self.modules[i] {
            State::Building => Ok(()),
            State::Waiting if !self.stopped() && self.upstream_sealed(plan, i) => {
                self.modules[i] = State::Building;
                Ok(())
            }
            _ => Err(ProgressError::NotReady),
        }
    }

    /// 记下第一个模块实际开始执行的时刻。只有第一次调用有效。
    pub fn start_clock(&mut self, at_ms: u64) {
        self.started_at_ms.get_or_insert(at_ms);
    }

    pub fn started_at_ms(&self) -> Option<u64> {
        self.started_at_ms
    }

    /// 中心编译定义模块之前调用，存盘后再开工：让中心崩溃的那次也算在内。
    /// 次数用尽时返回 `false`，不再增加。
    pub fn begin_compile(&mut self, plan: &Plan, name: &str) -> Result<bool, ProgressError> {
        let i = Self::find(plan, name)?;
        if self.modules[i] != State::Building {
            return Err(ProgressError::NotRunning);
        }
        Ok(count(&mut self.central_attempts[i]))
    }

    /// 同 [`Progress::begin_compile`]，用于闭包复核。
    pub fn begin_closure(&mut self) -> Result<bool, ProgressError> {
        if !self.awaits_closure() {
            return Err(ProgressError::NotReady);
        }
        Ok(count(&mut self.closure_attempts))
    }

    /// 整体期限已到：不再派发，也不再等在途模块。已经定下的结局不变。
    pub fn expire(&mut self, plan: &Plan) {
        self.expired |= self.outcome(plan).is_none();
    }

    /// 记下中心的终审通过（决策 D39）。同一结论可重复提交。
    ///
    /// 按 D39，[`Certificate::assumed`] 必须为空，且允许的公理只有三个标准内核公理。
    /// 当被封口的是根模块且整体尚未到期时，根模块本身的完整闭包终审即直接关闭整体，
    /// 无需第二轮内核复核。
    pub fn seal(&mut self, plan: &Plan, certificate: &Certificate) -> Result<(), ProgressError> {
        let i = Self::find(plan, &certificate.module_name)?;
        if !is_valid_sha256_hex(&certificate.artifact_sha256)
            || !certificate
                .theorems
                .values()
                .all(|t| is_valid_sha256_hex(t))
        {
            return Err(ProgressError::InvalidCertificate);
        }
        if !states(&plan.manifest.modules[i], &certificate.theorems) {
            return Err(ProgressError::TheoremMismatch);
        }
        match &self.modules[i] {
            State::Waiting => return Err(ProgressError::NotRunning),
            State::Failed(_) => return Err(ProgressError::Conflict),
            State::Sealed { artifact, theorems }
                if *artifact != certificate.artifact_sha256
                    || *theorems != certificate.theorems =>
            {
                return Err(ProgressError::Conflict)
            }
            State::Sealed { .. } | State::Building => {}
        }
        if i == plan.root && matches!(self.closure, Closure::Failed(_)) {
            return Err(ProgressError::Conflict);
        }
        if certificate.dependencies != self.artifacts(plan, i) {
            return Err(ProgressError::DependencyMismatch);
        }
        if !only_kernel(&certificate.axioms) || !certificate.assumed.is_empty() {
            return Err(ProgressError::UnexpectedAxiom);
        }
        self.modules[i] = State::Sealed {
            artifact: certificate.artifact_sha256.clone(),
            theorems: certificate.theorems.clone(),
        };
        if i == plan.root && !self.expired && self.all_sealed() {
            self.closure = Closure::Reviewed;
        }
        Ok(())
    }

    /// 记下模块的最终失败。节点侧的重试与升档在此之前已经用尽。
    /// `ProofRejected` 只能来自中心或经另一成员确认，不能照抄单个节点的说法（决策 D22）。
    /// `detail` 会截短，控制字符换成空格。
    pub fn fail(
        &mut self,
        plan: &Plan,
        name: &str,
        class: FailureClass,
        detail: &str,
    ) -> Result<(), ProgressError> {
        let i = Self::find(plan, name)?;
        match self.modules[i] {
            State::Building => {
                self.modules[i] = State::Failed(class);
                if !detail.is_empty() && self.details.len() < MAX_DETAILS {
                    self.details.insert(i, shorten(detail));
                }
                Ok(())
            }
            State::Failed(known) if known == class => Ok(()),
            State::Waiting => Err(ProgressError::NotRunning),
            State::Failed(_) | State::Sealed { .. } => Err(ProgressError::Conflict),
        }
    }

    /// 失败模块的说明。说明过多时后来的不留。
    pub fn detail(&self, plan: &Plan, name: &str) -> Option<&str> {
        self.details.get(plan.index.get(name)?).map(String::as_str)
    }

    /// 只差闭包复核。按 D39 封口根模块后会直接完成闭环，这里仅在读回旧版未闭环快照时为真。
    pub fn awaits_closure(&self) -> bool {
        self.closure == Closure::Pending && self.all_sealed() && !self.expired
    }

    /// 整体已达成 [`DagOutcome::Complete`] 时，返回根模块完整闭包证书的 SHA-256，
    /// 供 `Store::complete_dag_passed` 落盘。
    pub fn closure_sha256(&self, plan: &Plan) -> Option<&str> {
        if self.outcome(plan) != Some(DagOutcome::Complete) {
            return None;
        }
        match &self.modules[plan.root] {
            State::Sealed { artifact, .. } => Some(artifact.as_str()),
            _ => None,
        }
    }

    /// 记下闭包复核通过。同一结论可重复提交（包括在根模块已按 D39 自动闭环之后）。
    pub fn close(
        &mut self,
        plan: &Plan,
        certificate: &ClosureCertificate,
    ) -> Result<(), ProgressError> {
        if !self.all_sealed() {
            return Err(ProgressError::NotReady);
        }
        if matches!(self.closure, Closure::Failed(_))
            || (self.expired && self.closure == Closure::Pending)
        {
            return Err(ProgressError::Conflict);
        }
        let mut definitions = self.artifacts(plan, plan.root);
        definitions.retain(|name, _| {
            plan.module(name)
                .is_some_and(|m| m.role == Role::Definitions)
        });
        if certificate.manifest_sha256 != plan.sha256 || certificate.definitions != definitions {
            return Err(ProgressError::DependencyMismatch);
        }
        match &self.modules[plan.root] {
            State::Sealed { theorems, .. } if *theorems == certificate.theorems => {}
            _ => return Err(ProgressError::TheoremMismatch),
        }
        if !only_kernel(&certificate.axioms) {
            return Err(ProgressError::UnexpectedAxiom);
        }
        self.closure = Closure::Reviewed;
        Ok(())
    }

    /// 按决策 D39 直接以根模块的完整闭包 [`Certificate`] 核验并闭环，无需第二轮内核复核。
    pub fn close_from_root(
        &mut self,
        plan: &Plan,
        certificate: &Certificate,
    ) -> Result<(), ProgressError> {
        let closure = ClosureCertificate::from_root(plan, certificate)?;
        if !self.all_sealed() {
            return Err(ProgressError::NotReady);
        }
        if certificate.dependencies != self.artifacts(plan, plan.root) {
            return Err(ProgressError::DependencyMismatch);
        }
        match &self.modules[plan.root] {
            State::Sealed { artifact, .. } if *artifact == certificate.artifact_sha256 => {}
            _ => return Err(ProgressError::Conflict),
        }
        self.close(plan, &closure)
    }

    /// 记下闭包复核没有完成。超出中心能力用 `ResourceLimit`。
    ///
    /// 各模块已分别通过，闭包却被拒，说明中心自己的两次检查互相矛盾，不能算作提交者的
    /// 证明有误，所以 `ProofRejected` 记为 `Environment`。
    pub fn fail_closure(&mut self, class: FailureClass) -> Result<(), ProgressError> {
        if !self.all_sealed() {
            return Err(ProgressError::NotReady);
        }
        let class = match class {
            FailureClass::ProofRejected => FailureClass::Environment,
            other => other,
        };
        match self.closure {
            Closure::Pending => {
                self.closure = Closure::Failed(class);
                Ok(())
            }
            Closure::Failed(known) if known == class => Ok(()),
            _ => Err(ProgressError::Conflict),
        }
    }

    /// 整体结局；还要等待时为 `None`。
    ///
    /// 证明被拒立即定局。只有环境类故障时，先等在途模块结束：其中若有被拒的，以被拒
    /// 为准，这样同一批结果不论先后到达，结局都相同。整体到期后不再等待。
    pub fn outcome(&self, plan: &Plan) -> Option<DagOutcome> {
        let mut fault = None;
        let mut open = false;
        for &i in &plan.order {
            let module = || plan.manifest.modules[i].module_name.clone();
            match self.modules[i] {
                State::Failed(FailureClass::ProofRejected) => {
                    return Some(DagOutcome::Rejected { module: module() })
                }
                State::Failed(class) if fault.is_none() => {
                    fault = Some(DagOutcome::Fault {
                        module: Some(module()),
                        class,
                    });
                }
                State::Building => open = true,
                _ => {}
            }
        }
        if open && !self.expired {
            return None;
        }
        fault.or(match self.closure {
            Closure::Pending => self.expired.then_some(DagOutcome::Fault {
                module: None,
                class: FailureClass::Timeout,
            }),
            Closure::Reviewed => Some(DagOutcome::Complete),
            Closure::Failed(class) => Some(DagOutcome::Fault {
                module: None,
                class,
            }),
        })
    }

    /// 按拓扑序给出各模块的状态，供运维查看。
    pub fn statuses<'a>(&self, plan: &'a Plan) -> Vec<(&'a str, ModuleStatus)> {
        let failed = self.stopped();
        plan.order
            .iter()
            .map(|&i| {
                let status = match &self.modules[i] {
                    State::Building => ModuleStatus::Building,
                    State::Sealed { .. } => ModuleStatus::Sealed,
                    State::Failed(class) => ModuleStatus::Failed(*class),
                    State::Waiting if failed => ModuleStatus::Skipped,
                    State::Waiting if self.upstream_sealed(plan, i) => ModuleStatus::Ready,
                    State::Waiting => ModuleStatus::Blocked,
                };
                (plan.manifest.modules[i].module_name.as_str(), status)
            })
            .collect()
    }
}

fn count(attempts: &mut u32) -> bool {
    let more = *attempts < MAX_CENTRAL_ATTEMPTS;
    *attempts += u32::from(more);
    more
}

fn shorten(detail: &str) -> String {
    let mut end = detail.len().min(MAX_DETAIL_BYTES);
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    detail[..end].replace(char::is_control, " ")
}

/// 恰好是清单为该模块声明的定理，且摘要格式正确。
fn states(module: &Module, theorems: &BTreeMap<String, String>) -> bool {
    let declared: BTreeSet<&str> = module.constants().collect();
    declared
        .iter()
        .copied()
        .eq(theorems.keys().map(String::as_str))
        && theorems.values().all(|t| is_valid_sha256_hex(t))
}

fn only_kernel(axioms: &BTreeSet<String>) -> bool {
    axioms.iter().all(|a| KERNEL_AXIOMS.contains(&a.as_str()))
}

/// 证明模块的内部任务的编号，见 [`module_payload`]。
pub fn module_task_id(parent: &LeanPayload, order: &Order) -> String {
    let mut h = blake3::Hasher::new_derive_key(TASK_CONTEXT);
    put(&mut h, parent.request.request_id.as_bytes());
    put(&mut h, parent.request.content_sha256.as_bytes());
    put(&mut h, order.module_name.as_bytes());
    for (name, artifact) in &order.dependencies {
        put(&mut h, name.as_bytes());
        put(&mut h, artifact.as_bytes());
    }
    format!("dag-{}", &h.finalize().to_hex()[..48])
}

/// 证明模块的内部任务。编号由整体请求、模块名和所用上游产物决定，所以重复派发是重放，
/// 而上游换了产物就是另一个任务。
///
/// 定义模块返回 `None`：它只由中心编译，不得进入任何节点可领的队列。
/// `source` 须已通过 [`Plan::check_sources`]。
pub fn module_payload(
    plan: &Plan,
    parent: &LeanPayload,
    order: &Order,
    source: &str,
) -> Option<LeanPayload> {
    let module = plan.module(&order.module_name)?;
    if module.role != Role::Proof
        || parent.request.content_sha256 != plan.sha256
        || sha256_hex(source.as_bytes()) != module.source_sha256
    {
        return None;
    }
    let source = plan.assemble(&module.module_name, source)?;
    let mut request = parent.request.clone();
    request.request_id = module_task_id(parent, order);
    request.capability = MODULE_CAPABILITY.to_owned();
    request.content_sha256 = sha256_hex(source.as_bytes());
    Some(LeanPayload {
        request,
        source,
        signatures: module.signatures.clone(),
        allowed_imports: Some(module.imports.iter().chain(&module.deps).cloned().collect()),
        required_modules: BTreeSet::new(),
        target_module: Some(module.module_name.clone()),
        allow_sorry: false,
        submitter_member_id: parent.submitter_member_id.clone(),
    })
}
