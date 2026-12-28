//! Sub-DAG 数据包：`.lcas` 数据、`.ltoc` 签名清单、Zstd 共享字典与信任根轮转。
//!
//! `.lcas` 是各文件的压缩帧（或原文），按 4 KiB 页对齐首尾相接，空隙填零。它没有自己的头部，
//! 布局全部写在 `.ltoc` 里，整体由清单中的 bao 根绑定。
//!
//! `.ltoc` 与信任根共用一种信封（整数均为小端）：
//! `magic[8] | sig_count:u16 | body_len:u32 | (pubkey[32] | sig[64])* | body`。
//! 签名覆盖 `域前缀 || body`，两种文档的域前缀不同。
//!
//! 清单逐模块列出应有的全部文件，并写明模块有没有侧车（docs/DECISIONS.md D7），
//! 使用方不得从“文件不存在”推断布局。
//!
//! 全项目的包签名只有这一种格式（D13），worker 与 server 都用 [`TrustStore::verify_manifest`] 核对。

use std::collections::HashSet;
use std::io;
use std::ops::{Deref, Range};

use blake3::Hash;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::bao_verify::{BaoError, Outboard, VerifiedRange};

pub const PAGE: u64 = 4096;
/// 计划书给出的共享字典大小。
pub const DICTIONARY_LEN: usize = 112 * 1024;
pub const MAX_DICTIONARY_LEN: usize = 1024 * 1024;
pub const MAX_TOC_LEN: usize = 8 * 1024 * 1024;
pub const MAX_TRUST_ROOT_LEN: usize = 8192;
pub const MAX_LCAS_LEN: u64 = 512 * 1024 * 1024;
/// 单个文件解压后的上限。
pub const MAX_FILE_LEN: u64 = 256 * 1024 * 1024;
/// 一个包全部文件解压后的总上限。
pub const MAX_PACK_RAW_LEN: u64 = 2 * 1024 * 1024 * 1024;
/// x86_64 与 39-bit ARM64 共有的虚存窗。
pub const BASE_WINDOW: Range<u64> = 0x10_0000_0000..0x70_0000_0000;
/// Windows 映射粒度，Lean 写出的基址也都是它的倍数。
pub const BASE_ALIGN: u64 = 64 * 1024;

const TOC_MAGIC: [u8; 8] = *b"PMLTOC\0\x01";
const ROOT_MAGIC: [u8; 8] = *b"PMROOT\0\x01";
const TOC_DOMAIN: &[u8] = b"pmev-ltoc-v1\n";
const ROOT_DOMAIN: &[u8] = b"pmev-trust-root-v1\n";
const MAX_KEYS: usize = 16;
/// 无论信任根怎么写，扩展密钥都不得签发的命名空间。
pub const BASE_NAMESPACES: [&str; 5] = ["Init", "Std", "Lean", "Lake", "Mathlib"];
const MAX_NAMESPACES: usize = 32;
const MAX_MODULE_NAME: usize = 256;
const FILE_RECORD: usize = 1 + 1 + 8 + 8 + 8 + 32 + 8;
const MIN_MODULE_RECORD: usize = 2 + 1 + 1 + 1 + FILE_RECORD;

#[derive(Debug, thiserror::Error)]
pub enum PackError {
    #[error("malformed document: {0}")]
    Malformed(&'static str),
    #[error("{valid} valid trusted signatures, {needed} required")]
    Untrusted { valid: usize, needed: usize },
    #[error("invalid trust root: {0}")]
    BadTrustRoot(&'static str),
    #[error("trust root version {got} does not directly follow {current}")]
    RootVersion { current: u64, got: u64 },
    #[error("signing keys are not allowed to issue base module {0}")]
    OutOfScope(String),
    #[error("signed manifest does not match the task: {0}")]
    Mismatch(&'static str),
    #[error("signed manifest does not contain module {0}")]
    MissingModule(String),
    #[error("dictionary does not match the signed manifest")]
    WrongDictionary,
    #[error("verified bytes do not cover the requested file")]
    NotCovered,
    #[error("decompressed content does not match the signed manifest")]
    ContentMismatch,
    #[error("cannot sign or release: {0}")]
    Signing(&'static str),
    #[error("zstd: {0}")]
    Zstd(#[source] io::Error),
    #[error(transparent)]
    Bao(#[from] BaoError),
}

use PackError::Malformed;

mod ledger;
pub(crate) use ledger::open_no_follow;
pub use ledger::{TrustRootLedger, TrustRootLedgerError};

#[cfg(any(test, feature = "publisher"))]
pub mod signing;

// ---------------------------------------------------------------- 有界读取

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], PackError> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(Malformed("unexpected end"))?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], PackError> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, PackError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, PackError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, PackError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, PackError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn text(&mut self, len: usize) -> Result<String, PackError> {
        std::str::from_utf8(self.take(len)?)
            .map(str::to_owned)
            .map_err(|_| Malformed("text is not UTF-8"))
    }

    fn end(&self) -> Result<(), PackError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Malformed("trailing bytes"))
        }
    }
}

// ---------------------------------------------------------------- 签名信封

type SignatureRecord = ([u8; 32], [u8; 64]);

fn open_envelope(
    magic: [u8; 8],
    bytes: &[u8],
    max_len: usize,
) -> Result<(Vec<SignatureRecord>, &[u8]), PackError> {
    if bytes.len() > max_len {
        return Err(Malformed("document too large"));
    }
    let mut reader = Reader(bytes);
    if reader.array()? != magic {
        return Err(Malformed("unknown magic or version"));
    }
    let count = usize::from(reader.u16()?);
    if count > MAX_KEYS {
        return Err(Malformed("too many signatures"));
    }
    let body_len = reader.u32()? as usize;
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push((reader.array()?, reader.array()?));
    }
    let body = reader.take(body_len)?;
    reader.end()?;
    Ok((signatures, body))
}

#[cfg(any(test, feature = "publisher"))]
fn write_envelope(
    magic: [u8; 8],
    body: &[u8],
    max_len: usize,
    signatures: &[SignatureRecord],
) -> Result<Vec<u8>, PackError> {
    let total = 14 + signatures.len() * (32 + 64) + body.len();
    if signatures.len() > MAX_KEYS || total > max_len {
        return Err(Malformed("document too large"));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&(signatures.len() as u16).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    for (public, signature) in signatures {
        out.extend_from_slice(public);
        out.extend_from_slice(signature);
    }
    out.extend_from_slice(body);
    Ok(out)
}

#[cfg(any(test, feature = "publisher"))]
fn seal_envelope(
    magic: [u8; 8],
    domain: &[u8],
    body: &[u8],
    max_len: usize,
    keys: &[ed25519_dalek::SigningKey],
) -> Result<Vec<u8>, PackError> {
    use ed25519_dalek::Signer;
    let message = [domain, body].concat();
    let sign = |key: &ed25519_dalek::SigningKey| {
        (
            key.verifying_key().to_bytes(),
            key.sign(&message).to_bytes(),
        )
    };
    let signatures: Vec<_> = keys.iter().map(sign).collect();
    write_envelope(magic, body, max_len, &signatures)
}

// ---------------------------------------------------------------- 信任根

/// 信任根的内容。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustRootSpec {
    pub version: u64,
    /// 离线的基座密钥，可签发任何模块，也只有它们能轮转信任根。
    pub base_keys: Vec<[u8; 32]>,
    pub base_threshold: u8,
    /// 在线的扩展密钥，不能签发 `reserved_namespaces` 中的模块。
    pub extension_keys: Vec<[u8; 32]>,
    /// 不含基座模块的清单需要多少个不同密钥签名；基座密钥也计入。
    pub extension_threshold: u8,
    /// 模块名的首个分量，必须包含 [`BASE_NAMESPACES`]。
    pub reserved_namespaces: Vec<String>,
}

/// 一版校验过的信任根。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRoot {
    spec: TrustRootSpec,
    base: Vec<VerifyingKey>,
    extension: Vec<VerifyingKey>,
}

/// Windows 与 macOS 的文件名不分大小写，`mathlib/X` 会落到 `Mathlib/X` 上，因此折叠后比较。
/// 先转大写再转小写，使 `ſ`、`ı` 等字符也归到对应的 ASCII 字母。
fn fold(text: &str) -> String {
    text.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

fn count_valid(keys: &[VerifyingKey], message: &[u8], signatures: &[SignatureRecord]) -> usize {
    // 按公钥计数，同一公钥重复签名只算一次。
    keys.iter()
        .filter(|key| {
            signatures.iter().any(|(signer, signature)| {
                signer == key.as_bytes()
                    && key
                        .verify_strict(message, &Signature::from_bytes(signature))
                        .is_ok()
            })
        })
        .count()
}

fn require(valid: usize, needed: u8) -> Result<(), PackError> {
    let needed = usize::from(needed);
    if valid < needed {
        return Err(PackError::Untrusted { valid, needed });
    }
    Ok(())
}

impl TrustRoot {
    pub fn new(spec: TrustRootSpec) -> Result<Self, PackError> {
        use PackError::BadTrustRoot;
        if spec.version == 0 {
            return Err(BadTrustRoot("version is zero"));
        }
        let total = spec.base_keys.len() + spec.extension_keys.len();
        if spec.base_keys.is_empty() || total > MAX_KEYS {
            return Err(BadTrustRoot("bad key count"));
        }
        if !(1..=spec.base_keys.len()).contains(&usize::from(spec.base_threshold))
            || !(1..=total).contains(&usize::from(spec.extension_threshold))
        {
            return Err(BadTrustRoot("bad threshold"));
        }
        let mut keys: Vec<VerifyingKey> = Vec::with_capacity(total);
        for bytes in spec.base_keys.iter().chain(&spec.extension_keys) {
            let key = VerifyingKey::from_bytes(bytes)
                .ok()
                .filter(|key| !key.is_weak())
                .ok_or(BadTrustRoot("invalid public key"))?;
            if keys.contains(&key) {
                return Err(BadTrustRoot("duplicate public key"));
            }
            keys.push(key);
        }
        let names = &spec.reserved_namespaces;
        let well_formed = names.len() <= MAX_NAMESPACES
            && names.iter().all(|name| {
                (1..=64).contains(&name.len())
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            });
        if !well_formed
            || !BASE_NAMESPACES
                .iter()
                .all(|base| names.iter().any(|name| name == base))
        {
            return Err(BadTrustRoot("bad reserved namespaces"));
        }
        let extension = keys.split_off(spec.base_keys.len());
        Ok(Self {
            spec,
            base: keys,
            extension,
        })
    }

    pub fn version(&self) -> u64 {
        self.spec.version
    }

    pub fn spec(&self) -> &TrustRootSpec {
        &self.spec
    }

    fn is_reserved(&self, module: &str) -> bool {
        let first = fold(module.split('.').next().unwrap_or_default());
        self.spec
            .reserved_namespaces
            .iter()
            .any(|name| fold(name) == first)
    }

    /// 信任根文档只认基座密钥。
    fn check_root(&self, body: &[u8], signatures: &[SignatureRecord]) -> Result<(), PackError> {
        let message = [ROOT_DOMAIN, body].concat();
        require(
            count_valid(&self.base, &message, signatures),
            self.spec.base_threshold,
        )
    }

    #[cfg(any(test, feature = "publisher"))]
    fn encode(&self) -> Vec<u8> {
        let spec = &self.spec;
        let mut out = spec.version.to_le_bytes().to_vec();
        out.push(spec.base_threshold);
        out.push(spec.extension_threshold);
        // new() 已限定各数量，窄化不会截断。
        out.push(spec.base_keys.len() as u8);
        out.push(spec.extension_keys.len() as u8);
        for key in spec.base_keys.iter().chain(&spec.extension_keys) {
            out.extend_from_slice(key);
        }
        out.push(spec.reserved_namespaces.len() as u8);
        for name in &spec.reserved_namespaces {
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
        out
    }

    fn decode(body: &[u8]) -> Result<Self, PackError> {
        let mut reader = Reader(body);
        let version = reader.u64()?;
        let base_threshold = reader.u8()?;
        let extension_threshold = reader.u8()?;
        // 数量都是单字节，读取以正文长度为界，合理性由 new() 检查。
        let base_count = reader.u8()?;
        let extension_count = reader.u8()?;
        let mut keys = |count| {
            (0..count)
                .map(|_| reader.array())
                .collect::<Result<Vec<_>, _>>()
        };
        let base_keys = keys(base_count)?;
        let extension_keys = keys(extension_count)?;
        let mut reserved_namespaces = Vec::new();
        for _ in 0..reader.u8()? {
            let len = usize::from(reader.u8()?);
            reserved_namespaces.push(reader.text(len)?);
        }
        reader.end()?;
        Self::new(TrustRootSpec {
            version,
            base_keys,
            base_threshold,
            extension_keys,
            extension_threshold,
            reserved_namespaces,
        })
    }
}

/// 任务对包的要求，全部来自中心派单。
#[derive(Clone, Copy, Debug)]
pub struct ExpectedPack<'a> {
    pub pack_id: &'a str,
    pub bao_root: Hash,
    /// `.lcas` 的字节数。
    pub lcas_len: u64,
    pub toolchain: &'a str,
    /// 任务要用到的模块，清单必须全部包含。
    pub modules: &'a [&'a str],
}

/// 当前信任根。创世根随二进制内置，之后只能逐版轮转。
///
/// 重启后从创世根依次重放已接受的轮转文档即可恢复；信任根没有过期时间，
/// 防止有人扣留轮转文档要靠中心派单给出的最新版本号。
#[derive(Clone, Debug)]
pub struct TrustStore {
    root: TrustRoot,
}

impl TrustStore {
    pub fn new(genesis: TrustRoot) -> Self {
        Self { root: genesis }
    }

    pub fn root(&self) -> &TrustRoot {
        &self.root
    }

    /// 接受下一版信任根：版本必须恰好加一，且同时满足旧根与新根的基座门限。失败时保持原根。
    pub fn rotate(&mut self, signed: &[u8]) -> Result<(), PackError> {
        let (signatures, body) = open_envelope(ROOT_MAGIC, signed, MAX_TRUST_ROOT_LEN)?;
        self.root.check_root(body, &signatures)?;
        let next = TrustRoot::decode(body)?;
        if self.root.version().checked_add(1) != Some(next.version()) {
            return Err(PackError::RootVersion {
                current: self.root.version(),
                got: next.version(),
            });
        }
        next.check_root(body, &signatures)?;
        self.root = next;
        Ok(())
    }

    /// worker 与 server 共用的唯一入口：验签、检查密钥用途，并逐项核对任务要求，
    /// 全部相符才返回可用清单。
    pub fn verify_manifest(
        &self,
        signed: &[u8],
        expected: &ExpectedPack<'_>,
    ) -> Result<VerifiedManifest, PackError> {
        let manifest = self.open_manifest(signed)?;
        let checks = [
            (manifest.pack_id == expected.pack_id, "pack_id"),
            (manifest.lcas_root == expected.bao_root, "bao_root"),
            (manifest.lcas_len == expected.lcas_len, "size"),
            (manifest.toolchain == expected.toolchain, "toolchain"),
        ];
        if let Some((_, field)) = checks.into_iter().find(|(ok, _)| !ok) {
            return Err(PackError::Mismatch(field));
        }
        // 整包安装或只取清单时没有额外的模块名约束。解码阶段已检查模块名与唯一性。
        if expected.modules.is_empty() {
            return Ok(manifest);
        }
        let names: HashSet<&str> = manifest.modules.iter().map(|m| m.name.as_str()).collect();
        match expected.modules.iter().find(|name| !names.contains(*name)) {
            Some(name) => Err(PackError::MissingModule((*name).to_owned())),
            None => Ok(manifest),
        }
    }

    /// 先验签名，再解析正文，最后按模块命名空间检查密钥用途。
    pub(crate) fn open_manifest(&self, signed: &[u8]) -> Result<VerifiedManifest, PackError> {
        #[cfg(test)]
        testing::MANIFEST_CHECKS.with(|calls| calls.set(calls.get() + 1));
        let (signatures, body) = open_envelope(TOC_MAGIC, signed, MAX_TOC_LEN)?;
        let message = [TOC_DOMAIN, body].concat();
        let root = &self.root;
        let base = count_valid(&root.base, &message, &signatures);
        let is_base = base >= usize::from(root.spec.base_threshold);
        if !is_base {
            let extension = count_valid(&root.extension, &message, &signatures);
            require(base + extension, root.spec.extension_threshold)?;
        }
        let manifest = Manifest::decode(body)?;
        if !is_base {
            if let Some(module) = manifest.modules.iter().find(|m| root.is_reserved(&m.name)) {
                return Err(PackError::OutOfScope(module.name.clone()));
            }
        }
        Ok(VerifiedManifest(manifest))
    }
}

#[cfg(any(test, feature = "publisher"))]
pub fn sign_manifest(
    manifest: &Manifest,
    keys: &[ed25519_dalek::SigningKey],
) -> Result<Vec<u8>, PackError> {
    seal_envelope(TOC_MAGIC, TOC_DOMAIN, &manifest.encode(), MAX_TOC_LEN, keys)
}

#[cfg(any(test, feature = "publisher"))]
pub fn sign_trust_root(
    root: &TrustRoot,
    keys: &[ed25519_dalek::SigningKey],
) -> Result<Vec<u8>, PackError> {
    seal_envelope(
        ROOT_MAGIC,
        ROOT_DOMAIN,
        &root.encode(),
        MAX_TRUST_ROOT_LEN,
        keys,
    )
}

// ---------------------------------------------------------------- 清单

/// 模块产物的种类，顺序即清单内的规定顺序。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    Olean,
    OleanServer,
    OleanPrivate,
    Ir,
    IrSig,
}

impl FileKind {
    pub const ALL: [Self; 5] = [
        Self::Olean,
        Self::OleanServer,
        Self::OleanPrivate,
        Self::Ir,
        Self::IrSig,
    ];

    pub fn extension(self) -> &'static str {
        match self {
            Self::Olean => ".olean",
            Self::OleanServer => ".olean.server",
            Self::OleanPrivate => ".olean.private",
            Self::Ir => ".ir",
            Self::IrSig => ".ir.sig",
        }
    }
}

/// 模块是否带 `.olean.server` 与 `.olean.private`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleLayout {
    /// 源文件没有 `module` 头，本来就没有侧车。
    Plain,
    /// module 化的模块，两个侧车缺一不可。
    WithSidecars,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    Raw,
    Zstd,
    ZstdDictionary,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub kind: FileKind,
    pub codec: Codec,
    /// 在 `.lcas` 中的偏移，4 KiB 对齐。
    pub offset: u64,
    pub stored_len: u64,
    pub raw_len: u64,
    /// 解压后内容的 BLAKE3，也是本地 CAS 的键。
    pub hash: Hash,
    pub target_base_addr: u64,
}

impl FileEntry {
    pub fn stored_range(&self) -> Range<u64> {
        self.offset..self.offset.saturating_add(self.stored_len)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleEntry {
    pub name: String,
    pub layout: ModuleLayout,
    /// 该模块应有的全部文件，按 [`FileKind`] 升序。
    pub files: Vec<FileEntry>,
}

impl ModuleEntry {
    /// 文件在 `LEAN_PATH` 下的相对路径，用 `/` 分隔。
    pub fn relative_path(&self, kind: FileKind) -> String {
        format!("{}{}", self.name.replace('.', "/"), kind.extension())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DictionaryRef {
    pub hash: Hash,
    pub len: u32,
}

/// `.ltoc` 正文。经 [`TrustStore::verify_manifest`] 得到的 [`VerifiedManifest`] 才可用于解包。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub pack_id: String,
    pub toolchain: String,
    pub epoch: u64,
    pub lcas_len: u64,
    pub lcas_root: Hash,
    pub dictionary: Option<DictionaryRef>,
    pub modules: Vec<ModuleEntry>,
}

/// 签名已达到当前信任根门限的清单，内容不可变。
#[derive(Clone, Debug)]
pub struct VerifiedManifest(Manifest);

impl Deref for VerifiedManifest {
    type Target = Manifest;
    fn deref(&self) -> &Manifest {
        &self.0
    }
}

fn is_label(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:+".contains(&b))
}

/// 与边缘协议的标识符字符集一致。
fn is_pack_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:.-".contains(&b))
}

/// 模块名会变成文件路径，因此拒绝空分量、分隔符、控制字符和 Windows 不允许的字符。
/// `~` 也拒绝，否则 NTFS 短名 `MATHLI~1` 会指向 `Mathlib` 目录。
fn is_module_name(name: &str) -> bool {
    name.len() <= MAX_MODULE_NAME
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.trim() == part
                && !part
                    .chars()
                    .any(|c| c.is_control() || "/\\:*?\"<>|«»~".contains(c))
        })
}

impl Manifest {
    pub fn module(&self, name: &str) -> Option<&ModuleEntry> {
        self.modules.iter().find(|module| module.name == name)
    }

    /// 打包端与解析端共用的完整不变量检查。
    fn validate(&self) -> Result<(), PackError> {
        if !is_pack_id(&self.pack_id) || !is_label(&self.toolchain) {
            return Err(Malformed("bad pack id or toolchain"));
        }
        if self.lcas_len == 0 || self.lcas_len > MAX_LCAS_LEN {
            return Err(Malformed("bad pack length"));
        }
        if let Some(dictionary) = &self.dictionary {
            if dictionary.len == 0 || dictionary.len as usize > MAX_DICTIONARY_LEN {
                return Err(Malformed("bad dictionary length"));
            }
        }
        if self.modules.is_empty() {
            return Err(Malformed("no modules"));
        }
        let mut names = HashSet::with_capacity(self.modules.len());
        let mut next_offset = 0u64;
        let mut raw_total = 0u64;
        let mut slots = Vec::new();
        for module in &self.modules {
            if !is_module_name(&module.name) {
                return Err(Malformed("bad module name"));
            }
            if !names.insert(module.name.as_str()) {
                return Err(Malformed("duplicate module"));
            }
            if !module.files.windows(2).all(|w| w[0].kind < w[1].kind) {
                return Err(Malformed("module files out of order"));
            }
            let has = |kind| module.files.iter().any(|file| file.kind == kind);
            let sidecars = (has(FileKind::OleanServer), has(FileKind::OleanPrivate));
            let expected = match module.layout {
                ModuleLayout::Plain => (false, false),
                ModuleLayout::WithSidecars => (true, true),
            };
            if !has(FileKind::Olean) || sidecars != expected {
                return Err(Malformed("module files do not match its layout"));
            }
            for file in &module.files {
                // 偏移必须恰好是上一个文件之后的下一页，因此不会重叠，也藏不进多余内容。
                if file.offset != next_offset {
                    return Err(Malformed("file offset is not the next page"));
                }
                if file.stored_len == 0 || file.raw_len == 0 || file.raw_len > MAX_FILE_LEN {
                    return Err(Malformed("bad file length"));
                }
                let length_ok = match file.codec {
                    Codec::Raw => file.stored_len == file.raw_len,
                    Codec::Zstd | Codec::ZstdDictionary => file.stored_len < file.raw_len,
                };
                if !length_ok {
                    return Err(Malformed("stored length does not fit the codec"));
                }
                if file.codec == Codec::ZstdDictionary && self.dictionary.is_none() {
                    return Err(Malformed("file needs a dictionary the pack lacks"));
                }
                // 两项均不超过 MAX_LCAS_LEN 与 MAX_FILE_LEN，加法不会溢出。
                let end = file.offset + file.stored_len;
                if end > self.lcas_len {
                    return Err(Malformed("file extends past the pack"));
                }
                next_offset = end.next_multiple_of(PAGE);
                raw_total += file.raw_len;
                if raw_total > MAX_PACK_RAW_LEN {
                    return Err(Malformed("pack expands beyond the limit"));
                }
                let base = file.target_base_addr;
                let in_window = BASE_WINDOW.contains(&base)
                    && file.raw_len <= BASE_WINDOW.end - base
                    && base % BASE_ALIGN == 0;
                if !in_window {
                    return Err(Malformed("base address outside the shared window"));
                }
                slots.push((base, base + file.raw_len));
            }
        }
        if next_offset != self.lcas_len {
            return Err(Malformed("pack length does not match its files"));
        }
        slots.sort_unstable();
        if slots.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err(Malformed("base address ranges overlap"));
        }
        Ok(())
    }

    #[cfg(any(test, feature = "publisher"))]
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // validate() 已限定各长度，下面的窄化不会截断。
        for label in [&self.pack_id, &self.toolchain] {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.lcas_len.to_le_bytes());
        out.extend_from_slice(self.lcas_root.as_bytes());
        match &self.dictionary {
            None => out.push(0),
            Some(dictionary) => {
                out.push(1);
                out.extend_from_slice(dictionary.hash.as_bytes());
                out.extend_from_slice(&dictionary.len.to_le_bytes());
            }
        }
        out.extend_from_slice(&(self.modules.len() as u32).to_le_bytes());
        for module in &self.modules {
            out.extend_from_slice(&(module.name.len() as u16).to_le_bytes());
            out.extend_from_slice(module.name.as_bytes());
            out.push(match module.layout {
                ModuleLayout::Plain => 0,
                ModuleLayout::WithSidecars => 1,
            });
            out.push(module.files.len() as u8);
            for file in &module.files {
                out.push(match file.kind {
                    FileKind::Olean => 0,
                    FileKind::OleanServer => 1,
                    FileKind::OleanPrivate => 2,
                    FileKind::Ir => 3,
                    FileKind::IrSig => 4,
                });
                out.push(match file.codec {
                    Codec::Raw => 0,
                    Codec::Zstd => 1,
                    Codec::ZstdDictionary => 2,
                });
                out.extend_from_slice(&file.offset.to_le_bytes());
                out.extend_from_slice(&file.stored_len.to_le_bytes());
                out.extend_from_slice(&file.raw_len.to_le_bytes());
                out.extend_from_slice(file.hash.as_bytes());
                out.extend_from_slice(&file.target_base_addr.to_le_bytes());
            }
        }
        out
    }

    /// 不验签直接解析已签名的清单，只能用于统计，不得据此信任内容。
    pub(crate) fn decode_unverified(signed: &[u8]) -> Result<Self, PackError> {
        let (_, body) = open_envelope(TOC_MAGIC, signed, MAX_TOC_LEN)?;
        Self::decode(body)
    }

    fn decode(body: &[u8]) -> Result<Self, PackError> {
        let mut reader = Reader(body);
        let len = usize::from(reader.u8()?);
        let pack_id = reader.text(len)?;
        let len = usize::from(reader.u8()?);
        let toolchain = reader.text(len)?;
        let epoch = reader.u64()?;
        let lcas_len = reader.u64()?;
        let lcas_root = Hash::from_bytes(reader.array()?);
        let dictionary = match reader.u8()? {
            0 => None,
            1 => Some(DictionaryRef {
                hash: Hash::from_bytes(reader.array()?),
                len: reader.u32()?,
            }),
            _ => return Err(Malformed("bad dictionary flag")),
        };
        let count = reader.u32()? as usize;
        // 预分配以剩余字节数为界，声明再多模块也不会放大内存。
        if count > reader.0.len() / MIN_MODULE_RECORD {
            return Err(Malformed("module count exceeds the document"));
        }
        let mut modules = Vec::with_capacity(count);
        for _ in 0..count {
            let len = usize::from(reader.u16()?);
            let name = reader.text(len)?;
            let layout = match reader.u8()? {
                0 => ModuleLayout::Plain,
                1 => ModuleLayout::WithSidecars,
                _ => return Err(Malformed("bad module layout")),
            };
            let file_count = usize::from(reader.u8()?);
            if file_count > FileKind::ALL.len() {
                return Err(Malformed("too many files in a module"));
            }
            let mut files = Vec::with_capacity(file_count);
            for _ in 0..file_count {
                files.push(FileEntry {
                    kind: *FileKind::ALL
                        .get(usize::from(reader.u8()?))
                        .ok_or(Malformed("bad file kind"))?,
                    codec: match reader.u8()? {
                        0 => Codec::Raw,
                        1 => Codec::Zstd,
                        2 => Codec::ZstdDictionary,
                        _ => return Err(Malformed("bad codec")),
                    },
                    offset: reader.u64()?,
                    stored_len: reader.u64()?,
                    raw_len: reader.u64()?,
                    hash: Hash::from_bytes(reader.array()?),
                    target_base_addr: reader.u64()?,
                });
            }
            modules.push(ModuleEntry {
                name,
                layout,
                files,
            });
        }
        reader.end()?;
        let manifest = Self {
            pack_id,
            toolchain,
            epoch,
            lcas_len,
            lcas_root,
            dictionary,
            modules,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

// ---------------------------------------------------------------- 字典

#[derive(Clone, Debug)]
pub struct Dictionary {
    bytes: Vec<u8>,
    hash: Hash,
}

impl Dictionary {
    /// 发布端：用样本训练不超过 [`DICTIONARY_LEN`] 的字典。样本过少时 zstd 会报错。
    pub fn train<S: AsRef<[u8]>>(samples: &[S]) -> Result<Self, PackError> {
        let bytes = zstd::dict::from_samples(samples, DICTIONARY_LEN).map_err(PackError::Zstd)?;
        Ok(Self {
            hash: blake3::hash(&bytes),
            bytes,
        })
    }

    /// 接受下载到的字典，长度与哈希必须和签名清单一致。
    pub fn open(manifest: &VerifiedManifest, bytes: Vec<u8>) -> Result<Self, PackError> {
        let expected = manifest.dictionary.ok_or(PackError::WrongDictionary)?;
        let hash = blake3::hash(&bytes);
        if bytes.len() != expected.len as usize || hash != expected.hash {
            return Err(PackError::WrongDictionary);
        }
        Ok(Self { bytes, hash })
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

// ---------------------------------------------------------------- 打包

pub struct FileInput<'a> {
    pub kind: FileKind,
    /// 已重定位的文件内容，基址取自其头部偏移 80。
    pub data: &'a [u8],
}

pub struct ModuleInput<'a> {
    pub name: &'a str,
    pub layout: ModuleLayout,
    pub files: Vec<FileInput<'a>>,
}

pub struct PackSpec<'a> {
    pub pack_id: &'a str,
    pub toolchain: &'a str,
    pub epoch: u64,
    pub zstd_level: i32,
}

#[derive(Debug)]
pub struct BuiltPack {
    pub lcas: Vec<u8>,
    pub outboard: Outboard,
    pub manifest: Manifest,
}

/// Lean 4.36 的 `.olean` 系列与 `.ir` 系列共用同一头部，基址在偏移 80。
fn header_base_addr(data: &[u8]) -> Option<u64> {
    if !data.starts_with(b"olean") {
        return None;
    }
    let bytes = data.get(80..88)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// 按给定的拓扑序打包。相同输入与 zstd 版本得到相同字节。
pub fn build_pack(
    spec: &PackSpec<'_>,
    modules: &[ModuleInput<'_>],
    dictionary: Option<&Dictionary>,
) -> Result<BuiltPack, PackError> {
    let (mut compressor, codec) = match dictionary {
        Some(dictionary) => (
            zstd::bulk::Compressor::with_dictionary(spec.zstd_level, &dictionary.bytes),
            Codec::ZstdDictionary,
        ),
        None => (zstd::bulk::Compressor::new(spec.zstd_level), Codec::Zstd),
    };
    let compressor = compressor
        .as_mut()
        .map_err(|error| PackError::Zstd(io::Error::new(error.kind(), error.to_string())))?;
    let mut lcas: Vec<u8> = Vec::new();
    let mut entries = Vec::with_capacity(modules.len());
    for module in modules {
        let mut files = Vec::with_capacity(module.files.len());
        for file in &module.files {
            if file.data.len() as u64 > MAX_FILE_LEN {
                return Err(Malformed("bad file length"));
            }
            let target_base_addr =
                header_base_addr(file.data).ok_or(Malformed("file has no Lean object header"))?;
            let compressed = compressor.compress(file.data).map_err(PackError::Zstd)?;
            let (codec, stored) = if compressed.len() < file.data.len() {
                (codec, compressed.as_slice())
            } else {
                (Codec::Raw, file.data)
            };
            files.push(FileEntry {
                kind: file.kind,
                codec,
                offset: lcas.len() as u64,
                stored_len: stored.len() as u64,
                raw_len: file.data.len() as u64,
                hash: blake3::hash(file.data),
                target_base_addr,
            });
            lcas.extend_from_slice(stored);
            lcas.resize(lcas.len().next_multiple_of(PAGE as usize), 0);
            if lcas.len() as u64 > MAX_LCAS_LEN {
                return Err(Malformed("bad pack length"));
            }
        }
        entries.push(ModuleEntry {
            name: module.name.to_owned(),
            layout: module.layout,
            files,
        });
    }
    if lcas.is_empty() {
        return Err(Malformed("no modules"));
    }
    let outboard = Outboard::create(&lcas)?;
    let manifest = Manifest {
        pack_id: spec.pack_id.to_owned(),
        toolchain: spec.toolchain.to_owned(),
        epoch: spec.epoch,
        lcas_len: lcas.len() as u64,
        lcas_root: outboard.root(),
        dictionary: dictionary.map(|dictionary| DictionaryRef {
            hash: dictionary.hash,
            // train 与 open 都把长度限制在 u32 之内。
            len: dictionary.bytes.len() as u32,
        }),
        modules: entries,
    };
    manifest.validate()?;
    Ok(BuiltPack {
        lcas,
        outboard,
        manifest,
    })
}

/// 把拓扑序的模块切成连续的若干包，每包不超过 `max_len`；单个超大模块独占一包。
pub fn plan_packs(module_lens: &[u64], max_len: u64) -> Vec<Range<usize>> {
    let mut packs = Vec::new();
    let mut start = 0;
    let mut total = 0u64;
    for (index, len) in module_lens.iter().enumerate() {
        // 溢出的和必然超限，不能饱和到恰好等于 max_len。
        total = match total.checked_add(*len) {
            Some(sum) if index == start || sum <= max_len => sum,
            _ => {
                packs.push(start..index);
                start = index;
                *len
            }
        };
    }
    if start < module_lens.len() {
        packs.push(start..module_lens.len());
    }
    packs
}

// ---------------------------------------------------------------- 解包

/// 从已通过 bao 校验的 `.lcas` 片段中还原文件。
pub struct Unpacker {
    lcas_root: Hash,
    plain: zstd::bulk::Decompressor<'static>,
    with_dictionary: Option<zstd::bulk::Decompressor<'static>>,
}

impl Unpacker {
    pub fn new(
        manifest: &VerifiedManifest,
        dictionary: Option<&Dictionary>,
    ) -> Result<Self, PackError> {
        if manifest.dictionary.map(|d| d.hash) != dictionary.map(|d| d.hash) {
            return Err(PackError::WrongDictionary);
        }
        Ok(Self {
            lcas_root: manifest.lcas_root,
            plain: zstd::bulk::Decompressor::new().map_err(PackError::Zstd)?,
            with_dictionary: dictionary
                .map(|d| zstd::bulk::Decompressor::with_dictionary(&d.bytes))
                .transpose()
                .map_err(PackError::Zstd)?,
        })
    }

    /// 输出缓冲区以清单中的 `raw_len` 为上限，返回前再核对内容哈希。
    pub fn extract(
        &mut self,
        file: &FileEntry,
        range: &VerifiedRange,
    ) -> Result<Vec<u8>, PackError> {
        if range.root() != self.lcas_root {
            return Err(PackError::Mismatch("bao_root"));
        }
        let stored = range
            .slice(file.stored_range())
            .ok_or(PackError::NotCovered)?;
        if file.raw_len > MAX_FILE_LEN {
            return Err(Malformed("bad file length"));
        }
        let capacity = file.raw_len as usize;
        let data = match file.codec {
            Codec::Raw => stored.to_vec(),
            Codec::Zstd => self
                .plain
                .decompress(stored, capacity)
                .map_err(PackError::Zstd)?,
            Codec::ZstdDictionary => self
                .with_dictionary
                .as_mut()
                .ok_or(PackError::WrongDictionary)?
                .decompress(stored, capacity)
                .map_err(PackError::Zstd)?,
        };
        if data.len() != capacity || blake3::hash(&data) != file.hash {
            return Err(PackError::ContentMismatch);
        }
        Ok(data)
    }
}

/// 本 crate 各模块测试共用的小数据包。
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use ed25519_dalek::SigningKey;

    thread_local! {
        pub(crate) static MANIFEST_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    pub fn public(keys: &[SigningKey]) -> Vec<[u8; 32]> {
        keys.iter().map(|k| k.verifying_key().to_bytes()).collect()
    }

    /// 没有扩展密钥的信任根。
    pub fn trust_root(version: u64, threshold: u8, keys: &[SigningKey]) -> TrustRoot {
        TrustRoot::new(TrustRootSpec {
            version,
            base_keys: public(keys),
            base_threshold: threshold,
            extension_keys: Vec::new(),
            extension_threshold: threshold,
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap()
    }

    /// 带 Lean 头部、内容可压缩的假对象文件。
    pub fn object(seed: u32, base: u64, len: usize) -> Vec<u8> {
        let mut data = b"olean\x02\x01".to_vec();
        data.resize(80, 0);
        data.extend_from_slice(&base.to_le_bytes());
        let mut state = seed;
        while data.len() < len {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.extend_from_slice(format!("Lean.Expr.app {} ", state >> 20).as_bytes());
        }
        data.truncate(len);
        data
    }

    pub struct Module {
        pub name: String,
        pub layout: ModuleLayout,
        pub files: Vec<(FileKind, Vec<u8>)>,
    }

    pub struct Fixture {
        pub modules: Vec<Module>,
        pub dictionary: Dictionary,
        pub pack: BuiltPack,
    }

    pub fn build(
        modules: &[Module],
        dictionary: Option<&Dictionary>,
    ) -> Result<BuiltPack, PackError> {
        let inputs: Vec<_> = modules
            .iter()
            .map(|module| ModuleInput {
                name: &module.name,
                layout: module.layout,
                files: module
                    .files
                    .iter()
                    .map(|(kind, data)| FileInput { kind: *kind, data })
                    .collect(),
            })
            .collect();
        let spec = PackSpec {
            pack_id: "pack-0001",
            toolchain: "leanprover/lean4:v4.36.0",
            epoch: 3,
            zstd_level: 3,
        };
        build_pack(&spec, &inputs, dictionary)
    }

    impl Fixture {
        pub fn new() -> Self {
            let mut base = BASE_WINDOW.start;
            let mut next = |seed, len| {
                let data = object(seed, base, len);
                base += (len as u64).next_multiple_of(BASE_ALIGN);
                data
            };
            let mut modules = Vec::new();
            for index in 0..4u32 {
                let full = index != 3;
                let kinds: &[FileKind] = if full {
                    &FileKind::ALL
                } else {
                    &[FileKind::Olean]
                };
                modules.push(Module {
                    name: format!("Mathlib.Algebra.M{index}"),
                    layout: if full {
                        ModuleLayout::WithSidecars
                    } else {
                        ModuleLayout::Plain
                    },
                    files: kinds
                        .iter()
                        .zip(0u32..)
                        .map(|(kind, n)| (*kind, next(index * 10 + n, 60_000 + 7000 * n as usize)))
                        .collect(),
                });
            }
            let samples: Vec<_> = (100..400).map(|seed| object(seed, 0, 4000)).collect();
            let dictionary = Dictionary::train(&samples).unwrap();
            let pack = build(&modules, Some(&dictionary)).unwrap();
            Self {
                modules,
                dictionary,
                pack,
            }
        }

        pub fn trust(&self) -> TrustStore {
            TrustStore::new(trust_root(1, 1, &[key(1)]))
        }

        pub fn expected<'a>(&'a self, modules: &'a [&'a str]) -> ExpectedPack<'a> {
            ExpectedPack {
                pack_id: &self.pack.manifest.pack_id,
                bao_root: self.pack.manifest.lcas_root,
                lcas_len: self.pack.manifest.lcas_len,
                toolchain: &self.pack.manifest.toolchain,
                modules,
            }
        }

        pub fn signed_toc(&self) -> Vec<u8> {
            sign_manifest(&self.pack.manifest, &[key(1)]).unwrap()
        }

        /// 第 2 版信任根，由创世密钥与新密钥共同签名。
        pub fn next_root(&self, keys: &[SigningKey]) -> (TrustRoot, Vec<u8>) {
            let next = trust_root(2, 1, keys);
            let signers = [&[key(1)], keys].concat();
            let signed = sign_trust_root(&next, &signers).unwrap();
            (next, signed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn whole(pack: &BuiltPack) -> VerifiedRange {
        pack.outboard.verify_range(0, pack.lcas.clone()).unwrap()
    }

    #[test]
    fn pack_round_trips_through_signature_dictionary_and_bao() {
        let fixture = Fixture::new();
        let manifest = fixture
            .trust()
            .open_manifest(&fixture.signed_toc())
            .unwrap();
        assert_eq!(*manifest, fixture.pack.manifest);
        let bytes = fixture.dictionary.bytes().to_vec();
        let dictionary = Dictionary::open(&manifest, bytes).unwrap();
        let mut unpacker = Unpacker::new(&manifest, Some(&dictionary)).unwrap();
        let range = whole(&fixture.pack);
        for module in &fixture.modules {
            let entry = manifest.module(&module.name).unwrap();
            assert_eq!(entry.layout, module.layout);
            assert_eq!(entry.files.len(), module.files.len());
            for (file, (kind, data)) in entry.files.iter().zip(&module.files) {
                assert_eq!((file.kind, file.codec), (*kind, Codec::ZstdDictionary));
                assert_eq!(file.offset % PAGE, 0);
                assert_eq!(unpacker.extract(file, &range).unwrap(), *data);
            }
        }
        assert_eq!(fixture.pack.lcas.len() as u64 % PAGE, 0);
        // 同样输入得到同样字节。
        let again = build(&fixture.modules, Some(&fixture.dictionary)).unwrap();
        assert_eq!(again.lcas, fixture.pack.lcas);
        assert_eq!(again.manifest, fixture.pack.manifest);
    }

    #[test]
    fn module_paths_match_lean_layout() {
        let fixture = Fixture::new();
        let module = &fixture.pack.manifest.modules[0];
        let paths: Vec<_> = module
            .files
            .iter()
            .map(|f| module.relative_path(f.kind))
            .collect();
        assert_eq!(
            paths,
            [
                "Mathlib/Algebra/M0.olean",
                "Mathlib/Algebra/M0.olean.server",
                "Mathlib/Algebra/M0.olean.private",
                "Mathlib/Algebra/M0.ir",
                "Mathlib/Algebra/M0.ir.sig",
            ]
        );
    }

    #[test]
    fn dictionary_must_match_the_manifest() {
        let fixture = Fixture::new();
        let manifest = fixture
            .trust()
            .open_manifest(&fixture.signed_toc())
            .unwrap();
        let mut bytes = fixture.dictionary.bytes().to_vec();
        bytes[100] ^= 1;
        assert!(matches!(
            Dictionary::open(&manifest, bytes),
            Err(PackError::WrongDictionary)
        ));
        assert!(matches!(
            Unpacker::new(&manifest, None),
            Err(PackError::WrongDictionary)
        ));
        let samples: Vec<_> = (500..900).map(|seed| object(seed, 0, 4000)).collect();
        let other = Dictionary::train(&samples).unwrap();
        assert!(Unpacker::new(&manifest, Some(&other)).is_err());
    }

    #[test]
    fn extraction_is_bounded_and_checked() {
        let fixture = Fixture::new();
        let manifest = fixture
            .trust()
            .open_manifest(&fixture.signed_toc())
            .unwrap();
        let mut unpacker = Unpacker::new(&manifest, Some(&fixture.dictionary)).unwrap();
        let range = whole(&fixture.pack);
        let good = manifest.modules[0].files[1].clone();
        // 实际内容比声明长：缓冲区按声明分配，不会继续膨胀。
        let mut bomb = good.clone();
        bomb.raw_len -= 1;
        assert!(matches!(
            unpacker.extract(&bomb, &range),
            Err(PackError::Zstd(_))
        ));
        let mut short = good.clone();
        short.raw_len += 1;
        assert!(matches!(
            unpacker.extract(&short, &range),
            Err(PackError::ContentMismatch)
        ));
        let mut renamed = good.clone();
        renamed.hash = manifest.modules[0].files[0].hash;
        assert!(matches!(
            unpacker.extract(&renamed, &range),
            Err(PackError::ContentMismatch)
        ));
        let mut outside = good.clone();
        outside.offset = u64::MAX - 10;
        assert!(matches!(
            unpacker.extract(&outside, &range),
            Err(PackError::NotCovered)
        ));
        let foreign = Outboard::create(b"other").unwrap();
        let foreign = foreign.verify_range(0, b"other".to_vec()).unwrap();
        assert!(matches!(
            unpacker.extract(&good, &foreign),
            Err(PackError::Mismatch("bao_root"))
        ));
        assert!(unpacker.extract(&good, &range).is_ok());
    }

    #[test]
    fn incompressible_files_are_stored_raw() {
        let mut data = object(1, BASE_WINDOW.start, 88);
        let mut noise = vec![0; 20_000];
        blake3::Hasher::new().finalize_xof().fill(&mut noise);
        data.extend_from_slice(&noise);
        let module = Module {
            name: "Noise".into(),
            layout: ModuleLayout::Plain,
            files: vec![(FileKind::Olean, data.clone())],
        };
        let pack = build(&[module], None).unwrap();
        let toc = sign_manifest(&pack.manifest, &[key(1)]).unwrap();
        let manifest = Fixture::new().trust().open_manifest(&toc).unwrap();
        let file = &manifest.modules[0].files[0];
        assert_eq!(file.codec, Codec::Raw);
        let mut unpacker = Unpacker::new(&manifest, None).unwrap();
        assert_eq!(unpacker.extract(file, &whole(&pack)).unwrap(), data);
    }

    #[test]
    fn every_flipped_byte_and_truncation_of_the_toc_is_rejected() {
        let fixture = Fixture::new();
        let trust = fixture.trust();
        let signed = fixture.signed_toc();
        for index in 0..signed.len() {
            let mut bad = signed.clone();
            bad[index] ^= 0x10;
            assert!(trust.open_manifest(&bad).is_err(), "flip at {index}");
            assert!(
                trust.open_manifest(&signed[..index]).is_err(),
                "cut at {index}"
            );
        }
        let mut long = signed.clone();
        long.push(0);
        assert!(matches!(
            trust.open_manifest(&long),
            Err(Malformed("trailing bytes"))
        ));
        long.resize(MAX_TOC_LEN + 1, 0);
        assert!(matches!(
            trust.open_manifest(&long),
            Err(Malformed("document too large"))
        ));
    }

    #[test]
    fn decoder_survives_arbitrary_bodies() {
        // 签名者出错时正文也可能是坏的，解析本身必须独立安全。
        let body = Fixture::new().pack.manifest.encode();
        assert!(Manifest::decode(&body).is_ok());
        for index in 0..body.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut bad = body.clone();
                bad[index] = value;
                if let Ok(manifest) = Manifest::decode(&bad) {
                    // 仍能解析的必须是规范编码。
                    assert_eq!(manifest.encode(), bad);
                }
            }
            assert!(Manifest::decode(&body[..index]).is_err());
        }
        // 声称有 40 亿个模块的短文档在分配之前就被拒绝。
        let empty = Manifest {
            modules: Vec::new(),
            ..Manifest::decode(&body).unwrap()
        };
        let mut huge = empty.encode();
        let at = huge.len() - 4;
        huge[at..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            Manifest::decode(&huge),
            Err(Malformed("module count exceeds the document"))
        ));
    }

    #[test]
    fn manifest_invariants_are_enforced_even_when_signed() {
        let good = Fixture::new().pack.manifest;
        type Case = (&'static str, fn(&mut Manifest));
        let cases: &[Case] = &[
            ("missing sidecar", |m| {
                m.modules[0]
                    .files
                    .retain(|f| f.kind != FileKind::OleanPrivate)
            }),
            ("sidecar on plain module", |m| {
                m.modules[0].layout = ModuleLayout::Plain
            }),
            ("plain claimed as module", |m| {
                m.modules[3].layout = ModuleLayout::WithSidecars;
            }),
            ("missing olean", |m| m.modules[3].files.clear()),
            ("wrong order", |m| m.modules[0].files.swap(0, 1)),
            ("duplicate kind", |m| {
                m.modules[0].files[1].kind = FileKind::Olean
            }),
            ("duplicate module", |m| {
                m.modules[1].name = m.modules[0].name.clone()
            }),
            ("traversal", |m| m.modules[0].name = "../../etc".into()),
            ("empty component", |m| m.modules[0].name = "A..B".into()),
            ("backslash", |m| m.modules[0].name = "A\\B".into()),
            ("drive", |m| m.modules[0].name = "C:x".into()),
            ("short name", |m| m.modules[0].name = "MATHLI~1.X".into()),
            ("pack id slash", |m| m.pack_id = "a/b".into()),
            ("nul", |m| m.modules[0].name = "A\0".into()),
            ("long name", |m| m.modules[0].name = "a".repeat(257)),
            ("empty name", |m| m.modules[0].name.clear()),
            ("pack id", |m| m.pack_id = "a b".into()),
            ("overlap", |m| m.modules[0].files[1].offset = 0),
            ("hidden gap", |m| m.modules[0].files[0].offset = PAGE),
            ("past end", |m| m.modules[3].files[0].stored_len += PAGE),
            ("offset overflow", |m| {
                m.modules[3].files[0].stored_len = u64::MAX
            }),
            ("trailing pages", |m| m.lcas_len += PAGE),
            ("huge pack", |m| m.lcas_len = u64::MAX),
            ("huge file", |m| {
                m.modules[0].files[0].raw_len = MAX_FILE_LEN + 1
            }),
            ("empty file", |m| m.modules[0].files[0].raw_len = 0),
            ("raw length", |m| m.modules[0].files[0].codec = Codec::Raw),
            ("no dictionary", |m| m.dictionary = None),
            ("empty dictionary", |m| {
                m.dictionary.as_mut().unwrap().len = 0
            }),
            ("base below window", |m| {
                m.modules[0].files[0].target_base_addr = 0x1_0000
            }),
            ("base at window end", |m| {
                m.modules[0].files[0].target_base_addr = BASE_WINDOW.end - BASE_ALIGN;
                m.modules[0].files[0].raw_len = BASE_ALIGN + 1;
            }),
            ("base unaligned", |m| {
                m.modules[0].files[0].target_base_addr += PAGE
            }),
            ("base overlap", |m| {
                m.modules[0].files[0].target_base_addr = m.modules[0].files[1].target_base_addr;
            }),
            ("no modules", |m| m.modules.clear()),
        ];
        for (name, change) in cases {
            let mut bad = good.clone();
            change(&mut bad);
            assert!(bad.validate().is_err(), "{name}");
            assert!(Manifest::decode(&bad.encode()).is_err(), "{name}");
        }
        good.validate().unwrap();
    }

    #[test]
    fn builder_rejects_incomplete_modules_and_foreign_files() {
        let mut modules = Fixture::new().modules;
        modules[0].files.remove(1);
        assert!(build(&modules, None).is_err());
        let bad = Module {
            name: "A".into(),
            layout: ModuleLayout::Plain,
            files: vec![(FileKind::Olean, vec![0; 500])],
        };
        assert!(build(&[bad], None).is_err());
        assert!(build(&[], None).is_err());
    }

    #[test]
    fn signatures_need_distinct_trusted_keys() {
        let manifest = Fixture::new().pack.manifest;
        let trust = TrustStore::new(trust_root(1, 2, &[key(1), key(2), key(3)]));
        let open = |keys: &[_]| trust.open_manifest(&sign_manifest(&manifest, keys).unwrap());
        assert!(open(&[key(1), key(3)]).is_ok());
        assert!(open(&[key(9), key(2), key(1)]).is_ok());
        for keys in [
            vec![],
            vec![key(1)],
            vec![key(1), key(1)],
            vec![key(1), key(9)],
        ] {
            assert!(matches!(
                open(&keys),
                Err(PackError::Untrusted { needed: 2, .. })
            ));
        }
    }

    #[test]
    fn trust_root_and_manifest_signatures_are_not_interchangeable() {
        let fixture = Fixture::new();
        let (_, mut signed) = fixture.next_root(&[key(7)]);
        assert!(matches!(
            fixture.trust().open_manifest(&signed),
            Err(Malformed("unknown magic or version"))
        ));
        // 魔数不在签名内，换掉之后靠域前缀拒绝。
        signed[..8].copy_from_slice(&TOC_MAGIC);
        assert!(matches!(
            fixture.trust().open_manifest(&signed),
            Err(PackError::Untrusted { .. })
        ));
    }

    #[test]
    fn rotation_needs_both_roots_and_the_next_version() {
        let fixture = Fixture::new();
        let mut trust = fixture.trust();
        let (next, signed) = fixture.next_root(&[key(7)]);
        for keys in [vec![key(1)], vec![key(7)], vec![key(8), key(9)]] {
            let bad = sign_trust_root(&next, &keys).unwrap();
            assert!(matches!(
                trust.rotate(&bad),
                Err(PackError::Untrusted { .. })
            ));
        }
        for version in [1, 3, u64::MAX] {
            let skipped = trust_root(version, 1, &[key(7)]);
            let bad = sign_trust_root(&skipped, &[key(1), key(7)]).unwrap();
            assert!(matches!(
                trust.rotate(&bad),
                Err(PackError::RootVersion { current: 1, .. })
            ));
        }
        assert_eq!(trust.root().version(), 1);
        assert!(trust.open_manifest(&fixture.signed_toc()).is_ok());

        trust.rotate(&signed).unwrap();
        assert_eq!(trust.root(), &next);
        // 旧密钥从此失效，旧轮转文档也不能重放。
        assert!(trust.open_manifest(&fixture.signed_toc()).is_err());
        let fresh = sign_manifest(&fixture.pack.manifest, &[key(7)]).unwrap();
        assert!(trust.open_manifest(&fresh).is_ok());
        assert!(trust.rotate(&signed).is_err());
    }

    #[test]
    fn trust_roots_are_validated() {
        let good = trust_root(1, 1, &[key(1)]).spec().clone();
        assert!(TrustRoot::new(good.clone()).is_ok());
        type Case = (&'static str, fn(&mut TrustRootSpec));
        let cases: &[Case] = &[
            ("version", |s| s.version = 0),
            ("zero base threshold", |s| s.base_threshold = 0),
            ("zero extension threshold", |s| s.extension_threshold = 0),
            ("base threshold counts extension keys", |s| {
                s.extension_keys = public(&[key(2)]);
                s.base_threshold = 2;
            }),
            ("unreachable extension threshold", |s| {
                s.extension_threshold = 2
            }),
            ("only extension keys", |s| {
                s.extension_keys = std::mem::take(&mut s.base_keys)
            }),
            ("too many keys", |s| {
                s.base_keys = public(&(1..=17).map(key).collect::<Vec<_>>())
            }),
            ("duplicate key", |s| s.base_keys = public(&[key(1), key(1)])),
            ("key in both roles", |s| {
                s.extension_keys = s.base_keys.clone()
            }),
            // 单位元是小阶点，对它可以伪造签名。
            ("weak key", |s| {
                s.base_keys[0] = [0; 32];
                s.base_keys[0][0] = 1;
            }),
            ("missing namespace", |s| {
                s.reserved_namespaces.retain(|n| n != "Std")
            }),
            ("dotted namespace", |s| {
                s.reserved_namespaces.push("A.B".into())
            }),
            ("too many namespaces", |s| {
                s.reserved_namespaces.resize(33, "A".into())
            }),
        ];
        for (name, change) in cases {
            let mut bad = good.clone();
            change(&mut bad);
            let result = TrustRoot::new(bad);
            assert!(matches!(result, Err(PackError::BadTrustRoot(_))), "{name}");
        }
    }

    #[test]
    fn extension_keys_cannot_issue_base_modules_or_rotate_roots() {
        let mut spec = trust_root(1, 2, &[key(1), key(2)]).spec().clone();
        spec.extension_keys = public(&[key(5)]);
        spec.extension_threshold = 1;
        spec.reserved_namespaces.push("Batteries".into());
        let trust = TrustStore::new(TrustRoot::new(spec.clone()).unwrap());
        let base = Fixture::new().pack.manifest;
        let open = |name: &str, keys: &[_]| {
            let mut manifest = base.clone();
            manifest.modules.truncate(4);
            for (index, module) in manifest.modules.iter_mut().enumerate() {
                module.name = format!("Project.M{index}");
            }
            // 只要夹带一个基座模块就整包拒绝。
            manifest.modules[2].name = name.to_owned();
            trust.open_manifest(&sign_manifest(&manifest, keys).unwrap())
        };
        assert!(open("Project.X", &[key(5)]).is_ok());
        assert!(open("MathlibExtra.X", &[key(5)]).is_ok());
        assert!(open("Project.Mathlib", &[key(5)]).is_ok());
        // 一个基座密钥够扩展门限，但不够基座门限。
        assert!(open("Project.X", &[key(1)]).is_ok());
        for name in [
            "Init",
            "Std.X",
            "Lean.Meta",
            "Mathlib.X",
            "mathlib.X",
            "MATHLIB",
            "ſtd.X",
            "ınit",
            "Batteries.X",
        ] {
            for keys in [vec![key(5)], vec![key(1)], vec![key(1), key(5)]] {
                assert!(
                    matches!(open(name, &keys), Err(PackError::OutOfScope(_))),
                    "{name}"
                );
            }
            assert!(open(name, &[key(1), key(2)]).is_ok(), "{name}");
        }

        // 扩展密钥签的信任根无效，编码往返保持全部字段。
        let mut trust = trust;
        spec.version = 2;
        let next = TrustRoot::new(spec).unwrap();
        let bad = sign_trust_root(&next, &[key(1), key(5)]).unwrap();
        assert!(matches!(
            trust.rotate(&bad),
            Err(PackError::Untrusted {
                valid: 1,
                needed: 2
            })
        ));
        trust
            .rotate(&sign_trust_root(&next, &[key(1), key(2)]).unwrap())
            .unwrap();
        assert_eq!(trust.root(), &next);
    }

    #[test]
    fn manifest_must_match_every_task_expectation() {
        let fixture = Fixture::new();
        let signed = fixture.signed_toc();
        let trust = fixture.trust();
        let modules = ["Mathlib.Algebra.M0", "Mathlib.Algebra.M3"];
        let good = fixture.expected(&modules);
        assert!(trust.verify_manifest(&signed, &good).is_ok());
        let cases = [
            (
                "pack_id",
                ExpectedPack {
                    pack_id: "pack-0002",
                    ..good
                },
            ),
            (
                "bao_root",
                ExpectedPack {
                    bao_root: blake3::hash(b"x"),
                    ..good
                },
            ),
            (
                "size",
                ExpectedPack {
                    lcas_len: good.lcas_len - 1,
                    ..good
                },
            ),
            (
                "toolchain",
                ExpectedPack {
                    toolchain: "leanprover/lean4:v4.35.0",
                    ..good
                },
            ),
        ];
        for (field, expected) in cases {
            let result = trust.verify_manifest(&signed, &expected);
            assert!(
                matches!(result, Err(PackError::Mismatch(f)) if f == field),
                "{field}"
            );
        }
        let absent = fixture.expected(&["Mathlib.Algebra.M0", "Mathlib.Algebra.M9"]);
        assert!(matches!(
            trust.verify_manifest(&signed, &absent),
            Err(PackError::MissingModule(name)) if name == "Mathlib.Algebra.M9"
        ));
    }

    #[test]
    fn packs_are_split_in_topological_order() {
        assert_eq!(
            plan_packs(&[3, 3, 3, 10, 1, 1], 6),
            [0..2, 2..3, 3..4, 4..6]
        );
        assert_eq!(plan_packs(&[u64::MAX, u64::MAX], u64::MAX), [0..1, 1..2]);
        assert!(plan_packs(&[], 6).is_empty());
    }

    /// 用真实 Lean 工具链的产物测压缩率与清单大小。
    /// 需要 `PMEV_LEAN_LIB` 指向 `lib/lean`；基址只在内存中改写，不代表完成了重定位。
    #[test]
    #[ignore = "needs PMEV_LEAN_LIB"]
    fn real_lean_modules_round_trip() {
        use std::path::{Path, PathBuf};
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "olean") {
                    out.push(path);
                }
            }
        }
        let lib = PathBuf::from(std::env::var("PMEV_LEAN_LIB").unwrap());
        let mut paths = Vec::new();
        walk(&lib.join("Init"), &mut paths);
        paths.push(lib.join("LeanChecker.olean"));
        paths.sort();
        let mut base = BASE_WINDOW.start;
        let mut modules = Vec::new();
        for path in &paths {
            let stem = path.with_extension("");
            let relative = stem.strip_prefix(&lib).unwrap();
            let parts: Vec<_> = relative.iter().map(|part| part.to_str().unwrap()).collect();
            let mut files = Vec::new();
            for kind in FileKind::ALL {
                let file = PathBuf::from(format!("{}{}", stem.display(), kind.extension()));
                let Ok(mut data) = std::fs::read(&file) else {
                    continue;
                };
                data[80..88].copy_from_slice(&base.to_le_bytes());
                base += (data.len() as u64).next_multiple_of(BASE_ALIGN);
                files.push((kind, data));
            }
            modules.push(Module {
                name: parts.join("."),
                layout: if files.len() > 1 {
                    ModuleLayout::WithSidecars
                } else {
                    ModuleLayout::Plain
                },
                files,
            });
        }
        let samples: Vec<_> = modules
            .iter()
            .flat_map(|module| &module.files)
            .map(|(_, data)| &data[..data.len().min(16 * 1024)])
            .collect();
        let dictionary = Dictionary::train(&samples).unwrap();
        let raw: usize = modules
            .iter()
            .flat_map(|m| &m.files)
            .map(|f| f.1.len())
            .sum();
        let plain = build(&modules, None).unwrap();
        let pack = build(&modules, Some(&dictionary)).unwrap();
        let toc = sign_manifest(&pack.manifest, &[key(1)]).unwrap();
        println!(
            "modules={} files={} raw={raw} lcas_zstd3={} lcas_zstd3_dict={} dict={} toc={} obao={}",
            modules.len(),
            modules.iter().map(|m| m.files.len()).sum::<usize>(),
            plain.lcas.len(),
            pack.lcas.len(),
            dictionary.bytes().len(),
            toc.len(),
            pack.outboard.encode().len(),
        );
        let manifest = Fixture::new().trust().open_manifest(&toc).unwrap();
        let mut unpacker = Unpacker::new(&manifest, Some(&dictionary)).unwrap();
        let range = whole(&pack);
        for (entry, module) in manifest.modules.iter().zip(&modules) {
            for (file, (_, data)) in entry.files.iter().zip(&module.files) {
                assert_eq!(unpacker.extract(file, &range).unwrap(), *data);
            }
        }
    }
}
