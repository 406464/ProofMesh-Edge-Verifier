//! 发布文档的格式与验签：信任根、发布清单、更新源。
//!
//! 只做纯计算，不碰网络和磁盘。`xtask release` 用 `#[path]` 直接引用本文件，
//! 所以签名工具与 worker 用的是同一份格式和同一份检查。

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

pub const PRODUCT: &str = "pmev-worker";
/// worker 程序本身的角色名，每个目标必须恰好有一个。
pub const WORKER_ROLE: &str = "worker";
pub const MAX_WORKER_BYTES: u64 = 128 * 1024 * 1024;
/// 附件（例如 `kproof-export`，约 120 MB）的上限。
pub const MAX_COMPONENT_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_FILES: usize = 8;
pub const ROOT_SCHEMA: &str = "pmev-update-root-v1";
pub const MANIFEST_SCHEMA: &str = "pmev-update-manifest-v2";
/// 每个目标只有一个文件的旧格式。它从未用于发布，读到时明确拒绝。
const OLD_MANIFEST_SCHEMA: &str = "pmev-update-manifest-v1";
pub const ROOT_DOMAIN: &[u8] = b"pmev-update-root-v1\n";
pub const MANIFEST_DOMAIN: &[u8] = b"pmev-update-manifest-v2\n";
pub const MAX_FEED_BYTES: u64 = 512 * 1024;
pub const MAX_ROOT_CHAIN: usize = 32;
pub const MAX_VALIDITY_MS: u64 = 90 * 24 * 60 * 60 * 1000;
pub const MAX_CLOCK_SKEW_MS: u64 = 24 * 60 * 60 * 1000;
pub const MAX_KEYS: usize = 16;
pub const MAX_SIGNATURES: usize = 32;
pub const MAX_ARTIFACTS: usize = 64;
pub const MAX_URL_BYTES: usize = 2048;

type Result<T> = std::result::Result<T, DocError>;

#[derive(Debug, thiserror::Error)]
pub enum DocError {
    #[error("malformed {what}: {why}")]
    Malformed { what: &'static str, why: String },
    #[error("{0} does not carry enough valid signatures")]
    BadSignature(&'static str),
    #[error("root chain jumps from version {have} to {got}")]
    RootGap { have: u64, got: u64 },
    #[error("update root has expired")]
    RootExpired,
    #[error("release manifest has expired")]
    Expired,
    #[error("release manifest is dated in the future; check the system clock")]
    NotYetValid,
    #[error("release manifest uses the retired format v1; it has to be published again")]
    RetiredFormat,
    #[error("release has no artifact for {0}")]
    NoArtifact(String),
    #[error("response exceeds {0} bytes")]
    TooLarge(u64),
    #[error("update URL is not allowed: {0}")]
    InsecureUrl(&'static str),
}

pub fn malformed(what: &'static str, why: impl ToString) -> DocError {
    let why = why.to_string().chars().take(200).collect();
    DocError::Malformed { what, why }
}

/// `payload` 是 JSON 文本，签名覆盖它的原始字节，验签之后才解释内容。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub payload: String,
    pub signatures: Vec<KeySignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeySignature {
    pub key: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Feed {
    #[serde(default)]
    pub roots: Vec<Envelope>,
    pub manifest: Envelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootDoc {
    pub schema: String,
    pub version: u64,
    pub expires_at_ms: u64,
    pub root_keys: Vec<String>,
    pub root_threshold: usize,
    pub release_keys: Vec<String>,
    pub release_threshold: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestDoc {
    pub schema: String,
    pub product: String,
    pub sequence: u64,
    pub version: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub artifacts: Vec<ArtifactDoc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactDoc {
    pub target: String,
    /// 一起安装、一起回滚的文件：一个 worker 和任意个附件。
    pub files: Vec<FileDoc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDoc {
    /// worker 按角色找附件。不认识的角色也会照样安装，由新版 worker 自己使用。
    pub role: String,
    pub url: String,
    pub size: u64,
    pub sha256: String,
    /// 附件只适用于某个 Lean 版本时填写，例如 `4.36.0`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lean_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySet {
    pub keys: BTreeMap<[u8; 32], VerifyingKey>,
    pub threshold: usize,
}

impl KeySet {
    pub fn parse(keys: &[String], threshold: usize) -> Result<Self> {
        if keys.is_empty() || keys.len() > MAX_KEYS {
            return Err(malformed("root", "key count out of range"));
        }
        let mut parsed = BTreeMap::new();
        for key in keys {
            let bytes = decode_hex::<32>(key).ok_or_else(|| malformed("root", "key is not hex"))?;
            let key = VerifyingKey::from_bytes(&bytes)
                .ok()
                .filter(|key| !key.is_weak())
                .ok_or_else(|| malformed("root", "invalid Ed25519 key"))?;
            if parsed.insert(bytes, key).is_some() {
                return Err(malformed("root", "duplicate key"));
            }
        }
        if threshold == 0 || threshold > parsed.len() {
            return Err(malformed("root", "threshold out of range"));
        }
        Ok(Self {
            keys: parsed,
            threshold,
        })
    }

    /// 按不同公钥计数，同一把密钥重复签名只算一次。
    pub fn verify(&self, what: &'static str, domain: &[u8], envelope: &Envelope) -> Result<()> {
        if envelope.signatures.len() > MAX_SIGNATURES {
            return Err(malformed(what, "too many signatures"));
        }
        let message = [domain, envelope.payload.as_bytes()].concat();
        let mut valid = BTreeSet::new();
        for entry in &envelope.signatures {
            let (Some(id), Some(sig)) =
                (decode_hex::<32>(&entry.key), decode_hex::<64>(&entry.sig))
            else {
                continue;
            };
            let signature = Signature::from_bytes(&sig);
            if self
                .keys
                .get(&id)
                .is_some_and(|key| key.verify_strict(&message, &signature).is_ok())
            {
                valid.insert(id);
            }
        }
        if valid.len() < self.threshold {
            return Err(DocError::BadSignature(what));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct TrustRoot {
    pub version: u64,
    pub expires_at_ms: u64,
    pub root: KeySet,
    pub release: KeySet,
}

impl TrustRoot {
    pub fn parse(payload: &str) -> Result<Self> {
        let doc: RootDoc = serde_json::from_str(payload).map_err(|e| malformed("root", e))?;
        if doc.schema != ROOT_SCHEMA || doc.version == 0 {
            return Err(malformed("root", "unexpected schema or version"));
        }
        Ok(Self {
            version: doc.version,
            expires_at_ms: doc.expires_at_ms,
            root: KeySet::parse(&doc.root_keys, doc.root_threshold)?,
            release: KeySet::parse(&doc.release_keys, doc.release_threshold)?,
        })
    }

    /// 沿链逐版前进，返回最新的根和新接受的信封。已知版本直接跳过，不允许跳版。
    pub fn advance(&self, chain: &[Envelope]) -> Result<(Self, Vec<Envelope>)> {
        if chain.len() > MAX_ROOT_CHAIN {
            return Err(malformed("root", "chain too long"));
        }
        let mut current = self.clone();
        let mut accepted = Vec::new();
        for envelope in chain {
            let next = Self::parse(&envelope.payload)?;
            if next.version <= current.version {
                continue;
            }
            if current.version.checked_add(1) != Some(next.version) {
                return Err(DocError::RootGap {
                    have: current.version,
                    got: next.version,
                });
            }
            current.root.verify("root", ROOT_DOMAIN, envelope)?;
            next.root.verify("root", ROOT_DOMAIN, envelope)?;
            accepted.push(envelope.clone());
            current = next;
        }
        Ok((current, accepted))
    }
}

/// 验签并检查清单本身。`now` 不早于 `system_now`，用来抵御本机时钟被拨回。
pub fn open_manifest(
    root: &TrustRoot,
    envelope: &Envelope,
    system_now: u64,
    now: u64,
) -> Result<(ManifestDoc, Version)> {
    if root.expires_at_ms <= now {
        return Err(DocError::RootExpired);
    }
    // 旧格式的签名域不同，验签必然失败。这里只用未验签的字段给出确切的原因。
    if schema_of(&envelope.payload).as_deref() == Some(OLD_MANIFEST_SCHEMA) {
        return Err(DocError::RetiredFormat);
    }
    root.release.verify("manifest", MANIFEST_DOMAIN, envelope)?;
    let doc: ManifestDoc =
        serde_json::from_str(&envelope.payload).map_err(|e| malformed("manifest", e))?;
    if doc.schema != MANIFEST_SCHEMA || doc.product != PRODUCT {
        return Err(malformed("manifest", "unexpected schema or product"));
    }
    if doc.artifacts.len() > MAX_ARTIFACTS {
        return Err(malformed("manifest", "too many artifacts"));
    }
    if doc.issued_at_ms > system_now.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(DocError::NotYetValid);
    }
    if doc.expires_at_ms <= now {
        return Err(DocError::Expired);
    }
    if doc.expires_at_ms.saturating_sub(doc.issued_at_ms) > MAX_VALIDITY_MS {
        return Err(malformed("manifest", "validity period too long"));
    }
    let version = Version::parse(&doc.version).map_err(|e| malformed("manifest", e))?;
    Ok((doc, version))
}

pub fn schema_of(payload: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Tag {
        schema: String,
    }
    let tag: Tag = serde_json::from_str(payload).ok()?;
    Some(tag.schema)
}

impl ManifestDoc {
    /// 某个平台的全部文件及其哈希，worker 排在第一个。
    pub fn files(
        &self,
        target: &str,
        allow_loopback_http: bool,
    ) -> Result<Vec<(&FileDoc, [u8; 32])>> {
        let mut matching = self.artifacts.iter().filter(|a| a.target == target);
        let artifact = matching
            .next()
            .ok_or_else(|| DocError::NoArtifact(target.to_owned()))?;
        if matching.next().is_some() {
            return Err(malformed("manifest", "duplicate artifact target"));
        }
        if artifact.files.len() > MAX_FILES {
            return Err(malformed("manifest", "too many files"));
        }
        let mut roles = BTreeSet::new();
        let mut hashes = BTreeSet::new();
        let mut files = Vec::with_capacity(artifact.files.len());
        for file in &artifact.files {
            let sha256 = file.check(allow_loopback_http)?;
            // 下载时以哈希命名，内容相同的两个文件会互相覆盖。
            if !roles.insert(&file.role) || !hashes.insert(sha256) {
                return Err(malformed("manifest", "duplicate file"));
            }
            files.push((file, sha256));
        }
        if !roles.iter().any(|role| *role == WORKER_ROLE) {
            return Err(malformed("manifest", "no worker program"));
        }
        files.sort_by_key(|(file, _)| file.role != WORKER_ROLE);
        Ok(files)
    }
}

impl FileDoc {
    fn check(&self, allow_loopback_http: bool) -> Result<[u8; 32]> {
        if !is_role(&self.role) {
            return Err(malformed("manifest", "invalid file role"));
        }
        if !self.lean_version.as_deref().is_none_or(is_lean_version) {
            return Err(malformed("manifest", "invalid Lean version"));
        }
        if self.size == 0 {
            return Err(malformed("manifest", "empty file"));
        }
        let limit = if self.role == WORKER_ROLE {
            MAX_WORKER_BYTES
        } else {
            MAX_COMPONENT_BYTES
        };
        if self.size > limit {
            return Err(DocError::TooLarge(limit));
        }
        let sha256 = decode_hex::<32>(&self.sha256)
            .ok_or_else(|| malformed("manifest", "file hash is not hex"))?;
        check_url(&self.url, allow_loopback_http)?;
        Ok(sha256)
    }
}

/// 角色名会用作目录名和文件名。
pub fn is_role(role: &str) -> bool {
    let edge = |byte: Option<&u8>| byte.is_some_and(|byte| *byte != b'-');
    let bytes = role.as_bytes();
    bytes.len() <= 32
        && edge(bytes.first())
        && edge(bytes.last())
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

pub fn is_lean_version(version: &str) -> bool {
    version.len() <= 64 && Version::parse(version).is_ok()
}

/// 只允许 HTTPS；测试可放行回环地址上的 HTTP。
pub fn check_url(raw: &str, allow_loopback_http: bool) -> Result<Url> {
    if raw.len() > MAX_URL_BYTES {
        return Err(DocError::InsecureUrl("too long"));
    }
    let url = Url::parse(raw).map_err(|_| DocError::InsecureUrl("not an absolute URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(DocError::InsecureUrl("embedded credentials"));
    }
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(_)) => false,
        None => return Err(DocError::InsecureUrl("missing host")),
    };
    match url.scheme() {
        "https" => Ok(url),
        "http" if loopback && allow_loopback_http => Ok(url),
        _ => Err(DocError::InsecureUrl("HTTPS is required")),
    }
}

pub fn decode_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut out = [0; N];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}
