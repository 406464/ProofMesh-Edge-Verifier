//! HTTPS 回源：合并 Range 请求、断点续传，字节先过 bao 或签名校验才交给调用方或落盘。
//!
//! 对象存储与 GitHub Release 都只当作不可信的字节源，不附加身份凭据。
//! R2 预签名 GET 地址只用于原请求，禁止重定向。公开地址逐跳检查，错误只记录源站。

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;

use blake3::Hash;
use pmev_contract::edge_v2::{trust_root_rotation_url, PackRef};
use ureq::http::{header, HeaderMap, Response};
use url::{Host, Url};

use crate::bao_verify::{BaoError, Outboard, StreamVerifier, VerifiedGroup, VerifiedRange};
use crate::local_store::{Begin, LocalStore, Pinned, ResolvedFile, StoreError};
use crate::packfile::{
    Dictionary, ExpectedPack, FileEntry, ModuleEntry, ModuleLayout, PackError, TrustRootLedger,
    TrustRootLedgerError, TrustStore, Unpacker, VerifiedManifest, MAX_LCAS_LEN, MAX_TOC_LEN,
    MAX_TRUST_ROOT_LEN,
};

/// 单次 [`HttpFetcher::rotate_ledger`] 最多顺序推进的信任根版本数，防止极大的目标版本拖垮节点。
pub const MAX_TRUST_ROOT_ROTATION_STEPS: u64 = 64;

/// 一次下载中（即使每次都有进展）允许的失败总数。
const MAX_FAILURES: u32 = 64;
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const READ_BUFFER: usize = 64 * 1024;
const QUEUED_CHUNKS: usize = 4;
const MAX_REDIRECT_DRAIN_BYTES: u64 = 4 * 1024;
/// Persistent fetch thread pool size (eliminates per-HTTP-request OS thread churn).
const FETCH_OP_POOL_WORKERS: usize = 8;

type FetchOp = Box<dyn FnOnce() + Send + 'static>;

fn fetch_op_pool() -> &'static mpsc::SyncSender<FetchOp> {
    static POOL: OnceLock<mpsc::SyncSender<FetchOp>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<FetchOp>(FETCH_OP_POOL_WORKERS * 2);
        let shared_rx = Arc::new(Mutex::new(rx));
        for idx in 0..FETCH_OP_POOL_WORKERS {
            let rx = Arc::clone(&shared_rx);
            let _ = std::thread::Builder::new()
                .name(format!("pmev-fetch-{idx}"))
                .spawn(move || loop {
                    let task = {
                        let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    match task {
                        Ok(op) => op(),
                        Err(_) => break,
                    }
                });
        }
        tx
    })
}
/// 等待数据和退避期间检查取消标志的间隔。
const CANCEL_POLL: Duration = Duration::from_millis(100);

#[derive(Clone, Debug)]
pub struct FetchConfig {
    /// 仅供测试：允许对回环 IP 字面量使用明文 HTTP，同时忽略代理环境变量。
    pub allow_loopback_http: bool,
    pub max_redirects: u32,
    /// 连续多少次没有进展后放弃。
    pub max_attempts: u32,
    pub backoff_base: Duration,
    /// 两段需要的数据相隔不超过此值时合并为一次请求。
    pub coalesce_gap: u64,
    /// 合并后单次请求的上限；单个文件更大时仍整体请求。
    pub max_request_len: u64,
    pub max_object_len: u64,
    pub connect_timeout: Duration,
    /// 等待响应头，或两次读到数据之间的最长间隔。
    pub idle_timeout: Duration,
    /// 响应体总时限为 30 秒加上按此速率传完所需的时间，防止对端无限慢发。
    pub min_bytes_per_sec: u64,
    /// 需要的内容超过包的一半时，把整个 `.lcas` 也留在 CAS 里，供 P2P 分享。
    /// 默认关闭，因为同一内容会占两份空间。
    pub keep_packs: bool,
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            allow_loopback_http: false,
            max_redirects: 5,
            max_attempts: 5,
            backoff_base: Duration::from_millis(500),
            coalesce_gap: 128 * 1024,
            // 64 MiB covers 100% of real 40-61.6 MiB base packs in 1 streaming GET
            // (-74% Range requests on cold start), kept low-RAM by rolling-window unpack.
            max_request_len: 64 * 1024 * 1024,
            max_object_len: MAX_LCAS_LEN,
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            min_bytes_per_sec: 32 * 1024,
            keep_packs: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("refused url: {0}")]
    BadUrl(&'static str),
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("{url}: http status {status}")]
    Status {
        url: String,
        status: u16,
        retry_after: Option<Duration>,
        /// 已判定请求本身带 SigV4 签名，不保留其查询参数。
        presigned: bool,
    },
    #[error("{url}: {reason}")]
    Transport { url: String, reason: String },
    #[error("{url}: {reason}")]
    BadResponse { url: String, reason: &'static str },
    #[error("content exceeds the {limit} byte limit")]
    TooLarge { limit: u64 },
    #[error("download cancelled")]
    Cancelled,
    #[error(transparent)]
    Bao(BaoError),
    #[error(transparent)]
    Pack(#[from] PackError),
    #[error(transparent)]
    Ledger(#[from] TrustRootLedgerError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// 供调用方决定如何上报与处理的错误类别。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchErrorKind {
    /// 连接、超时或服务器异常，换源或稍后重试可能成功。
    Network,
    /// 源站没有该对象，或清单、本地 CAS 中缺少所需文件。
    Missing,
    /// 签名、哈希或任务要求不符。
    Untrusted,
    StorageFull,
    Storage,
    /// 地址不符合策略，未发出请求。
    Refused,
    Cancelled,
}

impl From<BaoError> for FetchError {
    fn from(error: BaoError) -> Self {
        // 落盘回调的错误经过 BaoError::Sink 传出，这里还原，避免磁盘故障被当成校验失败。
        match error {
            BaoError::Sink(error) => match error.downcast::<StoreError>() {
                Ok(error) => Self::Store(error),
                Err(error) => Self::Store(StoreError::Io(error)),
            },
            error => Self::Bao(error),
        }
    }
}

impl FetchError {
    /// 只有实际被拒绝的请求携带预签名时，调用方才应尝试更新授权。
    /// 403 也可能表示对象不存在，调用方须限制更新次数。
    pub fn is_presigned_access_denied(&self) -> bool {
        matches!(
            self,
            Self::Status {
                status: 401 | 403,
                presigned: true,
                ..
            }
        )
    }

    pub fn kind(&self) -> FetchErrorKind {
        use FetchErrorKind as Kind;
        match self {
            // 对象存储对无权列目录的请求用 403 表示不存在。
            Self::Status {
                status: 401 | 403 | 404 | 410,
                ..
            } => Kind::Missing,
            Self::Status { .. }
            | Self::Transport { .. }
            | Self::BadResponse { .. }
            | Self::TooManyRedirects => Kind::Network,
            Self::BadUrl(_) => Kind::Refused,
            Self::Cancelled => Kind::Cancelled,
            Self::Pack(PackError::MissingModule(_)) | Self::Store(StoreError::MissingFile(_)) => {
                Kind::Missing
            }
            Self::TooLarge { .. } | Self::Bao(_) | Self::Pack(_) => Kind::Untrusted,
            Self::Ledger(TrustRootLedgerError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
                ) =>
            {
                Kind::StorageFull
            }
            Self::Ledger(TrustRootLedgerError::Io(_) | TrustRootLedgerError::UnsafeLayout(_)) => {
                Kind::Storage
            }
            Self::Ledger(_) => Kind::Untrusted,
            Self::Store(StoreError::CapacityExceeded { .. }) => Kind::StorageFull,
            Self::Store(StoreError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
                ) =>
            {
                Kind::StorageFull
            }
            Self::Store(_) => Kind::Storage,
        }
    }

    /// 哈希不符、签名不符和协议错误重试也不会变好，换源由调用方决定。
    fn is_transient(&self) -> bool {
        match self {
            Self::Transport { .. } => true,
            Self::Status { status, .. } => matches!(status, 408 | 429 | 500..=599),
            _ => false,
        }
    }
}

/// 把需要的区间扩到 bao 组边界，再合并相邻或间隔很小的区间。
///
/// 每个输入区间必定完整落在某一个输出区间内。
pub fn plan_ranges(
    needed: &[Range<u64>],
    outboard: &Outboard,
    gap: u64,
    max_len: u64,
) -> Result<Vec<Range<u64>>, BaoError> {
    let mut aligned = needed
        .iter()
        .map(|range| outboard.align(range.clone()))
        .collect::<Result<Vec<_>, _>>()?;
    aligned.sort_unstable_by_key(|range| (range.start, range.end));
    let mut plan: Vec<Range<u64>> = Vec::new();
    for next in aligned {
        if let Some(last) = plan.last_mut() {
            let end = last.end.max(next.end);
            let near = next.start <= last.end.saturating_add(gap);
            if next.end <= last.end || (near && end - last.start <= max_len) {
                last.end = end;
                continue;
            }
        }
        plan.push(next);
    }
    Ok(plan)
}

/// 一个包的下载来源。
#[derive(Clone, Copy)]
pub struct PackSource<'a> {
    pub lcas_url: &'a str,
    pub manifest: &'a VerifiedManifest,
    pub outboard: &'a Outboard,
    pub dictionary: Option<&'a Dictionary>,
}

/// 任一对象用预签名 GET 时，整个包都必须避开 P2P，包括清单或字典单独受限的情况。
pub fn is_presigned_pack(pack: &PackRef) -> bool {
    [&pack.r2_url, &pack.manifest_url, &pack.outboard_url]
        .into_iter()
        .chain(&pack.dictionary_url)
        .any(|url| is_presigned_url(url))
}

/// 装入 CAS 的一个模块。各文件由 [`Pinned`] 固定，用完之前不要丢弃。
#[derive(Debug)]
pub struct InstalledModule {
    pub name: String,
    pub layout: ModuleLayout,
    /// 清单为该模块列出的全部文件。
    pub files: Vec<ResolvedFile>,
}

/// HTTPS 之外的可选字节源，例如 P2P。
///
/// 实现从 `range` 起点开始按顺序把已校验的组交给 `sink`，随时可以停下，剩余部分由 HTTPS
/// 补齐。自身的失败不算错误，只有 `sink` 返回的错误需要原样传出；`cancel` 置位后应尽快返回。
pub trait RangeSource: Send + Sync {
    fn stream(
        &self,
        outboard: &Outboard,
        range: Range<u64>,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> io::Result<()>;
}

/// 阻塞式下载器，可在多个线程间共享，克隆共用连接池。
#[derive(Clone)]
pub struct HttpFetcher {
    agent: ureq::Agent,
    config: FetchConfig,
    cancel: Arc<AtomicBool>,
    source: Option<Arc<dyn RangeSource>>,
}

impl HttpFetcher {
    pub fn new(config: FetchConfig) -> Self {
        // 沿用项目的 ring TLS 提供者，包的完整性另由签名与 bao 保证。
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(provider)
            .build();
        let mut builder = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!config.allow_loopback_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            // Prevent TLS-handshake thrashing when parallelizing 46-pack fetches (default=3).
            .max_idle_connections(32)
            .max_idle_connections_per_host(16)
            .no_delay(true)
            .timeout_connect(Some(config.connect_timeout))
            .timeout_recv_response(Some(config.idle_timeout))
            .timeout_per_read(Some(config.idle_timeout));
        if config.allow_loopback_http {
            builder = builder.proxy(None);
        }
        Self {
            agent: builder.build().into(),
            config,
            cancel: Arc::default(),
            source: None,
        }
    }

    /// 返回先从 `source` 取大对象、不足部分再走 HTTPS 的克隆。清单、信任根和 `.obao`
    /// 始终只走 HTTPS。
    pub fn with_source(&self, source: Arc<dyn RangeSource>) -> Self {
        Self {
            source: Some(source),
            ..self.clone()
        }
    }

    /// 返回受 `cancel` 控制的克隆，置位后约 0.1 秒内以 [`FetchError::Cancelled`]
    /// 返回，即使对端没有任何响应。已校验的半成品留作续传。
    pub fn with_cancel(&self, cancel: Arc<AtomicBool>) -> Self {
        Self {
            cancel,
            ..self.clone()
        }
    }

    fn check_cancel(&self) -> Result<(), FetchError> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(FetchError::Cancelled);
        }
        Ok(())
    }

    // ------------------------------------------------------------ 按派单取包

    /// URL 可以随授权更新。缓存仍须符合本次派单的长度限制、签名与完整包身份。
    fn cached_manifest(
        pack: &PackRef,
        expected: &ExpectedPack<'_>,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Option<VerifiedManifest> {
        let signed = store.cached_manifest(&expected.bao_root)?;
        let size = pack.manifest_size as usize;
        if signed.len() > size || (is_presigned_pack(pack) && signed.len() != size) {
            return None;
        }
        trust.verify_manifest(&signed, expected).ok()
    }

    fn pack_manifest(
        &self,
        pack: &PackRef,
        expected: &ExpectedPack<'_>,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Result<VerifiedManifest, FetchError> {
        let private = is_presigned_pack(pack);
        if private {
            store.mark_private_pack(&expected.bao_root)?;
        }
        if let Some(manifest) = Self::cached_manifest(pack, expected, trust, store) {
            return Ok(manifest);
        }
        let signed = self.manifest_bytes(&pack.manifest_url, pack.manifest_size, private)?;
        let manifest = trust.verify_manifest(&signed, expected)?;
        store.cache_manifest(&expected.bao_root, &signed)?;
        Ok(manifest)
    }

    /// 按派单取得 `modules` 的整组文件：核对清单，只下载本地缺少的部分，解包入库。
    ///
    /// 本地已齐全时不发任何请求，但仍会对缓存的清单重新验签。
    pub fn install_pack(
        &self,
        pack: &PackRef,
        toolchain: &str,
        modules: &[&str],
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Result<Vec<InstalledModule>, FetchError> {
        let bao_root =
            Hash::from_hex(&pack.bao_root).map_err(|_| PackError::Mismatch("bao_root"))?;
        let expected = ExpectedPack {
            pack_id: &pack.pack_id,
            bao_root,
            lcas_len: pack.size,
            toolchain,
            modules,
        };
        let manifest = self.pack_manifest(pack, &expected, trust, store)?;
        let entries = find_modules(&manifest, modules)?;
        match resolve(store, &entries) {
            Err(StoreError::MissingFile(_)) => {}
            result => return Ok(result?),
        }
        let outboard =
            self.fetch_outboard_cached(&pack.outboard_url, bao_root, pack.size, store)?;
        let dictionary = self.load_dictionary(pack, &manifest, store)?;
        let source = PackSource {
            lcas_url: &pack.r2_url,
            manifest: &manifest,
            outboard: &outboard,
            dictionary: dictionary.as_ref(),
        };
        self.install_modules(source, store, modules)
    }

    /// 只在本地检查整包清单和模块文件，遇到私有派单时同步禁止分享旧副本。
    pub fn is_whole_pack_cached(
        pack: &PackRef,
        toolchain: &str,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> bool {
        let Ok(bao_root) = Hash::from_hex(&pack.bao_root) else {
            return false;
        };
        if is_presigned_pack(pack) && store.mark_private_pack(&bao_root).is_err() {
            return false;
        }
        let expected = ExpectedPack {
            pack_id: &pack.pack_id,
            bao_root,
            lcas_len: pack.size,
            toolchain,
            modules: &[],
        };
        let Some(manifest) = Self::cached_manifest(pack, &expected, trust, store) else {
            return false;
        };
        let entries: Vec<&ModuleEntry> = manifest.modules.iter().collect();
        resolve(store, &entries).is_ok()
    }

    /// 整包安装只需一次清单验签和解码。
    pub fn install_whole_pack(
        &self,
        pack: &PackRef,
        toolchain: &str,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Result<Vec<InstalledModule>, FetchError> {
        let bao_root =
            Hash::from_hex(&pack.bao_root).map_err(|_| PackError::Mismatch("bao_root"))?;
        let expected = ExpectedPack {
            pack_id: &pack.pack_id,
            bao_root,
            lcas_len: pack.size,
            toolchain,
            modules: &[],
        };
        let manifest = self.pack_manifest(pack, &expected, trust, store)?;
        let entries: Vec<&ModuleEntry> = manifest.modules.iter().collect();
        match resolve(store, &entries) {
            Err(StoreError::MissingFile(_)) => {}
            result => return Ok(result?),
        }
        let names: Vec<&str> = manifest.modules.iter().map(|m| m.name.as_str()).collect();
        let outboard =
            self.fetch_outboard_cached(&pack.outboard_url, bao_root, pack.size, store)?;
        let dictionary = self.load_dictionary(pack, &manifest, store)?;
        let source = PackSource {
            lcas_url: &pack.r2_url,
            manifest: &manifest,
            outboard: &outboard,
            dictionary: dictionary.as_ref(),
        };
        self.install_modules(source, store, &names)
    }

    /// 字典由多个包共用，按哈希存在 CAS 里。
    fn load_dictionary(
        &self,
        pack: &PackRef,
        manifest: &VerifiedManifest,
        store: &LocalStore,
    ) -> Result<Option<Dictionary>, FetchError> {
        let Some(expected) = manifest.dictionary else {
            return Ok(None);
        };
        if let Some(cached) = store.get_verified(&expected.hash)? {
            if cached.len() != u64::from(expected.len) {
                return Err(PackError::WrongDictionary.into());
            }
            let mut bytes = Vec::new();
            cached
                .open()
                .and_then(|file| file.take(cached.len() + 1).read_to_end(&mut bytes))
                .map_err(StoreError::Io)?;
            return Ok(Some(Dictionary::open(manifest, bytes)?));
        }
        let url = pack
            .dictionary_url
            .as_deref()
            .ok_or(PackError::WrongDictionary)?;
        let dictionary = self.fetch_dictionary(url, manifest)?;
        if let Some(dictionary) = &dictionary {
            store.put_bytes(dictionary.hash(), dictionary.bytes())?;
        }
        Ok(dictionary)
    }

    // ------------------------------------------------------------ 小文档

    /// 下载 `.ltoc` 并完成 [`TrustStore::verify_manifest`] 的全部核对。
    pub fn fetch_manifest(
        &self,
        url: &str,
        trust: &TrustStore,
        expected: &ExpectedPack<'_>,
    ) -> Result<VerifiedManifest, FetchError> {
        let signed = self.document(url, MAX_TOC_LEN as u64)?;
        Ok(trust.verify_manifest(&signed, expected)?)
    }

    /// 私有包的中心读取路径，与边缘安装共用精确的签名清单长度和验签规则。
    pub fn fetch_manifest_bounded(
        &self,
        url: &str,
        trust: &TrustStore,
        expected: &ExpectedPack<'_>,
        manifest_size: u32,
    ) -> Result<VerifiedManifest, FetchError> {
        let signed = self.manifest_bytes(url, manifest_size, true)?;
        Ok(trust.verify_manifest(&signed, expected)?)
    }

    fn manifest_bytes(
        &self,
        url: &str,
        manifest_size: u32,
        exact: bool,
    ) -> Result<Vec<u8>, FetchError> {
        let limit = u64::from(manifest_size).min(MAX_TOC_LEN as u64);
        let signed = self.document(url, limit)?;
        if exact && signed.len() != manifest_size as usize {
            return Err(PackError::Mismatch("manifest_size").into());
        }
        Ok(signed)
    }

    /// 下载下一版信任根并轮转。
    pub fn fetch_trust_root(&self, url: &str, trust: &mut TrustStore) -> Result<(), FetchError> {
        Ok(trust.rotate(&self.document(url, MAX_TRUST_ROOT_LEN as u64)?)?)
    }

    /// 从 `base_url` 按序拉取 `v<N>.pmroot`，逐版验签并持久化到 `ledger`，直到达到
    /// `target_version` 或耗尽本次调用的步数上限 [`MAX_TRUST_ROOT_ROTATION_STEPS`]。
    ///
    /// 当前版本已不低于 `target_version` 时不发任何请求，直接返回当前版本。
    pub fn rotate_ledger(
        &self,
        base_url: &str,
        target_version: u64,
        ledger: &mut TrustRootLedger,
    ) -> Result<u64, FetchError> {
        let mut current = ledger.version();
        if current >= target_version {
            return Ok(current);
        }
        // 提前校验基地址，避免拼出非法 URL、含 query/fragment 的地址或发出明文 HTTP 请求。
        if base_url.contains(['?', '#']) {
            return Err(FetchError::BadUrl(
                "trust root base URL must not contain query or fragment",
            ));
        }
        self.parse_url(base_url)?;
        let cap = current
            .saturating_add(MAX_TRUST_ROOT_ROTATION_STEPS)
            .min(target_version);
        while current < cap {
            self.check_cancel()?;
            let next = current.checked_add(1).ok_or(PackError::RootVersion {
                current,
                got: target_version,
            })?;
            let url = trust_root_rotation_url(base_url, next);
            let signed = self.document(&url, MAX_TRUST_ROOT_LEN as u64)?;
            current = ledger.apply_rotation(&signed)?;
        }
        Ok(current)
    }

    pub fn fetch_outboard(
        &self,
        url: &str,
        root: Hash,
        object_len: u64,
    ) -> Result<Outboard, FetchError> {
        self.check_object_len(object_len)?;
        let encoded = match Outboard::encoded_len(object_len)? {
            // 只有一组的对象没有内部节点。
            0 => Vec::new(),
            len => self.document(url, len)?,
        };
        Ok(Outboard::parse(root, object_len, &encoded)?)
    }

    /// Loads `.obao` from `store` cache (always re-verifying all BLAKE3 internal nodes
    /// against `root`) and falls back to HTTPS download on miss or corruption.
    pub fn fetch_outboard_cached(
        &self,
        url: &str,
        root: Hash,
        object_len: u64,
        store: &LocalStore,
    ) -> Result<Outboard, FetchError> {
        self.check_object_len(object_len)?;
        let expected_len = Outboard::encoded_len(object_len)?;
        if expected_len == 0 {
            return Ok(Outboard::parse(root, object_len, &[])?);
        }
        if let Some(cached) = store.cached_outboard(&root, expected_len) {
            if let Ok(outboard) = Outboard::parse(root, object_len, &cached) {
                return Ok(outboard);
            }
        }
        let encoded = self.document(url, expected_len)?;
        let outboard = Outboard::parse(root, object_len, &encoded)?;
        let _ = store.cache_outboard(&root, &encoded);
        Ok(outboard)
    }

    /// 清单没有声明字典时返回 `None`，不发请求。
    pub fn fetch_dictionary(
        &self,
        url: &str,
        manifest: &VerifiedManifest,
    ) -> Result<Option<Dictionary>, FetchError> {
        let Some(expected) = manifest.dictionary else {
            return Ok(None);
        };
        let bytes = self.document(url, u64::from(expected.len))?;
        Ok(Some(Dictionary::open(manifest, bytes)?))
    }

    // ------------------------------------------------------------ 大对象

    /// 把整个对象下载进 CAS。中断后（包括进程重启）从最后一个已校验的组继续。
    pub fn fetch_object(
        &self,
        url: &str,
        outboard: &Outboard,
        store: &LocalStore,
    ) -> Result<Pinned, FetchError> {
        self.check_object_len(outboard.object_len())?;
        if is_presigned_url(url) {
            store.mark_private_pack(&outboard.root())?;
        }
        let mut partial = match store.begin_partial(outboard)? {
            Begin::Cached(pinned) => return Ok(pinned),
            Begin::Partial(partial) => partial,
        };
        if partial.position() < outboard.object_len() {
            let range = partial.position()..outboard.object_len();
            self.stream(url, outboard, range, Some(store), &mut |group| {
                partial.append(&group).map_err(io::Error::other)
            })?;
        }
        Ok(partial.commit()?)
    }

    /// 下载若干区间，按 [`plan_ranges`] 合并请求，返回合并后的已校验区间。
    pub fn fetch_ranges(
        &self,
        url: &str,
        outboard: &Outboard,
        needed: &[Range<u64>],
    ) -> Result<Vec<VerifiedRange>, FetchError> {
        self.plan(outboard, needed)?
            .into_iter()
            .map(|range| self.fetch_aligned(url, outboard, range))
            .collect()
    }

    /// 把所列模块缺失的文件下载、解包并放进 CAS，返回每个模块的整组文件。
    ///
    /// 一次只在内存中保留一个合并区间，已入库的文件不会重复下载。
    pub fn install_modules(
        &self,
        pack: PackSource<'_>,
        store: &LocalStore,
        names: &[&str],
    ) -> Result<Vec<InstalledModule>, FetchError> {
        let PackSource {
            lcas_url,
            manifest,
            outboard,
            dictionary,
        } = pack;
        if outboard.root() != manifest.lcas_root || outboard.object_len() != manifest.lcas_len {
            return Err(PackError::Mismatch("outboard").into());
        }
        if is_presigned_url(lcas_url) && !store.is_private_pack(&outboard.root()) {
            store.mark_private_pack(&outboard.root())?;
        }
        let modules = find_modules(manifest, names)?;
        let mut unpacker = Unpacker::new(manifest, dictionary)?;
        // 全程固定已有和新装的文件，避免后装的把先装的淘汰掉。
        let mut pins: HashMap<Hash, Pinned> = HashMap::new();
        let mut missing: Vec<&FileEntry> = Vec::new();
        for file in modules.iter().flat_map(|module| &module.files) {
            match store.get_verified(&file.hash)? {
                Some(pinned) => drop(pins.insert(file.hash, pinned)),
                None => missing.push(file),
            }
        }
        // Sort missing files once by ascending offset for O(N) single-pass streaming
        // extraction instead of scanning all files per range.
        missing.sort_unstable_by_key(|file| file.offset);
        let needed: Vec<_> = missing.iter().map(|file| file.stored_range()).collect();
        if !store.is_private_pack(&outboard.root()) {
            self.keep_pack(lcas_url, outboard, &missing, store)?;
        }
        let mut cursor = 0usize;
        for range in self.plan(outboard, &needed)? {
            while cursor < missing.len() && missing[cursor].offset < range.start {
                cursor += 1;
            }
            let start_idx = cursor;
            while cursor < missing.len() && missing[cursor].stored_range().end <= range.end {
                cursor += 1;
            }
            let slice_files = &missing[start_idx..cursor];
            if slice_files.is_empty() {
                continue;
            }
            if let Some(data) = read_kept_pack(store, outboard, &range)? {
                for file in slice_files {
                    if let std::collections::hash_map::Entry::Vacant(e) = pins.entry(file.hash) {
                        let bytes = unpacker.extract(file, &data)?;
                        e.insert(store.put_bytes(file.hash, &bytes)?);
                    }
                }
                continue;
            }
            // Streaming rolling-window unpack: decompresses & persists each file the moment
            // its bao-verified groups arrive, dropping consumed 16 KiB groups so peak heap
            // stays bounded to ~1 file (<4.5 MiB) instead of buffering the full 64 MiB range.
            let mut window = VerifiedRange::empty(outboard.root(), range.start);
            let mut file_idx = 0usize;
            let mut extract_err: Option<FetchError> = None;
            let stream_res = self.stream(lcas_url, outboard, range, Some(store), &mut |group| {
                window.append(&group).map_err(io::Error::other)?;
                let avail_end = window.offset() + window.data().len() as u64;
                while file_idx < slice_files.len() {
                    let file = slice_files[file_idx];
                    if file.stored_range().end > avail_end {
                        break;
                    }
                    if let std::collections::hash_map::Entry::Vacant(e) = pins.entry(file.hash) {
                        let bytes = match unpacker.extract(file, &window) {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                extract_err = Some(err.into());
                                return Err(io::Error::other("unpack failed"));
                            }
                        };
                        let pinned = match store.put_bytes(file.hash, &bytes) {
                            Ok(pinned) => pinned,
                            Err(err) => {
                                extract_err = Some(err.into());
                                return Err(io::Error::other("store failed"));
                            }
                        };
                        e.insert(pinned);
                    }
                    file_idx += 1;
                }
                let keep_from = slice_files
                    .get(file_idx)
                    .map_or(avail_end, |next| next.offset);
                window.drop_verified_before(keep_from);
                Ok(())
            });
            if let Some(err) = extract_err {
                return Err(err);
            }
            stream_res?;
        }
        Ok(resolve(store, &modules)?)
    }

    /// 按 [`FetchConfig::keep_packs`] 先取回整包。空间不宽裕时跳过，之后仍按区间下载。
    fn keep_pack(
        &self,
        url: &str,
        outboard: &Outboard,
        missing: &[&FileEntry],
        store: &LocalStore,
    ) -> Result<(), FetchError> {
        let len = outboard.object_len();
        let stored: u64 = missing.iter().map(|file| file.stored_len).sum();
        if !self.config.keep_packs || stored <= len / 2 {
            return Ok(());
        }
        let unpacked: u64 = missing.iter().map(|file| file.raw_len).sum();
        if len.saturating_add(unpacked) > store.usage().capacity / 2 {
            return Ok(());
        }
        match self.fetch_object(url, outboard, store) {
            Err(FetchError::Store(StoreError::CapacityExceeded { .. } | StoreError::Busy)) => {
                Ok(())
            }
            result => result.map(drop),
        }
    }

    fn plan(
        &self,
        outboard: &Outboard,
        needed: &[Range<u64>],
    ) -> Result<Vec<Range<u64>>, FetchError> {
        self.check_object_len(outboard.object_len())?;
        Ok(plan_ranges(
            needed,
            outboard,
            self.config.coalesce_gap,
            self.config.max_request_len,
        )?)
    }

    fn fetch_aligned(
        &self,
        url: &str,
        outboard: &Outboard,
        range: Range<u64>,
    ) -> Result<VerifiedRange, FetchError> {
        let mut data = VerifiedRange::empty(outboard.root(), range.start);
        self.stream(url, outboard, range, None, &mut |group| {
            data.append(&group).map_err(io::Error::other)
        })?;
        Ok(data)
    }

    fn check_object_len(&self, len: u64) -> Result<(), FetchError> {
        let limit = self.config.max_object_len;
        if len > limit {
            return Err(FetchError::TooLarge { limit });
        }
        Ok(())
    }

    /// 下载一段并逐组交给 `sink`，传输中断时从最后一个已校验的组继续。
    fn stream(
        &self,
        url: &str,
        outboard: &Outboard,
        range: Range<u64>,
        store: Option<&LocalStore>,
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> Result<(), FetchError> {
        let url = self.parse_url(url)?;
        let mut position = range.start;
        let private = is_presigned(&url)
            || store.is_some_and(|store| store.is_private_pack(&outboard.root()));
        if let Some(source) = self.source.as_ref().filter(|_| !private) {
            // 进度只按实际交出的组计算，不依赖实现自报。
            let mut forward = |group: VerifiedGroup<'_>| {
                let next = position + group.data().len() as u64;
                let in_order = group.root() == outboard.root() && group.offset() == position;
                if !in_order || next > range.end {
                    return Err(io::Error::other("range source broke the group order"));
                }
                sink(group)?;
                position = next;
                Ok(())
            };
            source
                .stream(outboard, range.clone(), &self.cancel, &mut forward)
                .map_err(BaoError::Sink)?;
            if position == range.end {
                return Ok(());
            }
        }
        let mut stalled = 0;
        let mut failures = 0;
        loop {
            let mut verifier = StreamVerifier::new(outboard, position..range.end)?;
            let result = self.request_range(
                &url,
                position..range.end,
                outboard.object_len(),
                &mut |bytes| verifier.push(bytes, sink),
            );
            let reached = verifier.position();
            match result {
                Ok(()) => return Ok(verifier.finish()?),
                // 全部字节都已校验，连接收尾时的错误无关紧要。
                Err(error) if error.is_transient() && reached == range.end => return Ok(()),
                Err(error) => {
                    stalled = if reached > position { 1 } else { stalled + 1 };
                    failures += 1;
                    self.pause_or_fail(error, stalled, failures)?;
                }
            }
            position = reached;
        }
    }

    /// 发一次 Range 请求，响应体按到达顺序交给 `sink`。
    fn request_range(
        &self,
        url: &Url,
        range: Range<u64>,
        total: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), BaoError>,
    ) -> Result<(), FetchError> {
        let len = range.end - range.start;
        // 多读一个字节，用来发现超长的响应体。
        let (head, mut body) = self.exchange(url, Some(range.clone()), len + 1)?;
        let bad = |reason| FetchError::BadResponse {
            url: redacted(&head.url),
            reason,
        };
        match head.status {
            206 => {
                let expected = format!("bytes {}-{}/{total}", range.start, range.end - 1);
                let mut actual = head.headers.get_all(header::CONTENT_RANGE).iter();
                if actual
                    .next()
                    .is_none_or(|value| value.as_bytes() != expected.as_bytes())
                    || actual.next().is_some()
                {
                    return Err(bad("content-range does not match the request"));
                }
                if head.content_length.is_some_and(|n| n != len) {
                    return Err(bad("content-length does not match the request"));
                }
            }
            // 兼容会忽略 Range 的公开源站。R2 预签名 Range 必须精确返回 206。
            200 if range.start == 0 && !is_presigned(&head.url) => {
                if head.content_length.is_some_and(|n| n != total) {
                    return Err(bad("content-length does not match the object"));
                }
            }
            200 => return Err(bad("server ignored the range request")),
            _ => return Err(head.status_error()),
        }
        let prefix_of_whole = head.status == 200 && len < total;
        let mut received = 0u64;
        while let Some(chunk) = body.next()? {
            let mut chunk = chunk.as_slice();
            if prefix_of_whole {
                // 差值不超过块长，窄化不会截断。
                let wanted = (len - received).min(chunk.len() as u64);
                chunk = &chunk[..wanted as usize];
            }
            received += chunk.len() as u64;
            sink(chunk)?;
            if prefix_of_whole && received == len {
                break;
            }
        }
        if received < len {
            return Err(head.ended_early());
        }
        Ok(())
    }

    /// 下载不超过 `limit` 字节的小文档。内容未经校验，只供本模块内立即校验。
    fn document(&self, url: &str, limit: u64) -> Result<Vec<u8>, FetchError> {
        let url = self.parse_url(url)?;
        let mut failures = 0;
        loop {
            match self.request_document(&url, limit) {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    failures += 1;
                    self.pause_or_fail(error, failures, failures)?;
                }
            }
        }
    }

    fn request_document(&self, url: &Url, limit: u64) -> Result<Vec<u8>, FetchError> {
        let (head, mut body) = self.exchange(url, None, limit.saturating_add(1))?;
        if head.status != 200 {
            return Err(head.status_error());
        }
        if head.content_length.is_some_and(|len| len > limit) {
            return Err(FetchError::TooLarge { limit });
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = body.next()? {
            bytes.extend_from_slice(&chunk);
        }
        let len = bytes.len() as u64;
        if len > limit {
            return Err(FetchError::TooLarge { limit });
        }
        if head.content_length.is_some_and(|declared| declared != len) {
            return Err(head.ended_early());
        }
        Ok(bytes)
    }

    // ------------------------------------------------------------ 传输

    /// 在独立线程里完成一次请求，最多读取 `limit` 字节响应体。
    ///
    /// 阻塞的套接字调用无法中途打断，放在独立线程里，取消时调用方可以立即返回；
    /// 被放弃的线程在下一次交出数据或超时后自行结束。
    fn exchange(
        &self,
        url: &Url,
        range: Option<Range<u64>>,
        limit: u64,
    ) -> Result<(Head, Body), FetchError> {
        self.check_cancel()?;
        let (events, receiver) = mpsc::sync_channel(QUEUED_CHUNKS);
        let fetcher = self.clone();
        let target = url.clone();
        let task: FetchOp = Box::new(move || {
            // 接收端消失说明调用方已放弃，发送失败时直接结束。
            if let Err(error) = fetcher.transfer(&target, range.as_ref(), limit, &events) {
                let _ = events.send(Err(error));
            }
        });
        if let Err(mpsc::TrySendError::Full(task) | mpsc::TrySendError::Disconnected(task)) =
            fetch_op_pool().try_send(task)
        {
            std::thread::Builder::new()
                .name("pmev-fetch-overflow".to_owned())
                .spawn(task)
                .map_err(|error| transport(url, &error))?;
        }
        let mut body = Body {
            receiver,
            cancel: self.cancel.clone(),
        };
        match body.event()? {
            Some(Event::Head(head)) => Ok((head, body)),
            _ => Err(FetchError::Transport {
                url: redacted(url),
                reason: "transfer aborted".to_owned(),
            }),
        }
    }

    fn transfer(
        &self,
        url: &Url,
        range: Option<&Range<u64>>,
        limit: u64,
        events: &mpsc::SyncSender<Result<Event, FetchError>>,
    ) -> Result<(), FetchError> {
        let (url, response) = self.send(url, range, limit)?;
        let head = Head {
            url: url.clone(),
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            content_length: response.body().content_length(),
        };
        let read_body = matches!(head.status, 200 | 206);
        if events.send(Ok(Event::Head(head))).is_err() || !read_body {
            return Ok(());
        }
        // Coalesce multiple 16 KiB TLS reads into each 64 KiB chunk buffer before
        // sending across the channel (~4x fewer allocations & zero-fills on bulk streams).
        let mut body = response.into_body().into_reader().take(limit);
        loop {
            let mut chunk = vec![0; READ_BUFFER];
            let mut filled = 0usize;
            while filled < READ_BUFFER {
                self.check_cancel()?;
                match read_some(&mut body, &mut chunk[filled..]) {
                    Ok(0) => break,
                    Ok(count) => filled += count,
                    Err(error) => {
                        if filled > 0 {
                            chunk.truncate(filled);
                            let _ = events.send(Ok(Event::Chunk(chunk)));
                        }
                        return Err(transport(&url, &error));
                    }
                }
            }
            if filled == 0 {
                break;
            }
            chunk.truncate(filled);
            if events.send(Ok(Event::Chunk(chunk))).is_err() {
                break;
            }
        }
        Ok(())
    }

    /// 发送请求并跟随重定向，返回最终地址与响应。每次重试都从原始地址开始，
    /// 因为重定向得到的临时签名地址可能已经过期。
    fn send(
        &self,
        url: &Url,
        range: Option<&Range<u64>>,
        body_len: u64,
    ) -> Result<(Url, Response<ureq::Body>), FetchError> {
        let body_timeout =
            Duration::from_secs(30 + body_len / self.config.min_bytes_per_sec.max(1));
        let mut url = url.clone();
        for _ in 0..=self.config.max_redirects {
            self.check_cancel()?;
            let mut request = self
                .agent
                .get(url.as_str())
                .header(header::ACCEPT_ENCODING, "identity");
            if let Some(range) = range {
                let value = format!("bytes={}-{}", range.start, range.end - 1);
                request = request.header(header::RANGE, value);
            }
            let mut options = request.config().timeout_recv_body(Some(body_timeout));
            if is_presigned(&url) {
                // 私有 GET 与直传使用相同的直连策略，不从进程环境继承代理凭据。
                options = options.proxy(None);
            }
            let response = options
                .build()
                .call()
                .map_err(|error| FetchError::Transport {
                    url: redacted(&url),
                    reason: describe(&error),
                })?;
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                if response.status().is_success() {
                    let headers = response.headers();
                    let bad = |reason| FetchError::BadResponse {
                        url: redacted(&url),
                        reason,
                    };
                    if !is_identity(headers) {
                        return Err(bad("unexpected content-encoding"));
                    }
                    if headers.contains_key(header::CONTENT_LENGTH)
                        && (headers.contains_key(header::TRANSFER_ENCODING)
                            || headers.get_all(header::CONTENT_LENGTH).iter().count() != 1)
                    {
                        return Err(bad("ambiguous response length"));
                    }
                    if response.status().as_u16() == 200
                        && headers.contains_key(header::CONTENT_RANGE)
                    {
                        return Err(bad("unexpected content-range"));
                    }
                }
                return Ok((url, response));
            }
            // 签名绑定原始对象和主机。即使是同源跳转也不能据此换对象或续期。
            if is_presigned(&url) {
                return Err(FetchError::BadUrl("redirect from a presigned url"));
            }
            let target = response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| url.join(value).ok())
                .ok_or(FetchError::BadUrl("redirect without a valid location"))?;
            // Drain bounded redirect body so ureq returns the origin socket to the
            // keep-alive pool (e.g. repeated GitHub Releases / R2 302 redirects).
            let _ = io::copy(
                &mut response
                    .into_body()
                    .into_reader()
                    .take(MAX_REDIRECT_DRAIN_BYTES),
                &mut io::sink(),
            );
            url = self.check_url(target)?;
        }
        Err(FetchError::TooManyRedirects)
    }

    fn parse_url(&self, url: &str) -> Result<Url, FetchError> {
        if url.contains('\\') || url.chars().any(char::is_control) {
            return Err(FetchError::BadUrl("invalid url characters"));
        }
        let parsed = Url::parse(url).map_err(|_| FetchError::BadUrl("not an absolute url"))?;
        if is_presigned(&parsed) && parsed.as_str() != url {
            return Err(FetchError::BadUrl("non-canonical presigned url"));
        }
        self.check_url(parsed)
    }

    fn check_url(&self, mut url: Url) -> Result<Url, FetchError> {
        if !url.username().is_empty() || url.password().is_some() {
            return Err(FetchError::BadUrl("credentials in url"));
        }
        let loopback = match url.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            Some(Host::Domain(_)) => false,
            None => return Err(FetchError::BadUrl("no host")),
        };
        match url.scheme() {
            "https" => {}
            "http" if loopback && self.config.allow_loopback_http => {}
            _ => return Err(FetchError::BadUrl("only https is allowed")),
        }
        if url.fragment().is_some() {
            if is_presigned(&url) {
                return Err(FetchError::BadUrl("fragment in presigned url"));
            }
            url.set_fragment(None);
        }
        Ok(url)
    }

    fn pause_or_fail(
        &self,
        error: FetchError,
        stalled: u32,
        failures: u32,
    ) -> Result<(), FetchError> {
        if !error.is_transient() || stalled >= self.config.max_attempts || failures >= MAX_FAILURES
        {
            return Err(error);
        }
        let exponential = self
            .config
            .backoff_base
            .saturating_mul(1 << (stalled - 1).min(10));
        // 错开大量节点同时重试的时刻。
        let random = std::hash::RandomState::new().build_hasher().finish() % 1024;
        let jitter = exponential.saturating_mul(random as u32) / 2048;
        let requested = match &error {
            FetchError::Status { retry_after, .. } => retry_after.unwrap_or_default(),
            _ => Duration::ZERO,
        };
        let mut left = (exponential + jitter).max(requested).min(MAX_BACKOFF);
        while !left.is_zero() {
            self.check_cancel()?;
            let step = left.min(CANCEL_POLL);
            std::thread::sleep(step);
            left -= step;
        }
        self.check_cancel()
    }
}

struct Head {
    url: Url,
    status: u16,
    headers: HeaderMap,
    content_length: Option<u64>,
}

impl Head {
    fn status_error(&self) -> FetchError {
        let retry_after = self
            .headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse().ok())
            .map(Duration::from_secs);
        FetchError::Status {
            url: redacted(&self.url),
            status: self.status,
            retry_after,
            presigned: is_presigned(&self.url),
        }
    }

    fn ended_early(&self) -> FetchError {
        FetchError::Transport {
            url: redacted(&self.url),
            reason: "response body ended early".to_owned(),
        }
    }
}

enum Event {
    Head(Head),
    Chunk(Vec<u8>),
}

struct Body {
    receiver: mpsc::Receiver<Result<Event, FetchError>>,
    cancel: Arc<AtomicBool>,
}

impl Body {
    fn event(&mut self) -> Result<Option<Event>, FetchError> {
        loop {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(FetchError::Cancelled);
            }
            match self.receiver.recv_timeout(CANCEL_POLL) {
                Ok(event) => return event.map(Some),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
    }

    fn next(&mut self) -> Result<Option<Vec<u8>>, FetchError> {
        Ok(match self.event()? {
            Some(Event::Chunk(chunk)) => Some(chunk),
            _ => None,
        })
    }
}

/// 从本地保留的整包读取一段。没有整包，或内容损坏已被移除时返回 `None`。
fn read_kept_pack(
    store: &LocalStore,
    outboard: &Outboard,
    range: &Range<u64>,
) -> Result<Option<VerifiedRange>, FetchError> {
    let Some(pack) = store.get(&outboard.root()) else {
        return Ok(None);
    };
    let mut data = Vec::new();
    let mut file = pack.open().map_err(StoreError::Io)?;
    file.seek(SeekFrom::Start(range.start))
        .and_then(|_| file.take(range.end - range.start).read_to_end(&mut data))
        .map_err(StoreError::Io)?;
    match outboard.verify_range(range.start, data) {
        Ok(data) if data.data().len() as u64 == range.end - range.start => Ok(Some(data)),
        _ => {
            drop(pack);
            store.scrub(&outboard.root())?;
            Ok(None)
        }
    }
}

fn find_modules<'a>(
    manifest: &'a VerifiedManifest,
    names: &[&str],
) -> Result<Vec<&'a ModuleEntry>, PackError> {
    let index: HashMap<&str, &ModuleEntry> = manifest
        .modules
        .iter()
        .map(|module| (module.name.as_str(), module))
        .collect();
    names
        .iter()
        .map(|name| {
            index
                .get(name)
                .copied()
                .ok_or_else(|| PackError::MissingModule((*name).to_owned()))
        })
        .collect()
}

fn resolve(
    store: &LocalStore,
    modules: &[&ModuleEntry],
) -> Result<Vec<InstalledModule>, StoreError> {
    modules
        .iter()
        .map(|module| {
            Ok(InstalledModule {
                name: module.name.clone(),
                layout: module.layout,
                files: store.resolve_module(module)?,
            })
        })
        .collect()
}

fn read_some(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn is_identity(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .all(|value| value.as_bytes().eq_ignore_ascii_case(b"identity"))
}

fn is_presigned(url: &Url) -> bool {
    has_signature(url.query())
}

fn is_presigned_url(url: &str) -> bool {
    has_signature(url.split_once('?').map(|(_, query)| query))
}

fn has_signature(query: Option<&str>) -> bool {
    // 只读解析用于策略判断，不能重排、解码后重写或追加签名查询参数。
    query.is_some_and(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .any(|(name, _)| name.eq_ignore_ascii_case("X-Amz-Signature"))
    })
}

fn redacted(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// ureq 的错误文本可能带完整地址，这里只保留类别。
fn describe(error: &ureq::Error) -> String {
    match error {
        ureq::Error::Timeout(_) => "timed out".to_owned(),
        ureq::Error::HostNotFound => "host not found".to_owned(),
        ureq::Error::Io(error) => format!("i/o error: {}", error.kind()),
        _ => "connection or protocol error".to_owned(),
    }
}

fn transport(url: &Url, error: &io::Error) -> FetchError {
    FetchError::Transport {
        url: redacted(url),
        reason: format!("reading body: {}", error.kind()),
    }
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
pub(crate) mod tests {
    mod presigned;

    use super::*;
    use crate::bao_verify::GROUP_LEN;
    use crate::packfile::testing::{key, Fixture};
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;
    use tempfile::TempDir;

    const G: u64 = GROUP_LEN as u64;

    pub(crate) struct Request {
        path: String,
        range: Option<Range<u64>>,
        /// 从 0 开始的请求序号。
        index: usize,
    }

    /// 原样写给客户端的响应字节，写完即断开。
    pub(crate) struct Reply(Vec<u8>);

    fn reply(status: u16, headers: &[(&str, String)], body: &[u8]) -> Reply {
        let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n");
        for (name, value) in headers {
            out += &format!("{name}: {value}\r\n");
        }
        let mut out = (out + "\r\n").into_bytes();
        out.extend_from_slice(body);
        Reply(out)
    }

    fn sized(status: u16, body: &[u8]) -> Reply {
        reply(status, &[("Content-Length", body.len().to_string())], body)
    }

    /// 行为正确的对象存储。
    pub(crate) fn serve(data: &[u8], request: &Request) -> Reply {
        serve_cut(data, request, usize::MAX)
    }

    /// 声明完整长度，但只发前 `cut` 字节就断开。
    fn serve_cut(data: &[u8], request: &Request, cut: usize) -> Reply {
        let (status, range) = match &request.range {
            Some(range) => (206, range.clone()),
            None => (200, 0..data.len() as u64),
        };
        let body = &data[range.start as usize..range.end as usize];
        let mut headers = vec![("Content-Length", body.len().to_string())];
        if status == 206 {
            let value = format!("bytes {}-{}/{}", range.start, range.end - 1, data.len());
            headers.push(("Content-Range", value));
        }
        reply(status, &headers, &body[..body.len().min(cut)])
    }

    type Log = Mutex<Vec<(String, Option<Range<u64>>)>>;

    pub(crate) struct Server {
        base: String,
        log: Arc<Log>,
    }

    impl Server {
        pub(crate) fn start(handler: impl Fn(&Request) -> Reply + Send + 'static) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let log = Arc::new(Mutex::new(Vec::new()));
            let shared = log.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    // 客户端可能提前断开，写失败不算测试失败。
                    let _ = answer(stream, &shared, &handler);
                }
            });
            Self { base, log }
        }

        pub(crate) fn url(&self, path: &str) -> String {
            format!("{}{path}", self.base)
        }

        pub(crate) fn ranges(&self) -> Vec<Range<u64>> {
            let log = self.log.lock().unwrap();
            log.iter().filter_map(|(_, range)| range.clone()).collect()
        }

        fn count(&self) -> usize {
            self.log.lock().unwrap().len()
        }
    }

    fn answer(
        mut stream: TcpStream,
        log: &Log,
        handler: &dyn Fn(&Request) -> Reply,
    ) -> io::Result<()> {
        let mut lines = BufReader::new(stream.try_clone()?).lines();
        let first = lines.next().ok_or(io::ErrorKind::UnexpectedEof)??;
        let path = first.split(' ').nth(1).unwrap_or_default().to_owned();
        let mut range = None;
        for line in lines {
            let line = line?.to_ascii_lowercase();
            if line.is_empty() {
                break;
            }
            if let Some(value) = line.strip_prefix("range: bytes=") {
                let (start, end) = value.split_once('-').unwrap();
                range = Some(start.parse().unwrap()..end.parse::<u64>().unwrap() + 1);
            }
        }
        let index = {
            let mut log = log.lock().unwrap();
            log.push((path.clone(), range.clone()));
            log.len() - 1
        };
        let Reply(bytes) = handler(&Request { path, range, index });
        stream.write_all(&bytes)
    }

    pub(crate) fn config() -> FetchConfig {
        FetchConfig {
            allow_loopback_http: true,
            max_attempts: 3,
            backoff_base: Duration::from_millis(1),
            ..FetchConfig::default()
        }
    }

    fn fetcher() -> HttpFetcher {
        HttpFetcher::new(config())
    }

    pub(crate) fn sample(len: usize) -> (Vec<u8>, Outboard) {
        let mut data = vec![0; len];
        blake3::Hasher::new().finalize_xof().fill(&mut data);
        let outboard = Outboard::create(&data).unwrap();
        (data, outboard)
    }

    fn store() -> (TempDir, LocalStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path().join("cas"), 1 << 30).unwrap();
        (dir, store)
    }

    #[test]
    fn plans_are_aligned_merged_and_bounded() {
        let (_, outboard) = sample(GROUP_LEN * 20 + 10);
        let plan =
            |needed: &[Range<u64>], gap, max| plan_ranges(needed, &outboard, gap, max).unwrap();
        // 同组的两段合成一个请求，乱序输入也一样。
        assert_eq!(plan(&[100..200, 5..6], 0, G), [0..G]);
        assert_eq!(
            plan(&[0..1, G * 2..G * 2 + 1], G - 1, G * 9),
            [0..G, G * 2..G * 3]
        );
        assert_eq!(plan(&[0..1, G * 2..G * 2 + 1], G, G * 9), [0..G * 3]);
        // 合并受上限约束，单个超限的区间仍保持完整。
        assert_eq!(
            plan(&[0..G * 2, G * 2..G * 3], G, G * 2),
            [0..G * 2, G * 2..G * 3]
        );
        assert_eq!(plan(&[0..G * 5], G, G * 2), [0..G * 5]);
        assert_eq!(plan(&[0..G * 5, G..G * 2], G, G * 2), [0..G * 5]);
        // 末组不足 16 KiB 时止于对象末尾。
        assert_eq!(plan(&[G * 20..G * 20 + 1], 0, G), [G * 20..G * 20 + 10]);
        assert!(plan(&[], G, G).is_empty());
        for bad in [3..3, 0..G * 21, u64::MAX - 1..u64::MAX] {
            assert!(plan_ranges(&[bad], &outboard, u64::MAX, u64::MAX).is_err());
        }
    }

    #[test]
    fn only_https_or_opted_in_loopback_urls_are_accepted() {
        let strict = HttpFetcher::new(FetchConfig::default());
        assert!(strict.parse_url("https://example.com/a").is_ok());
        for url in [
            "http://example.com/a",
            "http://127.0.0.1/a",
            "ftp://example.com/a",
            "file:///etc/passwd",
            "https://user@example.com/a",
            "https://:secret@example.com/a",
            "/relative",
        ] {
            assert!(
                matches!(strict.parse_url(url), Err(FetchError::BadUrl(_))),
                "{url}"
            );
        }
        let test = fetcher();
        assert!(test.parse_url("http://127.0.0.1:81/a").is_ok());
        assert!(test.parse_url("http://[::1]:81/a").is_ok());
        for url in [
            "http://localhost/a",
            "http://10.0.0.1/a",
            "http://example.com/a",
        ] {
            assert!(test.parse_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn nearby_ranges_share_one_request() {
        let (data, outboard) = sample(GROUP_LEN * 40);
        let body = data.clone();
        let server = Server::start(move |request| serve(&body, request));
        let needed = [10..20, G + 5..G * 2 + 5, G * 30..G * 30 + 1];
        let ranges = fetcher()
            .fetch_ranges(&server.url("/p"), &outboard, &needed)
            .unwrap();
        assert_eq!(server.ranges(), [0..G * 3, G * 30..G * 31]);
        assert_eq!(ranges.len(), 2);
        for range in needed {
            let expected = &data[range.start as usize..range.end as usize];
            assert!(ranges
                .iter()
                .any(|r| r.slice(range.clone()) == Some(expected)));
        }
    }

    #[test]
    fn dropped_connection_resumes_at_the_last_verified_group() {
        let (data, outboard) = sample(GROUP_LEN * 5 + 7);
        let body = data.clone();
        let server = Server::start(move |request| {
            let cut = if request.index == 0 {
                GROUP_LEN * 2 + 100
            } else {
                usize::MAX
            };
            serve_cut(&body, request, cut)
        });
        let (_dir, store) = store();
        let pinned = fetcher()
            .fetch_object(&server.url("/p"), &outboard, &store)
            .unwrap();
        let len = data.len() as u64;
        assert_eq!(server.ranges(), [0..len, G * 2..len]);
        assert_eq!(std::fs::read(pinned.path()).unwrap(), data);
        // 已在本地时不再发请求。
        fetcher()
            .fetch_object(&server.url("/p"), &outboard, &store)
            .unwrap();
        assert_eq!(server.count(), 2);
    }

    #[test]
    fn download_resumes_across_fetchers_and_store_reopen() {
        let (data, outboard) = sample(GROUP_LEN * 4);
        let body = data.clone();
        let server = Server::start(move |request| {
            let cut = if request.index == 0 {
                GROUP_LEN * 3
            } else {
                usize::MAX
            };
            serve_cut(&body, request, cut)
        });
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
        let once = HttpFetcher::new(FetchConfig {
            max_attempts: 1,
            ..config()
        });
        let error = once
            .fetch_object(&server.url("/p"), &outboard, &store)
            .unwrap_err();
        assert!(matches!(error, FetchError::Transport { .. }));
        assert!(!store.contains(&outboard.root()));
        drop(store);
        let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
        once.fetch_object(&server.url("/p"), &outboard, &store)
            .unwrap();
        assert_eq!(server.ranges(), [0..G * 4, G * 3..G * 4]);
    }

    #[test]
    fn tampered_byte_is_rejected_in_its_group_without_retry() {
        let (data, outboard) = sample(GROUP_LEN * 4);
        for at in [0, GROUP_LEN - 1, GROUP_LEN * 2 + 9, GROUP_LEN * 4 - 1] {
            let mut body = data.clone();
            body[at] ^= 0x80;
            let server = Server::start(move |request| serve(&body, request));
            let (_dir, store) = store();
            let error = fetcher()
                .fetch_object(&server.url("/p"), &outboard, &store)
                .unwrap_err();
            let group = (at / GROUP_LEN * GROUP_LEN) as u64;
            assert!(
                matches!(error, FetchError::Bao(BaoError::GroupMismatch { offset }) if offset == group)
            );
            assert_eq!(server.count(), 1);
            assert!(!store.contains(&outboard.root()));
            // 磁盘上只留下坏组之前的字节。
            assert_eq!(store.usage().used, group);
        }
    }

    #[test]
    fn redirects_keep_the_range_and_are_checked_at_every_hop() {
        let (data, outboard) = sample(GROUP_LEN * 2);
        let body = data.clone();
        let server = Server::start(move |request| {
            let to = |target: &str| {
                let headers = [
                    ("Location", target.to_owned()),
                    ("Content-Length", "0".into()),
                ];
                reply(302, &headers, b"")
            };
            match request.path.as_str() {
                "/start" => to("/signed?token=hunter2"),
                "/signed?token=hunter2" => serve(&body, request),
                "/loop" => to("/loop"),
                "/downgrade" => to("http://example.com/x?token=hunter2"),
                "/file" => to("file:///etc/passwd"),
                "/gone" => to("/missing?token=hunter2"),
                "/nowhere" => sized(302, b""),
                _ => sized(404, b""),
            }
        });
        let get = |path: &str| fetcher().fetch_ranges(&server.url(path), &outboard, &[G..G + 1]);
        assert_eq!(get("/start").unwrap()[0].data(), &data[GROUP_LEN..]);
        assert_eq!(server.ranges(), [G..G * 2, G..G * 2]);
        assert!(matches!(get("/loop"), Err(FetchError::TooManyRedirects)));
        assert_eq!(server.count(), 2 + 6);
        for path in ["/downgrade", "/file", "/nowhere"] {
            assert!(matches!(get(path), Err(FetchError::BadUrl(_))), "{path}");
        }
        let error = get("/gone").unwrap_err();
        assert!(matches!(error, FetchError::Status { status: 404, .. }));
        assert!(!format!("{error} {error:?}").contains("hunter2"));
    }

    #[test]
    fn malformed_range_responses_are_rejected() {
        let (data, outboard) = sample(GROUP_LEN * 3);
        let total = data.len();
        let body = data.clone();
        let server = Server::start(move |request| {
            let part = &body[GROUP_LEN..GROUP_LEN * 2];
            let range = |value: String, body: &[u8]| {
                let headers = [
                    ("Content-Range", value),
                    ("Content-Length", body.len().to_string()),
                ];
                reply(206, &headers, body)
            };
            let good = format!("bytes 16384-32767/{total}");
            match request.path.as_str() {
                "/ignored" => sized(200, &body),
                "/absent" => sized(206, part),
                "/shifted" => range(format!("bytes 0-16383/{total}"), part),
                "/total" => range("bytes 16384-32767/99999".into(), part),
                "/unknown-total" => range("bytes 16384-32767/*".into(), part),
                "/length" => range(good, &body[GROUP_LEN..]),
                "/gzip" => reply(
                    206,
                    &[("Content-Range", good), ("Content-Encoding", "gzip".into())],
                    part,
                ),
                _ => sized(416, b""),
            }
        });
        for path in [
            "/ignored",
            "/absent",
            "/shifted",
            "/total",
            "/unknown-total",
            "/length",
            "/gzip",
        ] {
            let result = fetcher().fetch_ranges(&server.url(path), &outboard, &[G..G + 1]);
            assert!(
                matches!(result, Err(FetchError::BadResponse { .. })),
                "{path}: {result:?}"
            );
        }
        assert_eq!(server.count(), 7);
        let result = fetcher().fetch_ranges(&server.url("/416"), &outboard, &[G..G + 1]);
        assert!(matches!(
            result,
            Err(FetchError::Status { status: 416, .. })
        ));
    }

    #[test]
    fn body_without_length_must_end_exactly_where_requested() {
        let (data, outboard) = sample(GROUP_LEN * 2);
        let body = data.clone();
        let server = Server::start(move |request| {
            let range = [("Content-Range", format!("bytes 0-16383/{}", body.len()))];
            match request.path.as_str() {
                "/exact" => reply(206, &range, &body[..GROUP_LEN]),
                _ => reply(206, &range, &body),
            }
        });
        let get = |path: &str| fetcher().fetch_ranges(&server.url(path), &outboard, &[0..1]);
        assert_eq!(get("/exact").unwrap()[0].data(), &data[..GROUP_LEN]);
        assert!(matches!(
            get("/long"),
            Err(FetchError::Bao(BaoError::TrailingData))
        ));
    }

    #[test]
    fn full_response_is_usable_only_from_the_start() {
        let (data, outboard) = sample(GROUP_LEN * 3);
        let body = data.clone();
        let server = Server::start(move |_| sized(200, &body));
        let (_dir, store) = store();
        let url = server.url("/p");
        let part = fetcher().fetch_ranges(&url, &outboard, &[0..1]).unwrap();
        assert_eq!(part[0].data(), &data[..GROUP_LEN]);
        let pinned = fetcher().fetch_object(&url, &outboard, &store).unwrap();
        assert_eq!(std::fs::read(pinned.path()).unwrap(), data);
    }

    #[test]
    fn only_transient_statuses_are_retried() {
        let (data, outboard) = sample(100);
        let body = data.clone();
        let server = Server::start(
            move |request| match (request.path.as_str(), request.index) {
                ("/flaky", 0) => reply(503, &[("Retry-After", "0".into())], b""),
                ("/flaky", 1) => sized(429, b""),
                ("/flaky", _) => serve(&body, request),
                ("/down", _) => sized(500, b""),
                _ => sized(403, b""),
            },
        );
        let get = |path: &str| fetcher().fetch_ranges(&server.url(path), &outboard, &[0..1]);
        assert_eq!(get("/flaky").unwrap()[0].data(), data);
        assert_eq!(server.count(), 3);
        assert!(matches!(
            get("/down"),
            Err(FetchError::Status { status: 500, .. })
        ));
        assert_eq!(server.count(), 6);
        assert!(matches!(
            get("/denied"),
            Err(FetchError::Status { status: 403, .. })
        ));
        assert_eq!(server.count(), 7);
    }

    #[test]
    fn stalled_server_times_out_and_is_retried() {
        let (data, outboard) = sample(100);
        let body = data.clone();
        let server = Server::start(move |request| {
            if request.index == 0 {
                std::thread::sleep(Duration::from_millis(1500));
            }
            serve(&body, request)
        });
        let fetcher = HttpFetcher::new(FetchConfig {
            idle_timeout: Duration::from_millis(300),
            backoff_base: Duration::from_millis(900),
            ..config()
        });
        let ranges = fetcher
            .fetch_ranges(&server.url("/p"), &outboard, &[0..1])
            .unwrap();
        assert_eq!(ranges[0].data(), data);
        assert!(server.count() >= 2);
    }

    #[test]
    fn oversized_objects_and_documents_are_refused() {
        let (_, outboard) = sample(GROUP_LEN * 2);
        let server = Server::start(|request| match request.path.as_str() {
            "/declared" => reply(200, &[("Content-Length", "99999999999".into())], b"x"),
            _ => reply(200, &[], &[7; 5000]),
        });
        let small = HttpFetcher::new(FetchConfig {
            max_object_len: G,
            ..config()
        });
        let (_dir, store) = store();
        let result = small.fetch_object(&server.url("/p"), &outboard, &store);
        assert!(matches!(result, Err(FetchError::TooLarge { limit: G })));
        assert_eq!(server.count(), 0);
        for path in ["/declared", "/endless"] {
            let result = fetcher().document(&server.url(path), 4999);
            assert!(
                matches!(result, Err(FetchError::TooLarge { limit: 4999 })),
                "{path}"
            );
        }
        assert_eq!(
            fetcher().document(&server.url("/p"), 5000).unwrap(),
            [7; 5000]
        );
    }

    pub(crate) fn pack_server(fixture: &Fixture) -> (Server, PackRef) {
        let (lcas, toc) = (fixture.pack.lcas.clone(), fixture.signed_toc());
        let obao = fixture.pack.outboard.encode();
        let dictionary = fixture.dictionary.bytes().to_vec();
        let mut forged = toc.clone();
        *forged.last_mut().unwrap() ^= 1;
        let manifest_size = toc.len() as u32;
        let server = Server::start(move |request| match request.path.as_str() {
            "/p.lcas" => serve(&lcas, request),
            "/p.ltoc" => sized(200, &toc),
            "/forged.ltoc" => sized(200, &forged),
            "/p.obao" => sized(200, &obao),
            "/bad.obao" => sized(200, &vec![0; obao.len()]),
            "/dict" => sized(200, &dictionary),
            _ => sized(404, b""),
        });
        let pack = PackRef {
            pack_id: fixture.pack.manifest.pack_id.clone(),
            bao_root: fixture.pack.manifest.lcas_root.to_hex().to_string(),
            size: fixture.pack.manifest.lcas_len,
            r2_url: server.url("/p.lcas"),
            manifest_url: server.url("/p.ltoc"),
            manifest_size,
            outboard_url: server.url("/p.obao"),
            dictionary_url: Some(server.url("/dict")),
            p2p_peers: Vec::new(),
        };
        (server, pack)
    }

    #[test]
    fn pack_reference_is_installed_end_to_end() {
        let fixture = Fixture::new();
        let trust = fixture.trust();
        let (server, pack) = pack_server(&fixture);
        let http = HttpFetcher::new(FetchConfig {
            coalesce_gap: 0,
            ..config()
        });
        let (_dir, store) = store();
        let toolchain = &fixture.pack.manifest.toolchain;
        let wanted = &fixture.modules[1];
        let names = [wanted.name.as_str()];
        let install = |pack: &PackRef, names: &[&str]| {
            http.install_pack(pack, toolchain, names, &trust, &store)
        };
        let kind = |pack: &PackRef, names: &[&str]| install(pack, names).unwrap_err().kind();

        let change = |edit: fn(&mut PackRef, &Server)| {
            let mut bad = pack.clone();
            edit(&mut bad, &server);
            bad
        };
        let forged = change(|p, s| p.manifest_url = s.url("/forged.ltoc"));
        assert_eq!(kind(&forged, &names), FetchErrorKind::Untrusted);
        assert_eq!(
            kind(&change(|p, _| p.size += 1), &names),
            FetchErrorKind::Untrusted
        );
        assert_eq!(
            kind(&change(|p, _| p.manifest_size -= 1), &names),
            FetchErrorKind::Untrusted
        );
        assert_eq!(kind(&pack, &["Nope"]), FetchErrorKind::Missing);
        let bad_tree = change(|p, s| p.outboard_url = s.url("/bad.obao"));
        assert_eq!(kind(&bad_tree, &names), FetchErrorKind::Untrusted);
        let gone = change(|p, s| p.r2_url = s.url("/gone"));
        assert_eq!(kind(&gone, &names), FetchErrorKind::Missing);
        // 清单没通过全部核对就不请求包内容，以上只有 /gone 发出过 Range 请求。
        assert_eq!(server.ranges().len(), 1);
        assert!(!store.contains(&fixture.pack.manifest.modules[1].files[0].hash));

        let installed = install(&pack, &names).unwrap();
        assert_eq!(installed.len(), 1);
        assert_eq!(installed[0].name, wanted.name);
        assert_eq!(installed[0].layout, wanted.layout);
        assert_eq!(installed[0].files.len(), wanted.files.len());
        for (resolved, (kind, data)) in installed[0].files.iter().zip(&wanted.files) {
            assert_eq!(resolved.kind, *kind);
            assert_eq!(&std::fs::read(resolved.file.path()).unwrap(), data);
        }
        // 只下载了这一个模块所在的组。
        let entry = fixture.pack.manifest.module(&wanted.name).unwrap();
        let span = entry.files[0].offset..entry.files[4].stored_range().end;
        let span = fixture.pack.outboard.align(span).unwrap();
        assert_eq!(server.ranges()[1..], [span]);

        // 热缓存不发请求；信任根不认的缓存清单不算数。
        let requests = server.count();
        install(&pack, &names).unwrap();
        assert_eq!(server.count(), requests);
        let stranger = TrustStore::new(crate::packfile::testing::trust_root(1, 1, &[key(9)]));
        let result = http.install_pack(&pack, toolchain, &names, &stranger, &store);
        assert_eq!(result.unwrap_err().kind(), FetchErrorKind::Untrusted);

        // 清单列出的侧车不在本地时必须报错，不得当作没有侧车。
        drop(installed);
        let private = store.get(&entry.files[2].hash).unwrap().path();
        store.shrink_to(0);
        assert!(!private.exists());
        assert!(matches!(
            store.resolve_module(entry),
            Err(StoreError::MissingFile(_))
        ));
        install(&pack, &names).unwrap();
        assert!(private.exists());
    }

    #[test]
    fn kept_pack_serves_later_installs_without_requests() {
        let fixture = Fixture::new();
        let (server, pack) = pack_server(&fixture);
        let trust = fixture.trust();
        let toolchain = &fixture.pack.manifest.toolchain;
        let root = fixture.pack.manifest.lcas_root;
        let len = fixture.pack.manifest.lcas_len;
        let names: Vec<_> = fixture.modules.iter().map(|m| m.name.as_str()).collect();
        let keeping = HttpFetcher::new(FetchConfig {
            keep_packs: true,
            ..config()
        });
        let install = |http: &HttpFetcher, names: &[&str], store: &LocalStore| {
            let result = http.install_pack(&pack, toolchain, names, &trust, store);
            assert_eq!(result.unwrap().len(), names.len());
        };

        // 需要的部分不到一半时不取整包。
        let (_dir, small) = store();
        install(&keeping, &names[3..], &small);
        assert!(!small.contains(&root));
        // 空间不宽裕时照常安装，但不留整包。
        let dir = tempfile::tempdir().unwrap();
        let tight = LocalStore::open(dir.path().join("cas"), len * 2).unwrap();
        let before = server.ranges().len();
        let _ = keeping.install_pack(&pack, toolchain, &names[..3], &trust, &tight);
        assert!(!tight.contains(&root));
        assert!(server.ranges()[before..]
            .iter()
            .all(|range| *range != (0..len)));

        let (_dir, store) = store();
        let before = server.ranges().len();
        install(&keeping, &names[..3], &store);
        assert_eq!(server.ranges()[before..], [0..len]);
        // 之后的模块直接从本地整包取，不论是否仍要求保留。
        install(&fetcher(), &names[3..], &store);
        assert_eq!(server.ranges().len(), before + 1);

        // 本地整包损坏时弃用它并改走网络。
        let (_dir, store) = self::store();
        let path = store.put_bytes(root, &fixture.pack.lcas).unwrap().path();
        std::fs::rename(&path, path.with_extension("old")).unwrap();
        let mut bytes = fixture.pack.lcas.clone();
        bytes.iter_mut().for_each(|byte| *byte ^= 1);
        std::fs::write(&path, bytes).unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path, permissions).unwrap();
        let before = server.ranges().len();
        install(&fetcher(), &names[3..], &store);
        assert_eq!(server.ranges().len(), before + 1);
        assert!(!store.contains(&root));
    }

    /// 从给定对象交出若干组的来源。
    struct Scripted {
        data: Vec<u8>,
        outboard: Outboard,
        offsets: Vec<u64>,
    }

    impl RangeSource for Scripted {
        fn stream(
            &self,
            _: &Outboard,
            _: Range<u64>,
            _: &AtomicBool,
            sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
        ) -> io::Result<()> {
            for offset in &self.offsets {
                let start = *offset as usize;
                let group = &self.data[start..start + GROUP_LEN];
                // 忽略 sink 的错误，验证调用方不依赖实现自觉停下。
                let _ = sink(self.outboard.verify_group(*offset, group).unwrap());
            }
            Ok(())
        }
    }

    #[test]
    fn extra_source_cannot_reorder_substitute_or_overrun() {
        let (data, outboard) = sample(GROUP_LEN * 4);
        let other: Vec<u8> = data.iter().map(|byte| !byte).collect();
        let foreign = Outboard::create(&other).unwrap();
        let cases = [
            // (来源用别的对象, 交出的组, HTTPS 应补的起点)
            (false, vec![], Some(0)),
            (false, vec![0, G], Some(G * 2)),
            (false, vec![G, 0, G * 3], Some(G)),
            (false, vec![0, 0, G, G * 2, G * 3], None),
            (true, vec![0, G], Some(0)),
        ];
        for (swap, offsets, resume) in cases {
            let body = data.clone();
            let server = Server::start(move |request| serve(&body, request));
            let source = Scripted {
                data: if swap { other.clone() } else { data.clone() },
                outboard: if swap {
                    foreign.clone()
                } else {
                    outboard.clone()
                },
                offsets,
            };
            let http = fetcher().with_source(Arc::new(source));
            // 只要前三组，来源多给的第四组必须丢弃。
            let ranges = http.fetch_ranges(&server.url("/p"), &outboard, &[0..G * 3]);
            assert_eq!(ranges.unwrap()[0].data(), &data[..GROUP_LEN * 3]);
            let expected: Vec<_> = resume.map(|start| start..G * 3).into_iter().collect();
            assert_eq!(server.ranges(), expected);
        }
    }

    #[test]
    fn full_store_is_reported_as_such() {
        let fixture = Fixture::new();
        let (_server, pack) = pack_server(&fixture);
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path(), 200_000).unwrap();
        let toolchain = &fixture.pack.manifest.toolchain;
        let names = [fixture.modules[0].name.as_str()];
        let result = fetcher().install_pack(&pack, toolchain, &names, &fixture.trust(), &store);
        assert_eq!(result.unwrap_err().kind(), FetchErrorKind::StorageFull);
    }

    #[test]
    fn sink_failures_are_storage_errors() {
        let full = StoreError::Io(io::ErrorKind::StorageFull.into());
        let error = FetchError::from(BaoError::Sink(io::Error::other(full)));
        assert_eq!(error.kind(), FetchErrorKind::StorageFull);
        let error = FetchError::from(BaoError::Sink(io::Error::other("x")));
        assert_eq!(error.kind(), FetchErrorKind::Storage);
    }

    #[test]
    fn cancellation_stops_the_transfer_and_the_backoff() {
        let (data, outboard) = sample(GROUP_LEN * 4);
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let server = Server::start(move |request| {
            // 第一次响应送出一部分后断开，同时置位取消。
            flag.store(request.index == 0, Ordering::Relaxed);
            serve_cut(&data, request, GROUP_LEN * 2)
        });
        let slow = HttpFetcher::new(FetchConfig {
            backoff_base: Duration::from_secs(20),
            ..config()
        });
        let (_dir, store) = store();
        let started = std::time::Instant::now();
        let result = slow
            .with_cancel(cancel)
            .fetch_object(&server.url("/p"), &outboard, &store);
        assert!(matches!(result, Err(FetchError::Cancelled)));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(server.count(), 1);
    }

    #[test]
    fn cancellation_does_not_wait_for_a_silent_server() {
        let (_, outboard) = sample(100);
        let server = Server::start(|_| {
            std::thread::sleep(Duration::from_secs(20));
            sized(404, b"")
        });
        let cancel = Arc::new(AtomicBool::new(false));
        let http = fetcher().with_cancel(cancel.clone());
        let url = server.url("/p");
        std::thread::scope(|scope| {
            let job = scope.spawn(|| http.fetch_ranges(&url, &outboard, &[0..1]));
            while server.count() == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            let cancelled_at = std::time::Instant::now();
            cancel.store(true, Ordering::Relaxed);
            assert!(matches!(job.join().unwrap(), Err(FetchError::Cancelled)));
            assert!(cancelled_at.elapsed() < Duration::from_secs(1));
        });
    }

    #[test]
    fn trust_root_rotates_over_http() {
        let fixture = Fixture::new();
        let mut trust = fixture.trust();
        let (next, signed) = fixture.next_root(&[key(7)]);
        let server = Server::start(move |_| sized(200, &signed));
        let url = server.url("/root");
        fetcher().fetch_trust_root(&url, &mut trust).unwrap();
        assert_eq!(trust.root(), &next);
        assert!(matches!(
            fetcher().fetch_trust_root(&url, &mut trust),
            Err(FetchError::Pack(_))
        ));
    }

    #[test]
    fn rotate_ledger_advances_multi_step_persists_and_rejects_withholding_or_forgery() {
        use crate::packfile::testing::trust_root;
        use crate::packfile::{sign_manifest, sign_trust_root};

        let v1 = trust_root(1, 2, &[key(1), key(2), key(3)]);
        let v2 = trust_root(2, 2, &[key(2), key(3), key(4)]);
        let v3 = trust_root(3, 2, &[key(3), key(4), key(5)]);
        let doc2 = sign_trust_root(&v2, &[key(1), key(2), key(3), key(4)]).unwrap();
        let doc3 = sign_trust_root(&v3, &[key(2), key(3), key(4), key(5)]).unwrap();
        let forged =
            sign_trust_root(&trust_root(2, 2, &[key(8), key(9)]), &[key(8), key(9)]).unwrap();
        let rollback = sign_trust_root(&v1, &[key(1), key(2)]).unwrap();

        let (d2, d3, fg, rb) = (doc2.clone(), doc3.clone(), forged.clone(), rollback.clone());
        let server = Server::start(move |request| match request.path.as_str() {
            "/roots/v2.pmroot" => sized(200, &d2),
            "/roots/v3.pmroot" => sized(200, &d3),
            "/forged/v2.pmroot" => sized(200, &fg),
            "/rollback/v2.pmroot" => sized(200, &rb),
            _ => sized(404, b""),
        });

        let dir = tempfile::tempdir().unwrap();
        let ledger_dir = dir.path().join("trust-roots");
        let mut ledger = TrustRootLedger::open(v1.clone(), &ledger_dir).unwrap();

        // 目标版本不高于当前版本时不发请求。
        assert_eq!(
            fetcher()
                .rotate_ledger(&server.url("/withheld"), 1, &mut ledger)
                .unwrap(),
            1
        );
        assert_eq!(server.count(), 0);

        // 非 HTTPS 地址在发请求前就被拒绝。
        let strict = HttpFetcher::new(FetchConfig::default());
        assert!(matches!(
            strict.rotate_ledger("http://example.com/roots", 2, &mut ledger),
            Err(FetchError::BadUrl(_))
        ));

        // 扣留（404）返回 Missing，账本仍停在 v1。
        let withheld = fetcher()
            .rotate_ledger(&server.url("/withheld"), 2, &mut ledger)
            .unwrap_err();
        assert_eq!(withheld.kind(), FetchErrorKind::Missing);
        assert_eq!(ledger.version(), 1);

        // 伪造与回滚均被拒绝，且不会写入磁盘。
        for path in ["/forged", "/rollback"] {
            let error = fetcher()
                .rotate_ledger(&server.url(path), 2, &mut ledger)
                .unwrap_err();
            assert_eq!(error.kind(), FetchErrorKind::Untrusted, "{path}: {error}");
            assert_eq!(ledger.version(), 1);
            assert!(!ledger_dir.join("v2.pmroot").exists());
        }

        // 多步轮转 v1 -> v2 -> v3 成功并落盘。
        assert_eq!(
            fetcher()
                .rotate_ledger(&server.url("/roots/"), 3, &mut ledger)
                .unwrap(),
            3
        );
        assert_eq!(ledger.root(), &v3);

        // 重启后从磁盘重放恢复到 v3。
        drop(ledger);
        let reopened = TrustRootLedger::open(v1, &ledger_dir).unwrap();
        assert_eq!(reopened.version(), 3);
        let fixture = Fixture::new();
        let old_toc = sign_manifest(&fixture.pack.manifest, &[key(1), key(2)]).unwrap();
        let new_toc = sign_manifest(&fixture.pack.manifest, &[key(4), key(5)]).unwrap();
        assert!(reopened.store().open_manifest(&old_toc).is_err());
        assert!(reopened.store().open_manifest(&new_toc).is_ok());
    }

    #[test]
    fn rotate_ledger_bounds_sequential_steps_per_call() {
        use crate::packfile::sign_trust_root;
        use crate::packfile::testing::trust_root;

        let total_versions = MAX_TRUST_ROOT_ROTATION_STEPS + 6;
        let mut docs: HashMap<String, Vec<u8>> = HashMap::new();
        let v1 = trust_root(1, 1, &[key(1)]);
        for v in 2..=total_versions {
            let next = trust_root(v, 1, &[key(1)]);
            let signed = sign_trust_root(&next, &[key(1)]).unwrap();
            docs.insert(format!("/roots/v{v}.pmroot"), signed);
        }
        let server = Server::start(move |request| match docs.get(&request.path) {
            Some(bytes) => sized(200, bytes),
            None => sized(404, b""),
        });

        let dir = tempfile::tempdir().unwrap();
        let mut ledger = TrustRootLedger::open(v1, dir.path().join("ledger")).unwrap();

        // 即使目标版本极大，单次调用也只顺序推进 MAX_TRUST_ROOT_ROTATION_STEPS 步。
        let after_first = fetcher()
            .rotate_ledger(&server.url("/roots"), u64::MAX, &mut ledger)
            .unwrap();
        assert_eq!(after_first, 1 + MAX_TRUST_ROOT_ROTATION_STEPS);
        assert_eq!(server.count() as u64, MAX_TRUST_ROOT_ROTATION_STEPS);

        // 下一次调用可继续推进剩余版本。
        let after_second = fetcher()
            .rotate_ledger(&server.url("/roots"), total_versions, &mut ledger)
            .unwrap();
        assert_eq!(after_second, total_versions);
    }

    /// 经真实 TLS 访问 GitHub Release（会 302 到带签名的地址），需要外网，默认不跑。
    #[test]
    #[ignore = "needs internet access"]
    fn github_release_asset_over_https() {
        let url =
            "https://github.com/BLAKE3-team/BLAKE3/releases/download/1.5.0/b3sum_linux_x64_bin";
        let http = HttpFetcher::new(FetchConfig::default());
        let whole = http.document(url, 16 * 1024 * 1024).unwrap();
        assert!(whole.starts_with(b"\x7fELF"));
        let outboard = Outboard::create(&whole).unwrap();
        let part = http
            .fetch_ranges(url, &outboard, &[G * 3..G * 3 + 1])
            .unwrap();
        assert_eq!(part[0].data(), &whole[GROUP_LEN * 3..GROUP_LEN * 4]);
        let (_dir, store) = store();
        let pinned = http.fetch_object(url, &outboard, &store).unwrap();
        assert_eq!(std::fs::read(pinned.path()).unwrap(), whole);
        println!("fetched {} bytes, root {}", whole.len(), outboard.root());
    }
}
