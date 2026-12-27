//! 可选的 P2P 分块来源：向其他志愿者要数据包，也按限额把本机的数据包分给别人。
//!
//! 只借用 iroh 的 QUIC 端点，不用中继、DNS 发现或端口映射，除了调用方给出的对端地址不联系
//! 任何第三方。对端完全不可信：收到的字节必须先通过 HTTPS 取得的 [`Outboard`] 校验，
//! 对端失败时由 [`HttpFetcher`](crate::r2_fetcher::HttpFetcher) 从断点改走 HTTPS。
//!
//! 只提供清单在当前信任根下验签通过、且本机存有整包的 `.lcas`，其余对象一律答“没有”。
//! 请求与响应中只有内容哈希、偏移和数据，不含路径、用户名或主机名。
//!
//! 协议 `pmev/cas/1`：每个双向流一次请求，内容为 32 字节根哈希加两个小端 u64（起、止偏移），
//! 响应为 1 字节状态，成功时后接原始字节。

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use blake3::Hash;
use iroh::endpoint::{
    presets, ConnectError, ConnectingError, Connection, ConnectionError, Incoming, IncomingAddr,
    QuicTransportConfig, RecvStream, SendStream, ServerConfig, TransportErrorCode,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};
use pmev_contract::edge_v2::{NatType, P2pStatus, MAX_P2P_PEERS};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{sleep_until, timeout, Instant};

use crate::bao_verify::{Outboard, StreamVerifier, VerifiedGroup, VerifiedRange, GROUP_LEN};
use crate::local_store::{LocalStore, StoreError};
use crate::packfile::TrustStore;
use crate::r2_fetcher::RangeSource;

const ALPN: &[u8] = b"pmev/cas/1";
const REQUEST_LEN: usize = 48;
/// 单次请求的上限，也是下载时的分块大小。
const BLOCK_LEN: u64 = 1024 * 1024;
const GROUP: u64 = GROUP_LEN as u64;

const STATUS_OK: u8 = 0;
const STATUS_BUSY: u8 = 1;
const STATUS_NOT_FOUND: u8 = 2;
const STATUS_REFUSED: u8 = 3;

/// 上行低于此值时只下载不上传。
const MIN_UPLINK_KBPS: u32 = 20_000;
const DEFAULT_UPLOAD_CAP: u64 = 1_000_000;
/// 用户可调的上传上限不得超过此值。
const MAX_UPLOAD_CAP: u64 = 2_000_000;
/// 退避的下限，上传限额更低时以限额为准。
const MIN_UPLOAD_RATE: u64 = 32 * 1024;
const ADJUST_INTERVAL: Duration = Duration::from_millis(500);
const RTT_BUCKET: Duration = Duration::from_secs(120);
const RTT_MARGIN: Duration = Duration::from_millis(25);

const MAX_UPLOADS: usize = 4;
const MAX_INBOUND: usize = 32;
const MAX_INBOUND_PER_IP: usize = 8;
/// 每条连接同时进行的请求数，两端都遵守。
const STREAMS_PER_CONNECTION: usize = 2;
/// 一条入站连接上被拒绝的请求超过此数就断开。
const MAX_REJECTED: u32 = 8;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const INBOUND_IDLE: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// 按序交付的下载窗口，最多占用 `WINDOW * BLOCK_LEN` 内存。
const WINDOW: usize = 4;
const MAX_ADDRS_PER_PEER: usize = 8;
/// 一个来源累计这么多个对端失败后不再尝试 P2P。
const MAX_PEER_FAILURES: u32 = 3;
/// 单个请求的时限为 5 秒加按此速率传完的时间。
const MIN_PEER_RATE: u64 = 128 * 1024;
/// 预热期过后整体速率低于此值就改走 HTTPS。
const MIN_SOURCE_RATE: u64 = 512 * 1024;
const WARM_UP: Duration = Duration::from_secs(10);
/// 对端都忙时的重问间隔与最长等待。
const BUSY_RETRY: Duration = Duration::from_millis(250);
const BUSY_PATIENCE: Duration = Duration::from_secs(10);
const COOLDOWN: Duration = Duration::from_secs(5 * 60);
const POISON_BAN: Duration = Duration::from_secs(24 * 3600);
const MAX_PENALTIES: usize = 1024;
const CANCEL_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, thiserror::Error)]
pub enum SwarmError {
    #[error("p2p runtime: {0}")]
    Runtime(#[from] io::Error),
    #[error("p2p endpoint: {0}")]
    Endpoint(String),
    #[error("p2p endpoint did not start in time")]
    Timeout,
}

/// 上传限额。默认上行未知，因此只下载。
#[derive(Clone, Copy, Debug)]
pub struct UploadPolicy {
    /// 不确定时填 [`NatType::Symmetric`]。
    pub nat_type: NatType,
    /// 实测物理上行带宽，0 表示未知。
    pub uplink_kbps: u32,
    /// 用户设定的上限，默认 1 MB/s，超过 2 MB/s 按 2 MB/s 计，0 表示关闭上传。
    pub max_bytes_per_sec: u64,
}

impl Default for UploadPolicy {
    fn default() -> Self {
        Self {
            nat_type: NatType::Symmetric,
            uplink_kbps: 0,
            max_bytes_per_sec: DEFAULT_UPLOAD_CAP,
        }
    }
}

impl UploadPolicy {
    /// 允许的上传速率（字节/秒）：不超过上行的 20% 与用户上限，0 表示只下载。
    pub fn limit(&self) -> u64 {
        if self.uplink_kbps < MIN_UPLINK_KBPS || self.nat_type == NatType::Symmetric {
            return 0;
        }
        let share = u64::from(self.uplink_kbps) * 1000 / 8 / 5;
        share.min(self.max_bytes_per_sec).min(MAX_UPLOAD_CAP)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SwarmConfig {
    /// 监听地址，每个地址族最多一个。为空时监听全部网卡的随机端口。
    pub bind: Vec<SocketAddr>,
    pub upload: UploadPolicy,
    /// 仅供测试：允许连接回环地址。
    pub allow_loopback: bool,
}

/// 一个候选对端。没有发现服务，因此地址必须由调用方提供。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    id: EndpointId,
    addrs: Vec<SocketAddr>,
}

impl Peer {
    /// `id` 为 64 位小写十六进制端点标识，格式不符时返回 `None`。
    pub fn new(id: &str, addrs: &[SocketAddr]) -> Option<Self> {
        let bytes = Hash::from_hex(id).ok()?;
        Some(Self {
            id: EndpointId::from_bytes(bytes.as_bytes()).ok()?,
            addrs: addrs.to_vec(),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwarmStats {
    pub uploaded_bytes: u64,
    /// 通过校验的下载字节数。
    pub downloaded_bytes: u64,
    /// 因发来的内容不符而封禁对端的次数。
    pub poisoned: u64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------- 上传限速

struct Pace {
    /// 0 表示不上传。
    ceiling: u64,
    rate: u64,
    /// 下一组最早可以发出的时刻。
    free_at: Instant,
    adjusted: Instant,
}

/// 全部上传共用的限速器：按到达顺序排队，每组发出后占用与其长度相应的时间，
/// 因此任意时段内的发送量不超过“速率乘时长加一组”。
struct Limiter(Mutex<Pace>);

impl Limiter {
    fn new(ceiling: u64) -> Self {
        let now = Instant::now();
        Self(Mutex::new(Pace {
            ceiling,
            rate: ceiling,
            free_at: now,
            adjusted: now,
        }))
    }

    fn ceiling(&self) -> u64 {
        lock(&self.0).ceiling
    }

    /// 立即生效，设为 0 时排队中的发送也会停止。
    fn set_ceiling(&self, ceiling: u64) {
        let mut pace = lock(&self.0);
        pace.rate = match pace.rate {
            0 => ceiling,
            rate => rate.min(ceiling),
        };
        pace.ceiling = ceiling;
    }

    /// 等到可以发送 `len` 字节，上传已关闭时返回 false。
    async fn acquire(&self, len: usize) -> bool {
        let start = {
            let mut pace = lock(&self.0);
            if pace.rate == 0 {
                return false;
            }
            let start = pace.free_at.max(Instant::now());
            // 多计八分之一，抵掉包头、确认和重传。
            let billed = len as f64 * 1.125;
            pace.free_at = start + Duration::from_secs_f64(billed / pace.rate as f64);
            start
        };
        sleep_until(start).await;
        self.ceiling() != 0
    }

    /// 延迟抬升时速率减半，恢复后每半秒加回限额的 5%。
    fn report(&self, congested: bool) {
        let mut pace = lock(&self.0);
        let now = Instant::now();
        if now.duration_since(pace.adjusted) < ADJUST_INTERVAL {
            return;
        }
        pace.adjusted = now;
        pace.rate = if congested {
            (pace.rate / 2).max(MIN_UPLOAD_RATE)
        } else {
            pace.rate + pace.ceiling / 20
        }
        .min(pace.ceiling);
    }
}

/// 一条连接的 RTT 基线，取最近两个时间桶的最小值，路由变化后会自行更新。
struct RttBaseline {
    current: Duration,
    previous: Duration,
    since: Instant,
}

impl RttBaseline {
    fn new() -> Self {
        Self {
            current: Duration::MAX,
            previous: Duration::MAX,
            since: Instant::now(),
        }
    }

    /// 记录一次 RTT，返回它是否明显高于基线。
    fn is_congested(&mut self, rtt: Duration) -> bool {
        let now = Instant::now();
        if now.duration_since(self.since) >= RTT_BUCKET {
            self.previous = std::mem::replace(&mut self.current, rtt);
            self.since = now;
        }
        self.current = self.current.min(rtt);
        let base = self.current.min(self.previous);
        rtt > base + (base / 2).max(RTT_MARGIN)
    }
}

// ---------------------------------------------------------------- 共享状态

#[derive(Default)]
struct Counters {
    uploaded: AtomicU64,
    downloaded: AtomicU64,
    poisoned: AtomicU64,
}

/// 暂不使用的对端及解除时间。
#[derive(Default)]
struct Penalties(HashMap<EndpointId, Instant>);

impl Penalties {
    fn is_active(&self, id: &EndpointId) -> bool {
        self.0.get(id).is_some_and(|until| *until > Instant::now())
    }

    /// 返回此前是否未受处罚。只会延长，不会缩短已有处罚。
    fn add(&mut self, id: EndpointId, time: Duration) -> bool {
        let now = Instant::now();
        let fresh = !self.is_active(&id);
        if fresh && self.0.len() >= MAX_PENALTIES {
            self.0.retain(|_, until| *until > now);
            if self.0.len() >= MAX_PENALTIES {
                let soonest = self.0.iter().min_by_key(|(_, until)| **until);
                if let Some(id) = soonest.map(|(id, _)| *id) {
                    self.0.remove(&id);
                }
            }
        }
        let until = self.0.entry(id).or_insert(now);
        *until = (*until).max(now + time);
        fresh
    }
}

struct Shared {
    endpoint: Endpoint,
    /// 入站连接的传输参数，接收窗口很小，因为请求只有 48 字节。
    inbound: Arc<ServerConfig>,
    store: LocalStore,
    allow_loopback: bool,
    policy: Mutex<UploadPolicy>,
    limiter: Limiter,
    /// 允许提供的 `.lcas` 根哈希。
    offered: Mutex<HashSet<Hash>>,
    uploads: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    inbound_ips: Mutex<HashMap<IpAddr, usize>>,
    penalties: Mutex<Penalties>,
    counters: Counters,
}

/// 后台释放运行时。直接丢弃 `Runtime` 会阻塞，在异步上下文中还会 panic。
struct Background(Option<Runtime>);

impl Drop for Background {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// 本机的 P2P 节点。丢弃后停止上传，由它产生的 [`PeerSource`] 不再提供数据。
pub struct Swarm {
    shared: Arc<Shared>,
    handle: Handle,
    _runtime: Background,
}

fn outbound_transport() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .stream_receive_window((512u32 * 1024).into())
        .receive_window((1024u32 * 1024).into())
        .send_window(16 * 1024)
        .build()
}

fn inbound_transport() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams((STREAMS_PER_CONNECTION as u32).into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .stream_receive_window(1024u32.into())
        .receive_window(4096u32.into())
        .send_window(256 * 1024)
        .build()
}

async fn bind(bind: Vec<SocketAddr>) -> Result<Endpoint, SwarmError> {
    // Minimal 只设置加密后端，没有中继和地址发现。
    let mut builder = Endpoint::builder(presets::Minimal)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .transport_config(outbound_transport());
    if !bind.is_empty() {
        builder = builder.clear_ip_transports();
    }
    for addr in bind {
        builder = builder
            .bind_addr(addr)
            .map_err(|error| SwarmError::Endpoint(error.to_string()))?;
    }
    builder
        .bind()
        .await
        .map_err(|error| SwarmError::Endpoint(error.to_string()))
}

impl Swarm {
    /// 启动节点。身份密钥每次随机生成，不落盘。
    ///
    /// 会短暂阻塞，但可以在异步上下文中调用。开始分享前还需调用 [`Self::refresh_shared`]。
    pub fn start(config: SwarmConfig, store: LocalStore) -> Result<Self, SwarmError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(8)
            .thread_name("pmev-p2p")
            .enable_all()
            .build()?;
        let runtime = Background(Some(runtime));
        let handle = match &runtime.0 {
            Some(runtime) => runtime.handle().clone(),
            None => return Err(SwarmError::Timeout),
        };
        let (sender, receiver) = mpsc::channel();
        handle.spawn(async move {
            let _ = sender.send(bind(config.bind).await);
        });
        let endpoint = receiver
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| SwarmError::Timeout)??;
        let inbound = endpoint
            .create_server_config_builder(vec![ALPN.to_vec()])
            .set_transport_config(inbound_transport())
            .build();
        let shared = Arc::new(Shared {
            endpoint,
            inbound: Arc::new(inbound),
            store,
            allow_loopback: config.allow_loopback,
            policy: Mutex::new(config.upload),
            limiter: Limiter::new(config.upload.limit()),
            offered: Mutex::default(),
            uploads: Arc::new(Semaphore::new(MAX_UPLOADS)),
            connections: Arc::new(Semaphore::new(MAX_INBOUND)),
            inbound_ips: Mutex::default(),
            penalties: Mutex::default(),
            counters: Counters::default(),
        });
        handle.spawn(accept_loop(shared.clone()));
        Ok(Self {
            shared,
            handle,
            _runtime: runtime,
        })
    }

    /// 本节点标识，64 位小写十六进制。
    pub fn node_id(&self) -> String {
        self.shared.endpoint.id().to_string()
    }

    /// 实际监听的地址。监听全部网卡时 IP 部分为未指定地址，只有端口有意义。
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.shared.endpoint.bound_sockets()
    }

    /// 运行中调整限额，设为 0 时正在进行的上传立即中止。
    pub fn set_upload_policy(&self, policy: UploadPolicy) {
        *lock(&self.shared.policy) = policy;
        self.shared.limiter.set_ceiling(policy.limit());
    }

    /// 供心跳上报的状态。只下载时不公开节点标识与监听端口。
    pub fn status(&self) -> P2pStatus {
        let policy = *lock(&self.shared.policy);
        let limit = policy.limit();
        let listen_port = (limit > 0)
            .then(|| {
                let addrs = self.local_addrs();
                let preferred = match policy.nat_type {
                    NatType::PublicV6 => addrs.iter().find(|a| a.is_ipv6()),
                    NatType::PublicV4 | NatType::Cone => addrs.iter().find(|a| a.is_ipv4()),
                    NatType::Symmetric => None,
                };
                preferred.or_else(|| addrs.first()).map(|a| a.port())
            })
            .flatten();
        P2pStatus {
            iroh_node_id: (limit > 0).then(|| self.node_id()),
            listen_port,
            nat_type: policy.nat_type,
            uplink_kbps: policy.uplink_kbps,
            // 上限 2 MB/s，窄化不会截断。
            upload_limit_kbps: (limit * 8 / 1000) as u32,
        }
    }

    pub fn stats(&self) -> SwarmStats {
        let counters = &self.shared.counters;
        SwarmStats {
            uploaded_bytes: counters.uploaded.load(Ordering::Relaxed),
            downloaded_bytes: counters.downloaded.load(Ordering::Relaxed),
            poisoned: counters.poisoned.load(Ordering::Relaxed),
        }
    }

    /// 重建可分享列表，返回包数。启动后、装完包后和信任根轮转后都要调用。
    ///
    /// 只收录清单在 `trust` 下验签通过且本机存有整包的对象，首次收录时重算整包哈希，
    /// 因此可能阻塞较久。
    pub fn refresh_shared(&self, trust: &TrustStore) -> Result<usize, StoreError> {
        let store = &self.shared.store;
        let known = lock(&self.shared.offered).clone();
        let mut offered = HashSet::new();
        for root in store.cached_pack_roots() {
            if store.is_private_pack(&root) {
                continue;
            }
            let Some(signed) = store.cached_manifest(&root) else {
                continue;
            };
            let Ok(manifest) = trust.open_manifest(&signed) else {
                continue;
            };
            if manifest.lcas_root != root {
                continue;
            }
            let complete = store
                .peek(&root)
                .is_some_and(|pack| pack.len() == manifest.lcas_len);
            if complete && (known.contains(&root) || store.scrub(&root)?) {
                offered.insert(root);
            }
        }
        let count = offered.len();
        *lock(&self.shared.offered) = offered;
        Ok(count)
    }

    /// 为一次下载建立来源。没有可拨地址的对端、重复项和本机会被略过，最多取 16 个。
    pub fn source(&self, peers: &[Peer]) -> PeerSource {
        let mut seen = HashSet::from([self.shared.endpoint.id()]);
        let peers = peers
            .iter()
            .filter(|peer| seen.insert(peer.id))
            .filter_map(|peer| {
                let addrs = peer.addrs.iter().copied();
                let addrs: Vec<_> = addrs
                    .filter(|addr| is_dialable(addr, self.shared.allow_loopback))
                    .take(MAX_ADDRS_PER_PEER)
                    .collect();
                (!addrs.is_empty()).then(|| Link {
                    addr: addrs
                        .into_iter()
                        .fold(EndpointAddr::new(peer.id), EndpointAddr::with_ip_addr),
                    gate: Semaphore::new(STREAMS_PER_CONNECTION),
                    connection: tokio::sync::Mutex::default(),
                })
            })
            .take(MAX_P2P_PEERS)
            .collect();
        PeerSource {
            inner: Arc::new(Links {
                shared: self.shared.clone(),
                peers,
                failures: AtomicU32::new(0),
                missing: Mutex::default(),
            }),
            handle: self.handle.clone(),
        }
    }
}

fn is_dialable(addr: &SocketAddr, allow_loopback: bool) -> bool {
    let ip = addr.ip().to_canonical();
    let special = match ip {
        IpAddr::V4(ip) => ip.is_broadcast() || ip.is_link_local(),
        IpAddr::V6(_) => false,
    };
    addr.port() != 0
        && !special
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && (allow_loopback || !ip.is_loopback())
}

// ---------------------------------------------------------------- 上传端

/// 一条入站连接占用的名额。
struct Inbound {
    shared: Arc<Shared>,
    ip: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Inbound {
    fn admit(shared: &Arc<Shared>, ip: IpAddr) -> Option<Self> {
        let permit = shared.connections.clone().try_acquire_owned().ok()?;
        let mut ips = lock(&shared.inbound_ips);
        let count = ips.entry(ip).or_default();
        if *count >= MAX_INBOUND_PER_IP {
            return None;
        }
        *count += 1;
        drop(ips);
        Some(Self {
            shared: shared.clone(),
            ip,
            _permit: permit,
        })
    }
}

impl Drop for Inbound {
    fn drop(&mut self) {
        let mut ips = lock(&self.shared.inbound_ips);
        if let Some(count) = ips.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                ips.remove(&self.ip);
            }
        }
    }
}

async fn accept_loop(shared: Arc<Shared>) {
    while let Some(incoming) = shared.endpoint.accept().await {
        if shared.limiter.ceiling() == 0 {
            incoming.refuse();
            continue;
        }
        // 先确认对方确实在该地址上，避免被用来向第三方放大流量。
        if !incoming.remote_addr_validated() {
            let _ = incoming.retry();
            continue;
        }
        let slot = match incoming.remote_addr() {
            IncomingAddr::Ip(addr) => Inbound::admit(&shared, addr.ip().to_canonical()),
            _ => None,
        };
        match slot {
            Some(slot) => drop(tokio::spawn(serve_connection(slot, incoming))),
            None => incoming.refuse(),
        }
    }
}

async fn serve_connection(slot: Inbound, incoming: Incoming) {
    let Ok(accepting) = incoming.accept_with(slot.shared.inbound.clone()) else {
        return;
    };
    let Ok(Ok(connection)) = timeout(HANDSHAKE_TIMEOUT, accepting).await else {
        return;
    };
    let baseline = Arc::new(Mutex::new(RttBaseline::new()));
    let mut requests = JoinSet::new();
    let mut rejected = 0;
    let mut active = Instant::now();
    while rejected <= MAX_REJECTED {
        tokio::select! {
            stream = connection.accept_bi() => {
                let Ok((send, recv)) = stream else { break };
                let shared = slot.shared.clone();
                let baseline = baseline.clone();
                let connection = connection.clone();
                requests.spawn(async move {
                    serve_request(&shared, &connection, &baseline, send, recv).await
                });
            }
            Some(served) = requests.join_next() => {
                active = Instant::now();
                if !matches!(served, Ok(true)) {
                    rejected += 1;
                }
            }
            // iroh 的保活会让连接一直不超时，空闲由这里判断。
            () = sleep_until(active + INBOUND_IDLE), if requests.is_empty() => break,
        }
    }
    connection.close(0u32.into(), b"");
}

/// 处理一次请求，返回对端是否守规矩。忙和中途断开不算违规。
async fn serve_request(
    shared: &Arc<Shared>,
    connection: &Connection,
    baseline: &Mutex<RttBaseline>,
    mut send: SendStream,
    mut recv: RecvStream,
) -> bool {
    let mut request = [0; REQUEST_LEN];
    let received = timeout(REQUEST_TIMEOUT, recv.read_exact(&mut request)).await;
    if !matches!(received, Ok(Ok(()))) {
        return false;
    }
    let _ = recv.stop(0u32.into());
    match open_block(shared, &request).await {
        Ok((root, block, _permit)) => {
            if !send_block(shared, connection, baseline, &mut send, &root, &block).await {
                let _ = send.reset(0u32.into());
            }
            true
        }
        Err(status) => {
            let _ = timeout(REQUEST_TIMEOUT, send.write_all(&[status])).await;
            let _ = send.finish();
            status == STATUS_BUSY
        }
    }
}

fn parse_request(request: &[u8; REQUEST_LEN]) -> Option<(Hash, Range<u64>)> {
    let (root, range) = request.split_first_chunk::<32>()?;
    let (start, end) = range.split_first_chunk::<8>()?;
    let start = u64::from_le_bytes(*start);
    let end = u64::from_le_bytes(end.try_into().ok()?);
    let len = end.checked_sub(start)?;
    let valid = len > 0 && len <= BLOCK_LEN && start.is_multiple_of(GROUP);
    valid.then(|| (Hash::from_bytes(*root), start..end))
}

/// 核对请求、占用一个上传名额并读出数据，否则返回应答状态。
async fn open_block(
    shared: &Arc<Shared>,
    request: &[u8; REQUEST_LEN],
) -> Result<(Hash, Vec<u8>, OwnedSemaphorePermit), u8> {
    let (root, range) = parse_request(request).ok_or(STATUS_REFUSED)?;
    if !lock(&shared.offered).contains(&root) || shared.store.is_private_pack(&root) {
        return Err(STATUS_NOT_FOUND);
    }
    let permit = shared.uploads.clone().try_acquire_owned();
    let permit = permit.map_err(|_| STATUS_BUSY)?;
    let store = shared.store.clone();
    let read = tokio::task::spawn_blocking(move || {
        let pack = store.peek(&root).ok_or(STATUS_NOT_FOUND)?;
        if range.end > pack.len() || (!range.end.is_multiple_of(GROUP) && range.end != pack.len()) {
            return Err(STATUS_REFUSED);
        }
        let len = range.end - range.start;
        let mut block = Vec::with_capacity(len as usize);
        let read = pack.open().and_then(|mut file| {
            file.seek(SeekFrom::Start(range.start))?;
            file.take(len).read_to_end(&mut block)
        });
        match read {
            Ok(count) if count as u64 == len => Ok(block),
            _ => Err(STATUS_NOT_FOUND),
        }
    });
    let block = read.await.map_err(|_| STATUS_BUSY)??;
    Ok((root, block, permit))
}

/// 按限速发送，对端迟迟不收时放弃。返回是否全部送达。
async fn send_block(
    shared: &Shared,
    connection: &Connection,
    baseline: &Mutex<RttBaseline>,
    send: &mut SendStream,
    root: &Hash,
    block: &[u8],
) -> bool {
    // 只累计写不出去的时间，排队等限速的时间不算在对端头上。
    let mut patience = patience(block.len() as u64);
    if !matches!(
        timeout(patience, send.write_all(&[STATUS_OK])).await,
        Ok(Ok(()))
    ) {
        return false;
    }
    for group in block.chunks(GROUP_LEN) {
        // 等待限速期间可能收到私有授权，此时不能继续发送旧副本。
        if !shared.limiter.acquire(group.len()).await || shared.store.is_private_pack(root) {
            return false;
        }
        let started = Instant::now();
        if !matches!(timeout(patience, send.write_all(group)).await, Ok(Ok(()))) {
            return false;
        }
        patience = patience.saturating_sub(started.elapsed());
        let sent = group.len() as u64;
        shared.counters.uploaded.fetch_add(sent, Ordering::Relaxed);
        let paths = connection.paths();
        let selected = paths.iter().find(|path| path.is_selected());
        if let Some(rtt) = selected.map(|path| path.rtt()) {
            let congested = lock(baseline).is_congested(rtt);
            shared.limiter.report(congested);
        }
    }
    let _ = send.finish();
    matches!(timeout(patience, send.stopped()).await, Ok(Ok(None)))
}

fn patience(len: u64) -> Duration {
    Duration::from_secs(5) + Duration::from_secs_f64(len as f64 / MIN_PEER_RATE as f64)
}

// ---------------------------------------------------------------- 下载端

enum Failure {
    Busy,
    Missing,
    /// 连不上、超时、断开或拒绝合法请求。
    Broken,
    /// 发来的内容不符。
    Poisoned,
}

struct Link {
    addr: EndpointAddr,
    gate: Semaphore,
    connection: tokio::sync::Mutex<Option<Connection>>,
}

struct Links {
    shared: Arc<Shared>,
    peers: Vec<Link>,
    failures: AtomicU32,
    /// 已答复没有该对象或拒绝连接的对端。
    missing: Mutex<HashSet<(usize, Hash)>>,
}

/// 一组对端组成的 [`RangeSource`]，交给
/// [`HttpFetcher::with_source`](crate::r2_fetcher::HttpFetcher::with_source) 使用。
pub struct PeerSource {
    inner: Arc<Links>,
    handle: Handle,
}

/// 等待中的一块。丢弃时中止下载。
struct Pending {
    block: mpsc::Receiver<Option<VerifiedRange>>,
    task: AbortHandle,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PeerSource {
    fn request(&self, outboard: &Arc<Outboard>, range: Range<u64>) -> Pending {
        let (sender, block) = mpsc::channel();
        let links = self.inner.clone();
        let outboard = outboard.clone();
        let task = self.handle.spawn(async move {
            let _ = sender.send(links.fetch_block(&outboard, range).await);
        });
        Pending {
            block,
            task: task.abort_handle(),
        }
    }
}

/// 取不到、已取消或节点已停止时返回 `None`。
fn wait(pending: &Pending, cancel: &AtomicBool) -> Option<VerifiedRange> {
    loop {
        match pending.block.recv_timeout(CANCEL_POLL) {
            Ok(block) => return block,
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            Err(mpsc::RecvTimeoutError::Timeout) if cancel.load(Ordering::Relaxed) => return None,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
}

impl RangeSource for PeerSource {
    fn stream(
        &self,
        outboard: &Outboard,
        range: Range<u64>,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.inner.has_usable(&outboard.root()) {
            return Ok(());
        }
        let outboard = Arc::new(outboard.clone());
        let mut next = range.start;
        let mut window = VecDeque::new();
        let mut waited = Duration::ZERO;
        let mut received = 0u64;
        loop {
            while window.len() < WINDOW && next < range.end {
                let end = range.end.min(next.saturating_add(BLOCK_LEN));
                window.push_back(self.request(&outboard, next..end));
                next = end;
            }
            let Some(pending) = window.pop_front() else {
                return Ok(());
            };
            let started = Instant::now();
            let Some(block) = wait(&pending, cancel) else {
                return Ok(());
            };
            waited += started.elapsed();
            for group in block.groups() {
                sink(group)?;
            }
            received += block.data().len() as u64;
            if waited > WARM_UP && (received as f64) < waited.as_secs_f64() * MIN_SOURCE_RATE as f64
            {
                // 每个对端都勉强达标也可能整体太慢，本来源不再使用 P2P。
                self.inner
                    .failures
                    .store(MAX_PEER_FAILURES, Ordering::Relaxed);
                return Ok(());
            }
        }
    }
}

fn is_refusal(error: &ConnectError) -> bool {
    let source = match error {
        ConnectError::Connection { source, .. } => source,
        ConnectError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        } => source,
        _ => return false,
    };
    matches!(source, ConnectionError::ConnectionClosed(close)
        if close.error_code == TransportErrorCode::CONNECTION_REFUSED)
}

impl Links {
    fn is_usable(&self, index: usize, root: &Hash) -> bool {
        !self.shared.store.is_private_pack(root)
            && !lock(&self.shared.penalties).is_active(&self.peers[index].addr.id)
            && !lock(&self.missing).contains(&(index, *root))
    }

    fn has_usable(&self, root: &Hash) -> bool {
        self.failures.load(Ordering::Relaxed) < MAX_PEER_FAILURES
            && (0..self.peers.len()).any(|index| self.is_usable(index, root))
    }

    /// 依次尝试各个对端，优先选空闲的，同样空闲时按调用方给的顺序。全都忙时稍等再问，最多等 [`BUSY_PATIENCE`]。
    async fn fetch_block(&self, outboard: &Outboard, range: Range<u64>) -> Option<VerifiedRange> {
        let root = outboard.root();
        let give_up = Instant::now() + BUSY_PATIENCE;
        let mut untried: Vec<usize> = (0..self.peers.len()).collect();
        let mut busy = Vec::new();
        while self.failures.load(Ordering::Relaxed) < MAX_PEER_FAILURES {
            untried.retain(|index| self.is_usable(*index, &root));
            let idlest = untried
                .iter()
                .copied()
                .enumerate()
                .min_by_key(|(_, index)| Reverse(self.peers[*index].gate.available_permits()));
            let Some((position, index)) = idlest else {
                if busy.is_empty() || Instant::now() >= give_up {
                    return None;
                }
                tokio::time::sleep(BUSY_RETRY).await;
                untried.append(&mut busy);
                continue;
            };
            let peer = &self.peers[index];
            let _permit = peer.gate.acquire().await.ok()?;
            if !self.is_usable(index, &root) {
                continue;
            }
            untried.swap_remove(position);
            let limit = patience(range.end - range.start);
            let fetched = timeout(limit, self.request(peer, outboard, range.clone())).await;
            match fetched.unwrap_or(Err(Failure::Broken)) {
                Ok(block) => {
                    let len = block.data().len() as u64;
                    let counters = &self.shared.counters;
                    counters.downloaded.fetch_add(len, Ordering::Relaxed);
                    return Some(block);
                }
                Err(Failure::Busy) => busy.push(index),
                Err(Failure::Missing) => drop(lock(&self.missing).insert((index, root))),
                Err(Failure::Broken) => self.punish(peer, COOLDOWN).await,
                Err(Failure::Poisoned) => {
                    let counters = &self.shared.counters;
                    counters.poisoned.fetch_add(1, Ordering::Relaxed);
                    self.punish(peer, POISON_BAN).await;
                }
            }
        }
        None
    }

    async fn punish(&self, peer: &Link, time: Duration) {
        if lock(&self.shared.penalties).add(peer.addr.id, time) {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(connection) = peer.connection.lock().await.take() {
            connection.close(0u32.into(), b"");
        }
    }

    async fn connect(&self, peer: &Link) -> Result<Connection, Failure> {
        let mut current = peer.connection.lock().await;
        if let Some(connection) = &*current {
            if connection.close_reason().is_none() {
                return Ok(connection.clone());
            }
        }
        // 等锁期间另一块可能刚连接失败，不必再等一次超时。
        if lock(&self.shared.penalties).is_active(&peer.addr.id) {
            return Err(Failure::Broken);
        }
        let connecting = self.shared.endpoint.connect(peer.addr.clone(), ALPN);
        match timeout(CONNECT_TIMEOUT, connecting).await {
            Ok(Ok(connection)) => {
                *current = Some(connection.clone());
                Ok(connection)
            }
            // 连接数已满或已关闭上传的节点会明确拒绝，这不是故障，本来源不再找它即可。
            Ok(Err(error)) if is_refusal(&error) => Err(Failure::Missing),
            _ => Err(Failure::Broken),
        }
    }

    async fn request(
        &self,
        peer: &Link,
        outboard: &Outboard,
        range: Range<u64>,
    ) -> Result<VerifiedRange, Failure> {
        let broken = |_| Failure::Broken;
        let connection = self.connect(peer).await?;
        let (mut send, mut recv) = connection.open_bi().await.map_err(broken)?;
        let mut request = Vec::with_capacity(REQUEST_LEN);
        request.extend_from_slice(outboard.root().as_bytes());
        request.extend_from_slice(&range.start.to_le_bytes());
        request.extend_from_slice(&range.end.to_le_bytes());
        send.write_all(&request)
            .await
            .map_err(|_| Failure::Broken)?;
        let _ = send.finish();
        let mut status = [0];
        let read = recv.read_exact(&mut status).await;
        read.map_err(|_| Failure::Broken)?;
        match status[0] {
            STATUS_OK => {}
            STATUS_BUSY => return Err(Failure::Busy),
            STATUS_NOT_FOUND => return Err(Failure::Missing),
            _ => return Err(Failure::Broken),
        }
        let mut block = VerifiedRange::empty(outboard.root(), range.start);
        let mut verifier = StreamVerifier::new(outboard, range).map_err(|_| Failure::Broken)?;
        while let Some(bytes) = recv
            .read_chunk(GROUP_LEN)
            .await
            .map_err(|_| Failure::Broken)?
        {
            verifier
                .push(&bytes, &mut |group| {
                    block.append(&group).map_err(io::Error::other)
                })
                .map_err(|_| Failure::Poisoned)?;
        }
        verifier.finish().map_err(|_| Failure::Broken)?;
        Ok(block)
    }
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;
    use crate::packfile::testing::{build, key, object, trust_root, Fixture, Module};
    use crate::packfile::{sign_manifest, BuiltPack, FileKind, ModuleLayout, BASE_WINDOW};
    use crate::r2_fetcher::tests::{config, pack_server, sample, serve, Server};
    use crate::r2_fetcher::{FetchConfig, FetchError, HttpFetcher};
    use std::net::Ipv6Addr;
    use std::sync::atomic::AtomicUsize;
    use tempfile::TempDir;

    const G: u64 = GROUP;
    const MIB: usize = 1024 * 1024;

    /// 上传按上限 2 MB/s 放开。
    fn open_policy() -> UploadPolicy {
        UploadPolicy {
            nat_type: NatType::PublicV4,
            uplink_kbps: 100_000,
            max_bytes_per_sec: MAX_UPLOAD_CAP,
        }
    }

    fn loopback() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    struct Node {
        swarm: Swarm,
        store: LocalStore,
        _dir: TempDir,
    }

    impl Node {
        fn new(upload: UploadPolicy) -> Self {
            Self::bound(loopback(), upload)
        }

        fn bound(addr: SocketAddr, upload: UploadPolicy) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = LocalStore::open(dir.path().join("cas"), 1 << 30).unwrap();
            let config = SwarmConfig {
                bind: vec![addr],
                upload,
                allow_loopback: true,
            };
            let swarm = Swarm::start(config, store.clone()).unwrap();
            Self {
                swarm,
                store,
                _dir: dir,
            }
        }

        /// 存有整包并已开始分享的节点。
        fn seeding(pack: &BuiltPack) -> Self {
            let node = Self::new(open_policy());
            node.add(pack);
            assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 1);
            node
        }

        fn add(&self, pack: &BuiltPack) {
            let root = pack.manifest.lcas_root;
            self.store.put_bytes(root, &pack.lcas).unwrap();
            self.store.cache_manifest(&root, &signed(pack)).unwrap();
        }

        fn peer(&self) -> Peer {
            Peer::new(&self.swarm.node_id(), &self.swarm.local_addrs()).unwrap()
        }

        fn fetcher(&self, peers: &[Peer]) -> HttpFetcher {
            let config = FetchConfig {
                keep_packs: true,
                ..config()
            };
            HttpFetcher::new(config).with_source(Arc::new(self.swarm.source(peers)))
        }
    }

    fn trust() -> TrustStore {
        TrustStore::new(trust_root(1, 1, &[key(1)]))
    }

    fn signed(pack: &BuiltPack) -> Vec<u8> {
        sign_manifest(&pack.manifest, &[key(1)]).unwrap()
    }

    /// 约 `len` 字节、不可压缩的数据包。
    fn big_pack(len: usize) -> BuiltPack {
        let mut data = object(1, BASE_WINDOW.start, 88);
        data.extend(sample(len).0);
        let module = Module {
            name: "Mathlib.Big".to_owned(),
            layout: ModuleLayout::Plain,
            files: vec![(FileKind::Olean, data)],
        };
        build(&[module], None).unwrap()
    }

    fn http_server(data: &[u8]) -> Server {
        let data = data.to_vec();
        Server::start(move |request| serve(&data, request))
    }

    fn wait_until(done: impl Fn() -> bool) {
        let started = std::time::Instant::now();
        while !done() {
            assert!(started.elapsed() < Duration::from_secs(20), "timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    enum Then {
        Finish,
        Close,
        Hang,
    }

    /// 不守规矩的对端：对每个请求写出 `answer` 给的字节，再按 `Then` 收场。
    struct Rogue {
        peer: Peer,
        hits: Arc<AtomicUsize>,
        _runtime: Background,
    }

    impl Rogue {
        fn start(answer: impl Fn(Range<u64>) -> (Vec<u8>, Then) + Send + Sync + 'static) -> Self {
            let runtime = Runtime::new().unwrap();
            let endpoint = runtime.block_on(bind_open());
            let addrs = endpoint.bound_sockets();
            let peer = Peer::new(&endpoint.id().to_string(), &addrs).unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let answer = Arc::new(answer);
            let counter = hits.clone();
            runtime.spawn(async move {
                while let Some(incoming) = endpoint.accept().await {
                    let (answer, hits) = (answer.clone(), counter.clone());
                    tokio::spawn(async move {
                        let Ok(connection) = incoming.await else {
                            return;
                        };
                        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                            hits.fetch_add(1, Ordering::Relaxed);
                            let mut request = [0; REQUEST_LEN];
                            recv.read_exact(&mut request).await.unwrap();
                            let (_, range) = parse_request(&request).unwrap();
                            let (bytes, then) = answer(range);
                            let _ = send.write_all(&bytes).await;
                            match then {
                                Then::Finish => drop(send.finish()),
                                Then::Close => {
                                    let _ = send.finish();
                                    let _ = send.stopped().await;
                                    connection.close(1u32.into(), b"");
                                }
                                Then::Hang => std::mem::forget(send),
                            }
                        }
                    });
                }
            });
            Self {
                peer,
                hits,
                _runtime: Background(Some(runtime)),
            }
        }

        fn hits(&self) -> usize {
            self.hits.load(Ordering::Relaxed)
        }
    }

    /// 用默认传输参数（允许对端开流）监听回环的端点。
    async fn bind_open() -> Endpoint {
        let builder = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports();
        builder.bind_addr(loopback()).unwrap().bind().await.unwrap()
    }

    fn ok(bytes: &[u8]) -> Vec<u8> {
        [&[STATUS_OK], bytes].concat()
    }

    fn slice(data: &[u8], range: &Range<u64>) -> Vec<u8> {
        data[range.start as usize..range.end as usize].to_vec()
    }

    async fn dial(endpoint: &Endpoint, node: &Node) -> Option<Connection> {
        let addr = node.peer();
        let addr = EndpointAddr::new(addr.id).with_ip_addr(addr.addrs[0]);
        endpoint.connect(addr, ALPN).await.ok()
    }

    /// 发出原始请求，返回完整应答。
    async fn ask(connection: &Connection, request: &[u8]) -> Option<Vec<u8>> {
        let (mut send, mut recv) = connection.open_bi().await.ok()?;
        send.write_all(request).await.ok()?;
        send.finish().ok()?;
        recv.read_to_end(4 * MIB).await.ok()
    }

    fn request(root: &Hash, start: u64, end: u64) -> Vec<u8> {
        [
            &root.as_bytes()[..],
            &start.to_le_bytes(),
            &end.to_le_bytes(),
        ]
        .concat()
    }

    #[test]
    fn upload_limit_follows_the_uplink_cap_and_nat() {
        let limit = |nat_type, uplink_kbps, max_bytes_per_sec| {
            UploadPolicy {
                nat_type,
                uplink_kbps,
                max_bytes_per_sec,
            }
            .limit()
        };
        assert_eq!(UploadPolicy::default().limit(), 0);
        assert_eq!(limit(NatType::Cone, 19_999, u64::MAX), 0);
        assert_eq!(limit(NatType::Cone, 20_000, u64::MAX), 500_000);
        assert_eq!(limit(NatType::Cone, 20_000, 400_000), 400_000);
        assert_eq!(limit(NatType::PublicV6, u32::MAX, u64::MAX), 2_000_000);
        assert_eq!(
            limit(NatType::PublicV4, u32::MAX, DEFAULT_UPLOAD_CAP),
            1_000_000
        );
        assert_eq!(limit(NatType::PublicV4, u32::MAX, 0), 0);
        assert_eq!(limit(NatType::Symmetric, u32::MAX, u64::MAX), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn limiter_paces_shares_and_stops() {
        let limiter = Arc::new(Limiter::new(1_000_000));
        let start = Instant::now();
        // 两个发送方合计仍不超过限额。
        let mut senders = JoinSet::new();
        for _ in 0..2 {
            let limiter = limiter.clone();
            senders.spawn(async move {
                for _ in 0..50 {
                    assert!(limiter.acquire(GROUP_LEN).await);
                }
            });
        }
        while let Some(done) = senders.join_next().await {
            done.unwrap();
        }
        // 第一组立即发出，之后 99 组各占 16384 * 1.125 微秒。
        let expected = 99.0 * GROUP_LEN as f64 * 1.125 / 1e6;
        let elapsed = start.elapsed().as_secs_f64();
        assert!((elapsed - expected).abs() < 0.12, "{elapsed} {expected}");

        // 空闲不攒额度。
        tokio::time::sleep(Duration::from_secs(60)).await;
        let start = Instant::now();
        for _ in 0..11 {
            limiter.acquire(GROUP_LEN).await;
        }
        assert!(start.elapsed() > Duration::from_millis(180));

        // 排队期间关闭上传，等到时刻后不再放行。
        let queued = tokio::spawn({
            let limiter = limiter.clone();
            async move { limiter.acquire(GROUP_LEN).await }
        });
        tokio::task::yield_now().await;
        limiter.set_ceiling(0);
        assert!(!queued.await.unwrap());
        assert!(!limiter.acquire(1).await);
        limiter.set_ceiling(500_000);
        assert!(limiter.acquire(1).await);
        assert_eq!(lock(&limiter.0).rate, 500_000);
    }

    #[tokio::test(start_paused = true)]
    async fn rising_delay_halves_the_rate_until_it_recovers() {
        let limiter = Limiter::new(1_000_000);
        let mut baseline = RttBaseline::new();
        let rate = || lock(&limiter.0).rate;
        let step = Duration::from_millis(500);
        let ms = Duration::from_millis;
        assert!(!baseline.is_congested(ms(40)));
        assert!(!baseline.is_congested(ms(65)));
        assert!(baseline.is_congested(ms(66)));
        assert!(!baseline.is_congested(ms(10)));
        assert!(baseline.is_congested(ms(40)));

        tokio::time::advance(step).await;
        limiter.report(true);
        assert_eq!(rate(), 500_000);
        // 半秒内的重复信号只算一次。
        limiter.report(true);
        assert_eq!(rate(), 500_000);
        for _ in 0..10 {
            tokio::time::advance(step).await;
            limiter.report(true);
        }
        assert_eq!(rate(), MIN_UPLOAD_RATE);
        for _ in 0..30 {
            tokio::time::advance(step).await;
            limiter.report(false);
        }
        assert_eq!(rate(), 1_000_000);

        // 路由变化后，基线在两个时间桶内跟上。
        for _ in 0..3 {
            tokio::time::advance(RTT_BUCKET).await;
            baseline.is_congested(ms(200));
        }
        assert!(!baseline.is_congested(ms(210)));
    }

    #[tokio::test(start_paused = true)]
    async fn penalties_expire_and_stay_bounded() {
        let id = |n: u64| {
            let seed = *blake3::hash(&n.to_le_bytes()).as_bytes();
            iroh::SecretKey::from_bytes(&seed).public()
        };
        let mut penalties = Penalties::default();
        assert!(penalties.add(id(0), POISON_BAN));
        assert!(!penalties.add(id(0), COOLDOWN));
        for n in 1..=MAX_PENALTIES as u64 + 50 {
            assert!(penalties.add(id(n), COOLDOWN));
        }
        assert_eq!(penalties.0.len(), MAX_PENALTIES);
        tokio::time::advance(COOLDOWN).await;
        assert!(!penalties.is_active(&id(MAX_PENALTIES as u64)));
        // 投毒的封禁更久，不会被较短的冷却挤掉或缩短。
        assert!(penalties.is_active(&id(0)));
    }

    #[test]
    fn requests_are_bounded_and_aligned() {
        let root = blake3::hash(b"x");
        let parse = |start, end| {
            parse_request(&request(&root, start, end).try_into().unwrap()).map(|(_, range)| range)
        };
        assert_eq!(parse(G, G + 5), Some(G..G + 5));
        assert_eq!(parse(0, BLOCK_LEN), Some(0..BLOCK_LEN));
        for (start, end) in [
            (0, 0),
            (G, 0),
            (1, G),
            (0, BLOCK_LEN + 1),
            (0, u64::MAX),
            (u64::MAX, 0),
        ] {
            assert_eq!(parse(start, end), None, "{start}..{end}");
        }
    }

    #[test]
    fn only_public_or_lan_unicast_addresses_are_dialed() {
        let dialable = |addr: &str| is_dialable(&addr.parse().unwrap(), false);
        for addr in ["8.8.8.8:1", "192.168.1.2:1", "[2001:db8::1]:1"] {
            assert!(dialable(addr), "{addr}");
        }
        for addr in [
            "8.8.8.8:0",
            "0.0.0.0:1",
            "127.0.0.1:1",
            "[::1]:1",
            "[::ffff:127.0.0.1]:1",
            "224.0.0.1:1",
            "255.255.255.255:1",
            "169.254.169.254:1",
            "[ff02::1]:1",
        ] {
            assert!(!dialable(addr), "{addr}");
        }
        assert_eq!(Peer::new("nonsense", &[]), None);
        let node = Node::new(UploadPolicy::default());
        // 没有地址的对端和本机都不会成为来源。
        let other = iroh::SecretKey::generate().public().to_string();
        let unreachable = Peer::new(&other, &[]).unwrap();
        let source = node.swarm.source(&[unreachable, node.peer()]);
        assert!(source.inner.peers.is_empty());
    }

    #[test]
    fn packs_spread_between_peers_without_using_the_origin() {
        let fixture = Fixture::new();
        let (server, pack) = pack_server(&fixture);
        let names: Vec<_> = fixture.modules.iter().map(|m| m.name.as_str()).collect();
        let toolchain = &fixture.pack.manifest.toolchain;
        let install = |node: &Node, peers: &[Peer]| {
            let http = node.fetcher(peers);
            let installed = http.install_pack(&pack, toolchain, &names, &trust(), &node.store);
            for (module, expected) in installed.unwrap().iter().zip(&fixture.modules) {
                for (file, (_, data)) in module.files.iter().zip(&expected.files) {
                    assert_eq!(&std::fs::read(file.file.path()).unwrap(), data);
                }
            }
        };
        let seed = Node::seeding(&fixture.pack);
        let second = Node::new(open_policy());
        install(&second, &[seed.peer()]);
        let len = fixture.pack.lcas.len() as u64;
        assert_eq!(second.swarm.stats().downloaded_bytes, len);
        assert_eq!(seed.swarm.stats().uploaded_bytes, len);

        // 装完的节点接着分享给第三个。
        drop(seed);
        assert_eq!(second.swarm.refresh_shared(&trust()).unwrap(), 1);
        let third = Node::new(UploadPolicy::default());
        install(&third, &[second.peer()]);
        assert_eq!(third.swarm.stats().downloaded_bytes, len);
        // 包内容全程没有走 HTTPS。
        assert_eq!(server.ranges(), []);
    }

    #[test]
    fn poisoned_byte_is_caught_in_its_group_and_the_rest_comes_over_https() {
        let (data, outboard) = sample(GROUP_LEN * 10 + 7);
        for bad_byte in [0, G * 4 + 9, data.len() as u64 - 1] {
            let mut forged = data.clone();
            forged[bad_byte as usize] ^= 1;
            let rogue = Rogue::start(move |range| (ok(&slice(&forged, &range)), Then::Finish));
            let server = http_server(&data);
            let node = Node::new(UploadPolicy::default());
            let http = node.fetcher(std::slice::from_ref(&rogue.peer));
            let url = server.url("/p");
            let pinned = http.fetch_object(&url, &outboard, &node.store).unwrap();
            assert_eq!(std::fs::read(pinned.path()).unwrap(), data);
            assert_eq!(node.swarm.stats().poisoned, 1);
            assert_eq!(node.swarm.stats().downloaded_bytes, 0);
            assert_eq!(server.ranges(), [0..data.len() as u64]);
            // 换一个来源也不会再找被封禁的对端。
            let http = node.fetcher(std::slice::from_ref(&rogue.peer));
            http.fetch_ranges(&url, &outboard, &[0..1]).unwrap();
            assert_eq!((rogue.hits(), server.ranges().len()), (1, 2));
        }
    }

    #[test]
    fn poisoning_peer_is_replaced_by_an_honest_one() {
        let pack = big_pack(3 * MIB);
        let mut forged = pack.lcas.clone();
        forged[2 * MIB + 5] ^= 0x80;
        let rogue = Rogue::start(move |range| (ok(&slice(&forged, &range)), Then::Finish));
        let honest = Node::seeding(&pack);
        let server = http_server(&pack.lcas);
        let node = Node::new(UploadPolicy::default());
        let http = node.fetcher(&[rogue.peer.clone(), honest.peer()]);
        let url = server.url("/p");
        let pinned = http
            .fetch_object(&url, &pack.outboard, &node.store)
            .unwrap();
        assert_eq!(std::fs::read(pinned.path()).unwrap(), pack.lcas);
        assert_eq!(server.ranges(), []);
    }

    #[test]
    fn broken_or_lying_peers_fall_back_to_https() {
        let (data, outboard) = sample(GROUP_LEN * 6);
        type Answer = fn(Vec<u8>) -> (Vec<u8>, Then);
        let cases: [(&str, Answer); 7] = [
            ("disconnect", |block| {
                (ok(&block[..GROUP_LEN * 2 + 5]), Then::Close)
            }),
            ("truncated", |block| {
                (ok(&block[..GROUP_LEN * 2]), Then::Finish)
            }),
            ("too long", |block| {
                (ok(&[&block[..], b"x"].concat()), Then::Finish)
            }),
            ("claims to have it", |_| {
                (vec![STATUS_NOT_FOUND], Then::Finish)
            }),
            ("always busy", |_| (vec![STATUS_BUSY], Then::Finish)),
            ("unknown status", |_| (vec![0xff], Then::Finish)),
            ("empty", |_| (Vec::new(), Then::Finish)),
        ];
        for (name, answer) in cases {
            let body = data.clone();
            let rogue = Rogue::start(move |range| answer(slice(&body, &range)));
            let server = http_server(&data);
            let node = Node::new(UploadPolicy::default());
            let http = node.fetcher(std::slice::from_ref(&rogue.peer));
            let pinned = http.fetch_object(&server.url("/p"), &outboard, &node.store);
            assert_eq!(
                std::fs::read(pinned.unwrap().path()).unwrap(),
                data,
                "{name}"
            );
            // 忙的对端在等待期内会反复询问，其余只问一次。
            let hits = rogue.hits() as u128;
            let most = if name == "always busy" {
                BUSY_PATIENCE.as_millis() / BUSY_RETRY.as_millis() + 2
            } else {
                1
            };
            assert!((1..=most).contains(&hits), "{name} {hits}");
            assert_eq!(server.ranges(), [0..G * 6], "{name}");
        }
    }

    #[test]
    fn https_continues_where_the_peer_stopped() {
        let (data, outboard) = sample(3 * MIB);
        let body = data.clone();
        // 只有前 2 MiB。
        let rogue = Rogue::start(move |range| {
            if range.start < 2 * BLOCK_LEN {
                (ok(&slice(&body, &range)), Then::Finish)
            } else {
                (vec![STATUS_NOT_FOUND], Then::Finish)
            }
        });
        let server = http_server(&data);
        let node = Node::new(UploadPolicy::default());
        let http = node.fetcher(std::slice::from_ref(&rogue.peer));
        let pinned = http.fetch_object(&server.url("/p"), &outboard, &node.store);
        assert_eq!(std::fs::read(pinned.unwrap().path()).unwrap(), data);
        // 答复“没有”可能先于前两块到达，此时 HTTPS 会多补一些，但不会从头再来。
        let ranges = server.ranges();
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0].end, data.len() as u64);
        assert_eq!(ranges[0].start % BLOCK_LEN, 0);
        assert!(node.swarm.stats().downloaded_bytes >= ranges[0].start);
    }

    #[test]
    fn silent_and_unreachable_peers_time_out() {
        let (data, outboard) = sample(GROUP_LEN);
        let silent = Rogue::start(|_| (Vec::new(), Then::Hang));
        let gone = Rogue::start(|_| (Vec::new(), Then::Hang));
        let gone = gone.peer.clone();
        let server = http_server(&data);
        let node = Node::new(UploadPolicy::default());
        let started = std::time::Instant::now();
        let http = node.fetcher(&[silent.peer.clone(), gone]);
        let ranges = http.fetch_ranges(&server.url("/p"), &outboard, &[0..G]);
        assert_eq!(ranges.unwrap()[0].data(), data);
        // 静默对端约 5 秒，失联对端 3 秒。
        assert!(started.elapsed() < Duration::from_secs(15));
        assert_eq!(server.ranges(), [0..G]);
    }

    #[test]
    fn cancelling_does_not_wait_for_a_silent_peer() {
        let (data, outboard) = sample(GROUP_LEN);
        let silent = Rogue::start(|_| (Vec::new(), Then::Hang));
        let server = http_server(&data);
        let node = Node::new(UploadPolicy::default());
        let cancel = Arc::new(AtomicBool::new(false));
        let http = node
            .fetcher(std::slice::from_ref(&silent.peer))
            .with_cancel(cancel.clone());
        let url = server.url("/p");
        std::thread::scope(|scope| {
            let job = scope.spawn(|| http.fetch_ranges(&url, &outboard, &[0..G]));
            wait_until(|| silent.hits() > 0);
            let cancelled_at = std::time::Instant::now();
            cancel.store(true, Ordering::Relaxed);
            assert!(matches!(job.join().unwrap(), Err(FetchError::Cancelled)));
            assert!(cancelled_at.elapsed() < Duration::from_secs(1));
        });
        assert_eq!(server.ranges(), []);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_packs_with_a_trusted_manifest_are_served() {
        let fixture = Fixture::new();
        let pack = &fixture.pack;
        let root = pack.manifest.lcas_root;
        let node = Node::new(open_policy());
        node.add(pack);
        let private = node
            .store
            .put_bytes(blake3::hash(b"secret"), b"secret")
            .unwrap();
        let client = bind_open().await;
        let connection = dial(&client, &node).await.unwrap();
        let get = |root: Hash, end| {
            let connection = connection.clone();
            async move { ask(&connection, &request(&root, 0, end)).await.unwrap() }
        };
        let missing = vec![STATUS_NOT_FOUND];

        // 刷新之前、信任根不认、对象不是包，一律答“没有”。
        assert_eq!(get(root, G).await, missing);
        let stranger = TrustStore::new(trust_root(1, 1, &[key(9)]));
        assert_eq!(node.swarm.refresh_shared(&stranger).unwrap(), 0);
        assert_eq!(get(root, G).await, missing);
        assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 1);
        assert_eq!(get(root, G).await, ok(&pack.lcas[..GROUP_LEN]));
        assert_eq!(get(private.hash(), 6).await, missing);
        assert_eq!(get(blake3::hash(b"unknown"), G).await, missing);

        // 信任根轮转后不再分享旧密钥签的包。
        assert_eq!(node.swarm.refresh_shared(&stranger).unwrap(), 0);
        assert_eq!(get(root, G).await, missing);
        // 包被淘汰后同样答“没有”。
        assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 1);
        node.store.shrink_to(0);
        assert_eq!(get(root, G).await, missing);
        assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 0);
    }

    #[test]
    fn corrupted_pack_is_not_shared() {
        let fixture = Fixture::new();
        let node = Node::new(open_policy());
        node.add(&fixture.pack);
        let pack = node.store.get(&fixture.pack.manifest.lcas_root).unwrap();
        let mut bytes = std::fs::read(pack.path()).unwrap();
        bytes[100] ^= 1;
        let path = pack.path();
        drop(pack);
        std::fs::rename(&path, path.with_extension("old")).unwrap();
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn private_assignment_withdraws_an_already_offered_pack_without_refresh() {
        // 单文件、不可压缩且页对齐时，解包所得 .olean 就是完整 .lcas。
        let mut data = sample(GROUP_LEN * 2).0;
        data[..5].copy_from_slice(b"olean");
        data[80..88].copy_from_slice(&BASE_WINDOW.start.to_le_bytes());
        let module = Module {
            name: "Mathlib.Single".to_owned(),
            layout: ModuleLayout::Plain,
            files: vec![(FileKind::Olean, data)],
        };
        let pack = build(&[module], None).unwrap();
        let root = pack.manifest.lcas_root;
        assert_eq!(root, pack.manifest.modules[0].files[0].hash);
        let node = Node::seeding(&pack);
        let client = bind_open().await;
        let connection = dial(&client, &node).await.unwrap();
        let query = request(&root, 0, G);
        assert_eq!(
            ask(&connection, &query).await.unwrap(),
            ok(&pack.lcas[..GROUP_LEN])
        );
        let reference = pmev_contract::edge_v2::PackRef {
            pack_id: pack.manifest.pack_id.clone(),
            bao_root: root.to_string(),
            size: pack.manifest.lcas_len,
            r2_url: "https://example.invalid/p.lcas?X-Amz-Signature=example".into(),
            manifest_url: "https://example.invalid/p.ltoc?X-Amz-Signature=example".into(),
            manifest_size: signed(&pack).len() as u32,
            outboard_url: "https://example.invalid/p.obao?X-Amz-Signature=example".into(),
            dictionary_url: None,
            p2p_peers: Vec::new(),
        };
        node.fetcher(&[])
            .install_whole_pack(&reference, &pack.manifest.toolchain, &trust(), &node.store)
            .unwrap();
        assert_eq!(ask(&connection, &query).await.unwrap(), [STATUS_NOT_FOUND]);
        assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn abusive_clients_are_refused_and_disconnected() {
        let fixture = Fixture::new();
        let root = fixture.pack.manifest.lcas_root;
        let len = fixture.pack.lcas.len() as u64;
        let node = Node::seeding(&fixture.pack);
        let client = bind_open().await;
        let connection = dial(&client, &node).await.unwrap();
        let mut refused = 0;
        for (start, end) in [
            (0, u64::MAX),
            (0, BLOCK_LEN + G),
            (5, G),
            (len - len % G, len + G),
            (0, 100),
            (u64::MAX - 1, u64::MAX),
            (0, 0),
            (G, 0),
        ] {
            let answer = ask(&connection, &request(&root, start, end)).await;
            assert_eq!(answer, Some(vec![STATUS_REFUSED]), "{start}..{end}");
            refused += 1;
        }
        assert_eq!(refused, MAX_REJECTED);
        // 第九次违规（请求不完整）后断开。
        assert_ne!(ask(&connection, b"short").await, Some(vec![STATUS_OK]));
        let closed = timeout(Duration::from_secs(5), connection.closed()).await;
        assert!(closed.is_ok());
        assert_eq!(node.swarm.stats().uploaded_bytes, 0);
        // 另起连接仍能正常使用，名额已归还。
        for _ in 0..MAX_INBOUND_PER_IP + 1 {
            let connection = dial(&client, &node).await.unwrap();
            let answer = ask(&connection, &request(&root, 0, G)).await.unwrap();
            assert_eq!(answer.len(), GROUP_LEN + 1);
            connection.close(0u32.into(), b"");
            timeout(Duration::from_secs(5), async {
                while !lock(&node.swarm.shared.inbound_ips).is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connections_per_address_are_limited() {
        let fixture = Fixture::new();
        let node = Node::seeding(&fixture.pack);
        let mut open = Vec::new();
        for index in 0..MAX_INBOUND_PER_IP + 1 {
            // 每次换身份，限制只看来源 IP。
            let client = bind_open().await;
            let connection = timeout(Duration::from_secs(5), dial(&client, &node)).await;
            let connected = matches!(connection, Ok(Some(_)));
            assert_eq!(connected, index < MAX_INBOUND_PER_IP, "{index}");
            open.push((client, connection));
        }
    }

    #[test]
    fn upload_rate_stays_within_the_limit() {
        let pack = big_pack(3 * MIB);
        let seed = Node::seeding(&pack);
        let node = Node::new(UploadPolicy::default());
        let source = node.swarm.source(&[seed.peer()]);
        let len = pack.lcas.len() as u64;
        let started = std::time::Instant::now();
        let mut received = 0;
        let cancel = AtomicBool::new(false);
        source
            .stream(&pack.outboard, 0..len, &cancel, &mut |group| {
                received += group.data().len() as u64;
                Ok(())
            })
            .unwrap();
        let elapsed = started.elapsed().as_secs_f64();
        assert_eq!(received, len);
        // 含八分之一的开销，理想时长约 1.77 秒；机器繁忙时只会更慢。
        let ideal = (len - G) as f64 * 1.125 / MAX_UPLOAD_CAP as f64;
        println!("{len} bytes in {elapsed:.3} s, ideal {ideal:.3} s");
        assert!(elapsed >= ideal * 0.98, "{elapsed} {ideal}");
        assert!(elapsed < ideal * 3.0 + 1.0, "{elapsed} {ideal}");
    }

    #[test]
    fn switching_uploads_off_stops_transfers_in_progress() {
        let pack = big_pack(6 * MIB);
        let seed = Node::seeding(&pack);
        assert_eq!(seed.swarm.status().iroh_node_id, Some(seed.swarm.node_id()));
        assert_eq!(seed.swarm.status().upload_limit_kbps, 16_000);
        let server = http_server(&pack.lcas);
        let node = Node::new(UploadPolicy::default());
        let http = node.fetcher(&[seed.peer()]);
        let url = server.url("/p");
        std::thread::scope(|scope| {
            let job = scope.spawn(|| http.fetch_object(&url, &pack.outboard, &node.store));
            wait_until(|| seed.swarm.stats().uploaded_bytes > 0);
            seed.swarm.set_upload_policy(UploadPolicy {
                max_bytes_per_sec: 0,
                ..open_policy()
            });
            std::thread::sleep(Duration::from_millis(100));
            let sent = seed.swarm.stats().uploaded_bytes;
            let pinned = job.join().unwrap().unwrap();
            assert_eq!(std::fs::read(pinned.path()).unwrap(), pack.lcas);
            assert_eq!(seed.swarm.stats().uploaded_bytes, sent);
            assert!(sent < pack.lcas.len() as u64);
        });
        assert_eq!(server.ranges().len(), 1);
        assert_eq!(seed.swarm.status().iroh_node_id, None);
        assert_eq!(seed.swarm.status().upload_limit_kbps, 0);
        // 关闭上传后也不再接受连接。
        let late = Node::new(UploadPolicy::default());
        let source = late.swarm.source(&[seed.peer()]);
        let cancel = AtomicBool::new(false);
        source
            .stream(&pack.outboard, 0..G, &cancel, &mut |_| panic!("served"))
            .unwrap();
        // 明确拒绝不算对端故障，换个来源仍可再试。
        assert!(lock(&late.swarm.shared.penalties).0.is_empty());
    }

    #[test]
    fn source_is_inert_after_the_node_stops() {
        let pack = big_pack(MIB);
        let seed = Node::seeding(&pack);
        let node = Node::new(UploadPolicy::default());
        let source = node.swarm.source(&[seed.peer()]);
        drop(node);
        let cancel = AtomicBool::new(false);
        source
            .stream(&pack.outboard, 0..G, &cancel, &mut |_| panic!("served"))
            .unwrap();
    }

    /// 在两端之间转发 UDP 并附加可调的单程延迟。
    fn delay_proxy(target: SocketAddr, delay_ms: Arc<AtomicU64>) -> (SocketAddr, Background) {
        let runtime = Runtime::new().unwrap();
        let (front, back) = runtime.block_on(async {
            let front = tokio::net::UdpSocket::bind(loopback()).await.unwrap();
            let local = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
            let back = tokio::net::UdpSocket::bind(local).await.unwrap();
            back.connect(target).await.unwrap();
            (Arc::new(front), Arc::new(back))
        });
        let addr = front.local_addr().unwrap();
        runtime.spawn(async move {
            let (mut a, mut b) = ([0; 2048], [0; 2048]);
            let mut client = None;
            loop {
                let delay = || Duration::from_millis(delay_ms.load(Ordering::Relaxed));
                tokio::select! {
                    Ok((len, from)) = front.recv_from(&mut a) => {
                        client = Some(from);
                        let (packet, back, delay) = (a[..len].to_vec(), back.clone(), delay());
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = back.send(&packet).await;
                        });
                    }
                    Ok(len) = back.recv(&mut b), if client.is_some() => {
                        let (packet, front, delay) = (b[..len].to_vec(), front.clone(), delay());
                        let Some(to) = client else { continue };
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = front.send_to(&packet, to).await;
                        });
                    }
                }
            }
        });
        (addr, Background(Some(runtime)))
    }

    #[test]
    fn added_latency_on_the_wire_slows_uploads_down() {
        let pack = big_pack(8 * MIB);
        // 上传方只有 IPv6，下载方只有 IPv4，iroh 找不到绕过代理的直连路径。
        let seed = Node::bound(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)), open_policy());
        seed.add(&pack);
        seed.swarm.refresh_shared(&trust()).unwrap();
        let delay = Arc::new(AtomicU64::new(0));
        let (proxy, _runtime) = delay_proxy(seed.swarm.local_addrs()[0], delay.clone());
        let peer = Peer::new(&seed.swarm.node_id(), &[proxy]).unwrap();
        let node = Node::new(UploadPolicy::default());
        let source = node.swarm.source(&[peer]);
        let rate = || lock(&seed.swarm.shared.limiter.0).rate;
        let cancel = AtomicBool::new(false);
        let len = pack.lcas.len() as u64;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                source
                    .stream(&pack.outboard, 0..len, &cancel, &mut |_| Ok(()))
                    .unwrap();
            });
            std::thread::sleep(Duration::from_millis(1200));
            let before = rate();
            delay.store(60, Ordering::Relaxed);
            let started = std::time::Instant::now();
            while rate() > before / 2 && started.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(20));
            }
            let (after, elapsed) = (rate(), started.elapsed());
            cancel.store(true, Ordering::Relaxed);
            println!("{before} -> {after} B/s in {elapsed:?}");
            assert!(after <= before / 2);
        });
    }

    /// 多节点压力测试：`PMEV_SWARM_NODES`（默认 100）个节点同时拉取同一个包，
    /// `PMEV_SWARM_SEEDS`（默认 100）个节点已有该包，每个节点只认识其中 16 个。
    /// 每个来源最多上传 2 MB/s。来源少于下载者时，一部分节点等不到名额，会按设计改走 HTTPS。
    #[test]
    #[ignore = "starts 200 nodes and moves 1 GB over loopback"]
    fn many_nodes_fetch_concurrently() {
        let env = |name, default: usize| {
            let value = std::env::var(name).ok();
            value.map_or(default, |value| value.parse().unwrap())
        };
        let count = env("PMEV_SWARM_NODES", 100);
        let seeds = env("PMEV_SWARM_SEEDS", 100);
        let pack = big_pack(env("PMEV_SWARM_PACK_MIB", 10) * MIB);
        let server = http_server(&pack.lcas);
        let seeds: Vec<_> = (0..seeds).map(|_| Node::seeding(&pack)).collect();
        let peers: Vec<_> = seeds.iter().map(Node::peer).collect();
        // 单机上所有节点同一个 IP，按来源 IP 的限制要靠不同的回环地址绕开。
        let nodes: Vec<_> = (0..count)
            .map(|n| {
                let addr = SocketAddr::from(([127, 0, 1, n as u8 + 1], 0));
                Node::bound(addr, UploadPolicy::default())
            })
            .collect();
        let url = server.url("/p");
        let started = std::time::Instant::now();
        std::thread::scope(|scope| {
            for (index, node) in nodes.iter().enumerate() {
                let known: Vec<_> = (0..MAX_P2P_PEERS)
                    .map(|step| peers[(index + step * 7) % peers.len()].clone())
                    .collect();
                let (url, pack) = (&url, &pack);
                scope.spawn(move || {
                    let http = node.fetcher(&known);
                    let pinned = http.fetch_object(url, &pack.outboard, &node.store);
                    assert_eq!(std::fs::read(pinned.unwrap().path()).unwrap(), pack.lcas);
                });
            }
        });
        let elapsed = started.elapsed().as_secs_f64();
        let peer_bytes: u64 = nodes.iter().map(|n| n.swarm.stats().downloaded_bytes).sum();
        let origin_bytes: u64 = server.ranges().iter().map(|r| r.end - r.start).sum();
        println!("{count} nodes, {elapsed:.1} s, peers {peer_bytes} B, origin {origin_bytes} B");
        assert_eq!(origin_bytes, 0);
    }
}
