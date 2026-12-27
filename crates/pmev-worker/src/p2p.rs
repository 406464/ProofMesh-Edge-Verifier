//! 可选的 P2P 依赖分发封装（D37）。
//!
//! - 默认编译不启用 `p2p` feature，此时始终保持禁用（仅 HTTPS），零 iroh 依赖。
//! - 启用 `p2p` feature 时，仍受本机配置 `p2p.enabled` 控制（默认 `false`），中心不能远程开启。
//! - 开启后，启动时打印 D37 隐私提示，不记录任何对端或本机 IP 地址。
//! - `refresh_shared` 在后台合并执行，避免并发调用派生无界线程。

use std::fmt;
use std::sync::Arc;

use pmev_cas::local_store::LocalStore;
use pmev_cas::packfile::TrustStore;
use pmev_cas::r2_fetcher::RangeSource;
use pmev_contract::edge_v2::{NatType, P2pStatus, PackRef};

use crate::config::P2pConfig;
use crate::log;

/// 未开启 P2P 时的心跳上报状态（D37 §2）。
pub fn disabled_p2p_status() -> P2pStatus {
    P2pStatus {
        iroh_node_id: None,
        listen_port: None,
        nat_type: NatType::Symmetric,
        uplink_kbps: 0,
        upload_limit_kbps: 0,
    }
}

#[cfg(feature = "p2p")]
mod imp {
    use super::*;
    use pmev_cas::p2p_swarm::{Peer, Swarm, SwarmConfig, UploadPolicy};
    use pmev_contract::edge_v2::is_public_unicast_ip;
    use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
    use std::thread;
    use std::time::Duration;

    const SHUTDOWN_REFRESH_WAIT: Duration = Duration::from_secs(5);

    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[derive(Default)]
    struct RefreshState {
        running: bool,
        pending: Option<TrustStore>,
        /// Monotonic high-water mark so stale pre-download trust snapshots can never
        /// resurrect revoked keys in `Swarm::offered` (Audit HIGH #3).
        max_seen_version: u64,
        stopped: bool,
        completed_passes: u64,
    }

    struct ActiveP2p {
        swarm: Mutex<Option<Arc<Swarm>>>,
        refresh: Mutex<RefreshState>,
        refresh_done: Condvar,
        allow_loopback: bool,
    }

    pub struct WorkerP2p {
        active: Option<Arc<ActiveP2p>>,
    }

    fn upload_policy(config: &P2pConfig) -> UploadPolicy {
        let default = UploadPolicy::default();
        UploadPolicy {
            nat_type: config.nat_type.unwrap_or(NatType::Symmetric),
            uplink_kbps: config.uplink_kbps,
            max_bytes_per_sec: config
                .max_upload_bytes_per_sec
                .unwrap_or(default.max_bytes_per_sec),
        }
    }

    impl WorkerP2p {
        pub fn disabled() -> Self {
            Self { active: None }
        }

        pub fn start(config: &P2pConfig, store: LocalStore) -> Result<Self, String> {
            if !config.enabled {
                return Ok(Self::disabled());
            }
            Self::start_inner(config, store, false)
        }

        #[cfg(test)]
        pub fn start_for_test(
            config: &P2pConfig,
            store: LocalStore,
            allow_loopback: bool,
        ) -> Result<Self, String> {
            if !config.enabled {
                return Ok(Self::disabled());
            }
            Self::start_inner(config, store, allow_loopback)
        }

        fn start_inner(
            config: &P2pConfig,
            store: LocalStore,
            allow_loopback: bool,
        ) -> Result<Self, String> {
            let bind = match &config.bind {
                Some(_) => match config.parsed_bind() {
                    Some(addr) => vec![addr],
                    None => return Err("invalid p2p.bind socket address".to_owned()),
                },
                None => Vec::new(),
            };
            let policy = upload_policy(config);
            let limit_kbps = (policy.limit() * 8 / 1000) as u32;
            if limit_kbps > 0 {
                log!(
                    "P2P enabled by local config (D37 privacy notice: direct peer connections expose this machine's public IP to other opted-in members); upload cap {} kbps",
                    limit_kbps
                );
            } else {
                log!(
                    "P2P enabled by local config in download-only mode (D37 privacy notice: direct peer connections expose this machine's public IP to other opted-in members)"
                );
            }
            let swarm = Swarm::start(
                SwarmConfig {
                    bind,
                    upload: policy,
                    allow_loopback,
                },
                store,
            )
            .map_err(|error| error.to_string())?;

            Ok(Self {
                active: Some(Arc::new(ActiveP2p {
                    swarm: Mutex::new(Some(Arc::new(swarm))),
                    refresh: Mutex::default(),
                    refresh_done: Condvar::new(),
                    allow_loopback,
                })),
            })
        }

        fn swarm(&self) -> Option<Arc<Swarm>> {
            self.active.as_ref().and_then(|a| lock(&a.swarm).clone())
        }

        pub fn is_enabled(&self) -> bool {
            self.swarm().is_some()
        }

        /// Only retain raw `.lcas` archives on disk when this node actively seeds uploads.
        pub fn keep_packs(&self) -> bool {
            self.status().upload_limit_kbps > 0
        }

        pub fn status(&self) -> P2pStatus {
            let Some(swarm) = self.swarm() else {
                return disabled_p2p_status();
            };
            let mut status = swarm.status();
            status.listen_port = status.listen_port.filter(|&port| port != 0);
            if status.upload_limit_kbps > 0 {
                status.iroh_node_id = Some(swarm.node_id());
                status
            } else {
                // Opted-in download-only: report node_id so center knows this node opted in
                // and may supply p2p_peers, while omitting listen_port and setting upload=0
                // so this node is never advertised as an uploader (D37 §2 & §4).
                P2pStatus {
                    iroh_node_id: Some(swarm.node_id()),
                    listen_port: None,
                    nat_type: status.nat_type,
                    uplink_kbps: status.uplink_kbps,
                    upload_limit_kbps: 0,
                }
            }
        }

        /// 非阻塞触发后台可分享列表刷新；并发调用合并为单条后台线程，始终以最新信任根收尾。
        /// 拒绝旧版本信任根快照覆盖更高版本（防 O1 吊销竞态）。
        pub fn refresh_shared(&self, trust: TrustStore) {
            let Some(active) = &self.active else {
                return;
            };
            let version = trust.root().version();
            let should_spawn = {
                let mut state = lock(&active.refresh);
                if state.stopped || version < state.max_seen_version {
                    return;
                }
                state.max_seen_version = version;
                state.pending = Some(trust);
                if state.running {
                    false
                } else {
                    state.running = true;
                    true
                }
            };
            if !should_spawn {
                return;
            }
            let active_bg = Arc::clone(active);
            let spawned = thread::Builder::new()
                .name("pmev-p2p-refresh".to_owned())
                .spawn(move || run_refresh_loop(&active_bg));
            if let Err(error) = spawned {
                let mut state = lock(&active.refresh);
                state.pending = None;
                state.running = false;
                active.refresh_done.notify_all();
                log!("p2p refresh thread failed to start: {error}");
            }
        }

        pub fn source_for(&self, pack: &PackRef) -> Option<Arc<dyn RangeSource>> {
            if pack.p2p_peers.is_empty() || pmev_cas::r2_fetcher::is_presigned_pack(pack) {
                return None;
            }
            let active = self.active.as_ref()?;
            let swarm = lock(&active.swarm).clone()?;
            let own_id = swarm.node_id();
            let allow_loopback = active.allow_loopback;
            let peers: Vec<Peer> = pack
                .p2p_peers
                .iter()
                .filter(|peer| peer.node_id != own_id)
                .filter_map(|peer| {
                    // Defense in depth (D37 §3 / Audit MEDIUM #9): only dial globally
                    // routable public unicast addresses (never private LAN, CGNAT, or
                    // IPv6 link-local/ULA) unless loopback is explicitly allowed in tests.
                    let addrs: Vec<std::net::SocketAddr> = peer
                        .socket_addrs()
                        .into_iter()
                        .filter(|addr| {
                            let ip = addr.ip().to_canonical();
                            is_public_unicast_ip(ip) || (allow_loopback && ip.is_loopback())
                        })
                        .collect();
                    if addrs.is_empty() {
                        return None;
                    }
                    Peer::new(&peer.node_id, &addrs)
                })
                .collect();
            if peers.is_empty() {
                return None;
            }
            Some(Arc::new(swarm.source(&peers)))
        }

        pub fn shutdown(&self) {
            let Some(active) = &self.active else {
                return;
            };
            {
                let mut state = lock(&active.refresh);
                state.stopped = true;
                state.pending = None;
            }
            if let Some(swarm) = lock(&active.swarm).take() {
                // Immediately halt in-flight uploads even if a background refresh still holds a clone.
                swarm.set_upload_policy(UploadPolicy {
                    max_bytes_per_sec: 0,
                    ..UploadPolicy::default()
                });
                drop(swarm);
            }
            let mut state = lock(&active.refresh);
            let deadline = std::time::Instant::now() + SHUTDOWN_REFRESH_WAIT;
            while state.running {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                let (guard, wait) = active
                    .refresh_done
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner);
                state = guard;
                if wait.timed_out() {
                    break;
                }
            }
        }

        #[cfg(test)]
        pub fn stats(&self) -> Option<pmev_cas::p2p_swarm::SwarmStats> {
            self.swarm().map(|s| s.stats())
        }

        #[cfg(test)]
        pub fn local_addrs(&self) -> Vec<std::net::SocketAddr> {
            self.swarm().map_or_else(Vec::new, |s| s.local_addrs())
        }

        #[cfg(test)]
        pub fn wait_refresh_idle(&self) {
            let Some(active) = &self.active else {
                return;
            };
            let mut state = lock(&active.refresh);
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            while state.running || state.pending.is_some() {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                assert!(!left.is_zero(), "timed out waiting for p2p refresh_shared");
                let (guard, _) = active
                    .refresh_done
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner);
                state = guard;
            }
        }

        #[cfg(test)]
        pub fn refresh_passes(&self) -> u64 {
            self.active
                .as_ref()
                .map_or(0, |a| lock(&a.refresh).completed_passes)
        }
    }

    fn run_refresh_loop(active: &ActiveP2p) {
        loop {
            let (trust, swarm) = {
                let mut state = lock(&active.refresh);
                if state.stopped {
                    state.pending = None;
                    state.running = false;
                    active.refresh_done.notify_all();
                    return;
                }
                let Some(trust) = state.pending.take() else {
                    state.running = false;
                    active.refresh_done.notify_all();
                    return;
                };
                let swarm = lock(&active.swarm).clone();
                (trust, swarm)
            };
            let Some(swarm) = swarm else {
                let mut state = lock(&active.refresh);
                state.pending = None;
                state.running = false;
                active.refresh_done.notify_all();
                return;
            };
            if let Err(error) = swarm.refresh_shared(&trust) {
                log!("p2p refresh_shared failed: {error}");
            }
            let mut state = lock(&active.refresh);
            state.completed_passes = state.completed_passes.saturating_add(1);
            active.refresh_done.notify_all();
        }
    }

    impl Drop for WorkerP2p {
        fn drop(&mut self) {
            self.shutdown();
        }
    }
}

#[cfg(not(feature = "p2p"))]
mod imp {
    use super::*;

    pub struct WorkerP2p;

    impl WorkerP2p {
        pub fn disabled() -> Self {
            Self
        }

        pub fn start(config: &P2pConfig, _store: LocalStore) -> Result<Self, String> {
            if config.enabled {
                log!(
                    "p2p is enabled in config, but this binary was built without the `p2p` feature; staying disabled (HTTPS only)"
                );
            }
            Ok(Self)
        }

        pub fn is_enabled(&self) -> bool {
            false
        }

        pub fn keep_packs(&self) -> bool {
            false
        }

        pub fn status(&self) -> P2pStatus {
            disabled_p2p_status()
        }

        pub fn refresh_shared(&self, _trust: TrustStore) {}

        pub fn source_for(&self, _pack: &PackRef) -> Option<Arc<dyn RangeSource>> {
            None
        }

        pub fn shutdown(&self) {}
    }
}

pub use imp::WorkerP2p;

impl fmt::Debug for WorkerP2p {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = self.status();
        f.debug_struct("WorkerP2p")
            .field("enabled", &self.is_enabled())
            .field("upload_limit_kbps", &status.upload_limit_kbps)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PackTrustRoot;
    use crate::host::SandboxRunner;
    use crate::lean_engine::{trust_root, EngineConfig, LeanEngine, Toolchain};
    use crate::loop_runner::tests::{drive, quick, Center, FakeHost, TOOLCHAIN};
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::{TrustRoot, TrustRootLedger};
    use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
    use pmev_contract::edge_v2::P2pPeer;
    use pmev_sandbox::limits::{ExecSpec, Limits, GIB};
    use pmev_sandbox::outcome::{ExecReport, SandboxError};
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::atomic::AtomicBool;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn make_trust_root(version: u64, base_seed: u8) -> TrustRoot {
        let key = |seed| hex::encode(signing_key(seed).verifying_key().to_bytes());
        trust_root(&PackTrustRoot {
            version,
            base_keys: vec![key(base_seed)],
            base_threshold: 1,
            extension_keys: vec![key(99)],
            extension_threshold: 1,
            reserved_namespaces: Vec::new(),
        })
        .unwrap()
    }

    fn sample_pack_ref(peers: Vec<P2pPeer>) -> PackRef {
        PackRef {
            pack_id: "base-test".into(),
            bao_root: "aa".repeat(32),
            size: 1024,
            r2_url: "https://cdn.example.org/p.lcas".into(),
            manifest_url: "https://cdn.example.org/p.ltoc".into(),
            manifest_size: 256,
            outboard_url: "https://cdn.example.org/p.obao".into(),
            dictionary_url: None,
            p2p_peers: peers,
        }
    }

    struct UnusedSandbox;

    impl SandboxRunner for UnusedSandbox {
        fn run(
            &self,
            _: &ExecSpec,
            _: &Limits,
            _: &AtomicBool,
        ) -> Result<ExecReport, SandboxError> {
            unreachable!("sandbox should not run during prepare/heartbeat tests")
        }
    }

    struct MiniEnv {
        dir: tempfile::TempDir,
        store: LocalStore,
    }

    impl MiniEnv {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let bin = dir.path().join("toolchain/bin");
            fs::create_dir_all(&bin).unwrap();
            fs::write(
                bin.join(if cfg!(windows) { "lean.exe" } else { "lean" }),
                "",
            )
            .unwrap();
            let store = LocalStore::open(dir.path().join("cas"), GIB).unwrap();
            Self { dir, store }
        }

        fn engine(&self, trust: Option<TrustRoot>, keep_packs: bool, p2p: WorkerP2p) -> LeanEngine {
            self.engine_with_trust_url(trust, None, keep_packs, p2p)
        }

        fn engine_with_trust_url(
            &self,
            trust: Option<TrustRoot>,
            trust_root_base_url: Option<String>,
            keep_packs: bool,
            p2p: WorkerP2p,
        ) -> LeanEngine {
            let toolchain =
                Toolchain::locate(TOOLCHAIN, &self.dir.path().join("toolchain")).unwrap();
            let ledger = trust.map(|root| {
                TrustRootLedger::open(root, self.dir.path().join("state/trust-roots")).unwrap()
            });
            let mut engine = LeanEngine::new(
                EngineConfig {
                    toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), toolchain)]),
                    store: self.store.clone(),
                    jobs_root: self.dir.path().join("jobs"),
                    fetcher: HttpFetcher::new(FetchConfig {
                        allow_loopback_http: true,
                        keep_packs,
                        ..FetchConfig::default()
                    }),
                    trust: ledger,
                    trust_root_base_url,
                    threads: 1,
                    home: None,
                },
                Box::new(UnusedSandbox),
            )
            .unwrap();
            engine.enable_p2p(p2p);
            engine
        }
    }

    #[test]
    fn disabled_config_never_starts_p2p() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path().join("cas"), GIB).unwrap();
        let p2p = WorkerP2p::start(&P2pConfig::default(), store).unwrap();
        assert!(!p2p.is_enabled());
        assert!(!p2p.keep_packs());
        assert_eq!(p2p.status(), disabled_p2p_status());
        let pack = sample_pack_ref(vec![P2pPeer {
            node_id: "11".repeat(32),
            addrs: vec!["93.184.216.34:41234".into()],
        }]);
        assert!(p2p.source_for(&pack).is_none());
        p2p.refresh_shared(TrustStore::new(make_trust_root(1, 1)));
        p2p.shutdown();
        let dbg = format!("{p2p:?}");
        assert!(dbg.contains("enabled: false"), "{dbg}");
    }

    #[cfg(not(feature = "p2p"))]
    #[test]
    fn enabled_config_without_p2p_feature_stays_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path().join("cas"), GIB).unwrap();
        let cfg = P2pConfig {
            enabled: true,
            bind: Some("0.0.0.0:41234".into()),
            nat_type: Some(NatType::PublicV4),
            uplink_kbps: 100_000,
            max_upload_bytes_per_sec: Some(1_000_000),
        };
        let p2p = WorkerP2p::start(&cfg, store).unwrap();
        assert!(!p2p.is_enabled());
        assert!(!p2p.keep_packs());
        assert_eq!(p2p.status(), disabled_p2p_status());
        let pack = sample_pack_ref(vec![P2pPeer {
            node_id: "11".repeat(32),
            addrs: vec!["93.184.216.34:41234".into()],
        }]);
        assert!(p2p.source_for(&pack).is_none());
    }

    #[test]
    fn runner_heartbeat_reports_engine_p2p_status() {
        let env = MiniEnv::new();
        let engine = env.engine(None, false, WorkerP2p::disabled());
        let center = Center::new();
        let host = FakeHost::default();
        drive(&center, &engine, &host, quick(), |_| {
            center.wait("heartbeat", |s| !s.heartbeats.is_empty());
        });
        let reported = center.with(|s| s.heartbeats[0].p2p.clone());
        assert_eq!(reported, disabled_p2p_status());
    }

    #[cfg(feature = "p2p")]
    mod p2p_live_tests {
        use super::*;
        use crate::loop_runner::tests::job;
        use crate::loop_runner::{JobControl, JobEngine};
        use base64::Engine as _;
        use pmev_cas::packfile::{
            build_pack, sign_manifest, sign_trust_root, FileInput, ModuleInput, ModuleLayout,
            PackSpec,
        };
        use pmev_contract::edge_v2::{
            CacheReport, EdgeMessage, HeartbeatRequest, EDGE_PROTOCOL_VERSION,
        };
        use std::io::{BufRead, BufReader, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;
        use std::time::{Duration, Instant};

        fn loopback_cfg(upload: bool) -> P2pConfig {
            if upload {
                P2pConfig {
                    enabled: true,
                    bind: Some("127.0.0.1:0".into()),
                    nat_type: Some(NatType::PublicV4),
                    uplink_kbps: 100_000,
                    max_upload_bytes_per_sec: Some(2_000_000),
                }
            } else {
                P2pConfig {
                    enabled: true,
                    bind: Some("127.0.0.1:0".into()),
                    nat_type: Some(NatType::Symmetric),
                    uplink_kbps: 0,
                    max_upload_bytes_per_sec: Some(0),
                }
            }
        }

        fn make_olean(seed: u8, payload_len: usize) -> Vec<u8> {
            let mut data = vec![0u8; payload_len.max(200)];
            data[..5].copy_from_slice(b"olean");
            let base = pmev_cas::packfile::BASE_WINDOW.start + u64::from(seed) * (1 << 24);
            data[80..88].copy_from_slice(&base.to_le_bytes());
            // Fill with pseudo-random incompressible bytes so the .lcas spans multiple bao groups.
            let mut state = u64::from(seed).wrapping_add(0x9e37_79b9_7f4a_7c15);
            for byte in &mut data[88..] {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (state >> 56) as u8;
            }
            data
        }

        struct BuiltTestPack {
            reference: PackRef,
            lcas: Vec<u8>,
            manifest: Vec<u8>,
            outboard: Vec<u8>,
            root: pmev_cas::Hash,
        }

        fn build_signed_pack(modules: &[(&str, &[u8])], signer: u8) -> BuiltTestPack {
            let inputs: Vec<ModuleInput<'_>> = modules
                .iter()
                .map(|(name, data)| ModuleInput {
                    name,
                    layout: ModuleLayout::Plain,
                    files: vec![FileInput {
                        kind: pmev_cas::packfile::FileKind::Olean,
                        data,
                    }],
                })
                .collect();
            let spec = PackSpec {
                pack_id: "p2p-test-pack",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            };
            let built = build_pack(&spec, &inputs, None).unwrap();
            let manifest = sign_manifest(&built.manifest, &[signing_key(signer)]).unwrap();
            let reference = PackRef {
                pack_id: built.manifest.pack_id.clone(),
                bao_root: built.manifest.lcas_root.to_hex().to_string(),
                size: built.manifest.lcas_len,
                r2_url: String::new(),
                manifest_url: String::new(),
                manifest_size: manifest.len() as u32,
                outboard_url: String::new(),
                dictionary_url: None,
                p2p_peers: Vec::new(),
            };
            BuiltTestPack {
                reference,
                lcas: built.lcas,
                manifest,
                outboard: built.outboard.encode(),
                root: built.manifest.lcas_root,
            }
        }

        struct CountingServer {
            base_url: String,
            lcas_hits: Arc<AtomicUsize>,
        }

        impl CountingServer {
            fn start(files: BTreeMap<String, Vec<u8>>) -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let base_url = format!("http://{}", listener.local_addr().unwrap());
                let files = Arc::new(files);
                let lcas_hits = Arc::new(AtomicUsize::new(0));
                let hits = Arc::clone(&lcas_hits);
                thread::spawn(move || {
                    for stream in listener.incoming().flatten() {
                        let files = Arc::clone(&files);
                        let hits = Arc::clone(&hits);
                        thread::spawn(move || serve_one(stream, &files, &hits));
                    }
                });
                Self {
                    base_url,
                    lcas_hits,
                }
            }

            fn lcas_hits(&self) -> usize {
                self.lcas_hits.load(Ordering::SeqCst)
            }
        }

        fn serve_one(
            mut stream: TcpStream,
            files: &BTreeMap<String, Vec<u8>>,
            lcas_hits: &AtomicUsize,
        ) {
            let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let Some(Ok(first)) = lines.next() else {
                return;
            };
            let mut range = None;
            for line in lines
                .map_while(Result::ok)
                .take_while(|line| !line.is_empty())
            {
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                    if let Some((from, to)) = value.split_once('-') {
                        if let (Ok(from), Ok(to)) = (from.parse::<usize>(), to.parse::<usize>()) {
                            range = Some((from, to));
                        }
                    }
                }
            }
            let path = first.split(' ').nth(1).unwrap_or_default();
            if path == "/p.lcas" {
                lcas_hits.fetch_add(1, Ordering::SeqCst);
            }
            let (head, body) = match (files.get(path), range) {
                (None, _) => ("404 Not Found\r\n".to_owned(), &[][..]),
                (Some(body), None) => ("200 OK\r\n".to_owned(), &body[..]),
                (Some(body), Some((from, to))) if from <= to && to < body.len() => (
                    format!(
                        "206 Partial Content\r\nContent-Range: bytes {from}-{to}/{}\r\n",
                        body.len()
                    ),
                    &body[from..=to],
                ),
                _ => ("416 Range Not Satisfiable\r\n".to_owned(), &[][..]),
            };
            let head = format!(
                "HTTP/1.1 {head}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(&[head.as_bytes(), body].concat());
        }

        fn draft_with_pack(pack: PackRef) -> pmev_contract::edge_v2::ClaimAssignment {
            let mut assignment = job(1);
            let compressed = zstd::bulk::compress(b"theorem t : True := trivial", 3).unwrap();
            assignment.target_payload.assembled_lean_source_zst_b64 =
                base64::engine::general_purpose::STANDARD.encode(compressed);
            assignment.dependency_plan.base_packs = vec![pack];
            assignment
        }

        fn peer_of(p2p: &WorkerP2p) -> P2pPeer {
            let status = p2p.status();
            let node_id = status.iroh_node_id.expect("peer node_id");
            let addrs = p2p
                .local_addrs()
                .into_iter()
                .map(|a| a.to_string())
                .collect();
            P2pPeer { node_id, addrs }
        }

        #[test]
        fn download_only_and_uploader_statuses_match_d37() {
            let env1 = MiniEnv::new();
            let dl =
                WorkerP2p::start_for_test(&loopback_cfg(false), env1.store.clone(), true).unwrap();
            assert!(dl.is_enabled());
            assert!(!dl.keep_packs());
            let dl_status = dl.status();
            assert!(dl_status.iroh_node_id.is_some());
            assert!(dl_status.listen_port.is_none());
            assert_eq!(dl_status.upload_limit_kbps, 0);

            // Verify HeartbeatRequest validates & round-trips cleanly.
            let hb = HeartbeatRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: "draft-000000000001".into(),
                free_ram_mb: 4096,
                sandbox_slots_free: 1,
                p2p: dl_status,
                cache: CacheReport::default(),
                profile: None,
                custody_response: None,
                trust_root_version: None,
            };
            assert!(hb.encode().is_ok());

            let env2 = MiniEnv::new();
            let up =
                WorkerP2p::start_for_test(&loopback_cfg(true), env2.store.clone(), true).unwrap();
            let up_status = up.status();
            assert!(up_status.iroh_node_id.is_some());
            assert!(up_status.listen_port.is_some_and(|p| p != 0));
            assert_eq!(up_status.upload_limit_kbps, 16_000);
            let dbg = format!("{up:?}");
            assert!(!dbg.contains("127.0.0.1"), "{dbg}");

            let hb_up = HeartbeatRequest {
                p2p: up_status,
                ..hb
            };
            assert!(hb_up.encode().is_ok());

            // Verify Runner reports the active P2pStatus on heartbeat.
            let engine = env2.engine(None, up.keep_packs(), up);
            let expected = engine.p2p_status();
            let center = Center::new();
            let host = FakeHost::default();
            drive(&center, &engine, &host, quick(), |_| {
                center.wait("heartbeat", |s| !s.heartbeats.is_empty());
            });
            assert_eq!(center.with(|s| s.heartbeats[0].p2p.clone()), expected);

            // Shutdown disables status immediately.
            engine.shutdown_p2p();
            assert_eq!(engine.p2p_status(), disabled_p2p_status());
        }

        #[test]
        fn coalesced_refresh_shared_handles_concurrent_calls_cleanly() {
            let env = MiniEnv::new();
            let p2p =
                WorkerP2p::start_for_test(&loopback_cfg(true), env.store.clone(), true).unwrap();
            let trust = TrustStore::new(make_trust_root(1, 1));
            for _ in 0..20 {
                p2p.refresh_shared(trust.clone());
            }
            p2p.wait_refresh_idle();
            let passes = p2p.refresh_passes();
            assert!((1..=20).contains(&passes), "passes={passes}");
            p2p.shutdown();
            assert!(!p2p.is_enabled());
        }

        #[test]
        fn a_private_manifest_disables_peer_fetch_and_seeding_for_the_whole_pack() {
            // One uncompressed file can itself be the whole .lcas object. Use two
            // so a seed copy is distinguishable from the verified module files.
            let first = make_olean(7, 64 * 1024);
            let second = make_olean(8, 32 * 1024);
            let built = build_signed_pack(
                &[("Mathlib.PrivateA", &first), ("Mathlib.PrivateB", &second)],
                1,
            );
            let server = CountingServer::start(BTreeMap::from([
                ("/p.lcas".into(), built.lcas),
                ("/p.ltoc?X-Amz-Signature=grant".into(), built.manifest),
                ("/p.obao".into(), built.outboard),
            ]));
            let peer_env = MiniEnv::new();
            let peer = WorkerP2p::start_for_test(&loopback_cfg(true), peer_env.store.clone(), true)
                .unwrap();
            let env = MiniEnv::new();
            let local =
                WorkerP2p::start_for_test(&loopback_cfg(true), env.store.clone(), true).unwrap();
            let mut pack = PackRef {
                r2_url: format!("{}/p.lcas", server.base_url),
                manifest_url: format!("{}/p.ltoc", server.base_url),
                outboard_url: format!("{}/p.obao", server.base_url),
                p2p_peers: vec![peer_of(&peer)],
                ..built.reference
            };
            assert!(local.source_for(&pack).is_some());
            pack.manifest_url.push_str("?X-Amz-Signature=grant");
            assert!(local.source_for(&pack).is_none());
            assert!(local.keep_packs());
            let engine = env.engine(Some(make_trust_root(1, 1)), true, local);
            let control = JobControl::new(Instant::now() + Duration::from_secs(60));
            let prepared = engine.prepare(&draft_with_pack(pack), &control).unwrap();
            drop(prepared);
            engine.wait_p2p_refresh_idle();
            assert!(server.lcas_hits() > 0);
            assert!(env.store.contains(&blake3::hash(&first)));
            assert!(env.store.contains(&blake3::hash(&second)));
            assert!(env.store.get(&built.root).is_none());
            engine.shutdown_p2p();
            peer.shutdown();
        }

        #[test]
        fn lean_engine_fetches_pack_over_loopback_p2p_and_seeds_to_third_node() {
            let olean_bytes = make_olean(7, 96 * 1024);
            let built = build_signed_pack(&[("Mathlib.P2pTest", &olean_bytes)], 1);
            let server = CountingServer::start(BTreeMap::from([
                ("/p.lcas".into(), built.lcas.clone()),
                ("/p.ltoc".into(), built.manifest.clone()),
                ("/p.obao".into(), built.outboard.clone()),
            ]));
            let base_pack_ref = |peers: Vec<P2pPeer>| PackRef {
                r2_url: format!("{}/p.lcas", server.base_url),
                manifest_url: format!("{}/p.ltoc", server.base_url),
                outboard_url: format!("{}/p.obao", server.base_url),
                p2p_peers: peers,
                ..built.reference.clone()
            };

            let trust = make_trust_root(1, 1);

            // Node 1 (seeder): holds full verified pack and shares it.
            let seed_env = MiniEnv::new();
            seed_env.store.put_bytes(built.root, &built.lcas).unwrap();
            seed_env
                .store
                .cache_manifest(&built.root, &built.manifest)
                .unwrap();
            let seed_p2p =
                WorkerP2p::start_for_test(&loopback_cfg(true), seed_env.store.clone(), true)
                    .unwrap();
            seed_p2p.refresh_shared(TrustStore::new(trust.clone()));
            seed_p2p.wait_refresh_idle();
            let seed_peer = peer_of(&seed_p2p);

            // Node 2 (uploader): fetches pack via LeanEngine::prepare from Node 1 with 0 HTTP lcas hits.
            let node2_env = MiniEnv::new();
            let node2_p2p =
                WorkerP2p::start_for_test(&loopback_cfg(true), node2_env.store.clone(), true)
                    .unwrap();
            let node2_peer = peer_of(&node2_p2p);
            let node2_engine = node2_env.engine(Some(trust.clone()), true, node2_p2p);

            let control = JobControl::new(Instant::now() + Duration::from_secs(60));
            let prepared2 = node2_engine
                .prepare(&draft_with_pack(base_pack_ref(vec![seed_peer])), &control)
                .unwrap();
            drop(prepared2);

            assert_eq!(server.lcas_hits(), 0, "expected 0 HTTP hits for .lcas");
            assert_eq!(
                seed_p2p.stats().unwrap().uploaded_bytes,
                built.lcas.len() as u64
            );

            // Drop Node 1; wait for Node 2's post-install background refresh_shared.
            seed_p2p.shutdown();
            drop(seed_p2p);
            node2_engine.wait_p2p_refresh_idle();

            // Node 3 (download-only opted-in): fetches entire pack from Node 2 with 0 HTTP lcas hits!
            let node3_env = MiniEnv::new();
            let node3_p2p =
                WorkerP2p::start_for_test(&loopback_cfg(false), node3_env.store.clone(), true)
                    .unwrap();
            let node3_engine = node3_env.engine(Some(trust), true, node3_p2p);

            let prepared3 = node3_engine
                .prepare(&draft_with_pack(base_pack_ref(vec![node2_peer])), &control)
                .unwrap();
            drop(prepared3);

            assert_eq!(
                server.lcas_hits(),
                0,
                "Node 3 should fetch entire pack from Node 2 without hitting HTTP origin"
            );
            node2_engine.shutdown_p2p();
            node3_engine.shutdown_p2p();
        }

        #[test]
        fn lean_engine_falls_back_to_https_when_p2p_peer_fails() {
            let olean_bytes = make_olean(8, 48 * 1024);
            let built = build_signed_pack(&[("Mathlib.Fallback", &olean_bytes)], 1);
            let server = CountingServer::start(BTreeMap::from([
                ("/p.lcas".into(), built.lcas.clone()),
                ("/p.ltoc".into(), built.manifest.clone()),
                ("/p.obao".into(), built.outboard.clone()),
            ]));

            // Create a peer, capture its valid node_id + loopback addr, then shut it down so dialing fails.
            let dead_env = MiniEnv::new();
            let dead_p2p =
                WorkerP2p::start_for_test(&loopback_cfg(true), dead_env.store.clone(), true)
                    .unwrap();
            let dead_peer = peer_of(&dead_p2p);
            dead_p2p.shutdown();
            drop(dead_p2p);

            let pack = PackRef {
                r2_url: format!("{}/p.lcas", server.base_url),
                manifest_url: format!("{}/p.ltoc", server.base_url),
                outboard_url: format!("{}/p.obao", server.base_url),
                p2p_peers: vec![dead_peer],
                ..built.reference.clone()
            };

            let worker_env = MiniEnv::new();
            let worker_p2p =
                WorkerP2p::start_for_test(&loopback_cfg(false), worker_env.store.clone(), true)
                    .unwrap();
            let engine = worker_env.engine(Some(make_trust_root(1, 1)), true, worker_p2p);
            let control = JobControl::new(Instant::now() + Duration::from_secs(60));
            let prepared = engine.prepare(&draft_with_pack(pack), &control).unwrap();
            drop(prepared);

            assert!(
                server.lcas_hits() >= 1,
                "expected fallback to HTTP origin when peer is unreachable"
            );
            engine.shutdown_p2p();
        }

        #[test]
        fn trust_root_rotation_revokes_seeding_of_packs_signed_by_old_key() {
            let olean_bytes = make_olean(9, 48 * 1024);
            let built = build_signed_pack(&[("Mathlib.Revoked", &olean_bytes)], 1);
            let root_v1 = make_trust_root(1, 1);
            let root_v2 = make_trust_root(2, 2);
            let signed_v2 = sign_trust_root(&root_v2, &[signing_key(1), signing_key(2)]).unwrap();

            let server = CountingServer::start(BTreeMap::from([
                ("/p.lcas".into(), built.lcas.clone()),
                ("/p.ltoc".into(), built.manifest.clone()),
                ("/p.obao".into(), built.outboard.clone()),
                ("/roots/v2.pmroot".into(), signed_v2),
            ]));

            // Seeder starts with trust root v1 and serves pack signed by key 1.
            let seed_env = MiniEnv::new();
            seed_env.store.put_bytes(built.root, &built.lcas).unwrap();
            seed_env
                .store
                .cache_manifest(&built.root, &built.manifest)
                .unwrap();
            let seed_p2p =
                WorkerP2p::start_for_test(&loopback_cfg(true), seed_env.store.clone(), true)
                    .unwrap();
            let seed_peer = peer_of(&seed_p2p);
            let seed_engine = seed_env.engine_with_trust_url(
                Some(root_v1.clone()),
                Some(format!("{}/roots", server.base_url)),
                true,
                seed_p2p,
            );
            seed_engine.wait_p2p_refresh_idle();

            // Rotate seeder to trust root v2 (key 1 revoked -> only key 2 trusted).
            let cancel = Arc::new(AtomicBool::new(false));
            let new_ver = seed_engine.sync_trust_root(2, None, &cancel).unwrap();
            assert_eq!(new_ver, 2);
            seed_engine.wait_p2p_refresh_idle();

            // A downloader trusting v1 asks seeder for the v1-signed pack; seeder must refuse
            // (STATUS_NOT_FOUND), forcing fallback to HTTP origin.
            let dl_env = MiniEnv::new();
            let dl_p2p =
                WorkerP2p::start_for_test(&loopback_cfg(false), dl_env.store.clone(), true)
                    .unwrap();
            let dl_engine = dl_env.engine(Some(root_v1), true, dl_p2p);
            let pack = PackRef {
                r2_url: format!("{}/p.lcas", server.base_url),
                manifest_url: format!("{}/p.ltoc", server.base_url),
                outboard_url: format!("{}/p.obao", server.base_url),
                p2p_peers: vec![seed_peer],
                ..built.reference.clone()
            };
            let control = JobControl::new(Instant::now() + Duration::from_secs(60));
            let prepared = dl_engine.prepare(&draft_with_pack(pack), &control).unwrap();
            drop(prepared);

            assert!(
                server.lcas_hits() >= 1,
                "seeder must stop serving pack after O1 trust-root rotation revokes its key"
            );
            seed_engine.shutdown_p2p();
            dl_engine.shutdown_p2p();
        }
    }
}
