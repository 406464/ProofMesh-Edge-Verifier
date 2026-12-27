//! In-memory directory of opted-in P2P peers (D37).
//!
//! Strictly enforces D37 privacy and safety invariants:
//! - Kept strictly in memory — never written to SQLite or disk.
//! - IP addresses are redacted from `Debug` output and never logged.
//! - Only nodes that explicitly opted in (`iroh_node_id.is_some()`) are tracked
//!   and eligible to receive `p2p_peers`.
//! - Only opted-in nodes with a nonzero `listen_port`, nonzero `upload_limit_kbps`,
//!   and a verified public unicast source IP are advertised as seeders.
//! - At most [`MAX_PEERS_PER_PACK`] (4) peers are returned per pack, excluding the
//!   requester and any stale or non-holding seeders.
//! - Opting out (`iroh_node_id: None`), explicit removal, or heartbeat staleness
//!   immediately removes a node from eligibility.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard, PoisonError};

use pmev_contract::edge_v2::{module_key64, DependencyPlan, NatType, P2pPeer, P2pStatus, PackRef};
use sha2::{Digest, Sha256};

use crate::edge_api::limits::is_public_unicast;
#[cfg(test)]
use crate::edge_api::limits::p2p_source_ip;

/// Maximum P2P peers handed out for a single pack (D37 §4).
pub const MAX_PEERS_PER_PACK: usize = 4;

/// Default staleness window: 6 missed 15-second heartbeats (90 seconds).
pub const DEFAULT_STALE_TTL_MS: u64 = 90_000;

/// Hard memory bound on tracked opted-in peers.
const MAX_TRACKED_PEERS: usize = 16_384;

/// Hard memory bound on pack keys stored directly per peer.
const MAX_CACHED_KEYS_PER_PEER: usize = 1_024;

struct Seeder {
    addr: SocketAddr,
    upload_limit_kbps: u32,
}

impl fmt::Debug for Seeder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Seeder")
            .field("addr", &"<redacted>")
            .field("upload_limit_kbps", &self.upload_limit_kbps)
            .finish()
    }
}

struct PeerEntry {
    node_id: String,
    seeder: Option<Seeder>,
    known_pack_keys: HashSet<u64>,
    last_seen_ms: u64,
}

impl fmt::Debug for PeerEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerEntry")
            .field("seeder", &self.seeder.is_some())
            .field("known_pack_keys", &self.known_pack_keys.len())
            .field("last_seen_ms", &self.last_seen_ms)
            .finish()
    }
}

#[derive(Default)]
struct DirectoryState {
    peers: HashMap<String, PeerEntry>,
}

/// Time-bucket duration (5 minutes) for deterministic per-requester peer selection,
/// preventing a single node from scraping the whole seeder pool via repeated calls.
const PEER_ROTATION_BUCKET_MS: u64 = 5 * 60 * 1_000;

/// Ephemeral in-memory registry of active, opted-in P2P workers.
pub struct P2pDirectory {
    state: Mutex<DirectoryState>,
    stale_ttl_ms: u64,
    #[cfg(test)]
    allow_loopback: bool,
}

impl Default for P2pDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for P2pDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        let active_seeders = state.peers.values().filter(|p| p.seeder.is_some()).count();
        f.debug_struct("P2pDirectory")
            .field("opted_in_peers", &state.peers.len())
            .field("active_seeders", &active_seeders)
            .field("stale_ttl_ms", &self.stale_ttl_ms)
            .finish()
    }
}

fn is_valid_node_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl P2pDirectory {
    /// Create a directory with the default 90-second staleness TTL.
    pub fn new() -> Self {
        Self::with_stale_ttl_ms(DEFAULT_STALE_TTL_MS)
    }

    /// Create a directory with a custom staleness TTL (in milliseconds).
    pub fn with_stale_ttl_ms(stale_ttl_ms: u64) -> Self {
        Self {
            state: Mutex::default(),
            stale_ttl_ms,
            #[cfg(test)]
            allow_loopback: false,
        }
    }

    /// Test-only switch allowing loopback addresses to be registered as seeders.
    #[cfg(test)]
    pub fn allow_loopback(mut self) -> Self {
        self.allow_loopback = true;
        self
    }

    fn lock(&self) -> MutexGuard<'_, DirectoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn is_fresh(&self, last_seen_ms: u64, now_ms: u64) -> bool {
        now_ms.saturating_sub(last_seen_ms) <= self.stale_ttl_ms
    }

    fn is_admissible_ip(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        #[cfg(test)]
        if self.allow_loopback && canonical.is_loopback() {
            return true;
        }
        is_public_unicast(canonical)
    }

    /// Record a worker's heartbeat P2P status.
    ///
    /// - When `status.iroh_node_id` is `None`, the worker is immediately removed
    ///   (D37 §4: opting out removes the node from all P2P lists).
    /// - When `status.iroh_node_id` is `Some(node_id)`, the worker is tracked as
    ///   opted-in (eligible to receive `p2p_peers`), and is additionally registered
    ///   as an upload seeder only if `listen_port` is `Some(port)` (`port != 0`),
    ///   `upload_limit_kbps > 0`, and `source_ip` is an admissible public unicast IP.
    pub fn record_heartbeat(
        &self,
        worker_id: &str,
        source_ip: impl Into<Option<IpAddr>>,
        status: &P2pStatus,
        cached_pack_keys: &[u64],
        now_ms: u64,
    ) {
        let Some(node_id) = status.iroh_node_id.as_deref() else {
            self.remove(worker_id);
            return;
        };
        if !is_valid_node_id(node_id) {
            self.remove(worker_id);
            return;
        }

        let seeder = match (
            status.listen_port,
            status.upload_limit_kbps,
            source_ip.into(),
        ) {
            (Some(port), limit, Some(ip))
                if port != 0 && limit > 0 && self.is_admissible_ip(ip) =>
            {
                let canonical = ip.to_canonical();
                // Audit MEDIUM #8: ensure reported NAT family matches the connection's IP family
                // so dual-stack ephemeral ports from the wrong family are never advertised.
                let family_matches = match status.nat_type {
                    NatType::PublicV4 => canonical.is_ipv4(),
                    NatType::PublicV6 => canonical.is_ipv6(),
                    NatType::Cone => true,
                    NatType::Symmetric => false,
                };
                family_matches.then_some(Seeder {
                    addr: SocketAddr::new(canonical, port),
                    upload_limit_kbps: limit,
                })
            }
            _ => None,
        };

        let known_pack_keys: HashSet<u64> = cached_pack_keys
            .iter()
            .copied()
            .take(MAX_CACHED_KEYS_PER_PEER)
            .collect();

        let mut state = self.lock();
        if !state.peers.contains_key(worker_id) && state.peers.len() >= MAX_TRACKED_PEERS {
            state
                .peers
                .retain(|_, entry| self.is_fresh(entry.last_seen_ms, now_ms));
            if state.peers.len() >= MAX_TRACKED_PEERS {
                if let Some(oldest_id) = state
                    .peers
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_seen_ms)
                    .map(|(id, _)| id.clone())
                {
                    state.peers.remove(&oldest_id);
                }
            }
        }

        state.peers.insert(
            worker_id.to_owned(),
            PeerEntry {
                node_id: node_id.to_owned(),
                seeder,
                known_pack_keys,
                last_seen_ms: now_ms,
            },
        );
    }

    /// Record an additional pack `module_key64` held by an already opted-in worker.
    pub fn record_pack_holder(&self, worker_id: &str, pack_key64: u64) {
        let mut state = self.lock();
        if let Some(entry) = state.peers.get_mut(worker_id) {
            if entry.known_pack_keys.len() < MAX_CACHED_KEYS_PER_PEER {
                entry.known_pack_keys.insert(pack_key64);
            }
        }
    }

    /// Immediately remove a worker (e.g. on opt-out, quarantine, or disconnect).
    pub fn remove(&self, worker_id: &str) {
        self.lock().peers.remove(worker_id);
    }

    /// Evict all entries whose last heartbeat is older than `stale_ttl_ms`.
    /// Returns the number of evicted entries.
    pub fn evict_stale(&self, now_ms: u64) -> usize {
        let mut state = self.lock();
        let before = state.peers.len();
        state
            .peers
            .retain(|_, entry| self.is_fresh(entry.last_seen_ms, now_ms));
        before.saturating_sub(state.peers.len())
    }

    /// Whether `worker_id` is currently opted in and fresh at `now_ms`.
    pub fn is_opted_in(&self, worker_id: &str, now_ms: u64) -> bool {
        self.lock()
            .peers
            .get(worker_id)
            .is_some_and(|entry| self.is_fresh(entry.last_seen_ms, now_ms))
    }

    /// Count of fresh `(opted_in_peers, active_seeders)` at `now_ms`.
    pub fn active_peer_counts(&self, now_ms: u64) -> (usize, usize) {
        let state = self.lock();
        let mut opted_in = 0usize;
        let mut seeders = 0usize;
        for entry in state.peers.values() {
            if self.is_fresh(entry.last_seen_ms, now_ms) {
                opted_in += 1;
                if entry.seeder.is_some() {
                    seeders += 1;
                }
            }
        }
        (opted_in, seeders)
    }

    /// Select up to [`MAX_PEERS_PER_PACK`] (4) upload seeders for `pack_bao_root`.
    ///
    /// Returns an empty list if `requester_worker_id` is not opted in or is stale
    /// (D37 §2 & §4). Never returns the requester itself, stale seeders, non-uploaders,
    /// duplicate `node_id`s, or seeders that do not hold the pack.
    ///
    /// `has_pack` is evaluated outside the directory lock so callers can safely query
    /// `Scheduler` cache digests without lock-ordering hazards.
    pub fn peers_for_pack(
        &self,
        requester_worker_id: &str,
        pack_bao_root: &str,
        now_ms: u64,
        has_pack: impl Fn(&str, u64) -> bool,
    ) -> Vec<P2pPeer> {
        let Some(pack_key) = module_key64(pack_bao_root) else {
            return Vec::new();
        };

        let candidates: Vec<(String, String, SocketAddr, bool)> = {
            let state = self.lock();
            let Some(requester) = state.peers.get(requester_worker_id) else {
                return Vec::new();
            };
            if !self.is_fresh(requester.last_seen_ms, now_ms) {
                return Vec::new();
            }
            let requester_node_id = requester.node_id.as_str();
            state
                .peers
                .iter()
                .filter_map(|(worker_id, entry)| {
                    if worker_id == requester_worker_id || entry.node_id == requester_node_id {
                        return None;
                    }
                    if !self.is_fresh(entry.last_seen_ms, now_ms) {
                        return None;
                    }
                    let seeder = entry.seeder.as_ref()?;
                    let known = entry.known_pack_keys.contains(&pack_key);
                    Some((worker_id.clone(), entry.node_id.clone(), seeder.addr, known))
                })
                .collect()
        };

        let mut eligible: Vec<(String, String, SocketAddr)> = candidates
            .into_iter()
            .filter(|(worker_id, _, _, known)| *known || has_pack(worker_id, pack_key))
            .map(|(worker_id, node_id, addr, _)| (worker_id, node_id, addr))
            .collect();

        if eligible.is_empty() {
            return Vec::new();
        }

        // Deterministic per-(requester, pack, 5-minute bucket) offset distributes load
        // across different requesters and time windows without letting one caller scrape
        // the entire seeder pool via repeated rapid requests (Audit HIGH #2).
        eligible.sort_by(|a, b| a.0.cmp(&b.0));
        let bucket = now_ms / PEER_ROTATION_BUCKET_MS;
        let mut h = Sha256::new();
        h.update(b"pmev-p2p-pick-v1\n");
        h.update(requester_worker_id.as_bytes());
        h.update(b"\n");
        h.update(pack_bao_root.as_bytes());
        h.update(b"\n");
        h.update(bucket.to_le_bytes());
        let digest = h.finalize();
        let seed = u64::from_le_bytes(digest[..8].try_into().unwrap());
        let start = (seed as usize) % eligible.len();
        eligible.rotate_left(start);

        let mut seen_nodes = HashSet::with_capacity(MAX_PEERS_PER_PACK);
        let mut selected = Vec::with_capacity(MAX_PEERS_PER_PACK);
        for (_, node_id, addr) in eligible {
            if seen_nodes.insert(node_id.clone()) {
                selected.push(P2pPeer {
                    node_id,
                    addrs: vec![addr.to_string()],
                });
                if selected.len() == MAX_PEERS_PER_PACK {
                    break;
                }
            }
        }
        selected
    }

    /// Populate `p2p_peers` on each `PackRef` for `requester_worker_id` (clearing
    /// existing peer lists if the requester is not opted in).
    pub fn enrich_packs(
        &self,
        requester_worker_id: &str,
        packs: &mut [PackRef],
        now_ms: u64,
        has_pack: impl Fn(&str, u64) -> bool,
    ) {
        if !self.is_opted_in(requester_worker_id, now_ms) {
            for pack in packs {
                pack.p2p_peers.clear();
            }
            return;
        }
        for pack in packs {
            if pmev_cas::r2_fetcher::is_presigned_pack(pack) {
                pack.p2p_peers.clear();
                continue;
            }
            pack.p2p_peers =
                self.peers_for_pack(requester_worker_id, &pack.bao_root, now_ms, &has_pack);
        }
    }

    /// Populate `p2p_peers` on every `PackRef` in a `DependencyPlan` (`base_packs` and
    /// `precompiled_modules`), memoizing lookups per `bao_root` within the call.
    pub fn enrich_dependency_plan(
        &self,
        requester_worker_id: &str,
        plan: &mut DependencyPlan,
        now_ms: u64,
        has_pack: impl Fn(&str, u64) -> bool,
    ) {
        if !self.is_opted_in(requester_worker_id, now_ms) {
            for pack in &mut plan.base_packs {
                pack.p2p_peers.clear();
            }
            for module in &mut plan.precompiled_modules {
                module.pack.p2p_peers.clear();
            }
            return;
        }
        let mut by_root: HashMap<String, Vec<P2pPeer>> = HashMap::new();
        let mut lookup = |bao_root: &str| {
            by_root
                .entry(bao_root.to_owned())
                .or_insert_with(|| {
                    self.peers_for_pack(requester_worker_id, bao_root, now_ms, &has_pack)
                })
                .clone()
        };
        for pack in plan.base_packs.iter_mut().chain(
            plan.precompiled_modules
                .iter_mut()
                .map(|module| &mut module.pack),
        ) {
            if pmev_cas::r2_fetcher::is_presigned_pack(pack) {
                pack.p2p_peers.clear();
            } else {
                pack.p2p_peers = lookup(&pack.bao_root);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;
    use pmev_contract::edge_v2::{NatType, PrecompiledModule};

    fn hex64(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn worker_id(n: u32) -> String {
        format!("draft-{n:012x}")
    }

    fn seeder_status(node_byte: u8, port: u16, upload_limit_kbps: u32) -> P2pStatus {
        P2pStatus {
            iroh_node_id: Some(hex64(node_byte)),
            listen_port: Some(port),
            nat_type: NatType::PublicV4,
            uplink_kbps: 100_000,
            upload_limit_kbps,
        }
    }

    fn seeder_status_v6(node_byte: u8, port: u16, upload_limit_kbps: u32) -> P2pStatus {
        P2pStatus {
            iroh_node_id: Some(hex64(node_byte)),
            listen_port: Some(port),
            nat_type: NatType::PublicV6,
            uplink_kbps: 100_000,
            upload_limit_kbps,
        }
    }

    fn download_only_status(node_byte: u8) -> P2pStatus {
        P2pStatus {
            iroh_node_id: Some(hex64(node_byte)),
            listen_port: None,
            nat_type: NatType::Symmetric,
            uplink_kbps: 0,
            upload_limit_kbps: 0,
        }
    }

    fn disabled_status() -> P2pStatus {
        P2pStatus {
            iroh_node_id: None,
            listen_port: None,
            nat_type: NatType::Symmetric,
            uplink_kbps: 0,
            upload_limit_kbps: 0,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sample_pack(root_byte: u8) -> PackRef {
        PackRef {
            pack_id: format!("pack-{root_byte}"),
            bao_root: hex64(root_byte),
            size: 1024,
            r2_url: "https://cdn.example.org/p.lcas".into(),
            manifest_url: "https://cdn.example.org/p.ltoc".into(),
            manifest_size: 256,
            outboard_url: "https://cdn.example.org/p.obao".into(),
            dictionary_url: None,
            p2p_peers: Vec::new(),
        }
    }

    #[test]
    fn debug_redacts_all_ip_addresses() {
        let dir = P2pDirectory::new();
        let pack_root = hex64(0xaa);
        let pack_key = module_key64(&pack_root).unwrap();
        let secret_ip = "93.184.216.34";
        let secret_v6 = "2606:4700:4700::1111";
        dir.record_heartbeat(
            &worker_id(1),
            ip(secret_ip),
            &seeder_status(1, 41234, 8_000),
            &[pack_key],
            1_000,
        );
        dir.record_heartbeat(
            &worker_id(2),
            ip(secret_v6),
            &seeder_status_v6(2, 41235, 8_000),
            &[pack_key],
            1_000,
        );

        let rendered = format!("{dir:?}");
        assert!(!rendered.contains(secret_ip), "{rendered}");
        assert!(!rendered.contains("93.184"), "{rendered}");
        assert!(!rendered.contains("2606:4700"), "{rendered}");
        assert!(!rendered.contains("41234"), "{rendered}");
        assert!(rendered.contains("opted_in_peers: 2"), "{rendered}");
        assert!(rendered.contains("active_seeders: 2"), "{rendered}");

        let state = dir.lock();
        for entry in state.peers.values() {
            let entry_debug = format!("{entry:?}");
            assert!(!entry_debug.contains(secret_ip), "{entry_debug}");
            assert!(!entry_debug.contains("2606:4700"), "{entry_debug}");
            if let Some(seeder) = &entry.seeder {
                let seeder_debug = format!("{seeder:?}");
                assert!(!seeder_debug.contains(secret_ip), "{seeder_debug}");
                assert!(!seeder_debug.contains("2606:4700"), "{seeder_debug}");
                assert!(seeder_debug.contains("<redacted>"), "{seeder_debug}");
            }
        }
    }

    #[test]
    fn non_opted_in_requester_never_receives_peers() {
        let dir = P2pDirectory::new();
        let pack_root = hex64(0x11);
        let pack_key = module_key64(&pack_root).unwrap();
        dir.record_heartbeat(
            &worker_id(1),
            ip("93.184.216.34"),
            &seeder_status(1, 41234, 8_000),
            &[pack_key],
            1_000,
        );
        // Unregistered requester gets empty list.
        assert!(dir
            .peers_for_pack(&worker_id(99), &pack_root, 1_000, |_, _| true)
            .is_empty());

        // Explicitly disabled requester gets empty list and clears pre-existing peers.
        dir.record_heartbeat(&worker_id(2), ip("1.1.1.1"), &disabled_status(), &[], 1_000);
        assert!(!dir.is_opted_in(&worker_id(2), 1_000));
        assert!(dir
            .peers_for_pack(&worker_id(2), &pack_root, 1_000, |_, _| true)
            .is_empty());

        let mut pack = sample_pack(0x11);
        pack.p2p_peers.push(P2pPeer {
            node_id: hex64(1),
            addrs: vec!["93.184.216.34:41234".into()],
        });
        dir.enrich_packs(
            &worker_id(2),
            std::slice::from_mut(&mut pack),
            1_000,
            |_, _| true,
        );
        assert!(pack.p2p_peers.is_empty());
    }

    #[test]
    fn download_only_opted_in_worker_receives_peers_but_is_not_advertised() {
        let dir = P2pDirectory::new();
        let pack_root = hex64(0x22);
        let pack_key = module_key64(&pack_root).unwrap();
        dir.record_heartbeat(
            &worker_id(1),
            ip("93.184.216.34"),
            &seeder_status(1, 41234, 8_000),
            &[pack_key],
            1_000,
        );
        dir.record_heartbeat(
            &worker_id(2),
            ip("8.8.8.8"),
            &download_only_status(2),
            &[pack_key],
            1_000,
        );
        assert!(dir.is_opted_in(&worker_id(2), 1_000));
        assert_eq!(dir.active_peer_counts(1_000), (2, 1));

        // Download-only worker receives seeder 1.
        let peers = dir.peers_for_pack(&worker_id(2), &pack_root, 1_000, |_, _| false);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].node_id, hex64(1));
        assert_eq!(peers[0].addrs, vec!["93.184.216.34:41234"]);
        assert!(peers[0].validate().is_ok());

        // Seeder 1 does NOT receive download-only worker 2.
        let peers_for_1 = dir.peers_for_pack(&worker_id(1), &pack_root, 1_000, |_, _| true);
        assert!(peers_for_1.is_empty());
    }

    #[test]
    fn private_and_non_public_ips_are_never_advertised_as_seeders() {
        let dir = P2pDirectory::new();
        let pack_root = hex64(0x33);
        let pack_key = module_key64(&pack_root).unwrap();
        for (idx, addr) in [
            "10.0.0.5",
            "172.16.0.5",
            "192.168.1.5",
            "100.64.0.5",
            "127.0.0.1",
            "169.254.1.5",
            "192.0.2.5",
            "198.51.100.5",
            "203.0.113.5",
            "224.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
        ]
        .into_iter()
        .enumerate()
        {
            dir.record_heartbeat(
                &worker_id(idx as u32 + 1),
                ip(addr),
                &seeder_status(idx as u8 + 1, 41234, 8_000),
                &[pack_key],
                1_000,
            );
        }
        // Requester is opted in.
        dir.record_heartbeat(
            &worker_id(100),
            ip("1.1.1.1"),
            &download_only_status(100),
            &[],
            1_000,
        );
        assert_eq!(dir.active_peer_counts(1_000), (17, 0));
        assert!(dir
            .peers_for_pack(&worker_id(100), &pack_root, 1_000, |_, _| true)
            .is_empty());

        // Port 0 and upload_limit_kbps == 0 are also never advertised even on public IP.
        dir.record_heartbeat(
            &worker_id(101),
            ip("93.184.216.34"),
            &seeder_status(101, 0, 8_000),
            &[pack_key],
            1_000,
        );
        dir.record_heartbeat(
            &worker_id(102),
            ip("93.184.216.35"),
            &seeder_status(102, 41234, 0),
            &[pack_key],
            1_000,
        );
        assert_eq!(dir.active_peer_counts(1_000), (19, 0));
        assert!(dir
            .peers_for_pack(&worker_id(100), &pack_root, 1_000, |_, _| true)
            .is_empty());
    }

    #[test]
    fn trusted_proxy_accepted_and_untrusted_proxy_xff_ignored() {
        let dir = P2pDirectory::new();
        let pack_root = hex64(0x44);
        let pack_key = module_key64(&pack_root).unwrap();
        let trusted_proxies = [ip("10.0.0.1")];

        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "93.184.216.34".parse().unwrap());

        // Behind a trusted proxy: public client IP extracted and accepted.
        let trusted_ip = p2p_source_ip(ip("10.0.0.1"), &headers, &trusted_proxies);
        dir.record_heartbeat(
            &worker_id(1),
            trusted_ip,
            &seeder_status(1, 41234, 8_000),
            &[pack_key],
            1_000,
        );

        // Behind an untrusted proxy: XFF ignored, private peer yields None -> not a seeder.
        let untrusted_ip = p2p_source_ip(ip("10.0.0.99"), &headers, &trusted_proxies);
        assert_eq!(untrusted_ip, None);
        dir.record_heartbeat(
            &worker_id(2),
            untrusted_ip,
            &seeder_status(2, 41235, 8_000),
            &[pack_key],
            1_000,
        );

        dir.record_heartbeat(
            &worker_id(3),
            ip("1.1.1.1"),
            &download_only_status(3),
            &[],
            1_000,
        );

        let peers = dir.peers_for_pack(&worker_id(3), &pack_root, 1_000, |_, _| false);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].node_id, hex64(1));
        assert_eq!(peers[0].addrs, vec!["93.184.216.34:41234"]);
    }

    #[test]
    fn peers_capped_at_four_and_rotated_fairly() {
        let dir = P2pDirectory::new();
        let pack_root = hex64(0x55);
        let pack_key = module_key64(&pack_root).unwrap();
        for n in 1..=10u8 {
            dir.record_heartbeat(
                &worker_id(u32::from(n)),
                ip(&format!("93.184.216.{n}")),
                &seeder_status(n, 41200 + u16::from(n), 8_000),
                &[pack_key],
                1_000,
            );
        }
        dir.record_heartbeat(
            &worker_id(99),
            ip("1.1.1.1"),
            &download_only_status(99),
            &[],
            1_000,
        );

        // Repeated calls within the same time bucket return the exact same 4 peers
        // (anti-scraping), while distinct requesters cover the full seeder pool.
        let first = dir.peers_for_pack(&worker_id(99), &pack_root, 1_000, |_, _| false);
        assert_eq!(first.len(), MAX_PEERS_PER_PACK);
        let second = dir.peers_for_pack(&worker_id(99), &pack_root, 1_000, |_, _| false);
        assert_eq!(first, second);

        let mut seen = HashSet::new();
        for req_id in 100..130u32 {
            dir.record_heartbeat(
                &worker_id(req_id),
                ip("1.1.1.1"),
                &download_only_status(req_id as u8),
                &[],
                1_000,
            );
            let peers = dir.peers_for_pack(&worker_id(req_id), &pack_root, 1_000, |_, _| false);
            assert_eq!(peers.len(), MAX_PEERS_PER_PACK);
            for peer in peers {
                assert!(peer.validate().is_ok());
                seen.insert(peer.node_id);
            }
        }
        assert_eq!(seen.len(), 10);
    }

    #[test]
    fn excludes_self_duplicate_node_ids_and_non_holders() {
        let dir = P2pDirectory::new();
        let pack_a = hex64(0x61);
        let pack_b = hex64(0x62);
        let key_a = module_key64(&pack_a).unwrap();
        let key_b = module_key64(&pack_b).unwrap();

        // Worker 1 holds pack A via heartbeat keys; worker 2 holds pack B via external predicate.
        dir.record_heartbeat(
            &worker_id(1),
            ip("93.184.216.1"),
            &seeder_status(1, 41234, 8_000),
            &[key_a],
            1_000,
        );
        dir.record_heartbeat(
            &worker_id(2),
            ip("2606:4700:4700::1111"),
            &seeder_status_v6(2, 41235, 8_000),
            &[],
            1_000,
        );
        // Worker 3 duplicates worker 1's node_id; must not cause duplicate node_id in output.
        dir.record_heartbeat(
            &worker_id(3),
            ip("93.184.216.3"),
            &seeder_status(1, 41236, 8_000),
            &[key_a],
            1_000,
        );

        // Worker 1 asking for pack A excludes itself AND worker 3 (same node_id).
        let for_1 = dir.peers_for_pack(&worker_id(1), &pack_a, 1_000, |_, _| false);
        assert!(for_1.is_empty());

        // Worker 2 asking for pack A gets exactly 1 peer for node_id(1) (deduplicated).
        let for_2 = dir.peers_for_pack(&worker_id(2), &pack_a, 1_000, |_, _| false);
        assert_eq!(for_2.len(), 1);
        assert_eq!(for_2[0].node_id, hex64(1));

        // Worker 1 asking for pack B uses external `has_pack` predicate and gets IPv6 peer 2.
        let w2 = worker_id(2);
        let for_1_b =
            dir.peers_for_pack(&worker_id(1), &pack_b, 1_000, |w, k| w == w2 && k == key_b);
        assert_eq!(for_1_b.len(), 1);
        assert_eq!(for_1_b[0].node_id, hex64(2));
        assert_eq!(for_1_b[0].addrs, vec!["[2606:4700:4700::1111]:41235"]);
        assert!(for_1_b[0].validate().is_ok());

        // `record_pack_holder` also advertises pack B without needing `has_pack`.
        dir.record_pack_holder(&worker_id(2), key_b);
        let for_1_b2 = dir.peers_for_pack(&worker_id(1), &pack_b, 1_000, |_, _| false);
        assert_eq!(for_1_b2.len(), 1);

        // Audit MEDIUM #8: mismatched NAT IP family or Symmetric NAT is never advertised as seeder.
        let mut sym = seeder_status(4, 41237, 8_000);
        sym.nat_type = NatType::Symmetric;
        dir.record_heartbeat(&worker_id(4), ip("93.184.216.4"), &sym, &[key_b], 1_000);
        // PublicV4 over IPv6 and PublicV6 over IPv4 are also rejected as seeders.
        dir.record_heartbeat(
            &worker_id(5),
            ip("2606:4700:4700::2222"),
            &seeder_status(5, 41238, 8_000),
            &[key_b],
            1_000,
        );
        dir.record_heartbeat(
            &worker_id(6),
            ip("93.184.216.6"),
            &seeder_status_v6(6, 41239, 8_000),
            &[key_b],
            1_000,
        );
        let for_1_b3 = dir.peers_for_pack(&worker_id(1), &pack_b, 1_000, |_, _| false);
        assert_eq!(for_1_b3.len(), 1);
        assert_eq!(for_1_b3[0].node_id, hex64(2));
    }

    #[test]
    fn opt_out_and_staleness_immediately_remove_peers() {
        let dir = P2pDirectory::with_stale_ttl_ms(90_000);
        let pack_root = hex64(0x77);
        let pack_key = module_key64(&pack_root).unwrap();

        dir.record_heartbeat(
            &worker_id(1),
            ip("93.184.216.1"),
            &seeder_status(1, 41234, 8_000),
            &[pack_key],
            10_000,
        );
        dir.record_heartbeat(
            &worker_id(2),
            ip("93.184.216.2"),
            &seeder_status(2, 41235, 8_000),
            &[pack_key],
            10_000,
        );
        dir.record_heartbeat(
            &worker_id(3),
            ip("1.1.1.1"),
            &download_only_status(3),
            &[],
            10_000,
        );

        // Fresh at boundary (10_000 + 90_000 = 100_000).
        assert_eq!(
            dir.peers_for_pack(&worker_id(3), &pack_root, 100_000, |_, _| false)
                .len(),
            2
        );

        // Worker 1 opts out -> immediately removed.
        dir.record_heartbeat(
            &worker_id(1),
            ip("93.184.216.1"),
            &disabled_status(),
            &[],
            50_000,
        );
        assert!(!dir.is_opted_in(&worker_id(1), 50_000));
        let peers = dir.peers_for_pack(&worker_id(3), &pack_root, 50_000, |_, _| false);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].node_id, hex64(2));

        // Refresh requester 3 at 105_000; worker 2 (last seen 10_000) is now stale (> 90_000ms).
        dir.record_heartbeat(
            &worker_id(3),
            ip("1.1.1.1"),
            &download_only_status(3),
            &[],
            105_000,
        );
        assert!(dir
            .peers_for_pack(&worker_id(3), &pack_root, 105_000, |_, _| false)
            .is_empty());
        assert_eq!(dir.evict_stale(105_000), 1);
        assert_eq!(dir.active_peer_counts(105_000), (1, 0));

        // Stale requester also receives empty list even if a fresh seeder exists.
        dir.record_heartbeat(
            &worker_id(4),
            ip("93.184.216.4"),
            &seeder_status(4, 41236, 8_000),
            &[pack_key],
            250_000,
        );
        assert!(!dir.is_opted_in(&worker_id(3), 250_000));
        assert!(dir
            .peers_for_pack(&worker_id(3), &pack_root, 250_000, |_, _| false)
            .is_empty());
    }

    #[test]
    fn enrich_dependency_plan_populates_base_and_precompiled_packs() {
        let dir = P2pDirectory::new().allow_loopback();
        let base_pack = sample_pack(0x81);
        let mod_pack = sample_pack(0x82);
        let base_key = module_key64(&base_pack.bao_root).unwrap();
        let mod_key = module_key64(&mod_pack.bao_root).unwrap();

        dir.record_heartbeat(
            &worker_id(1),
            ip("127.0.0.1"),
            &seeder_status(1, 41234, 8_000),
            &[base_key, mod_key],
            1_000,
        );
        dir.record_heartbeat(
            &worker_id(2),
            ip("127.0.0.1"),
            &download_only_status(2),
            &[],
            1_000,
        );

        let mut plan = DependencyPlan {
            base_packs: vec![base_pack],
            precompiled_modules: vec![
                PrecompiledModule {
                    module: "Proj.A".into(),
                    pack: mod_pack.clone(),
                },
                PrecompiledModule {
                    module: "Proj.B".into(),
                    pack: mod_pack,
                },
            ],
            compile_from_source_modules: Vec::new(),
        };

        dir.enrich_dependency_plan(&worker_id(2), &mut plan, 1_000, |_, _| false);
        assert_eq!(plan.base_packs[0].p2p_peers.len(), 1);
        assert_eq!(plan.precompiled_modules[0].pack.p2p_peers.len(), 1);
        assert_eq!(plan.precompiled_modules[1].pack.p2p_peers.len(), 1);
        assert_eq!(
            plan.precompiled_modules[0].pack.p2p_peers,
            plan.precompiled_modules[1].pack.p2p_peers
        );

        // A signed sidecar in an older deployment configuration is private
        // even if the requester and a seeder have opted in.
        let mut private = plan.clone();
        private.base_packs[0]
            .manifest_url
            .push_str("?X-Amz-Signature=fixture");
        for module in &mut private.precompiled_modules {
            module.pack.dictionary_url =
                Some("https://pack.example/dict?x-amz-signature=fixture".into());
        }
        dir.enrich_packs(&worker_id(2), &mut private.base_packs, 1_000, |_, _| true);
        assert!(private.base_packs[0].p2p_peers.is_empty());
        dir.enrich_dependency_plan(&worker_id(2), &mut private, 1_000, |_, _| true);
        assert!(private.base_packs[0].p2p_peers.is_empty());
        assert!(private
            .precompiled_modules
            .iter()
            .all(|module| module.pack.p2p_peers.is_empty()));

        // Non-opted-in requester clears everything.
        dir.enrich_dependency_plan(&worker_id(99), &mut plan, 1_000, |_, _| true);
        assert!(plan.base_packs[0].p2p_peers.is_empty());
        assert!(plan.precompiled_modules[0].pack.p2p_peers.is_empty());
        assert!(plan.precompiled_modules[1].pack.p2p_peers.is_empty());
    }
}
