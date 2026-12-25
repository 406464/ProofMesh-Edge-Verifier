//! Token buckets per source address and per node, and the address they are keyed by.

// Exposed here so `p2p_directory` compiles and tests without touching `edge_api.rs`
// prior to integration; Lead hooks `p2p_directory` into `edge_api.rs` during merge.
#[allow(dead_code)]
#[path = "p2p_directory.rs"]
pub mod p2p_directory;

use axum::http::HeaderMap;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Sweeping scans the whole table, so a flood of new keys may trigger it only this often.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// How much faster the bucket shared by untracked keys refills.
const OVERFLOW_FACTOR: f64 = 16.0;

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn take(&mut self, rate: f64, burst: f64, now: Instant) -> Result<(), Duration> {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate).min(burst);
        self.at = self.at.max(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return Ok(());
        }
        Err(Duration::from_secs_f64((1.0 - self.tokens) / rate))
    }
}

struct Table<K> {
    buckets: HashMap<K, Bucket>,
    overflow: Bucket,
    swept: Option<Instant>,
}

/// Rate limiter with a fixed memory bound. When the table is full of active keys,
/// new keys share one bucket; keys already tracked are not affected.
pub struct RateLimiter<K> {
    rate: f64,
    burst: f64,
    capacity: usize,
    table: Mutex<Table<K>>,
}

impl<K: Hash + Eq> RateLimiter<K> {
    /// `per_minute` and `burst` are raised to at least one.
    pub fn new(per_minute: u32, burst: u32, capacity: usize) -> Self {
        let burst = f64::from(burst.max(1));
        Self {
            rate: f64::from(per_minute.max(1)) / 60.0,
            burst,
            capacity,
            table: Mutex::new(Table {
                buckets: HashMap::new(),
                overflow: Bucket {
                    tokens: burst * OVERFLOW_FACTOR,
                    at: Instant::now(),
                },
                swept: None,
            }),
        }
    }

    /// Take one token, or learn how long to wait for the next one.
    pub fn check(&self, key: K, now: Instant) -> Result<(), Duration> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let table = &mut *table;
        if table.buckets.len() >= self.capacity && !table.buckets.contains_key(&key) {
            let due = table
                .swept
                .is_none_or(|at| now.saturating_duration_since(at) >= SWEEP_INTERVAL);
            if due {
                table.swept = Some(now);
                // A full bucket carries no information.
                table.buckets.retain(|_, bucket| {
                    let idle = now.saturating_duration_since(bucket.at).as_secs_f64();
                    bucket.tokens + idle * self.rate < self.burst
                });
            }
            if table.buckets.len() >= self.capacity {
                return table.overflow.take(
                    self.rate * OVERFLOW_FACTOR,
                    self.burst * OVERFLOW_FACTOR,
                    now,
                );
            }
        }
        table
            .buckets
            .entry(key)
            .or_insert(Bucket {
                tokens: self.burst,
                at: now,
            })
            .take(self.rate, self.burst, now)
    }
}

/// Address of the client. `X-Forwarded-For` counts only when the direct peer is a
/// configured proxy, and then only up to the last hop such a proxy reported:
/// everything further left was written by the client.
pub fn client_address(peer: IpAddr, headers: &HeaderMap, proxies: &[IpAddr]) -> IpAddr {
    let peer = peer.to_canonical();
    if !proxies.contains(&peer) {
        return peer;
    }
    let mut nearest = peer;
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(value) = value.to_str() else {
            return nearest;
        };
        for hop in value.rsplit(',') {
            let Ok(address) = hop.trim().parse::<IpAddr>() else {
                return nearest;
            };
            nearest = address.to_canonical();
            if !proxies.contains(&nearest) {
                return nearest;
            }
        }
    }
    nearest
}

/// One subscriber usually controls a whole IPv6 /64.
pub fn source_key(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 => v4,
    }
}

/// Whether `address` is a globally routable public unicast IP (D37 §3).
///
/// Rejects unspecified, loopback, private, link-local, CGNAT (`100.64.0.0/10`),
/// multicast, broadcast, documentation, benchmarking, reserved IPv4 blocks, and
/// non-global IPv6 ranges (ULA `fc00::/7`, link-local `fe80::/10`, multicast, etc.).
#[allow(dead_code)]
pub fn is_public_unicast(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let this_network = a == 0;
            let cgnat = a == 100 && (b & 0b1100_0000) == 64;
            let ietf_protocol = a == 192 && b == 0 && c == 0;
            let benchmarking = a == 198 && (b == 18 || b == 19);
            let reserved_or_broadcast = a >= 240;
            !(this_network
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || cgnat
                || ietf_protocol
                || benchmarking
                || reserved_or_broadcast)
        }
        IpAddr::V6(v6) => {
            let [s0, s1, s2, ..] = v6.segments();
            // Globally routable IPv6 unicast space is 2000::/3, excluding special-purpose
            // non-global allocations (documentation 2001:db8::/32, benchmarking 2001:2::/48,
            // ORCHID/ORCHIDv2 2001:10::/28 and 2001:20::/28). This also excludes ::, ::1,
            // ULA (fc00::/7), link-local (fe80::/10), site-local, discard, NAT64, and multicast.
            let global_unicast_range = (s0 & 0xe000) == 0x2000;
            let documentation = s0 == 0x2001 && s1 == 0x0db8;
            let benchmarking = s0 == 0x2001 && s1 == 0x0002 && s2 == 0;
            let orchid = s0 == 0x2001 && ((s1 & 0xfff0) == 0x0010 || (s1 & 0xfff0) == 0x0020);
            global_unicast_range && !(documentation || benchmarking || orchid)
        }
    }
}

/// Derive a node's P2P-advertisable source IP from an authenticated connection (D37 §3).
///
/// - When `peer` is NOT in `trusted_proxies`, `X-Forwarded-For` is ignored completely and
///   `peer` is returned only if it is a public unicast IP (so an unconfigured private or
///   loopback reverse proxy returns `None` and is never advertised).
/// - When `peer` IS in `trusted_proxies`, walks `X-Forwarded-For` from right to left to
///   find the rightmost untrusted hop, returning it only if it is a public unicast IP.
///   Missing, malformed, or proxy-only `X-Forwarded-For` headers return `None` so a proxy's
///   own address is never advertised as a node address.
#[allow(dead_code)]
pub fn p2p_source_ip(
    peer: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &[IpAddr],
) -> Option<IpAddr> {
    let is_proxy = |addr: IpAddr| trusted_proxies.iter().any(|p| p.to_canonical() == addr);
    let peer = peer.to_canonical();
    if !is_proxy(peer) {
        return is_public_unicast(peer).then_some(peer);
    }
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(value) = value.to_str() else {
            return None;
        };
        for hop in value.rsplit(',') {
            let Ok(address) = hop.trim().parse::<IpAddr>() else {
                return None;
            };
            let canonical = address.to_canonical();
            if !is_proxy(canonical) {
                return is_public_unicast(canonical).then_some(canonical);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refills_at_the_configured_rate() {
        let limiter = RateLimiter::new(60, 2, 8);
        let start = Instant::now();
        assert!(limiter.check(1, start).is_ok());
        assert!(limiter.check(1, start).is_ok());
        let wait = limiter.check(1, start).unwrap_err();
        assert!(wait > Duration::from_millis(900) && wait <= Duration::from_secs(1));
        assert!(limiter.check(2, start).is_ok(), "keys are independent");
        assert!(limiter
            .check(1, start + Duration::from_millis(500))
            .is_err());
        assert!(limiter
            .check(1, start + Duration::from_millis(1100))
            .is_ok());
    }

    #[test]
    fn a_flood_of_keys_stays_bounded_and_spares_known_keys() {
        let limiter = RateLimiter::new(60, 4, 10);
        let now = Instant::now();
        assert!(limiter.check(0, now).is_ok());
        let refused = (1..10_000)
            .filter(|k| limiter.check(*k, now).is_err())
            .count();
        assert!(limiter.table.lock().unwrap().buckets.len() <= 10);
        assert!(refused > 9_000, "{refused}");
        assert!(limiter.check(0, now).is_ok());
        // Idle keys make room again.
        let later = now + Duration::from_secs(60);
        assert!(limiter.check(77_777, later).is_ok());
        assert!(limiter.table.lock().unwrap().buckets.contains_key(&77_777));
    }

    #[test]
    fn forwarded_header_counts_only_behind_a_known_proxy() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "6.6.6.6, 198.51.100.7".parse().unwrap());
        headers.append("x-forwarded-for", "10.0.0.2".parse().unwrap());
        let proxies = [ip("10.0.0.1"), ip("10.0.0.2")];
        assert_eq!(
            client_address(ip("203.0.113.9"), &headers, &proxies),
            ip("203.0.113.9")
        );
        assert_eq!(
            client_address(ip("10.0.0.1"), &headers, &[]),
            ip("10.0.0.1")
        );
        assert_eq!(
            client_address(ip("10.0.0.1"), &headers, &proxies),
            ip("198.51.100.7")
        );
        assert_eq!(
            client_address(ip("::ffff:10.0.0.1"), &headers, &proxies),
            ip("198.51.100.7")
        );
        headers.append("x-forwarded-for", "garbage".parse().unwrap());
        assert_eq!(
            client_address(ip("10.0.0.1"), &headers, &proxies),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn ipv6_neighbours_share_a_key() {
        let key = |s: &str| source_key(s.parse().unwrap());
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
        assert_ne!(key("192.0.2.1"), key("192.0.2.2"));
    }

    #[test]
    fn public_unicast_rejects_non_public_and_special_ranges() {
        let ok = |s: &str| is_public_unicast(s.parse().unwrap());
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "::ffff:93.184.216.34",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(ok(public), "expected public unicast: {public}");
        }
        for rejected in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "100::1",
            "64:ff9b::1",
            "2001:db8::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
        ] {
            assert!(!ok(rejected), "expected rejected: {rejected}");
        }
    }

    #[test]
    fn p2p_source_ip_enforces_trusted_proxies_and_never_exposes_proxy_ip() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "6.6.6.6, 93.184.216.34".parse().unwrap());
        headers.append("x-forwarded-for", "10.0.0.2".parse().unwrap());
        let proxies = [ip("10.0.0.1"), ip("10.0.0.2")];

        // Direct public client: XFF ignored, direct peer returned.
        assert_eq!(
            p2p_source_ip(ip("1.1.1.1"), &headers, &proxies),
            Some(ip("1.1.1.1"))
        );
        // Untrusted private proxy: XFF ignored, private peer rejected.
        assert_eq!(p2p_source_ip(ip("10.0.0.1"), &headers, &[]), None);
        // Trusted proxy chain: rightmost untrusted public hop extracted.
        assert_eq!(
            p2p_source_ip(ip("10.0.0.1"), &headers, &proxies),
            Some(ip("93.184.216.34"))
        );
        assert_eq!(
            p2p_source_ip(ip("::ffff:10.0.0.1"), &headers, &proxies),
            Some(ip("93.184.216.34"))
        );
        // Public trusted proxy with missing or proxy-only XFF must never expose proxy IP.
        let public_proxies = [ip("198.41.0.10")];
        assert_eq!(
            p2p_source_ip(ip("198.41.0.10"), &HeaderMap::new(), &public_proxies),
            None
        );
        let mut only_proxy = HeaderMap::new();
        only_proxy.append("x-forwarded-for", "198.41.0.10".parse().unwrap());
        assert_eq!(
            p2p_source_ip(ip("198.41.0.10"), &only_proxy, &public_proxies),
            None
        );
        // Trusted proxy with private client hop returns None (does not walk left to spoofed IP).
        let mut private_client = HeaderMap::new();
        private_client.append("x-forwarded-for", "1.1.1.1, 192.168.1.9".parse().unwrap());
        assert_eq!(
            p2p_source_ip(ip("10.0.0.1"), &private_client, &proxies),
            None
        );
        // Trusted proxy with malformed XFF returns None.
        let mut garbage = HeaderMap::new();
        garbage.append("x-forwarded-for", "93.184.216.34, garbage".parse().unwrap());
        assert_eq!(p2p_source_ip(ip("10.0.0.1"), &garbage, &proxies), None);
    }
}
