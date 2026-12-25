//! Token buckets per source address and per node, and the address they are keyed by.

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
}
