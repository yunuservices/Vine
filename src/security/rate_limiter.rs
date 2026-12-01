use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
};

const PRUNE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_TRACKED: usize = 262_144;
const TABLE_FULL_WARN_INTERVAL: Duration = Duration::from_secs(60);

struct TokenBucket {
    tokens: f64,
    last_update: Instant,
}

impl TokenBucket {
    fn new(burst: f64) -> Self {
        Self {
            tokens: burst,
            last_update: Instant::now(),
        }
    }

    fn try_consume(&mut self, rate_per_sec: f64, burst: f64) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_update).as_secs_f64();
        self.last_update = now;

        self.tokens = (self.tokens + elapsed * rate_per_sec).min(burst);

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// What the connection rate limiter decided for one address
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Admission {
    Allowed,
    Limited,
    /// Refused because the address table is full; `warn` is set at most once a minute
    TableFull {
        warn: bool,
    },
}

pub struct ConnectionRateLimiter {
    buckets: Mutex<Buckets>,
}

struct Buckets {
    enabled: bool,
    rate_per_sec: f64,
    burst: f64,
    map: HashMap<IpAddr, TokenBucket>,
    last_prune: Instant,
    max_tracked: usize,
    last_full_warning: Option<Instant>,
}

impl ConnectionRateLimiter {
    pub fn new(enabled: bool, rate_per_sec: u32, burst: u32) -> Self {
        Self {
            buckets: Mutex::new(Buckets {
                enabled,
                rate_per_sec: rate_per_sec as f64,
                burst: burst as f64,
                map: HashMap::new(),
                last_prune: Instant::now(),
                max_tracked: MAX_TRACKED,
                last_full_warning: None,
            }),
        }
    }

    /// Takes new limits; addresses keep the tokens they have left
    pub fn reload(&self, enabled: bool, rate_per_sec: u32, burst: u32) {
        if let Ok(mut buckets) = self.buckets.lock() {
            buckets.enabled = enabled;
            buckets.rate_per_sec = rate_per_sec as f64;
            buckets.burst = burst as f64;
        }
    }

    /// Returns true if connection is allowed, false if rate limited
    pub fn check_connection(&self, ip: &IpAddr) -> bool {
        self.admit(ip) == Admission::Allowed
    }

    /// Like `check_connection`, but says why a connection was refused
    pub fn admit(&self, ip: &IpAddr) -> Admission {
        let Ok(mut buckets) = self.buckets.lock() else {
            return Admission::Allowed;
        };
        let buckets = &mut *buckets;
        if !buckets.enabled {
            return Admission::Allowed;
        }

        let now = Instant::now();
        if now.duration_since(buckets.last_prune) >= PRUNE_INTERVAL {
            buckets.last_prune = now;
            let idle = buckets.refill_time();
            buckets
                .map
                .retain(|_, b| now.duration_since(b.last_update) < idle);
        }

        let key = bucket_key(ip);
        if buckets.map.len() >= buckets.max_tracked && !buckets.map.contains_key(&key) {
            let warn = buckets
                .last_full_warning
                .is_none_or(|last| now.duration_since(last) >= TABLE_FULL_WARN_INTERVAL);
            if warn {
                buckets.last_full_warning = Some(now);
            }
            return Admission::TableFull { warn };
        }
        let (rate_per_sec, burst) = (buckets.rate_per_sec, buckets.burst);
        if buckets
            .map
            .entry(key)
            .or_insert_with(|| TokenBucket::new(burst))
            .try_consume(rate_per_sec, burst)
        {
            Admission::Allowed
        } else {
            Admission::Limited
        }
    }
}

impl Buckets {
    fn refill_time(&self) -> Duration {
        let max = Duration::from_secs(60);
        if self.rate_per_sec > 0.0 {
            Duration::from_secs_f64(self.burst / self.rate_per_sec)
                .clamp(Duration::from_secs(1), max)
        } else {
            max
        }
    }
}

fn bucket_key(ip: &IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !0u128 << 64)),
        v4 => v4,
    }
}

/// Per-connection packet rate limiter to detect and prevent packet flood attacks
pub struct PacketRateLimiter {
    max_packets_per_sec: u32,
    max_bytes_per_sec: usize,
    packet_count: u32,
    byte_count: usize,
    window_start: Instant,
}

/// The limit a client went over
#[derive(Debug, PartialEq, Eq)]
pub enum Flood {
    Packets,
    Bytes,
}

impl PacketRateLimiter {
    /// A limit of 0 leaves that count unlimited
    pub fn new(max_packets_per_sec: u32, max_bytes_per_sec: usize) -> Self {
        Self {
            max_packets_per_sec,
            max_bytes_per_sec,
            packet_count: 0,
            byte_count: 0,
            window_start: Instant::now(),
        }
    }

    /// Records a packet of `size` bytes; the limit it went over, if any
    pub fn record_packet(&mut self, size: usize) -> Option<Flood> {
        let now = Instant::now();
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.packet_count = 0;
            self.byte_count = 0;
        }

        self.packet_count += 1;
        self.byte_count = self.byte_count.saturating_add(size);
        if self.max_packets_per_sec != 0 && self.packet_count > self.max_packets_per_sec {
            Some(Flood::Packets)
        } else if self.max_bytes_per_sec != 0 && self.byte_count > self.max_bytes_per_sec {
            Some(Flood::Bytes)
        } else {
            None
        }
    }
}

/// Keeps one player's requests of a kind at least `interval` apart
pub struct RequestSpacing {
    interval: Duration,
    last: Option<Instant>,
}

impl RequestSpacing {
    /// `interval_ms` of 0 lets every request through
    pub fn new(interval_ms: u64) -> Self {
        Self {
            interval: Duration::from_millis(interval_ms),
            last: None,
        }
    }

    /// How long a request arriving now waits to keep its distance from the last one; it counts
    /// as let through once that wait is over
    pub fn delay(&mut self) -> Duration {
        if self.interval.is_zero() {
            return Duration::ZERO;
        }
        let now = Instant::now();
        let at = self
            .last
            .map_or(now, |last| (last + self.interval).max(now));
        self.last = Some(at);
        at - now
    }

    /// False when the request came too soon after the last one let through
    pub fn allow(&mut self) -> bool {
        if self.interval.is_zero() {
            return true;
        }
        let now = Instant::now();
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < self.interval)
        {
            return false;
        }
        self.last = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packet_rate_limiter() {
        let mut limiter = PacketRateLimiter::new(3, 100);
        assert_eq!(limiter.record_packet(10), None);
        assert_eq!(limiter.record_packet(90), None);
        assert_eq!(limiter.record_packet(1), Some(Flood::Bytes));
        assert_eq!(limiter.record_packet(0), Some(Flood::Packets));
    }

    #[test]
    fn test_connection_rate_limiter() {
        let limiter = ConnectionRateLimiter::new(true, 2, 2);
        let ip: IpAddr = "192.168.1.100".parse().unwrap();

        assert!(limiter.check_connection(&ip));
        assert!(limiter.check_connection(&ip));
        assert!(!limiter.check_connection(&ip));
    }

    #[test]
    fn test_ipv6_addresses_share_their_64_prefix() {
        let limiter = ConnectionRateLimiter::new(true, 1, 2);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();

        assert!(limiter.check_connection(&a));
        assert!(limiter.check_connection(&b));
        assert!(!limiter.check_connection(&a));
        assert!(limiter.check_connection(&other));
    }

    #[test]
    fn test_untracked_addresses_are_refused_when_full() {
        let limiter = ConnectionRateLimiter::new(true, 1000, 1000);
        limiter.buckets.lock().unwrap().max_tracked = 2;
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let c: IpAddr = "10.0.0.3".parse().unwrap();

        assert!(limiter.check_connection(&a));
        assert!(limiter.check_connection(&b));
        assert_eq!(limiter.admit(&c), Admission::TableFull { warn: true });
        assert_eq!(limiter.admit(&c), Admission::TableFull { warn: false });
        assert!(limiter.check_connection(&a));
    }

    #[test]
    fn test_idle_addresses_are_forgotten() {
        let limiter = ConnectionRateLimiter::new(true, 1, 5);
        let idle: IpAddr = "192.0.2.1".parse().unwrap();
        let active: IpAddr = "192.0.2.2".parse().unwrap();
        assert!(limiter.check_connection(&idle));

        {
            let mut buckets = limiter.buckets.lock().unwrap();
            let past = Instant::now() - Duration::from_secs(10);
            buckets.last_prune = past;
            buckets.map.get_mut(&idle).unwrap().last_update = past;
        }
        assert!(limiter.check_connection(&active));

        let buckets = limiter.buckets.lock().unwrap();
        assert!(!buckets.map.contains_key(&idle));
        assert!(buckets.map.contains_key(&active));
    }
}
