//! Platform-agnostic external-attack defense controls shared by Native and Hermit hosts:
//! 1. Cross-request per-principal rate limiting & bounded concurrency (`RateLimiter`).
//! 2. External request authentication with constant-time HMAC-SHA256, timestamp window,
//!    and bounded anti-replay nonce cache (`RequestAuthenticator`).
//! 3. Outbound SSRF / private-network / cloud-metadata / IPv4-mapped-IPv6 / redirect guard
//!    (`EgressGuard`).

use crate::hash::{SHA256_BYTES, ct_eq, hmac_sha256};
use crate::identity::{AuthSource, SessionContext, SessionRegistry};
use anyhow::{Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

// ============================================================================
// 1. Cross-Request Rate Limiting & Concurrency Control (Anti-Flood / Anti-DoS)
// ============================================================================

#[derive(Clone, Copy, Debug)]
pub struct RateLimitConfig {
    /// Maximum accepted requests per principal within `window_ms`.
    pub max_requests_per_window: u32,
    /// Sliding window length in milliseconds.
    pub window_ms: u64,
    /// Maximum concurrent in-flight requests per principal.
    pub max_inflight_per_principal: u32,
    /// Maximum total concurrent in-flight requests across all principals.
    pub max_total_inflight: u32,
}

#[derive(Default)]
struct PrincipalBucket {
    timestamps: VecDeque<u64>,
    inflight: u32,
}

struct LimiterState {
    config: RateLimitConfig,
    total_inflight: u32,
    buckets: BTreeMap<String, PrincipalBucket>,
}

/// RAII permit decrementing in-flight concurrency counters on drop.
pub struct ConcurrencyPermit {
    principal: String,
    state: Arc<Mutex<LimiterState>>,
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap();
        st.total_inflight = st.total_inflight.saturating_sub(1);
        if let Some(bucket) = st.buckets.get_mut(&self.principal) {
            bucket.inflight = bucket.inflight.saturating_sub(1);
        }
    }
}

/// Thread-safe cross-request rate limiter and concurrency guard.
#[derive(Clone)]
pub struct RateLimiter {
    state: Arc<Mutex<LimiterState>>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Result<Self> {
        ensure!(config.max_requests_per_window > 0, "invalid rate limit");
        ensure!(config.window_ms > 0, "invalid rate limit window");
        ensure!(
            config.max_inflight_per_principal > 0 && config.max_total_inflight > 0,
            "invalid concurrency limit"
        );
        Ok(Self {
            state: Arc::new(Mutex::new(LimiterState {
                config,
                total_inflight: 0,
                buckets: BTreeMap::new(),
            })),
        })
    }

    /// Attempt to admit a request for `principal` at explicit monotonic/epoch time `now_ms`.
    pub fn acquire(&self, principal: &str, now_ms: u64) -> Result<ConcurrencyPermit> {
        ensure!(!principal.trim().is_empty(), "missing principal");
        let mut st = self.state.lock().unwrap();
        let cfg = st.config;
        ensure!(
            st.total_inflight < cfg.max_total_inflight,
            "global concurrency limit exceeded"
        );
        let bucket = st.buckets.entry(principal.to_owned()).or_default();
        ensure!(
            bucket.inflight < cfg.max_inflight_per_principal,
            "principal concurrency limit exceeded"
        );
        let cutoff = now_ms.saturating_sub(cfg.window_ms);
        while bucket.timestamps.front().is_some_and(|&ts| ts <= cutoff) {
            bucket.timestamps.pop_front();
        }
        ensure!(
            (bucket.timestamps.len() as u32) < cfg.max_requests_per_window,
            "rate limit exceeded"
        );
        bucket.timestamps.push_back(now_ms);
        bucket.inflight += 1;
        st.total_inflight += 1;
        Ok(ConcurrencyPermit {
            principal: principal.to_owned(),
            state: Arc::clone(&self.state),
        })
    }
}

// ============================================================================
// 2. External Request Authentication & Anti-Replay Gateway
// ============================================================================

/// Signed request envelope presented by an untrusted external client.
#[derive(Clone, Debug)]
pub struct SignedRequest {
    pub principal: String,
    pub timestamp_ms: u64,
    pub nonce: String,
    pub payload: Vec<u8>,
    pub signature: [u8; SHA256_BYTES],
}

impl SignedRequest {
    /// Canonical signing input framing principal, timestamp, nonce, and payload with lengths so
    /// field boundaries cannot collide.
    pub fn canonical_message(
        principal: &str,
        timestamp_ms: u64,
        nonce: &str,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"aegis-req-v1\0");
        buf.extend_from_slice(&(principal.len() as u32).to_le_bytes());
        buf.extend_from_slice(principal.as_bytes());
        buf.extend_from_slice(&timestamp_ms.to_le_bytes());
        buf.extend_from_slice(&(nonce.len() as u32).to_le_bytes());
        buf.extend_from_slice(nonce.as_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload);
        buf
    }

    pub fn sign(
        key: &[u8],
        principal: &str,
        timestamp_ms: u64,
        nonce: &str,
        payload: Vec<u8>,
    ) -> Self {
        let msg = Self::canonical_message(principal, timestamp_ms, nonce, &payload);
        let signature = hmac_sha256(key, &msg);
        Self {
            principal: principal.to_owned(),
            timestamp_ms,
            nonce: nonce.to_owned(),
            payload,
            signature,
        }
    }
}

struct AuthState {
    keys: BTreeMap<String, Vec<u8>>,
    /// `(expires_at_ms, principal, nonce)` ordered queue for bounded eviction.
    nonce_order: VecDeque<(u64, String, String)>,
    seen_nonces: BTreeSet<(String, String)>,
}

/// Verifies external client HMAC-SHA256 signatures, enforces timestamp skew windows, blocks
/// replayed nonces with bounded memory, and binds authenticated callers into `SessionRegistry`.
pub struct RequestAuthenticator {
    max_skew_ms: u64,
    max_tracked_nonces: usize,
    state: Mutex<AuthState>,
}

impl RequestAuthenticator {
    pub fn new(max_skew_ms: u64, max_tracked_nonces: usize) -> Result<Self> {
        ensure!(max_skew_ms > 0, "invalid max_skew_ms");
        ensure!(max_tracked_nonces > 0, "invalid max_tracked_nonces");
        Ok(Self {
            max_skew_ms,
            max_tracked_nonces,
            state: Mutex::new(AuthState {
                keys: BTreeMap::new(),
                nonce_order: VecDeque::new(),
                seen_nonces: BTreeSet::new(),
            }),
        })
    }

    pub fn register_client_key(&self, principal: &str, key: Vec<u8>) -> Result<()> {
        ensure!(!principal.trim().is_empty(), "missing principal");
        ensure!(key.len() >= 16, "client key too short (minimum 16 bytes)");
        self.state
            .lock()
            .unwrap()
            .keys
            .insert(principal.to_owned(), key);
        Ok(())
    }

    pub fn revoke_client_key(&self, principal: &str) {
        if let Some(mut old) = self.state.lock().unwrap().keys.remove(principal) {
            old.fill(0);
        }
    }

    /// Authenticate `req` at time `now_ms` and mint an epoch-bound `SessionContext`.
    pub fn authenticate(
        &self,
        req: &SignedRequest,
        now_ms: u64,
        registry: &SessionRegistry,
    ) -> Result<SessionContext> {
        ensure!(
            !req.principal.trim().is_empty() && req.principal.len() <= 64,
            "invalid principal"
        );
        ensure!(
            !req.nonce.is_empty()
                && req.nonce.len() <= 64
                && req
                    .nonce
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "invalid nonce"
        );

        let delta = req.timestamp_ms.abs_diff(now_ms);
        ensure!(
            delta <= self.max_skew_ms,
            "request timestamp outside window"
        );

        let mut st = self.state.lock().unwrap();
        // Evict expired nonces whose timestamps can no longer pass the skew check.
        while st
            .nonce_order
            .front()
            .is_some_and(|(exp, _, _)| *exp < now_ms)
        {
            if let Some((_, p, n)) = st.nonce_order.pop_front() {
                st.seen_nonces.remove(&(p, n));
            }
        }

        let Some(key) = st.keys.get(&req.principal) else {
            bail!("unauthenticated client");
        };
        let canonical = SignedRequest::canonical_message(
            &req.principal,
            req.timestamp_ms,
            &req.nonce,
            &req.payload,
        );
        let expected = hmac_sha256(key, &canonical);
        ensure!(
            ct_eq(&expected, &req.signature),
            "invalid request signature"
        );

        let nonce_key = (req.principal.clone(), req.nonce.clone());
        ensure!(
            !st.seen_nonces.contains(&nonce_key),
            "replayed request nonce"
        );
        ensure!(
            st.seen_nonces.len() < self.max_tracked_nonces,
            "replay protection cache full"
        );
        let expires_at = req.timestamp_ms.saturating_add(self.max_skew_ms);
        st.seen_nonces.insert(nonce_key);
        st.nonce_order
            .push_back((expires_at, req.principal.clone(), req.nonce.clone()));
        drop(st);

        registry.issue(
            &req.principal,
            AuthSource::Custom("signed_external_request".into()),
        )
    }
}

// ============================================================================
// 3. Outbound SSRF / Private-IP / Cloud-Metadata / Redirect Guard
// ============================================================================

/// Returns true if `ip` is a loopback, private, link-local (including cloud metadata
/// 169.254.169.254), CGNAT, multicast, unspecified, documentation, or IPv4-mapped private IPv6.
pub fn is_blocked_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    v4.is_private() // 10/8, 172.16/12, 192.168/16
        || v4.is_loopback() // 127/8
        || v4.is_link_local() // 169.254/16 (includes AWS/GCP/Azure metadata 169.254.169.254)
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || v4.is_unspecified() // 0.0.0.0
        || a == 0 // 0.0.0.0/8 ("this network")
        || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT 100.64.0.0/10
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 198 && (b == 18 || b == 19)) // Benchmarking 198.18.0.0/15
        || a >= 240 // Reserved 240.0.0.0/4
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let seg = v6.segments();
    v6.is_loopback() // ::1
        || v6.is_unspecified() // ::
        || v6.is_multicast() // ff00::/8
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local (ULA)
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 Documentation
}

/// Outbound URL/endpoint validator enforcing HTTPS-only, host allowlist, public-only resolved IPs,
/// and strict redirect limits (default: 0 redirects).
#[derive(Clone, Debug)]
pub struct EgressGuard {
    allowed_hosts: BTreeSet<String>,
    max_redirects: u8,
}

impl EgressGuard {
    pub fn new(allowed_hosts: impl IntoIterator<Item = String>, max_redirects: u8) -> Self {
        let allowed_hosts = allowed_hosts
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        Self {
            allowed_hosts,
            max_redirects,
        }
    }

    /// Validate a destination URL (and its DNS-resolved target IPs) before connecting, as well as
    /// every redirect hop (`redirect_hop = 0` for the initial request).
    pub fn validate_hop(
        &self,
        url: &str,
        resolved_ips: &[IpAddr],
        redirect_hop: u8,
    ) -> Result<String> {
        ensure!(
            redirect_hop <= self.max_redirects,
            "outbound redirect limit exceeded"
        );
        ensure!(
            url.starts_with("https://"),
            "outbound URL must use https://"
        );
        let rest = &url["https://".len()..];
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        ensure!(!authority.is_empty(), "missing outbound host");
        ensure!(
            !authority.contains('@'),
            "userinfo credentials forbidden in outbound URL"
        );
        let host = if authority.starts_with('[') {
            // Reject raw IPv6 literals unless explicitly listed and non-private.
            authority
                .strip_prefix('[')
                .and_then(|s| s.split(']').next())
                .ok_or_else(|| anyhow::anyhow!("malformed IPv6 host"))?
        } else {
            authority.split(':').next().unwrap_or("")
        }
        .to_ascii_lowercase();
        ensure!(!host.is_empty(), "empty outbound host");
        ensure!(
            host != "localhost" && !host.ends_with(".localhost") && !host.ends_with(".local"),
            "local hostname forbidden for outbound egress"
        );
        ensure!(
            self.allowed_hosts.contains(&host),
            "outbound host not in allowlist"
        );
        ensure!(
            !resolved_ips.is_empty(),
            "missing resolved IP addresses for egress check"
        );
        for &ip in resolved_ips {
            ensure!(
                !is_blocked_egress_ip(ip),
                "outbound IP {ip} blocked by SSRF policy"
            );
        }
        Ok(host)
    }
}

// ============================================================================
// 4. Unified End-to-End Request Deadline & Slow-Backend Cancellation (#19)
// ============================================================================

/// Execute a potentially blocking host/backend closure under a hard wall-clock `deadline`.
/// Returns immediately on timeout without waiting for a wedged backend, guarantees no late
/// success result is delivered to the caller, and signals `cancelled` so cooperative backends
/// can abort early and release resources (#19).
pub fn run_with_hard_deadline<T, F>(deadline: std::time::Instant, work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(Arc<std::sync::atomic::AtomicBool>) -> Result<T> + Send + 'static,
{
    let remaining = deadline
        .checked_duration_since(std::time::Instant::now())
        .ok_or_else(|| anyhow::anyhow!("wall clock timeout"))?;
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancel_worker = Arc::clone(&cancelled);
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("aegis-deadline-work".to_owned())
        .spawn(move || {
            let res = work(cancel_worker);
            let _ = tx.send(res);
        })?;
    match rx.recv_timeout(remaining) {
        Ok(res) => {
            ensure!(std::time::Instant::now() <= deadline, "wall clock timeout");
            res
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            cancelled.store(true, std::sync::atomic::Ordering::Release);
            bail!("wall clock timeout")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            cancelled.store(true, std::sync::atomic::Ordering::Release);
            bail!("bounded host task aborted unexpectedly")
        }
    }
}

// ============================================================================
// 5. Bounded Concurrency Pool, Bounded Queue & Overload Metrics (#20)
// ============================================================================

/// Configuration for in-service bounded concurrency and queueing (#20).
#[derive(Clone, Copy, Debug)]
pub struct ConcurrencyPoolConfig {
    pub max_concurrent: usize,
    pub max_queue_depth: usize,
    pub queue_timeout: std::time::Duration,
}

/// Explicit overload rejection reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OverloadReason {
    QueueFull,
    QueueTimeout,
}

impl core::fmt::Display for OverloadReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OverloadReason::QueueFull => f.write_str("service overloaded: queue full"),
            OverloadReason::QueueTimeout => f.write_str("service overloaded: queue timeout"),
        }
    }
}

impl std::error::Error for OverloadReason {}

/// Snapshot of concurrency pool utilization and overload metrics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConcurrencyMetrics {
    pub in_flight: usize,
    pub queued: usize,
    pub max_observed_in_flight: usize,
    pub max_observed_queued: usize,
    pub accepted: u64,
    pub completed: u64,
    pub rejected_queue_full: u64,
    pub rejected_queue_timeout: u64,
}

struct PoolState {
    config: ConcurrencyPoolConfig,
    in_flight: usize,
    queued: usize,
    max_observed_in_flight: usize,
    max_observed_queued: usize,
    accepted: u64,
    completed: u64,
    rejected_queue_full: u64,
    rejected_queue_timeout: u64,
}

/// RAII concurrency permit releasing its slot and waking a queued waiter on drop
/// (including error, client disconnect, or unwind paths).
pub struct PoolPermit {
    inner: Arc<(Mutex<PoolState>, std::sync::Condvar)>,
}

impl Drop for PoolPermit {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.inner;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight = st.in_flight.saturating_sub(1);
        st.completed = st.completed.saturating_add(1);
        cvar.notify_one();
    }
}

/// Thread-safe bounded concurrency + bounded waiting queue controller (#20).
#[derive(Clone)]
pub struct BoundedConcurrencyPool {
    inner: Arc<(Mutex<PoolState>, std::sync::Condvar)>,
}

impl BoundedConcurrencyPool {
    pub fn new(config: ConcurrencyPoolConfig) -> Result<Self> {
        ensure!(config.max_concurrent > 0, "max_concurrent must be > 0");
        Ok(Self {
            inner: Arc::new((
                Mutex::new(PoolState {
                    config,
                    in_flight: 0,
                    queued: 0,
                    max_observed_in_flight: 0,
                    max_observed_queued: 0,
                    accepted: 0,
                    completed: 0,
                    rejected_queue_full: 0,
                    rejected_queue_timeout: 0,
                }),
                std::sync::Condvar::new(),
            )),
        })
    }

    pub fn acquire(&self) -> std::result::Result<PoolPermit, OverloadReason> {
        let (lock, cvar) = &*self.inner;
        let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = st.config;

        if st.in_flight < cfg.max_concurrent {
            st.in_flight += 1;
            st.accepted += 1;
            if st.in_flight > st.max_observed_in_flight {
                st.max_observed_in_flight = st.in_flight;
            }
            return Ok(PoolPermit {
                inner: Arc::clone(&self.inner),
            });
        }

        if cfg.max_queue_depth == 0 || st.queued >= cfg.max_queue_depth {
            st.rejected_queue_full += 1;
            return Err(OverloadReason::QueueFull);
        }

        st.queued += 1;
        if st.queued > st.max_observed_queued {
            st.max_observed_queued = st.queued;
        }
        let deadline = std::time::Instant::now() + cfg.queue_timeout;
        loop {
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                st.queued = st.queued.saturating_sub(1);
                st.rejected_queue_timeout += 1;
                return Err(OverloadReason::QueueTimeout);
            };
            let (guard, wait_res) = cvar
                .wait_timeout(st, remaining)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
            if st.in_flight < cfg.max_concurrent {
                st.queued = st.queued.saturating_sub(1);
                st.in_flight += 1;
                st.accepted += 1;
                if st.in_flight > st.max_observed_in_flight {
                    st.max_observed_in_flight = st.in_flight;
                }
                return Ok(PoolPermit {
                    inner: Arc::clone(&self.inner),
                });
            }
            if wait_res.timed_out() {
                st.queued = st.queued.saturating_sub(1);
                st.rejected_queue_timeout += 1;
                return Err(OverloadReason::QueueTimeout);
            }
        }
    }

    pub fn metrics(&self) -> ConcurrencyMetrics {
        let (lock, _) = &*self.inner;
        let st = lock.lock().unwrap_or_else(|e| e.into_inner());
        ConcurrencyMetrics {
            in_flight: st.in_flight,
            queued: st.queued,
            max_observed_in_flight: st.max_observed_in_flight,
            max_observed_queued: st.max_observed_queued,
            accepted: st.accepted,
            completed: st.completed,
            rejected_queue_full: st.rejected_queue_full,
            rejected_queue_timeout: st.rejected_queue_timeout,
        }
    }
}
