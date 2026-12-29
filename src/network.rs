//! Trusted Network primitive (M3 / F02): catalog-scoped outbound calls backed by an in-memory
//! transport stand-in and gated by request-scoped information flow control.

use crate::flow::{Sink, Source};
use anyhow::{Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Recorded outbound network call observed by the trusted backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkCallRecord {
    pub tenant: String,
    pub catalog_name: String,
    pub sink: Sink,
    pub request: Vec<u8>,
    pub sources: BTreeSet<Source>,
}

/// Trusted network adapter. Only invoked after capability, flow, and budget checks pass.
pub trait NetworkBackend: Sync {
    fn call(&self, record: NetworkCallRecord) -> Result<Vec<u8>>;
}

/// In-memory stand-in transport for deterministic testing without external network I/O.
#[derive(Default)]
pub struct MemoryNetworkBackend {
    responses: Mutex<BTreeMap<String, Vec<u8>>>,
    calls: Mutex<Vec<NetworkCallRecord>>,
}

impl MemoryNetworkBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a canned response body for a catalog operation name.
    pub fn register_response(&self, catalog_name: &str, response: Vec<u8>) {
        self.responses
            .lock()
            .unwrap()
            .insert(catalog_name.to_owned(), response);
    }

    /// Snapshot of all calls that actually reached the backend.
    pub fn calls(&self) -> Vec<NetworkCallRecord> {
        self.calls.lock().unwrap().clone()
    }
}

impl NetworkBackend for MemoryNetworkBackend {
    fn call(&self, record: NetworkCallRecord) -> Result<Vec<u8>> {
        let name = record.catalog_name.clone();
        self.calls.lock().unwrap().push(record);
        match self.responses.lock().unwrap().get(&name) {
            Some(resp) => Ok(resp.clone()),
            None => bail!("no mock response registered for network operation"),
        }
    }
}

// ============================================================================
// Guarded Real Network Adapter: DNS-Pinned EgressGuard, Redirects & TLS (#17)
// ============================================================================

#[cfg(not(target_os = "hermit"))]
pub use guarded::{
    GuardedDialer, GuardedHttpConfig, GuardedHttpNetworkAdapter, HostResolver, PeerTlsCertificate,
    ReadWriteStream, SystemHostResolver, TlsHandshakeCheck,
};

#[cfg(not(target_os = "hermit"))]
mod guarded {
    use super::{NetworkBackend, NetworkCallRecord};
    use crate::defense::EgressGuard;
    use anyhow::{Result, ensure};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
    use std::time::{Duration, Instant};

    /// Parsed peer TLS certificate metadata presented during a TLS handshake.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct PeerTlsCertificate {
        pub chain_valid: bool,
        pub not_expired: bool,
        pub san_dns_names: Vec<String>,
    }

    /// Strict TLS certificate and hostname verifier required for every outbound HTTPS hop (#17).
    #[derive(Clone, Copy, Debug)]
    pub struct TlsHandshakeCheck;

    impl TlsHandshakeCheck {
        pub fn verify(expected_host: &str, cert: &PeerTlsCertificate) -> Result<()> {
            ensure!(cert.chain_valid, "TLS certificate chain validation failed");
            ensure!(cert.not_expired, "TLS certificate expired or not yet valid");
            let expected = expected_host.to_ascii_lowercase();
            let host_matches = cert
                .san_dns_names
                .iter()
                .any(|san| tls_hostname_matches(&expected, &san.to_ascii_lowercase()));
            ensure!(
                host_matches,
                "TLS certificate hostname mismatch for '{expected}'"
            );
            Ok(())
        }
    }

    fn tls_hostname_matches(host: &str, pattern: &str) -> bool {
        if host == pattern {
            return true;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            // RFC 6125: wildcard matches exactly one left-most label and requires >= 2 trailing labels.
            if suffix.contains('.')
                && let Some(prefix) = host.strip_suffix(suffix)
                && let Some(label) = prefix.strip_suffix('.')
            {
                return !label.is_empty() && !label.contains('.');
            }
        }
        false
    }

    /// Resolves `(host, port)` into concrete IP addresses before `EgressGuard` validation.
    pub trait HostResolver: Send + Sync {
        fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>>;
    }

    /// Standard OS DNS resolver (`ToSocketAddrs`).
    pub struct SystemHostResolver;

    impl HostResolver for SystemHostResolver {
        fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>> {
            let ips: Vec<IpAddr> = (host, port).to_socket_addrs()?.map(|sa| sa.ip()).collect();
            ensure!(!ips.is_empty(), "DNS resolution returned no addresses");
            Ok(ips)
        }
    }

    /// Transport dialer invoked ONLY AFTER `EgressGuard::validate_hop` approves `(host, ip)`.
    /// Implementations must connect to the pinned `addr` (never re-resolving DNS) and perform
    /// TLS handshake verification before sending request bytes.
    pub trait GuardedDialer: Send + Sync {
        fn connect_and_verify_tls(
            &self,
            addr: SocketAddr,
            expected_host: &str,
            timeout: Duration,
        ) -> Result<(Box<dyn ReadWriteStream>, PeerTlsCertificate)>;
    }

    pub trait ReadWriteStream: Read + Write + Send {}
    impl ReadWriteStream for TcpStream {}

    /// Configuration for `GuardedHttpNetworkAdapter`.
    #[derive(Clone, Debug)]
    pub struct GuardedHttpConfig {
        pub timeout: Duration,
        pub max_response_bytes: usize,
        pub max_redirects: u8,
    }

    impl Default for GuardedHttpConfig {
        fn default() -> Self {
            Self {
                timeout: Duration::from_secs(5),
                max_response_bytes: 65536,
                max_redirects: 0,
            }
        }
    }

    /// Host-side outbound network adapter enforcing:
    /// 1. `EgressGuard` (HTTPS-only, allowlisted hosts, public-only resolved IPs) on initial request
    ///    and every redirect hop;
    /// 2. Pinned-IP connection (preventing DNS rebinding);
    /// 3. Mandatory TLS certificate & hostname verification before sending request bytes;
    /// 4. Strict redirect hop cap, end-to-end deadline timeout, and bounded response size.
    pub struct GuardedHttpNetworkAdapter {
        guard: EgressGuard,
        config: GuardedHttpConfig,
        resolver: Box<dyn HostResolver>,
        dialer: Box<dyn GuardedDialer>,
    }

    impl GuardedHttpNetworkAdapter {
        pub fn new(
            guard: EgressGuard,
            config: GuardedHttpConfig,
            resolver: Box<dyn HostResolver>,
            dialer: Box<dyn GuardedDialer>,
        ) -> Self {
            Self {
                guard,
                config,
                resolver,
                dialer,
            }
        }

        fn parse_https_url(url: &str) -> Result<(String, u16, String)> {
            ensure!(
                url.starts_with("https://"),
                "outbound URL must use https://"
            );
            let rest = &url["https://".len()..];
            let (authority, path_and_query) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, "/"),
            };
            ensure!(!authority.is_empty(), "missing outbound host");
            ensure!(
                !authority.contains('@'),
                "userinfo credentials forbidden in outbound URL"
            );
            let (host, port) = if let Some(h) = authority.strip_prefix('[') {
                let (ipv6, after) = h
                    .split_once(']')
                    .ok_or_else(|| anyhow::anyhow!("malformed IPv6 authority"))?;
                let port = if let Some(p) = after.strip_prefix(':') {
                    p.parse::<u16>()?
                } else {
                    443
                };
                (ipv6.to_ascii_lowercase(), port)
            } else if let Some((h, p)) = authority.split_once(':') {
                (h.to_ascii_lowercase(), p.parse::<u16>()?)
            } else {
                (authority.to_ascii_lowercase(), 443)
            };
            ensure!(!host.is_empty(), "empty outbound host");
            Ok((host, port, path_and_query.to_owned()))
        }

        fn execute_hop(
            &self,
            url: &str,
            body: &[u8],
            hop: u8,
            deadline: Instant,
        ) -> Result<HopOutcome> {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| anyhow::anyhow!("outbound network request timed out"))?;
            let (host, port, path) = Self::parse_https_url(url)?;
            let resolved_ips = self.resolver.resolve(&host, port)?;
            // Validate URL + ALL resolved IPs + redirect hop count BEFORE connecting.
            let validated_host = self.guard.validate_hop(url, &resolved_ips, hop)?;
            let pinned_addr = SocketAddr::new(resolved_ips[0], port);

            let (mut stream, peer_cert) =
                self.dialer
                    .connect_and_verify_tls(pinned_addr, &validated_host, remaining)?;
            // Mandatory TLS certificate & hostname verification BEFORE transmitting request bytes.
            TlsHandshakeCheck::verify(&validated_host, &peer_cert)?;

            let req_head = format!(
                "POST {path} HTTP/1.1\r\nHost: {validated_host}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(req_head.as_bytes())?;
            stream.write_all(body)?;
            stream.flush()?;

            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            ensure!(
                reader.read_line(&mut status_line)? > 0,
                "empty upstream HTTP response"
            );
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .ok_or_else(|| anyhow::anyhow!("malformed upstream HTTP status line"))?
                .parse()?;

            let mut location: Option<String> = None;
            let mut content_length: Option<usize> = None;
            let mut header_count = 0usize;
            loop {
                ensure!(
                    Instant::now() <= deadline,
                    "outbound network request timed out"
                );
                let mut line = String::new();
                let n = reader.read_line(&mut line)?;
                if n == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                header_count += 1;
                ensure!(header_count <= 64, "too many upstream response headers");
                if let Some((name, value)) = trimmed.split_once(':') {
                    if name.eq_ignore_ascii_case("location") {
                        location = Some(value.trim().to_owned());
                    } else if name.eq_ignore_ascii_case("content-length") {
                        let len = value.trim().parse::<usize>()?;
                        ensure!(
                            len <= self.config.max_response_bytes,
                            "upstream response exceeds max_response_bytes"
                        );
                        content_length = Some(len);
                    }
                }
            }

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let next_url =
                    location.ok_or_else(|| anyhow::anyhow!("redirect missing Location header"))?;
                return Ok(HopOutcome::Redirect(next_url));
            }

            let max_bytes = self.config.max_response_bytes;
            let mut resp_body = Vec::new();
            if let Some(len) = content_length {
                resp_body.resize(len, 0);
                reader.read_exact(&mut resp_body)?;
            } else {
                let mut limited = reader.take((max_bytes as u64) + 1);
                limited.read_to_end(&mut resp_body)?;
                ensure!(
                    resp_body.len() <= max_bytes,
                    "upstream response exceeds max_response_bytes"
                );
            }
            ensure!(
                Instant::now() <= deadline,
                "outbound network request timed out"
            );
            Ok(HopOutcome::Response(resp_body))
        }
    }

    enum HopOutcome {
        Response(Vec<u8>),
        Redirect(String),
    }

    impl NetworkBackend for GuardedHttpNetworkAdapter {
        fn call(&self, record: NetworkCallRecord) -> Result<Vec<u8>> {
            let deadline = Instant::now() + self.config.timeout;
            let mut current_url = record.sink.destination;
            let mut hop: u8 = 0;
            loop {
                match self.execute_hop(&current_url, &record.request, hop, deadline)? {
                    HopOutcome::Response(bytes) => return Ok(bytes),
                    HopOutcome::Redirect(next_url) => {
                        hop = hop
                            .checked_add(1)
                            .ok_or_else(|| anyhow::anyhow!("redirect hop overflow"))?;
                        ensure!(
                            hop <= self.config.max_redirects,
                            "outbound redirect limit exceeded"
                        );
                        current_url = next_url;
                    }
                }
            }
        }
    }
}
