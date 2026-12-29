//! Trusted structured HTTP request/response primitive (ABI v3) and minimal local HTTP/1.1 gateway.
//!
//! Security boundary:
//! - The host owns socket I/O, HTTP framing, route allowlist enforcement, and body bounds.
//! - Untrusted Wasm guests never receive raw sockets, arbitrary headers, or raw bearer tokens.
//! - A response staged via `aegis_http_respond` is delivered only after the guest returns `0`
//!   and the grant passes its post-execution `time_left()` check (fail-closed).

use crate::policy::{HttpMethod, MAX_HTTP_IO_BYTES};
use anyhow::{Result, bail, ensure};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

pub const MAX_HTTP_QUERY_BYTES: usize = 4096;
pub const MAX_HTTP_PATH_BYTES: usize = 256;

/// Structured HTTP audit entry written before a successful response is delivered (#14).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpAuditRecord {
    pub tenant: String,
    pub subject: Option<String>,
    pub method: HttpMethod,
    pub path: String,
    pub status: u16,
    pub host_calls_used: u32,
    pub outcome: String,
}

/// Host-side audit sink for HTTP gateway requests (#14).
/// When attached via `HttpGatewayServer::with_audit`, audit persistence must succeed
/// BEFORE a successful response is written to the client socket (fail-closed I06 semantics).
pub trait HttpAuditSink: Sync {
    fn record(&self, entry: HttpAuditRecord) -> Result<()>;
}

/// In-memory HTTP audit sink with deterministic fault injection for testing.
#[derive(Default)]
pub struct MemoryHttpAuditSink {
    entries: Mutex<Vec<HttpAuditRecord>>,
    fail: AtomicBool,
}

impl MemoryHttpAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_failing(&self, failing: bool) {
        self.fail.store(failing, Ordering::SeqCst);
    }

    pub fn records(&self) -> Vec<HttpAuditRecord> {
        self.entries.lock().unwrap().clone()
    }
}

impl HttpAuditSink for MemoryHttpAuditSink {
    fn record(&self, entry: HttpAuditRecord) -> Result<()> {
        if self.fail.load(Ordering::SeqCst) {
            bail!("simulated http audit sink failure");
        }
        self.entries.lock().unwrap().push(entry);
        Ok(())
    }
}

/// Validated structured HTTP request passed into a trusted `Grant::handle_http` call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub path: String,
    pub query: String,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn new(
        method: HttpMethod,
        path: impl Into<String>,
        query: impl Into<String>,
        body: Vec<u8>,
    ) -> Result<Self> {
        let path = path.into();
        let query = query.into();
        ensure!(
            !path.is_empty()
                && path.len() <= MAX_HTTP_PATH_BYTES
                && path.starts_with('/')
                && !path.contains("..")
                && !path
                    .bytes()
                    .any(|b| b < 0x21 || b == 0x7f || matches!(b, b'?' | b'#')),
            "invalid http request path"
        );
        ensure!(
            query.len() <= MAX_HTTP_QUERY_BYTES && !query.bytes().any(|b| b < 0x20 || b == 0x7f),
            "invalid http request query"
        );
        ensure!(
            body.len() <= MAX_HTTP_IO_BYTES,
            "http request body exceeds hard limit"
        );
        Ok(Self {
            method,
            path,
            query,
            body,
        })
    }
}

/// Candidate structured HTTP response staged by the guest and verified by the trusted host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Per-execution trusted exchange holding the immutable request and at-most-once response slot.
pub(crate) struct HttpExchange {
    request: HttpRequest,
    max_response_bytes: usize,
    response: Option<HttpResponse>,
}

impl HttpExchange {
    pub(crate) fn new(request: HttpRequest, max_response_bytes: usize) -> Self {
        Self {
            request,
            max_response_bytes,
            response: None,
        }
    }

    pub(crate) fn method_bytes(&self) -> &'static [u8] {
        self.request.method.as_str().as_bytes()
    }

    pub(crate) fn path_bytes(&self) -> &[u8] {
        self.request.path.as_bytes()
    }

    pub(crate) fn query_bytes(&self) -> &[u8] {
        self.request.query.as_bytes()
    }

    pub(crate) fn body_bytes(&self) -> &[u8] {
        &self.request.body
    }

    pub(crate) fn stage_response(&mut self, status: i32, body: Vec<u8>) -> Result<()> {
        ensure!(
            self.response.is_none(),
            "http response already submitted for this request"
        );
        ensure!(
            (200..=599).contains(&status),
            "http response status out of allowed range"
        );
        ensure!(
            body.len() <= self.max_response_bytes,
            "http response body exceeds policy limit"
        );
        self.response = Some(HttpResponse {
            status: status as u16,
            body,
        });
        Ok(())
    }

    pub(crate) fn take_response(self) -> Result<HttpResponse> {
        self.response
            .ok_or_else(|| anyhow::anyhow!("guest exited without submitting an http response"))
    }
}

/// Execution diagnostics for an ABI v3 structured HTTP request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpRunStats {
    pub response: HttpResponse,
    pub fuel_consumed: u64,
    pub memory_bytes: usize,
    pub host_calls_used: u32,
}

#[cfg(not(target_os = "hermit"))]
pub mod gateway {
    //! Minimal trusted HTTP/1.1 gateway built solely on `std::net` (zero extra dependencies).
    //! Enforces header bounds, route allowlist, and request body limits before instantiating Wasm.

    use super::{
        HttpAuditRecord, HttpAuditSink, HttpRequest, HttpResponse, MAX_HTTP_PATH_BYTES,
        MAX_HTTP_QUERY_BYTES,
    };
    use crate::clock::{ClockBackend, SystemClock};
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    use crate::data::DataBackend;
    use crate::identity::{AuthSource, SubjectSessionResolver};
    #[cfg(feature = "network")]
    use crate::network::NetworkBackend;
    use crate::policy::{HttpMethod, HttpRouteAuth, MAX_HTTP_IO_BYTES};
    #[cfg(feature = "secrets")]
    use crate::secret::SecretBackend;
    #[cfg(feature = "storage")]
    use crate::storage::StorageBackend;
    use crate::{Grant, Manifest, Order};
    use anyhow::{Result, bail, ensure};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::Instant;

    const MAX_HEADER_BYTES: usize = 8192;
    const MAX_HEADER_LINES: usize = 64;

    fn reason_phrase(status: u16) -> &'static str {
        match status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            413 => "Payload Too Large",
            422 => "Unprocessable Entity",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => "Status",
        }
    }

    fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<()> {
        let header = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp.status,
            reason_phrase(resp.status),
            resp.body.len()
        );
        stream.write_all(header.as_bytes())?;
        if resp.status != 204 && !resp.body.is_empty() {
            stream.write_all(&resp.body)?;
        }
        stream.flush()?;
        Ok(())
    }

    struct ParsedHttpRequest {
        request: HttpRequest,
        auth_token: Option<String>,
    }

    enum ParseOutcome {
        Request(ParsedHttpRequest),
        Reject(u16, &'static str),
    }

    fn parse_auth_header(value: &str) -> Option<String> {
        let trimmed = value.trim();
        let (scheme, token) = trimmed.split_once(' ')?;
        if scheme.eq_ignore_ascii_case("Token") || scheme.eq_ignore_ascii_case("Bearer") {
            let tok = token.trim();
            if !tok.is_empty() && tok.len() <= 2048 {
                return Some(tok.to_owned());
            }
        }
        None
    }

    fn parse_http_request(stream: &mut TcpStream, max_body_bytes: usize) -> Result<ParseOutcome> {
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        let mut total_header_bytes = 0usize;

        let n = reader.read_line(&mut request_line)?;
        if n == 0 {
            bail!("empty http connection");
        }
        total_header_bytes += n;
        if total_header_bytes > MAX_HEADER_BYTES {
            return Ok(ParseOutcome::Reject(400, "request line too long"));
        }

        let parts: Vec<&str> = request_line
            .trim_end_matches(['\r', '\n'])
            .split(' ')
            .collect();
        if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
            return Ok(ParseOutcome::Reject(400, "malformed request line"));
        }

        let Some(method) = HttpMethod::parse_str(parts[0]) else {
            return Ok(ParseOutcome::Reject(405, "unsupported method"));
        };

        let target = parts[1];
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target, ""),
        };
        if path.len() > MAX_HTTP_PATH_BYTES || query.len() > MAX_HTTP_QUERY_BYTES {
            return Ok(ParseOutcome::Reject(400, "target too long"));
        }

        let mut content_length: usize = 0;
        let mut saw_content_length = false;
        let mut auth_token: Option<String> = None;
        let mut header_count = 0usize;

        loop {
            let mut line = String::new();
            let read = reader.read_line(&mut line)?;
            if read == 0 {
                return Ok(ParseOutcome::Reject(400, "unexpected eof in headers"));
            }
            total_header_bytes += read;
            if total_header_bytes > MAX_HEADER_BYTES {
                return Ok(ParseOutcome::Reject(400, "headers too large"));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            header_count += 1;
            if header_count > MAX_HEADER_LINES {
                return Ok(ParseOutcome::Reject(400, "too many headers"));
            }
            let Some((name, value)) = trimmed.split_once(':') else {
                return Ok(ParseOutcome::Reject(400, "malformed header"));
            };
            if name.eq_ignore_ascii_case("transfer-encoding") {
                return Ok(ParseOutcome::Reject(400, "chunked transfer unsupported"));
            }
            if name.eq_ignore_ascii_case("authorization") {
                auth_token = parse_auth_header(value);
            }
            if name.eq_ignore_ascii_case("content-length") {
                if saw_content_length {
                    return Ok(ParseOutcome::Reject(400, "duplicate content-length"));
                }
                saw_content_length = true;
                let Ok(len) = value.trim().parse::<usize>() else {
                    return Ok(ParseOutcome::Reject(400, "invalid content-length"));
                };
                if len > max_body_bytes || len > MAX_HTTP_IO_BYTES {
                    return Ok(ParseOutcome::Reject(413, "payload too large"));
                }
                content_length = len;
            }
        }

        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body)?;
        }

        match HttpRequest::new(method, path, query, body) {
            Ok(request) => Ok(ParseOutcome::Request(ParsedHttpRequest {
                request,
                auth_token,
            })),
            Err(_) => Ok(ParseOutcome::Reject(400, "invalid request target")),
        }
    }

    /// Minimal trusted single-tenant HTTP/1.1 gateway binding one policy and guest Wasm module.
    pub struct HttpGatewayServer<'a> {
        listener: TcpListener,
        policy: &'a Manifest,
        tenant: &'a str,
        wasm: &'a [u8],
        orders: &'a [Order],
        #[cfg(all(feature = "data", not(target_os = "hermit")))]
        data: Option<&'a dyn DataBackend>,
        #[cfg(feature = "storage")]
        storage: Option<&'a dyn StorageBackend>,
        #[cfg(feature = "network")]
        network: Option<&'a dyn NetworkBackend>,
        #[cfg(feature = "secrets")]
        secrets: Option<&'a dyn SecretBackend>,
        #[cfg(feature = "secrets")]
        token_issuer: Option<&'a str>,
        clock: Option<&'a dyn ClockBackend>,
        audit: Option<&'a dyn HttpAuditSink>,
        session_resolver: Option<&'a dyn SubjectSessionResolver>,
        concurrency: Option<&'a crate::defense::BoundedConcurrencyPool>,
    }

    impl<'a> HttpGatewayServer<'a> {
        /// Bind the in-process HTTP gateway in explicit `Development` mode (rejecting `compute.isolate: true`).
        /// Production deployments must call `bind_with_mode(..., DeploymentMode::Production)` (which fails
        /// closed unless an isolated worker/VM boundary is used).
        pub fn bind(
            addr: &str,
            policy: &'a Manifest,
            tenant: &'a str,
            wasm: &'a [u8],
            orders: &'a [Order],
        ) -> Result<Self> {
            Self::bind_with_mode(
                addr,
                policy,
                tenant,
                wasm,
                orders,
                crate::isolation::DeploymentMode::Development,
            )
        }

        pub fn bind_with_mode(
            addr: &str,
            policy: &'a Manifest,
            tenant: &'a str,
            wasm: &'a [u8],
            orders: &'a [Order],
            mode: crate::isolation::DeploymentMode,
        ) -> Result<Self> {
            ensure!(
                policy.uses_http(),
                "manifest does not authorize http gateway"
            );
            crate::isolation::validate_startup_isolation(
                mode,
                crate::isolation::EntrypointKind::InProcessHttpGateway,
                policy,
                crate::isolation::current_platform_support(),
            )?;
            ensure!(!tenant.trim().is_empty(), "missing tenant");
            crate::abi::validate(policy, wasm)?;
            let listener = TcpListener::bind(addr)?;
            Ok(Self {
                listener,
                policy,
                tenant,
                wasm,
                orders,
                #[cfg(all(feature = "data", not(target_os = "hermit")))]
                data: None,
                #[cfg(feature = "storage")]
                storage: None,
                #[cfg(feature = "network")]
                network: None,
                #[cfg(feature = "secrets")]
                secrets: None,
                #[cfg(feature = "secrets")]
                token_issuer: None,
                clock: None,
                audit: None,
                session_resolver: None,
                concurrency: None,
            })
        }

        #[cfg(all(feature = "data", not(target_os = "hermit")))]
        pub fn with_data(mut self, data: &'a dyn DataBackend) -> Self {
            self.data = Some(data);
            self
        }

        #[cfg(feature = "storage")]
        pub fn with_storage(mut self, storage: &'a dyn StorageBackend) -> Self {
            self.storage = Some(storage);
            self
        }

        #[cfg(feature = "network")]
        pub fn with_network(mut self, network: &'a dyn NetworkBackend) -> Self {
            self.network = Some(network);
            self
        }

        #[cfg(feature = "secrets")]
        pub fn with_secrets(mut self, secrets: &'a dyn SecretBackend) -> Self {
            self.secrets = Some(secrets);
            self
        }

        #[cfg(feature = "secrets")]
        pub fn with_token_issuer(mut self, issuer: &'a str) -> Self {
            self.token_issuer = Some(issuer);
            self
        }

        pub fn with_clock(mut self, clock: &'a dyn ClockBackend) -> Self {
            self.clock = Some(clock);
            self
        }

        /// Attach a fail-closed HTTP audit sink (#14). When set, audit persistence must succeed
        /// BEFORE a successful HTTP response is delivered to the client.
        pub fn with_audit(mut self, audit: &'a dyn HttpAuditSink) -> Self {
            self.audit = Some(audit);
            self
        }

        /// Attach a unified session binding & revocation resolver (#15). When set, every
        /// authenticated HTTP subject must hold an active binding for `self.tenant` and is
        /// continuously verified via `Grant::with_session` during execution.
        pub fn with_session_resolver(mut self, resolver: &'a dyn SubjectSessionResolver) -> Self {
            self.session_resolver = Some(resolver);
            self
        }

        /// Attach a bounded concurrency & queue overload controller (#20).
        pub fn with_concurrency_pool(
            mut self,
            pool: &'a crate::defense::BoundedConcurrencyPool,
        ) -> Self {
            self.concurrency = Some(pool);
            self
        }

        pub fn local_addr(&self) -> Result<SocketAddr> {
            Ok(self.listener.local_addr()?)
        }

        /// Handle a single incoming HTTP connection and return whether a Wasm guest executed.
        pub fn serve_one(&self) -> Result<bool> {
            let (mut stream, _) = self.listener.accept()?;
            let _pool_permit = if let Some(pool) = self.concurrency {
                match pool.acquire() {
                    Ok(permit) => Some(permit),
                    Err(_) => {
                        let resp = HttpResponse {
                            status: 503,
                            body: br#"{"error":"overloaded"}"#.to_vec(),
                        };
                        let _ = write_http_response(&mut stream, &resp);
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(20)));
                        let mut drain = [0u8; 512];
                        let _ = stream.read(&mut drain);
                        return Ok(false);
                    }
                }
            } else {
                None
            };
            let timeout = self.policy.timeout();
            let req_deadline = Instant::now() + timeout;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));

            let parsed = parse_http_request(&mut stream, self.policy.http_max_request_bytes())?;
            let ParsedHttpRequest {
                request: req,
                auth_token,
            } = match parsed {
                ParseOutcome::Request(parsed) => parsed,
                ParseOutcome::Reject(status, msg) => {
                    let body = format!("{{\"error\":\"{msg}\"}}").into_bytes();
                    let _ = write_http_response(&mut stream, &HttpResponse { status, body });
                    return Ok(false);
                }
            };

            let Some(route) = self.policy.http_route_policy(req.method, &req.path) else {
                let resp = HttpResponse {
                    status: 404,
                    body: br#"{"error":"route_not_allowed"}"#.to_vec(),
                };
                let _ = write_http_response(&mut stream, &resp);
                return Ok(false);
            };

            let mut subject = None;
            match route.auth {
                HttpRouteAuth::Public => {}
                HttpRouteAuth::Required => {
                    let Some(tok) = auth_token.as_deref() else {
                        let resp = HttpResponse {
                            status: 401,
                            body: br#"{"errors":{"token":["is missing"]}}"#.to_vec(),
                        };
                        let _ = write_http_response(&mut stream, &resp);
                        return Ok(false);
                    };
                    #[cfg(feature = "secrets")]
                    {
                        let now_ms = match self.clock {
                            Some(c) => c.now_ms()?,
                            None => SystemClock.now_ms()?,
                        };
                        let verified = self
                            .secrets
                            .zip(self.token_issuer)
                            .ok_or_else(|| anyhow::anyhow!("auth backend unavailable"))
                            .and_then(|(s, issuer)| {
                                s.verify_token(self.tenant, issuer, tok, now_ms)
                            });
                        match verified {
                            Ok(ctx) => {
                                if !route.allows_roles(ctx.roles()) {
                                    let resp = HttpResponse {
                                        status: 403,
                                        body: br#"{"errors":{"role":["forbidden"]}}"#.to_vec(),
                                    };
                                    let _ = write_http_response(&mut stream, &resp);
                                    return Ok(false);
                                }
                                subject = Some(ctx);
                            }
                            Err(_) => {
                                let resp = HttpResponse {
                                    status: 401,
                                    body: br#"{"errors":{"token":["is invalid"]}}"#.to_vec(),
                                };
                                let _ = write_http_response(&mut stream, &resp);
                                return Ok(false);
                            }
                        }
                    }
                    #[cfg(not(feature = "secrets"))]
                    {
                        let _ = tok;
                        let resp = HttpResponse {
                            status: 401,
                            body: br#"{"errors":{"token":["is invalid"]}}"#.to_vec(),
                        };
                        let _ = write_http_response(&mut stream, &resp);
                        return Ok(false);
                    }
                }
                HttpRouteAuth::Optional => {
                    if let Some(tok) = auth_token.as_deref() {
                        #[cfg(feature = "secrets")]
                        {
                            let now_ms = match self.clock {
                                Some(c) => c.now_ms()?,
                                None => SystemClock.now_ms()?,
                            };
                            let verified = self
                                .secrets
                                .zip(self.token_issuer)
                                .ok_or_else(|| anyhow::anyhow!("auth backend unavailable"))
                                .and_then(|(s, issuer)| {
                                    s.verify_token(self.tenant, issuer, tok, now_ms)
                                });
                            match verified {
                                Ok(ctx) => subject = Some(ctx),
                                Err(_) => {
                                    let resp = HttpResponse {
                                        status: 401,
                                        body: br#"{"errors":{"token":["is invalid"]}}"#.to_vec(),
                                    };
                                    let _ = write_http_response(&mut stream, &resp);
                                    return Ok(false);
                                }
                            }
                        }
                        #[cfg(not(feature = "secrets"))]
                        {
                            let _ = tok;
                            let resp = HttpResponse {
                                status: 401,
                                body: br#"{"errors":{"token":["is invalid"]}}"#.to_vec(),
                            };
                            let _ = write_http_response(&mut stream, &resp);
                            return Ok(false);
                        }
                    }
                }
            }

            let req_method = req.method;
            let req_path = req.path.clone();
            let subject_id = subject.as_ref().map(|ctx| ctx.subject_id().to_owned());

            let bound_session =
                if let (Some(resolver), Some(ctx)) = (self.session_resolver, subject.as_ref()) {
                    match resolver.resolve_for_tenant(
                        ctx.subject_id(),
                        self.tenant,
                        AuthSource::Custom("http_token".to_owned()),
                    ) {
                        Ok(session) => Some((session, resolver)),
                        Err(_) => {
                            if let Some(audit) = self.audit {
                                let _ = audit.record(HttpAuditRecord {
                                    tenant: self.tenant.to_owned(),
                                    subject: subject_id,
                                    method: req_method,
                                    path: req_path,
                                    status: 401,
                                    host_calls_used: 0,
                                    outcome: "session_revoked".to_owned(),
                                });
                            }
                            let resp = HttpResponse {
                            status: 401,
                            body: br#"{"errors":{"token":["session revoked or tenant mismatch"]}}"#
                                .to_vec(),
                        };
                            let _ = write_http_response(&mut stream, &resp);
                            return Ok(false);
                        }
                    }
                } else {
                    None
                };

            let mut grant =
                Grant::new(self.policy, self.tenant, self.orders)?.with_deadline(req_deadline);
            if let Some((session, resolver)) = bound_session {
                grant = grant.with_session(session, resolver)?;
            }
            if let Some(ctx) = subject {
                grant = grant.with_subject(ctx);
            }
            if let Some(clock) = self.clock {
                grant = grant.with_clock(clock);
            }
            #[cfg(all(feature = "data", not(target_os = "hermit")))]
            if let Some(data) = self.data {
                grant = grant.with_data(data);
            }
            #[cfg(feature = "storage")]
            if let Some(storage) = self.storage {
                grant = grant.with_storage(storage);
            }
            #[cfg(feature = "network")]
            if let Some(network) = self.network {
                grant = grant.with_network(network);
            }
            #[cfg(feature = "secrets")]
            if let Some(secrets) = self.secrets {
                grant = grant.with_secrets(secrets);
            }
            match grant.handle_http(self.wasm, req) {
                Ok(stats) => {
                    if let Some(audit) = self.audit
                        && audit
                            .record(HttpAuditRecord {
                                tenant: self.tenant.to_owned(),
                                subject: subject_id,
                                method: req_method,
                                path: req_path,
                                status: stats.response.status,
                                host_calls_used: stats.host_calls_used,
                                outcome: "ok".to_owned(),
                            })
                            .is_err()
                    {
                        let resp = HttpResponse {
                            status: 503,
                            body: br#"{"error":"audit_unavailable"}"#.to_vec(),
                        };
                        let _ = write_http_response(&mut stream, &resp);
                        return Ok(true);
                    }
                    write_http_response(&mut stream, &stats.response)?;
                    Ok(true)
                }
                Err(err) => {
                    let msg = err.to_string();
                    let (status, body, outcome) =
                        if msg.contains("http response denied by information flow policy") {
                            (
                                403,
                                br#"{"error":"response_flow_denied"}"#.to_vec(),
                                "flow_denied",
                            )
                        } else if msg.contains("wall clock timeout") {
                            (504, br#"{"error":"request_timeout"}"#.to_vec(), "timeout")
                        } else {
                            (500, br#"{"error":"request_failed"}"#.to_vec(), "error")
                        };
                    if let Some(audit) = self.audit {
                        let _ = audit.record(HttpAuditRecord {
                            tenant: self.tenant.to_owned(),
                            subject: subject_id,
                            method: req_method,
                            path: req_path,
                            status,
                            host_calls_used: grant.host_calls_used(),
                            outcome: outcome.to_owned(),
                        });
                    }
                    let resp = HttpResponse { status, body };
                    let _ = write_http_response(&mut stream, &resp);
                    Ok(true)
                }
            }
        }
    }
}
