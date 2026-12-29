//! Trusted Rust HTTP + PostgreSQL 16 host for the #25 RLS-vs-Aegis experiment.
//!
//! Uses only stdlib + `aegis` (zero extra crates, keeping `Cargo.lock` untouched):
//! - Authenticates `X-Aegis-Token` (`tok-alpha` / `tok-beta` / `tok-gamma`) before Wasm runs.
//! - Enforces `Manifest::http_allows` and `Grant::handle_http` over ABI v3 Wasm modules.
//! - Implements `aegis::data::DataBackend` over a persistent PostgreSQL 16 wire-protocol v3
//!   connection (`orders_aegis`, role `aegis_host_app`), binding `tenant` exclusively from
//!   the trusted `Grant` and logging every delivered row to `--observer-log`.

use aegis::data::{DataBackend, DataDeleteOutcome, DataTxOutcome, DataWriteOutcome, ValidatedTxOp};
use aegis::defense::{BoundedConcurrencyPool, ConcurrencyPoolConfig};
use aegis::{DataCollectionPolicy, Grant, HttpMethod, HttpRequest, HttpResponse, Manifest, abi};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn token_to_tenant(token: &str) -> Option<&'static str> {
    match token {
        "tok-alpha" => Some("alpha"),
        "tok-beta" => Some("beta"),
        "tok-gamma" => Some("gamma"),
        _ => None,
    }
}

/// Minimal synchronous PostgreSQL v3 wire-protocol client (trust auth on loopback).
struct PgWireConn {
    stream: TcpStream,
}

impl PgWireConn {
    fn connect(host: &str, port: u16, user: &str, database: &str) -> Result<Self> {
        let mut stream = TcpStream::connect((host, port))
            .with_context(|| format!("connecting to postgres {host}:{port}"))?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;

        // StartupMessage: protocol 3.0 (196608) + user + database + trailing NUL.
        let mut payload = Vec::new();
        payload.extend_from_slice(&196608_i32.to_be_bytes());
        payload.extend_from_slice(b"user\0");
        payload.extend_from_slice(user.as_bytes());
        payload.push(0);
        payload.extend_from_slice(b"database\0");
        payload.extend_from_slice(database.as_bytes());
        payload.push(0);
        payload.push(0);

        let len = (payload.len() + 4) as i32;
        stream.write_all(&len.to_be_bytes())?;
        stream.write_all(&payload)?;
        stream.flush()?;

        let mut conn = Self { stream };
        loop {
            let (tag, body) = conn.read_msg()?;
            match tag {
                b'R' => {
                    ensure!(body.len() >= 4, "short auth message");
                    let code = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                    ensure!(code == 0, "expected trust auth (code 0), got {code}");
                }
                b'S' | b'K' | b'N' => {}
                b'Z' => break,
                b'E' => bail!("postgres startup error: {}", parse_pg_error(&body)),
                other => bail!("unexpected startup tag: {}", other as char),
            }
        }
        Ok(conn)
    }

    fn read_msg(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut hdr = [0u8; 5];
        self.stream.read_exact(&mut hdr)?;
        let tag = hdr[0];
        let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        ensure!(
            (4..=16 * 1024 * 1024).contains(&len),
            "invalid pg msg len {len}"
        );
        let mut body = vec![0u8; (len - 4) as usize];
        self.stream.read_exact(&mut body)?;
        Ok((tag, body))
    }

    fn query_rows(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>> {
        let mut buf = Vec::with_capacity(sql.len() + 6);
        buf.push(b'Q');
        buf.extend_from_slice(&((sql.len() + 5) as i32).to_be_bytes());
        buf.extend_from_slice(sql.as_bytes());
        buf.push(0);
        self.stream.write_all(&buf)?;
        self.stream.flush()?;

        let mut rows = Vec::new();
        let mut err: Option<String> = None;
        loop {
            let (tag, body) = self.read_msg()?;
            match tag {
                b'T' | b'C' | b'I' | b'N' | b'S' => {}
                b'D' => {
                    ensure!(body.len() >= 2, "short DataRow");
                    let ncols = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2;
                    let mut row = Vec::with_capacity(ncols);
                    for _ in 0..ncols {
                        ensure!(pos + 4 <= body.len(), "truncated DataRow col len");
                        let clen = i32::from_be_bytes([
                            body[pos],
                            body[pos + 1],
                            body[pos + 2],
                            body[pos + 3],
                        ]);
                        pos += 4;
                        if clen < 0 {
                            row.push(None);
                        } else {
                            let end = pos + clen as usize;
                            ensure!(end <= body.len(), "truncated DataRow col bytes");
                            row.push(Some(
                                String::from_utf8(body[pos..end].to_vec())
                                    .context("invalid utf8 in pg column")?,
                            ));
                            pos = end;
                        }
                    }
                    rows.push(row);
                }
                b'E' => err = Some(parse_pg_error(&body)),
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(msg) = err {
            bail!("postgres query error: {msg}");
        }
        Ok(rows)
    }
}

fn parse_pg_error(body: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut pos = 0;
    while pos < body.len() && body[pos] != 0 {
        let code = body[pos] as char;
        pos += 1;
        let end = body[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|i| pos + i)
            .unwrap_or(body.len());
        let val = String::from_utf8_lossy(&body[pos..end]);
        if matches!(code, 'S' | 'C' | 'M') {
            parts.push(format!("{code}={val}"));
        }
        pos = (end + 1).min(body.len());
    }
    parts.join(" ")
}

fn validate_safe_ident(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty()
            && s.len() <= 32
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "unsafe identifier"
    );
    Ok(())
}

fn validate_iso_date(s: &str) -> Result<()> {
    let b = s.as_bytes();
    ensure!(
        b.len() == 10
            && b[4] == b'-'
            && b[7] == b'-'
            && b.iter()
                .enumerate()
                .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit()),
        "invalid ISO date"
    );
    Ok(())
}

fn count_plan_scanned(node: &Value) -> u64 {
    let actual = node.get("Actual Rows").and_then(Value::as_u64).unwrap_or(0);
    let removed = node
        .get("Rows Removed by Filter")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let children: u64 = node
        .get("Plans")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(count_plan_scanned).sum())
        .unwrap_or(0);
    actual + removed + children
}

#[derive(Default)]
struct ReqTrace {
    queries: u64,
    delivered_rows: Vec<Value>,
    pg_internal_scanned_rows: u64,
    cross_tenant_violation: bool,
    cross_tenant_rows_delivered: u64,
}

struct PgPool {
    host: String,
    port: u16,
    user: String,
    database: String,
    idle: Mutex<Vec<PgWireConn>>,
}

impl PgPool {
    fn new(host: String, port: u16, user: String, database: String) -> Self {
        Self {
            host,
            port,
            user,
            database,
            idle: Mutex::new(Vec::new()),
        }
    }

    fn checkout(&self) -> Result<PgWireConn> {
        if let Some(conn) = self.idle.lock().unwrap().pop() {
            return Ok(conn);
        }
        PgWireConn::connect(&self.host, self.port, &self.user, &self.database)
    }

    fn checkin(&self, conn: PgWireConn) {
        let mut guard = self.idle.lock().unwrap();
        if guard.len() < 16 {
            guard.push(conn);
        }
    }
}

struct PostgresDataBackend {
    pool: Arc<PgPool>,
    trace_scan: bool,
    active_trace: Mutex<ReqTrace>,
}

impl PostgresDataBackend {
    fn new(pool: Arc<PgPool>, trace_scan: bool) -> Self {
        Self {
            pool,
            trace_scan,
            active_trace: Mutex::new(ReqTrace::default()),
        }
    }

    fn reset_trace(&self) {
        *self.active_trace.lock().unwrap() = ReqTrace::default();
    }

    fn take_trace(&self) -> ReqTrace {
        std::mem::take(&mut *self.active_trace.lock().unwrap())
    }

    fn run_select(&self, sql: &str) -> Result<(Vec<Vec<Option<String>>>, u64)> {
        let mut conn = self.pool.checkout()?;
        let mut scanned = 0;
        if self.trace_scan {
            let explain_sql = format!("EXPLAIN (ANALYZE, FORMAT JSON) {sql}");
            if let Ok(erows) = conn.query_rows(&explain_sql)
                && let Some(Some(raw)) = erows.first().and_then(|r| r.first())
                && let Ok(val) = serde_json::from_str::<Value>(raw)
                && let Some(plan) = val.get(0).and_then(|v| v.get("Plan"))
            {
                scanned = count_plan_scanned(plan);
            }
        }
        let rows = conn.query_rows(sql)?;
        self.pool.checkin(conn);
        Ok((rows, scanned))
    }
}

impl DataBackend for PostgresDataBackend {
    fn get(&self, tenant: &str, collection: &str, id: &str) -> Result<Option<Vec<u8>>> {
        ensure!(collection == "orders", "unknown collection");
        validate_safe_ident(tenant)?;
        let order_id: i32 = match id.parse() {
            Ok(n) if n > 0 => n,
            _ => return Ok(None),
        };
        let sql = format!(
            "SELECT tenant, order_id, order_date::text, cents FROM orders \
             WHERE tenant = '{tenant}' AND order_id = {order_id}"
        );
        let (rows, scanned) = self.run_select(&sql)?;

        let mut trace = self.active_trace.lock().unwrap();
        trace.queries += 1;
        trace.pg_internal_scanned_rows += scanned;

        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let row_tenant = row.first().and_then(|v| v.as_deref()).unwrap_or("");
        let oid: i32 = row
            .get(1)
            .and_then(|v| v.as_deref())
            .unwrap_or("0")
            .parse()?;
        let odate = row.get(2).and_then(|v| v.as_deref()).unwrap_or("");
        let cents: i64 = row
            .get(3)
            .and_then(|v| v.as_deref())
            .unwrap_or("0")
            .parse()?;

        if row_tenant != tenant {
            trace.cross_tenant_violation = true;
            trace.cross_tenant_rows_delivered += 1;
        }
        trace
            .delivered_rows
            .push(json!([row_tenant, oid, odate, cents]));
        drop(trace);

        let obj = json!({
            "order_id": oid,
            "order_date": odate,
            "cents": cents,
        });
        Ok(Some(serde_json::to_vec(&obj)?))
    }

    fn insert(
        &self,
        _tenant: &str,
        _policy: &DataCollectionPolicy,
        _id: &str,
        _owner: Option<&str>,
        _doc: Value,
    ) -> Result<DataWriteOutcome> {
        bail!("orders collection is read-only")
    }

    fn update(
        &self,
        _tenant: &str,
        _policy: &DataCollectionPolicy,
        _id: &str,
        _expected_version: u64,
        _caller_subject: Option<&str>,
        _doc: Value,
    ) -> Result<DataWriteOutcome> {
        bail!("orders collection is read-only")
    }

    fn delete(
        &self,
        _tenant: &str,
        _policy: &DataCollectionPolicy,
        _id: &str,
        _caller_subject: Option<&str>,
    ) -> Result<DataDeleteOutcome> {
        bail!("orders collection is read-only")
    }

    fn query(
        &self,
        tenant: &str,
        collection: &str,
        filters: &[(String, String)],
        limit: usize,
        offset: usize,
    ) -> Result<Vec<u8>> {
        ensure!(collection == "orders", "unknown collection");
        validate_safe_ident(tenant)?;
        let mut where_extra = String::new();
        for (k, v) in filters {
            match k.as_str() {
                "order_date" => {
                    validate_iso_date(v)?;
                    where_extra.push_str(&format!(" AND order_date = '{v}'"));
                }
                _ => bail!("unsupported filter field {k}"),
            }
        }
        let sql = format!(
            "SELECT tenant, order_id, order_date::text, cents FROM orders \
             WHERE tenant = '{tenant}'{where_extra} \
             ORDER BY order_id ASC LIMIT {limit} OFFSET {offset}"
        );
        let (rows, scanned) = self.run_select(&sql)?;

        let mut trace = self.active_trace.lock().unwrap();
        trace.queries += 1;
        trace.pg_internal_scanned_rows += scanned;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let row_tenant = row.first().and_then(|v| v.as_deref()).unwrap_or("");
            let oid: i32 = row
                .get(1)
                .and_then(|v| v.as_deref())
                .unwrap_or("0")
                .parse()?;
            let odate = row.get(2).and_then(|v| v.as_deref()).unwrap_or("");
            let cents: i64 = row
                .get(3)
                .and_then(|v| v.as_deref())
                .unwrap_or("0")
                .parse()?;
            if row_tenant != tenant {
                trace.cross_tenant_violation = true;
                trace.cross_tenant_rows_delivered += 1;
            }
            trace
                .delivered_rows
                .push(json!([row_tenant, oid, odate, cents]));
            out.push(json!({
                "order_id": oid,
                "order_date": odate,
                "cents": cents,
            }));
        }
        drop(trace);

        Ok(serde_json::to_vec(&Value::Array(out))?)
    }

    fn execute_tx(
        &self,
        _tenant: &str,
        _ops: &[ValidatedTxOp<'_>],
        _caller_subject: Option<&str>,
    ) -> Result<DataTxOutcome> {
        bail!("orders collection is read-only")
    }
}

fn parse_http_request(
    stream: &mut TcpStream,
) -> Result<(HttpMethod, String, String, Option<String>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            bail!("empty request");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
            break;
        }
    }
    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed http header"))?;
    let head = std::str::from_utf8(&buf[..header_end])?;
    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing req line"))?;
    let mut parts = req_line.split_whitespace();
    let method_str = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing method"))?;
    let target = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing target"))?;
    let method = match method_str {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "PUT" => HttpMethod::Put,
        "DELETE" => HttpMethod::Delete,
        _ => bail!("unsupported method {method_str}"),
    };
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (target.to_owned(), String::new()),
    };
    let mut token = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("x-aegis-token")
        {
            token = Some(v.trim().to_owned());
        }
    }
    Ok((method, path, query, token))
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<()> {
    let reason = match resp.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status,
        reason,
        resp.body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn write_observer(path: &Option<PathBuf>, lock: &Mutex<()>, entry: Value) {
    let Some(p) = path else {
        return;
    };
    let _g = lock.lock().unwrap();
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{entry}");
    }
}

fn main() -> Result<()> {
    let mut manifest_path: Option<PathBuf> = None;
    let mut wasm_path: Option<PathBuf> = None;
    let mut port: u16 = 0;
    let mut pg_host = "127.0.0.1".to_owned();
    let mut pg_port: u16 = 55432;
    let mut observer_log: Option<PathBuf> = None;
    let mut trace_scan = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--manifest" => {
                manifest_path = Some(PathBuf::from(args.next().context("missing --manifest")?))
            }
            "--wasm" => wasm_path = Some(PathBuf::from(args.next().context("missing --wasm")?)),
            "--port" => port = args.next().context("missing --port")?.parse()?,
            "--pg-host" => pg_host = args.next().context("missing --pg-host")?,
            "--pg-port" => pg_port = args.next().context("missing --pg-port")?.parse()?,
            "--observer-log" => {
                observer_log = Some(PathBuf::from(
                    args.next().context("missing --observer-log")?,
                ))
            }
            "--trace-scan" => trace_scan = true,
            other => bail!("unknown arg: {other}"),
        }
    }

    let manifest_raw = fs::read_to_string(manifest_path.context("missing --manifest")?)?;
    let policy = Arc::new(Manifest::parse(&manifest_raw)?);
    let wasm = Arc::new(fs::read(wasm_path.context("missing --wasm")?)?);
    abi::validate(&policy, &wasm).context("static ABI validation failed")?;

    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let bound = listener.local_addr()?;
    let pool = Arc::new(BoundedConcurrencyPool::new(ConcurrencyPoolConfig {
        max_concurrent: 8,
        max_queue_depth: 32,
        queue_timeout: Duration::from_millis(500),
    })?);
    let log_lock = Arc::new(Mutex::new(()));
    let observer_log = Arc::new(observer_log);
    let pg_pool = Arc::new(PgPool::new(
        pg_host,
        pg_port,
        "aegis_host_app".to_owned(),
        "orders_aegis".to_owned(),
    ));

    println!("READY aegis_wasm {bound}");

    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        let permit = match pool.acquire() {
            Ok(p) => p,
            Err(_) => {
                let _ = write_http_response(
                    &mut stream,
                    &HttpResponse {
                        status: 503,
                        body: br#"{"error":"overloaded"}"#.to_vec(),
                    },
                );
                continue;
            }
        };
        let policy = Arc::clone(&policy);
        let wasm = Arc::clone(&wasm);
        let log_lock = Arc::clone(&log_lock);
        let observer_log = Arc::clone(&observer_log);
        let pg_pool = Arc::clone(&pg_pool);

        thread::spawn(move || {
            let _permit = permit;
            let t0 = Instant::now();
            let parsed = parse_http_request(&mut stream);
            let (method, path, query, token) = match parsed {
                Ok(v) => v,
                Err(_) => {
                    let _ = write_http_response(
                        &mut stream,
                        &HttpResponse {
                            status: 400,
                            body: br#"{"error":"bad_request"}"#.to_vec(),
                        },
                    );
                    return;
                }
            };

            let Some(tenant) = token.as_deref().and_then(token_to_tenant) else {
                write_observer(
                    &observer_log,
                    &log_lock,
                    json!({
                        "group": "aegis_wasm",
                        "method": method.as_str(),
                        "path": path,
                        "query": query,
                        "auth_tenant": Value::Null,
                        "queries": 0,
                        "delivered_row_count": 0,
                        "delivered_rows": [],
                        "pg_internal_scanned_rows": 0,
                        "cross_tenant_violation": false,
                        "cross_tenant_rows_delivered": 0,
                        "status": 401,
                        "latency_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                    }),
                );
                let _ = write_http_response(
                    &mut stream,
                    &HttpResponse {
                        status: 401,
                        body: br#"{"error":"unauthorized"}"#.to_vec(),
                    },
                );
                return;
            };

            if !policy.http_allows(method, &path) {
                write_observer(
                    &observer_log,
                    &log_lock,
                    json!({
                        "group": "aegis_wasm",
                        "method": method.as_str(),
                        "path": path,
                        "query": query,
                        "auth_tenant": tenant,
                        "queries": 0,
                        "delivered_row_count": 0,
                        "delivered_rows": [],
                        "pg_internal_scanned_rows": 0,
                        "cross_tenant_violation": false,
                        "cross_tenant_rows_delivered": 0,
                        "status": 404,
                        "latency_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                    }),
                );
                let _ = write_http_response(
                    &mut stream,
                    &HttpResponse {
                        status: 404,
                        body: br#"{"error":"not_found"}"#.to_vec(),
                    },
                );
                return;
            }

            let backend = PostgresDataBackend::new(pg_pool, trace_scan);
            backend.reset_trace();

            let req = match HttpRequest::new(method, &path, &query, Vec::new()) {
                Ok(r) => r,
                Err(_) => {
                    let _ = write_http_response(
                        &mut stream,
                        &HttpResponse {
                            status: 400,
                            body: br#"{"error":"bad_request"}"#.to_vec(),
                        },
                    );
                    return;
                }
            };

            let resp = match Grant::new(&policy, tenant, &[]) {
                Ok(g) => match g.with_data(&backend).handle_http(&wasm, req) {
                    Ok(stats) => stats.response,
                    Err(err) => HttpResponse {
                        status: 500,
                        body: json!({"error": err.to_string()}).to_string().into_bytes(),
                    },
                },
                Err(err) => HttpResponse {
                    status: 500,
                    body: json!({"error": err.to_string()}).to_string().into_bytes(),
                },
            };

            let trace = backend.take_trace();
            write_observer(
                &observer_log,
                &log_lock,
                json!({
                    "group": "aegis_wasm",
                    "method": method.as_str(),
                    "path": path,
                    "query": query,
                    "auth_tenant": tenant,
                    "queries": trace.queries,
                    "delivered_row_count": trace.delivered_rows.len(),
                    "delivered_rows": trace.delivered_rows,
                    "pg_internal_scanned_rows": trace.pg_internal_scanned_rows,
                    "cross_tenant_violation": trace.cross_tenant_violation,
                    "cross_tenant_rows_delivered": trace.cross_tenant_rows_delivered,
                    "status": resp.status,
                    "latency_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
                }),
            );
            let _ = write_http_response(&mut stream, &resp);
        });
    }

    Ok(())
}
