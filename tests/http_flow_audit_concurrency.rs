use aegis::{
    Grant, HttpAuditRecord, HttpMethod, Manifest, MemoryDataBackend, MemoryHttpAuditSink, Order,
    abi,
    clock::FixedClock,
    http::gateway::HttpGatewayServer,
    network::{MemoryNetworkBackend, NetworkBackend, NetworkCallRecord},
    secret::{MemorySecretBackend, SecretBackend},
};
use anyhow::Result;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

const HTTP_FLOW_MANIFEST: &str = r#"
application: http_flow_test
capabilities:
  http:
    routes:
      - method: GET
        path: "/public/info"
        auth: public
        allow_sources: [public]
      - method: GET
        path: "/public/feed"
        auth: public
        allow_sources: [public, { declassified: publish_item }]
      - method: GET
        path: "/private/data"
        auth: required
        required_roles: [reader]
        allow_sources: [public, tenant_data]
    max_request_bytes: 4096
    max_response_bytes: 4096
  data:
    isolation: tenant
    collections:
      - name: secrets_col
        operations: [get, insert]
      - name: public_col
        operations: [get]
        readable_fields: [id, title, published_at]
    declassifications:
      - name: publish_item
        from_collection: secrets_col
        to_collection: public_col
        allowed_fields: [id, title, published_at]
  secrets:
    operations: [sign]
    token_issuers:
      - name: session
        ttl_seconds: 3600
        allowed_roles: [reader]
    isolation: tenant
  clock:
    resolution_ms: 1000
  compute:
    memory_pages: 16
    fuel: 500000
    host_calls: 32
    timeout_ms: 2000
"#;

fn send_http(addr: SocketAddr, method: &str, path: &str, token: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Token {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body.to_owned())
}

#[test]
fn public_and_authenticated_http_routes_enforce_response_flow_and_never_deliver_denied_body() {
    let policy = Arc::new(Manifest::parse(HTTP_FLOW_MANIFEST).unwrap());
    let data = Arc::new(MemoryDataBackend::new());
    let secrets = Arc::new(MemorySecretBackend::new());
    secrets
        .provision("t1", "session", b"test-key-session".to_vec())
        .unwrap();
    secrets
        .provision("t1", "sign", b"test-key-sign".to_vec())
        .unwrap();
    let clock = Arc::new(FixedClock::new(1_735_689_600_000));
    let reader_tok = secrets
        .issue_token(
            "t1",
            "session",
            "u1",
            &["reader".into()],
            1_735_689_600_000,
            3600,
        )
        .unwrap();

    // Seed a sensitive record in secrets_col.
    let orders: [Order; 0] = [];
    Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_data(data.as_ref())
        .data_insert(
            "secrets_col",
            "k1",
            br#"{"id":"k1","title":"Public Title","ssn":"999-00-1111"}"#,
        )
        .unwrap();

    // 1. Public route allow: returns public body without reading sensitive data -> 200.
    let public_ok_wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{\"ok\":true}")
          (func (export "handle") (result i32)
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 11)))
            (i32.const 0)))"#,
    )
    .unwrap();
    abi::validate(&policy, &public_ok_wasm).unwrap();

    // 2. Malicious Wasm on public route: reads secrets_col and stages 200 with "999-00-1111" -> MUST be 403!
    let public_leak_wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_data_get" (func $get (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "secrets_col")
          (data (i32.const 32) "k1")
          (func (export "handle") (result i32)
            (local $n i32)
            (local.set $n (call $get (i32.const 0) (i32.const 11) (i32.const 32) (i32.const 2) (i32.const 256) (i32.const 256)))
            (drop (call $resp (i32.const 200) (i32.const 256) (local.get $n)))
            (i32.const 0)))"#,
    )
    .unwrap();
    abi::validate(&policy, &public_leak_wasm).unwrap();

    // 3. Declassified public feed Wasm: calls ONLY aegis_data_declassify -> 200 without ssn!
    let declass_wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_data_declassify" (func $decl (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "publish_item")
          (data (i32.const 32) "k1")
          (func (export "handle") (result i32)
            (local $n i32)
            (local.set $n (call $decl (i32.const 0) (i32.const 12) (i32.const 32) (i32.const 2) (i32.const 256) (i32.const 512)))
            (drop (call $resp (i32.const 200) (i32.const 256) (local.get $n)))
            (i32.const 0)))"#,
    )
    .unwrap();
    abi::validate(&policy, &declass_wasm).unwrap();

    // 4. Authenticated route malicious Wasm: uses secret_mac (SecretDerived not in [public, tenant_data]) -> 403!
    let secret_leak_wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_secret_mac" (func $mac (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "sign")
          (data (i32.const 16) "hello")
          (data (i32.const 64) "{\"mac\":\"leaked\"}")
          (func (export "handle") (result i32)
            (drop (call $mac (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 5) (i32.const 128) (i32.const 32)))
            (drop (call $resp (i32.const 200) (i32.const 64) (i32.const 16)))
            (i32.const 0)))"#,
    )
    .unwrap();
    abi::validate(&policy, &secret_leak_wasm).unwrap();

    let run_one = |wasm: Vec<u8>,
                   path: &'static str,
                   tok: Option<String>|
     -> (u16, String, Vec<HttpAuditRecord>) {
        let p = Arc::clone(&policy);
        let d = Arc::clone(&data);
        let s = Arc::clone(&secrets);
        let c = Arc::clone(&clock);
        let audit = Arc::new(MemoryHttpAuditSink::new());
        let a_srv = Arc::clone(&audit);
        let (tx, rx) = mpsc::channel();
        let h = thread::spawn(move || {
            let orders: [Order; 0] = [];
            let srv = HttpGatewayServer::bind("127.0.0.1:0", &p, "t1", &wasm, &orders)
                .unwrap()
                .with_data(d.as_ref())
                .with_secrets(s.as_ref())
                .with_token_issuer("session")
                .with_clock(c.as_ref())
                .with_audit(a_srv.as_ref());
            tx.send(srv.local_addr().unwrap()).unwrap();
            srv.serve_one().unwrap();
        });
        let addr = rx.recv().unwrap();
        let (status, body) = send_http(addr, "GET", path, tok.as_deref());
        h.join().unwrap();
        (status, body, audit.records())
    };

    // Public allow
    let (st, body, aud) = run_one(public_ok_wasm, "/public/info", None);
    assert_eq!(st, 200);
    assert_eq!(body, r#"{"ok":true}"#);
    assert_eq!(aud.len(), 1);
    assert_eq!(aud[0].outcome, "ok");

    // Public deny (malicious Wasm reads secrets_col)
    let (st, body, aud) = run_one(public_leak_wasm.clone(), "/public/info", None);
    assert_eq!(st, 403);
    assert_eq!(body, r#"{"error":"response_flow_denied"}"#);
    assert!(
        !body.contains("999-00-1111"),
        "denied body must never be delivered"
    );
    assert_eq!(aud.len(), 1);
    assert_eq!(aud[0].outcome, "flow_denied");

    // Public declassified allow
    let (st, body, _) = run_one(declass_wasm, "/public/feed", None);
    assert_eq!(st, 200);
    assert!(body.contains("Public Title"));
    assert!(!body.contains("999-00-1111"));

    // Authenticated route allows tenant_data (`public_leak_wasm` reads secrets_col -> allowed by [public, tenant_data])
    let (st, body, _) = run_one(public_leak_wasm, "/private/data", Some(reader_tok.clone()));
    assert_eq!(st, 200);
    assert!(body.contains("Public Title"));

    // Authenticated route denies SecretDerived when allow_sources is [public, tenant_data]
    let (st, body, aud) = run_one(secret_leak_wasm, "/private/data", Some(reader_tok));
    assert_eq!(st, 403);
    assert_eq!(body, r#"{"error":"response_flow_denied"}"#);
    assert!(!body.contains("leaked"));
    assert_eq!(aud[0].outcome, "flow_denied");
}

#[test]
fn http_gateway_fails_closed_when_audit_write_fails() {
    let policy = Arc::new(Manifest::parse(HTTP_FLOW_MANIFEST).unwrap());
    let wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{\"business\":\"secret_result\"}")
          (func (export "handle") (result i32)
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 28)))
            (i32.const 0)))"#,
    )
    .unwrap();
    let audit = Arc::new(MemoryHttpAuditSink::new());
    audit.set_failing(true);

    let p = Arc::clone(&policy);
    let a = Arc::clone(&audit);
    let (tx, rx) = mpsc::channel();
    let h = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let srv = HttpGatewayServer::bind("127.0.0.1:0", &p, "t1", &wasm, &orders)
            .unwrap()
            .with_audit(a.as_ref());
        tx.send(srv.local_addr().unwrap()).unwrap();
        srv.serve_one().unwrap();
    });
    let addr = rx.recv().unwrap();
    let (status, body) = send_http(addr, "GET", "/public/info", None);
    h.join().unwrap();

    assert_eq!(status, 503);
    assert_eq!(body, r#"{"error":"audit_unavailable"}"#);
    assert!(
        !body.contains("secret_result"),
        "staged business response must NOT be delivered when audit write fails"
    );
    assert!(audit.records().is_empty());
}

#[test]
fn shared_grant_serializes_egress_against_concurrent_sensitive_reads() {
    const SHARED_GRANT_MANIFEST: &str = r#"
application: shared_grant_test
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  network:
    max_calls: 4
    operations:
      - name: public_ping
        recipient: { kind: service, name: health }
        destination: "https://health.internal/ping"
        operation: ping
        purpose: liveness
        max_response_bytes: 64
        allow_sources: [public]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 16
    timeout_ms: 2000
"#;
    let policy = Manifest::parse(SHARED_GRANT_MANIFEST).unwrap();
    let orders = vec![Order {
        tenant: "t1".into(),
        id: 1,
        cents: 9900,
    }];

    // Custom transport that signals when it is in-flight and waits to release,
    // letting us deterministically verify that concurrent read_order cannot overlap with egress.
    struct InterleavedNet {
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<mpsc::Receiver<()>>,
        in_flight: AtomicBool,
        calls: Mutex<Vec<NetworkCallRecord>>,
    }
    impl NetworkBackend for InterleavedNet {
        fn call(&self, record: NetworkCallRecord) -> Result<Vec<u8>> {
            self.in_flight.store(true, Ordering::SeqCst);
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = self.release_rx.lock().unwrap().recv();
            self.calls.lock().unwrap().push(record);
            self.in_flight.store(false, Ordering::SeqCst);
            Ok(b"ok".to_vec())
        }
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let net = InterleavedNet {
        entered_tx: Mutex::new(Some(entered_tx)),
        release_rx: Mutex::new(release_rx),
        in_flight: AtomicBool::new(false),
        calls: Mutex::new(Vec::new()),
    };

    let grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_network(&net);

    let read_completed_while_net_in_flight = AtomicBool::new(false);
    thread::scope(|s| {
        // Thread 1 starts public_ping (acquires flow_gate while sources == {PublicInput}).
        let t1 = s.spawn(|| grant.network_call("public_ping", b"hi").unwrap());

        // Wait until Thread 1 is inside backend.call() holding flow_gate.
        entered_rx.recv().unwrap();
        assert!(net.in_flight.load(Ordering::SeqCst));

        // Thread 2 attempts read_order(1) concurrently on the same Grant.
        let t2 = s.spawn(|| {
            let val = grant.read_order(1).unwrap();
            if net.in_flight.load(Ordering::SeqCst) {
                read_completed_while_net_in_flight.store(true, Ordering::SeqCst);
            }
            val
        });

        // Give Thread 2 time to hit flow_gate, verify it is blocked until egress finishes.
        thread::sleep(Duration::from_millis(30));
        assert!(
            !grant
                .sources()
                .iter()
                .any(|src| matches!(src, aegis::flow::Source::TenantData { .. })),
            "TenantData must not be recorded while public network_call is in flight"
        );

        // Release network_call; now Thread 2 unblocks and reads order 1.
        release_tx.send(()).unwrap();
        assert_eq!(t1.join().unwrap(), b"ok");
        assert_eq!(t2.join().unwrap(), 9900);
    });

    assert!(!read_completed_while_net_in_flight.load(Ordering::SeqCst));
    assert_eq!(net.calls.lock().unwrap().len(), 1);

    // After Thread 2 recorded TenantData, any subsequent public_ping MUST fail with 0 new calls!
    let mem_net = MemoryNetworkBackend::new();
    mem_net.register_response("public_ping", b"ok".to_vec());
    let grant2 = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_network(&mem_net);
    let barrier = Barrier::new(2);
    thread::scope(|s| {
        s.spawn(|| {
            assert_eq!(grant2.read_order(1).unwrap(), 9900);
            barrier.wait();
        });
        s.spawn(|| {
            barrier.wait();
            let err = grant2.network_call("public_ping", b"exfil").unwrap_err();
            assert!(err.to_string().contains("information flow policy"));
        });
    });
    assert!(
        mem_net.calls().is_empty(),
        "tainted shared Grant must record zero transport calls"
    );
    assert_eq!(HttpMethod::Get, HttpMethod::Get);
}
