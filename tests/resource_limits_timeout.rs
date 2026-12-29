use aegis::{
    Grant, HttpMethod, HttpRequest, MAX_MODULE_BYTES, Manifest, Order, OrderStore, abi,
    defense::run_with_hard_deadline,
    http::gateway::HttpGatewayServer,
    network::{NetworkBackend, NetworkCallRecord},
};
use anyhow::Result;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT_HTTP_MANIFEST: &str = r#"
application: deadline_test
capabilities:
  http:
    routes:
      - method: GET
        path: "/work"
        auth: public
    max_request_bytes: 512
    max_response_bytes: 512
  network:
    max_calls: 4
    operations:
      - name: slow_backend
        recipient: { kind: service, name: slow }
        destination: "https://slow.internal/op"
        operation: query
        purpose: test
        max_response_bytes: 64
        allow_sources: [public]
  compute:
    memory_pages: 16
    fuel: 200000
    host_calls: 16
    timeout_ms: 150
"#;

fn send_http(addr: SocketAddr, path: &str, body: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, resp_body.to_owned())
}

#[test]
fn slow_blocking_backend_terminates_on_deadline_with_no_late_success_and_subsequent_recovery() {
    // 1. Hard deadline cancellation terminates promptly on a 2s wedged backend and sets cancel flag.
    let cancel_observed = Arc::new(AtomicBool::new(false));
    let cancel_obs_clone = Arc::clone(&cancel_observed);
    let start = Instant::now();
    let deadline = start + Duration::from_millis(80);
    let err = run_with_hard_deadline(deadline, move |cancelled| {
        for _ in 0..40 {
            if cancelled.load(Ordering::Acquire) {
                cancel_obs_clone.store(true, Ordering::Release);
                return Ok("late_success_must_never_be_delivered");
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok("late_success_must_never_be_delivered")
    })
    .unwrap_err();
    let elapsed = start.elapsed();
    assert!(err.to_string().contains("wall clock timeout"));
    assert!(
        elapsed < Duration::from_millis(300),
        "hard deadline must return promptly (took {elapsed:?})"
    );
    thread::sleep(Duration::from_millis(40));
    assert!(
        cancel_observed.load(Ordering::Acquire),
        "cooperative backend must observe cancellation signal to release resources"
    );

    // 2. HTTP gateway end-to-end deadline: first request hits a slow backend (250ms > 150ms timeout)
    //    -> client receives 504 Gateway Timeout (NEVER the staged 200 body!), and second fast
    //    request immediately succeeds with 200!
    struct ToggleSlowNet {
        calls: AtomicUsize,
    }
    impl NetworkBackend for ToggleSlowNet {
        fn call(&self, _record: NetworkCallRecord) -> Result<Vec<u8>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                thread::sleep(Duration::from_millis(220));
            }
            Ok(b"ok".to_vec())
        }
    }

    let policy = Arc::new(Manifest::parse(TIMEOUT_HTTP_MANIFEST).unwrap());
    let net = Arc::new(ToggleSlowNet {
        calls: AtomicUsize::new(0),
    });
    let wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "slow_backend")
          (data (i32.const 32) "req")
          (data (i32.const 64) "{\"late\":\"must_not_deliver\"}")
          (func (export "handle") (result i32)
            (drop (call $net (i32.const 0) (i32.const 12) (i32.const 32) (i32.const 3) (i32.const 128) (i32.const 64)))
            (drop (call $resp (i32.const 200) (i32.const 64) (i32.const 27)))
            (i32.const 0)))"#,
    )
    .unwrap();
    abi::validate(&policy, &wasm).unwrap();

    let p = Arc::clone(&policy);
    let n = Arc::clone(&net);
    let w = wasm.clone();
    let (tx, rx) = mpsc::channel();
    let h = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let srv = HttpGatewayServer::bind("127.0.0.1:0", &p, "t1", &w, &orders)
            .unwrap()
            .with_network(n.as_ref());
        tx.send(srv.local_addr().unwrap()).unwrap();
        // Serve 3 connections: 1 slow timeout, 1 oversized body (413), 1 fast recovery (200).
        for _ in 0..3 {
            srv.serve_one().unwrap();
        }
    });
    let addr = rx.recv().unwrap();

    // Request 1: slow backend exceeds 150ms -> 504 timeout, NO late success body!
    let (st1, body1) = send_http(addr, "/work", b"");
    assert_eq!(st1, 504);
    assert_eq!(body1, r#"{"error":"request_timeout"}"#);
    assert!(!body1.contains("must_not_deliver"));

    // Request 2: oversized HTTP body (> 512 bytes) -> 413 Payload Too Large before Wasm runs!
    let (st2, _) = send_http(addr, "/work", &vec![b'x'; 600]);
    assert_eq!(st2, 413);

    // Request 3: subsequent normal request succeeds cleanly with 200!
    let (st3, body3) = send_http(addr, "/work", b"");
    assert_eq!(st3, 200);
    assert!(body3.contains("must_not_deliver"));
    h.join().unwrap();
}

#[test]
fn host_resource_limits_reject_oversized_wasm_and_tighten_only_deadlines() {
    let policy = Manifest::parse(TIMEOUT_HTTP_MANIFEST).unwrap();
    let oversized_wasm = vec![0u8; MAX_MODULE_BYTES + 1];
    assert!(abi::validate(&policy, &oversized_wasm).is_err());

    // Grant::with_deadline can only tighten, never extend beyond policy.timeout().
    struct FastStore;
    impl OrderStore for FastStore {
        fn lookup(&self, _tenant: &str, _id: i32) -> Result<Option<u32>> {
            Ok(Some(10))
        }
    }
    let grant = Grant::with_store(&policy, "t1", &FastStore).unwrap();
    let orig_deadline = grant.deadline();
    let far_future = Instant::now() + Duration::from_secs(3600);
    let grant = grant.with_deadline(far_future);
    assert_eq!(
        grant.deadline(),
        orig_deadline,
        "with_deadline must never weaken policy.timeout()"
    );
    let expired = Instant::now() - Duration::from_millis(1);
    let grant = grant.with_deadline(expired);
    assert!(grant.time_left().is_err());

    // Expired Grant rejects handle_http immediately before Wasm runs.
    let ok_wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32)
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))"#,
    )
    .unwrap();
    assert!(
        grant
            .handle_http(
                &ok_wasm,
                HttpRequest::new(HttpMethod::Get, "/work", "", vec![]).unwrap()
            )
            .is_err()
    );
}
