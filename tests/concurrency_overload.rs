use aegis::{
    Manifest, Order, abi,
    defense::{BoundedConcurrencyPool, ConcurrencyPoolConfig, RateLimitConfig, RateLimiter},
    http::gateway::HttpGatewayServer,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const OVERLOAD_HTTP_MANIFEST: &str = r#"
application: overload_test
capabilities:
  http:
    routes:
      - method: GET
        path: "/ping"
        auth: public
    max_request_bytes: 1024
    max_response_bytes: 1024
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 8
    timeout_ms: 2000
"#;

fn send_http(addr: SocketAddr) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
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
fn bounded_concurrency_mixed_load_enforces_queue_bound_releases_on_failure_and_recovers() {
    let pool = BoundedConcurrencyPool::new(ConcurrencyPoolConfig {
        max_concurrent: 4,
        max_queue_depth: 4,
        queue_timeout: Duration::from_millis(60),
    })
    .unwrap();
    let limiter = RateLimiter::new(RateLimitConfig {
        max_requests_per_window: 100,
        window_ms: 10_000,
        max_inflight_per_principal: 2,
        max_total_inflight: 4,
    })
    .unwrap();

    // Phase 1: Verify failure / panic / disconnect unwind releases permits cleanly (0 leaks).
    let pool_panic = pool.clone();
    let _ = thread::spawn(move || {
        let _p = pool_panic.acquire().unwrap();
        panic!("simulated handler disconnect/panic");
    })
    .join();
    let m0 = pool.metrics();
    assert_eq!(m0.in_flight, 0);
    assert_eq!(m0.queued, 0);
    assert_eq!(m0.completed, 1);

    // Phase 2: Mixed multi-principal overload (4 slow requests occupying slots + 12 burst callers).
    let latencies_ms = Arc::new(Mutex::new(Vec::<u128>::new()));
    let load_start = Instant::now();
    let mut handles = Vec::new();
    for i in 0..16 {
        let p = pool.clone();
        let lim = limiter.clone();
        let lats = Arc::clone(&latencies_ms);
        handles.push(thread::spawn(move || {
            let principal = format!("principal-{}", i % 4);
            let t0 = Instant::now();
            let Ok(_pool_permit) = p.acquire() else {
                return false;
            };
            let Ok(_rate_permit) = lim.acquire(&principal, 1_000 + i as u64) else {
                return false;
            };
            // First wave simulates slow requests holding permits longer than queue_timeout.
            if i < 4 {
                thread::sleep(Duration::from_millis(110));
            } else {
                thread::sleep(Duration::from_millis(10));
            }
            lats.lock().unwrap().push(t0.elapsed().as_millis());
            true
        }));
        if i == 3 {
            // Ensure the 4 slow requests occupy all 4 concurrent slots before burst arrives.
            thread::sleep(Duration::from_millis(15));
        }
    }
    let succeeded = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&ok| ok)
        .count();
    let total_elapsed = load_start.elapsed();
    let m = pool.metrics();

    assert!(m.max_observed_in_flight <= 4, "concurrency exceeded cap");
    assert!(
        m.max_observed_queued <= 4,
        "queue exceeded max_queue_depth: {}",
        m.max_observed_queued
    );
    assert!(
        m.rejected_queue_full + m.rejected_queue_timeout > 0,
        "overload burst must trigger bounded rejections: {m:?}"
    );
    assert_eq!(m.in_flight, 0, "all permits must be released after drain");
    assert_eq!(m.queued, 0, "queue must drain to zero");
    assert!(succeeded >= 4);

    let mut lats = latencies_ms.lock().unwrap().clone();
    lats.sort_unstable();
    let p95 = lats[((lats.len().saturating_sub(1)) * 95) / 100];
    let throughput_rps = (succeeded as f64) / total_elapsed.as_secs_f64().max(0.001);
    assert!(throughput_rps > 1.0 && p95 < 1000);

    // Phase 3: Post-overload recovery — immediate burst of 4 requests succeeds 100% cleanly.
    let recovery_start = Instant::now();
    let mut rec_handles = Vec::new();
    for _ in 0..4 {
        let p = pool.clone();
        rec_handles.push(thread::spawn(move || {
            let _permit = p.acquire().unwrap();
            thread::sleep(Duration::from_millis(5));
        }));
    }
    for h in rec_handles {
        h.join().unwrap();
    }
    assert!(
        recovery_start.elapsed() < Duration::from_millis(200),
        "service must recover promptly after overload clears"
    );
    assert_eq!(pool.metrics().in_flight, 0);
}

#[test]
fn http_gateway_returns_503_when_concurrency_pool_saturated_and_recovers() {
    let policy = Arc::new(Manifest::parse(OVERLOAD_HTTP_MANIFEST).unwrap());
    let wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{\"ok\":true}")
          (func (export "handle") (result i32)
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 11)))
            (i32.const 0)))"#,
    )
    .unwrap();
    abi::validate(&policy, &wasm).unwrap();

    let pool = BoundedConcurrencyPool::new(ConcurrencyPoolConfig {
        max_concurrent: 1,
        max_queue_depth: 0,
        queue_timeout: Duration::from_millis(10),
    })
    .unwrap();

    // Hold the single slot externally to force deterministic overload -> 503.
    let held_permit = pool.acquire().unwrap();

    let p = Arc::clone(&policy);
    let w = wasm.clone();
    let pool_srv = pool.clone();
    let (tx, rx) = mpsc::channel();
    let h = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let srv = HttpGatewayServer::bind("127.0.0.1:0", &p, "t1", &w, &orders)
            .unwrap()
            .with_concurrency_pool(&pool_srv);
        tx.send(srv.local_addr().unwrap()).unwrap();
        // Serve 2 connections: 1 overloaded (503), 1 recovered (200).
        assert!(!srv.serve_one().unwrap());
        assert!(srv.serve_one().unwrap());
    });
    let addr = rx.recv().unwrap();

    let (st1, body1) = send_http(addr);
    assert_eq!(st1, 503);
    assert_eq!(body1, r#"{"error":"overloaded"}"#);
    assert_eq!(pool.metrics().rejected_queue_full, 1);

    // Release permit -> next request immediately succeeds with 200!
    drop(held_permit);
    let (st2, body2) = send_http(addr);
    assert_eq!(st2, 200);
    assert_eq!(body2, r#"{"ok":true}"#);
    h.join().unwrap();
    assert_eq!(pool.metrics().in_flight, 0);
}
