use aegis::{
    Grant, HttpMethod, HttpRequest, Manifest, Order, abi, http::gateway::HttpGatewayServer,
};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::sync::Arc;
use std::thread;

const HTTP_MANIFEST: &str = r#"
application: conduit_cms
capabilities:
  http:
    routes:
      - method: GET
        path: "/api/tags"
      - method: GET
        path: "/api/articles/{slug}"
      - method: POST
        path: "/api/articles"
    max_request_bytes: 256
    max_response_bytes: 256
  compute:
    memory_pages: 64
    fuel: 200000
    host_calls: 10
    timeout_ms: 2000
"#;

const HTTP_ECHO_WAT: &str = r#"
(module
  (import "env" "aegis_http_method" (func $method (param i32 i32) (result i32)))
  (import "env" "aegis_http_path" (func $path (param i32 i32) (result i32)))
  (import "env" "aegis_http_query" (func $query (param i32 i32) (result i32)))
  (import "env" "aegis_http_body" (func $body (param i32 i32) (result i32)))
  (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 512) "{\"tags\":[]}")
  (func (export "handle") (result i32)
    (drop (call $method (i32.const 0) (i32.const 16)))
    (drop (call $path (i32.const 32) (i32.const 128)))
    (drop (call $query (i32.const 160) (i32.const 128)))
    (drop (call $body (i32.const 288) (i32.const 200)))
    (drop (call $respond (i32.const 200) (i32.const 512) (i32.const 11)))
    (i32.const 0)
  )
)
"#;

#[test]
fn abi_v3_allows_authorized_routes_and_blocks_unlisted_routes_before_guest() {
    let policy = Manifest::parse(HTTP_MANIFEST).unwrap();
    assert_eq!(abi::version(&policy), abi::VERSION_V3);
    assert!(policy.http_allows(HttpMethod::Get, "/api/tags"));
    assert!(policy.http_allows(HttpMethod::Get, "/api/articles/hello-world"));
    assert!(!policy.http_allows(HttpMethod::Delete, "/api/articles/hello-world"));
    assert!(!policy.http_allows(HttpMethod::Get, "/api/articles/a/b"));

    let wasm = wat::parse_str(HTTP_ECHO_WAT).unwrap();
    let orders: &[Order] = &[];
    let grant = Grant::new(&policy, "alpha", orders).unwrap();

    // Allowed route succeeds and consumes host calls.
    let req = HttpRequest::new(HttpMethod::Get, "/api/tags", "limit=10", vec![]).unwrap();
    let stats = grant.handle_http(&wasm, req).unwrap();
    assert_eq!(stats.response.status, 200);
    assert_eq!(stats.response.body, br#"{"tags":[]}"#);
    assert_eq!(stats.host_calls_used, 5);

    // Denied route is rejected before instantiating Wasm (zero additional host calls).
    let before = grant.host_calls_used();
    let denied = HttpRequest::new(HttpMethod::Get, "/api/secret-admin", "", vec![]).unwrap();
    let err = grant.handle_http(&wasm, denied).unwrap_err();
    assert!(err.to_string().contains("http route denied"));
    assert_eq!(grant.host_calls_used(), before);

    // Oversized body is rejected before instantiating Wasm (zero additional host calls).
    let oversized =
        HttpRequest::new(HttpMethod::Post, "/api/articles", "", vec![b'a'; 257]).unwrap();
    let err = grant.handle_http(&wasm, oversized).unwrap_err();
    assert!(err.to_string().contains("exceeds policy limit"));
    assert_eq!(grant.host_calls_used(), before);
}

#[test]
fn abi_v3_static_validation_rejects_missing_memory_bad_entry_and_unauthorized_imports() {
    let http_policy = Manifest::parse(HTTP_MANIFEST).unwrap();
    let compute_policy = Manifest::parse(include_str!("../examples/compute.yaml")).unwrap();

    // Missing exported memory is rejected statically.
    let no_mem =
        wat::parse_str(r#"(module (func (export "handle") (result i32) i32.const 0))"#).unwrap();
    assert!(
        abi::validate(&http_policy, &no_mem)
            .unwrap_err()
            .to_string()
            .contains("memory")
    );

    // Wrong entry point (old ABI v1 query instead of handle) is rejected on ABI v3 manifest.
    let old_entry = wat::parse_str(
        r#"(module (memory (export "memory") 1) (func (export "query") (param i32) (result i64) i64.const 0))"#,
    )
    .unwrap();
    assert!(abi::validate(&http_policy, &old_entry).is_err());

    // Importing aegis_http_* under a non-HTTP manifest is rejected statically.
    let unauthorized = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_http_respond" (func (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "query") (param i32) (result i64) i64.const 0))
        "#,
    )
    .unwrap();
    assert!(
        abi::validate(&compute_policy, &unauthorized)
            .unwrap_err()
            .to_string()
            .contains("unauthorized import env.aegis_http_respond")
    );

    // Invalid signature for aegis_http_respond is rejected statically.
    let bad_sig = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_http_respond" (func (param i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32) i32.const 0))
        "#,
    )
    .unwrap();
    assert!(
        abi::validate(&http_policy, &bad_sig)
            .unwrap_err()
            .to_string()
            .contains("invalid signature")
    );
}

#[test]
fn malicious_guest_replacements_cannot_forge_partial_duplicate_or_revoked_responses() {
    let policy = Manifest::parse(HTTP_MANIFEST).unwrap();
    let orders: &[Order] = &[];

    // 1. Malicious guest stages a 200 response then traps -> host must fail closed and drop response.
    let trap_after_respond = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "ok")
          (func (export "handle") (result i32)
            (drop (call $respond (i32.const 200) (i32.const 0) (i32.const 2)))
            unreachable))
        "#,
    )
    .unwrap();
    let grant = Grant::new(&policy, "alpha", orders).unwrap();
    let req = HttpRequest::new(HttpMethod::Get, "/api/tags", "", vec![]).unwrap();
    assert!(grant.handle_http(&trap_after_respond, req.clone()).is_err());

    // 2. Malicious guest stages a 200 response then returns non-zero abort code -> dropped.
    let nonzero_exit = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "ok")
          (func (export "handle") (result i32)
            (drop (call $respond (i32.const 200) (i32.const 0) (i32.const 2)))
            (i32.const 1)))
        "#,
    )
    .unwrap();
    assert!(grant.handle_http(&nonzero_exit, req.clone()).is_err());

    // 3. Malicious guest exits 0 without calling respond -> fail closed.
    let no_respond = wat::parse_str(
        r#"(module (memory (export "memory") 1) (func (export "handle") (result i32) i32.const 0))"#,
    )
    .unwrap();
    assert!(grant.handle_http(&no_respond, req.clone()).is_err());

    // 4. Malicious guest calls respond twice -> trap.
    let double_respond = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "ok")
          (func (export "handle") (result i32)
            (drop (call $respond (i32.const 200) (i32.const 0) (i32.const 2)))
            (drop (call $respond (i32.const 200) (i32.const 0) (i32.const 2)))
            (i32.const 0)))
        "#,
    )
    .unwrap();
    assert!(grant.handle_http(&double_respond, req.clone()).is_err());

    // 5. Malicious guest submits invalid HTTP status (99) or oversized response (257 > 256) -> trap.
    let bad_status = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32)
            (drop (call $respond (i32.const 99) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
        "#,
    )
    .unwrap();
    assert!(grant.handle_http(&bad_status, req.clone()).is_err());

    let oversized_resp = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32)
            (drop (call $respond (i32.const 200) (i32.const 0) (i32.const 257)))
            (i32.const 0)))
        "#,
    )
    .unwrap();
    assert!(grant.handle_http(&oversized_resp, req.clone()).is_err());

    // 6. Revoked grant cannot run or deliver even with a valid guest (I04).
    let good_wasm = wat::parse_str(HTTP_ECHO_WAT).unwrap();
    let revoked = Grant::new(&policy, "alpha", orders).unwrap();
    revoked.revoke();
    assert!(
        revoked
            .handle_http(&good_wasm, req)
            .unwrap_err()
            .to_string()
            .contains("revoked")
    );
}

#[test]
fn policy_rejects_malformed_http_routes_and_sdk_generates_abi_v3_bindings() {
    let bad_traversal = HTTP_MANIFEST.replace("/api/tags", "/api/../secret");
    assert!(Manifest::parse(&bad_traversal).is_err());

    let bad_empty_routes = r#"
application: cms
capabilities:
  http:
    routes: []
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
    assert!(Manifest::parse(bad_empty_routes).is_err());

    // Verify aegis-sdk generates ABI v3 Blood bindings and contract.json.
    let dir = std::env::temp_dir().join(format!("aegis-v3-sdk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let manifest_path = dir.join("cms.yaml");
    std::fs::write(&manifest_path, HTTP_MANIFEST).unwrap();
    let out_dir = dir.join("sdk");

    let status = Command::new(env!("CARGO_BIN_EXE_aegis-sdk"))
        .args([
            "generate",
            manifest_path.to_str().unwrap(),
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "aegis-sdk failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let aegis_blood = std::fs::read_to_string(out_dir.join("aegis.blood")).unwrap();
    assert!(aegis_blood.contains("extern service Http {"));
    assert!(aegis_blood.contains("aegis_http_method"));
    assert!(aegis_blood.contains("aegis_http_respond"));

    let pkg_blood = std::fs::read_to_string(out_dir.join("package.blood")).unwrap();
    assert!(pkg_blood.contains("\"handle\""));

    let contract = std::fs::read_to_string(out_dir.join("contract.json")).unwrap();
    assert!(contract.contains("\"abi\": 3"));
    assert!(contract.contains("\"name\": \"handle\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trusted_http_gateway_serves_allowed_route_and_rejects_unlisted_route_without_running_wasm() {
    let policy = Arc::new(Manifest::parse(HTTP_MANIFEST).unwrap());
    let wasm = Arc::new(wat::parse_str(HTTP_ECHO_WAT).unwrap());
    let server_policy = Arc::clone(&policy);
    let server_wasm = Arc::clone(&wasm);

    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let server = HttpGatewayServer::bind(
            "127.0.0.1:0",
            &server_policy,
            "alpha",
            &server_wasm,
            &orders,
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        tx.send(addr).unwrap();
        let ran_first = server.serve_one().unwrap();
        let ran_second = server.serve_one().unwrap();
        (ran_first, ran_second)
    });

    let addr = rx.recv().unwrap();

    // 1. Authorized route -> 200 OK with guest JSON body.
    let mut s1 = TcpStream::connect(addr).unwrap();
    s1.write_all(b"GET /api/tags HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut resp1 = String::new();
    s1.read_to_string(&mut resp1).unwrap();
    assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp1}");
    assert!(resp1.ends_with("{\"tags\":[]}"), "got: {resp1}");

    // 2. Unauthorized route -> 404 Not Found and Wasm never executed.
    let mut s2 = TcpStream::connect(addr).unwrap();
    s2.write_all(b"GET /api/private HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut resp2 = String::new();
    s2.read_to_string(&mut resp2).unwrap();
    assert!(
        resp2.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "got: {resp2}"
    );

    let (ran_first, ran_second) = handle.join().unwrap();
    assert!(ran_first, "authorized route must execute guest");
    assert!(!ran_second, "unlisted route must NOT instantiate guest");
}

#[test]
fn http_route_specificity_prevents_param_route_shadowing_required_auth() {
    use aegis::clock::FixedClock;
    use aegis::secret::{MemorySecretBackend, SecretBackend};

    // Intentionally declare parameterized `{slug}` (`optional`) BEFORE literal `/api/articles/feed` (`required`).
    let reversed_manifest = r#"
application: route_specificity_test
capabilities:
  http:
    routes:
      - method: GET
        path: "/api/articles/{slug}"
        auth: optional
      - method: GET
        path: "/api/articles/feed"
        auth: required
    max_request_bytes: 1024
    max_response_bytes: 1024
  identity:
    read: [subject]
  clock:
    resolution_ms: 1000
  secrets:
    token_issuers:
      - name: session
        ttl_seconds: 3600
        allowed_roles: [user]
    isolation: tenant
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    let policy = Arc::new(Manifest::parse(reversed_manifest).unwrap());
    assert_eq!(
        policy
            .http_route_policy(HttpMethod::Get, "/api/articles/feed")
            .unwrap()
            .auth,
        aegis::HttpRouteAuth::Required
    );
    assert_eq!(
        policy
            .http_route_policy(HttpMethod::Get, "/api/articles/hello-slug")
            .unwrap()
            .auth,
        aegis::HttpRouteAuth::Optional
    );

    let wasm = Arc::new(wat::parse_str(HTTP_ECHO_WAT).unwrap());
    let secrets = Arc::new(MemorySecretBackend::new());
    secrets
        .provision("t1", "session", b"route-spec-key".to_vec())
        .unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let tok = secrets
        .issue_token(
            "t1",
            "session",
            "alice",
            &["user".into()],
            1_700_000_000_000,
            3600,
        )
        .unwrap();

    let sp = Arc::clone(&policy);
    let sw = Arc::clone(&wasm);
    let ss = Arc::clone(&secrets);
    let sc = Arc::clone(&clock);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let server = HttpGatewayServer::bind("127.0.0.1:0", &sp, "t1", &sw, &orders)
            .unwrap()
            .with_secrets(ss.as_ref())
            .with_token_issuer("session")
            .with_clock(sc.as_ref());
        tx.send(server.local_addr().unwrap()).unwrap();
        let mut ran = Vec::new();
        for _ in 0..3 {
            ran.push(server.serve_one().unwrap());
        }
        ran
    });

    let addr = rx.recv().unwrap();
    let send = |raw: String| -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };

    // 1. Deny path: unauthenticated GET /api/articles/feed MUST be 401 with zero Wasm execution.
    let r1 = send("GET /api/articles/feed HTTP/1.1\r\nHost: localhost\r\n\r\n".into());
    assert!(r1.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got: {r1}");

    // 2. Allow path: unauthenticated GET /api/articles/other-slug matches optional `{slug}` -> 200.
    let r2 = send("GET /api/articles/other-slug HTTP/1.1\r\nHost: localhost\r\n\r\n".into());
    assert!(r2.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r2}");

    // 3. Allow path: authenticated GET /api/articles/feed -> 200.
    let r3 = send(format!(
        "GET /api/articles/feed HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token {tok}\r\n\r\n"
    ));
    assert!(r3.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r3}");

    assert_eq!(handle.join().unwrap(), vec![false, true, true]);
}
