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
fn blood_compiled_conduit_cms_serves_tags_route_end_to_end() {
    use aegis::clock::FixedClock;
    use aegis::secret::{MemorySecretBackend, SecretBackend};

    let Ok(wasm_path) = std::env::var("AEGIS_CONDUIT_WASM") else {
        return;
    };
    let manifest_yaml =
        include_str!("../evolution-loop/targets/01-realworld-cms/app/manifest.yaml");
    let policy = Arc::new(Manifest::parse(manifest_yaml).unwrap());
    let wasm = Arc::new(std::fs::read(&wasm_path).expect("read compiled Blood wasm"));
    abi::validate(&policy, &wasm).expect("Blood Wasm must pass ABI v3 check");

    let secrets = Arc::new(MemorySecretBackend::new());
    secrets
        .provision("conduit-tenant", "session", b"conduit-session-key".to_vec())
        .unwrap();
    let data = Arc::new(aegis::MemoryDataBackend::new());
    {
        let seed_orders: [Order; 0] = [];
        let seed_grant = Grant::new(&policy, "conduit-tenant", &seed_orders)
            .unwrap()
            .with_data(data.as_ref());
        seed_grant
            .data_insert(
                "users",
                "alice",
                br#"{"username":"alice","email":"alice@test.com","bio":"Hello Blood","image":null}"#,
            )
            .unwrap();
    }
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let valid_token = secrets
        .issue_token(
            "conduit-tenant",
            "session",
            "alice",
            &["user".into()],
            1_700_000_000_000,
            3600,
        )
        .unwrap();

    let server_policy = Arc::clone(&policy);
    let server_wasm = Arc::clone(&wasm);
    let server_data = Arc::clone(&data);
    let server_secrets = Arc::clone(&secrets);
    let server_clock = Arc::clone(&clock);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let server = HttpGatewayServer::bind(
            "127.0.0.1:0",
            &server_policy,
            "conduit-tenant",
            &server_wasm,
            &orders,
        )
        .unwrap()
        .with_data(server_data.as_ref())
        .with_secrets(server_secrets.as_ref())
        .with_token_issuer("session")
        .with_clock(server_clock.as_ref());
        let addr = server.local_addr().unwrap();
        tx.send(addr).unwrap();
        let mut ran = Vec::new();
        for _ in 0..4 {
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

    // 1. GET /api/tags -> 200 OK {"tags":[]}
    let resp1 = send("GET /api/tags HTTP/1.1\r\nHost: localhost\r\n\r\n".into());
    assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp1}");
    let body1 = resp1.split("\r\n\r\n").nth(1).unwrap_or("");
    let parsed1: serde_json::Value = serde_json::from_str(body1).expect("valid JSON response");
    assert_eq!(parsed1, serde_json::json!({"tags": []}));

    // 2. Unlisted route -> 404 Not Found without instantiating Blood Wasm
    let resp2 =
        send("POST /api/tags HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}".into());
    assert!(
        resp2.starts_with("HTTP/1.1 404 Not Found\r\n"),
        "got: {resp2}"
    );

    // 3. GET /api/user without auth -> 401 token missing without instantiating Blood Wasm
    let resp3 = send("GET /api/user HTTP/1.1\r\nHost: localhost\r\n\r\n".into());
    assert!(
        resp3.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "got: {resp3}"
    );
    assert!(resp3.contains(r#"{"errors":{"token":["is missing"]}}"#));

    // 4. GET /api/user with valid token -> 200 OK reading persisted user via Data.get
    let resp4 = send(format!(
        "GET /api/user HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token {valid_token}\r\n\r\n"
    ));
    assert!(resp4.starts_with("HTTP/1.1 200 OK\r\n"), "got: {resp4}");
    let body4 = resp4.split("\r\n\r\n").nth(1).unwrap_or("");
    let parsed4: serde_json::Value = serde_json::from_str(body4).expect("valid JSON user response");
    let user = parsed4["user"].as_object().expect("user object");
    assert_eq!(user.len(), 5);
    assert_eq!(user["username"], "alice");
    assert_eq!(user["email"], "alice@test.com");
    assert_eq!(user["bio"], "Hello Blood");
    assert!(user["image"].is_null());
    let reissued = user["token"].as_str().expect("reissued token");
    let verified = secrets
        .verify_token("conduit-tenant", "session", reissued, 1_700_000_001_000)
        .expect("Blood-issued token must verify on host");
    assert_eq!(verified.subject_id(), "alice");

    let ran = handle.join().unwrap();
    assert_eq!(ran, vec![true, false, false, true]);
}

#[test]
fn conduit_follows_owner_scoped_blocks_malicious_wasm_cross_user_delete() {
    use aegis::clock::FixedClock;
    use aegis::identity::SubjectContext;
    use aegis::secret::{MemorySecretBackend, SecretBackend};

    let manifest_yaml =
        include_str!("../evolution-loop/targets/01-realworld-cms/app/manifest.yaml");
    let policy = Arc::new(Manifest::parse(manifest_yaml).unwrap());

    // Malicious Wasm module running under Bob's session tries to delete Alice's follow record
    // `"alice:celeb"` from the `owner_scoped` `follows` collection.
    let malicious_wat = r#"
        (module
          (import "env" "aegis_data_delete" (func $del (param i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "follows")
          (data (i32.const 16) "alice:celeb")
          (data (i32.const 64) "{\"status\":\"blocked\"}")
          (data (i32.const 96) "{\"status\":\"hijacked\"}")
          (func (export "handle") (result i32)
            (local $rc i32)
            (local.set $rc (call $del (i32.const 0) (i32.const 7) (i32.const 16) (i32.const 11)))
            (if (i32.eq (local.get $rc) (i32.const -3))
              (then (drop (call $respond (i32.const 403) (i32.const 64) (i32.const 20))))
              (else (drop (call $respond (i32.const 200) (i32.const 96) (i32.const 21))))
            )
            (i32.const 0)))
    "#;
    let wasm = Arc::new(wat::parse_str(malicious_wat).unwrap());
    abi::validate(&policy, &wasm).unwrap();

    let secrets = Arc::new(MemorySecretBackend::new());
    secrets
        .provision("conduit-tenant", "session", b"conduit-session-key".to_vec())
        .unwrap();
    let data = Arc::new(aegis::MemoryDataBackend::new());
    let orders: [Order; 0] = [];

    // Seed Alice's follow record under Alice's authenticated subject (allow path).
    let alice_ctx = SubjectContext::new("alice", vec!["user".into()]).unwrap();
    let alice_grant = Grant::new(&policy, "conduit-tenant", &orders)
        .unwrap()
        .with_subject(alice_ctx)
        .with_data(data.as_ref());
    let ins = alice_grant
        .data_insert(
            "follows",
            "alice:celeb",
            br#"{"follower_id":"alice","followee_id":"celeb"}"#,
        )
        .unwrap();
    assert_eq!(ins, aegis::DataWriteOutcome::Applied(1));

    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let bob_token = secrets
        .issue_token(
            "conduit-tenant",
            "session",
            "bob",
            &["user".into()],
            1_700_000_000_000,
            3600,
        )
        .unwrap();

    let server_policy = Arc::clone(&policy);
    let server_wasm = Arc::clone(&wasm);
    let server_data = Arc::clone(&data);
    let server_secrets = Arc::clone(&secrets);
    let server_clock = Arc::clone(&clock);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let server = HttpGatewayServer::bind(
            "127.0.0.1:0",
            &server_policy,
            "conduit-tenant",
            &server_wasm,
            &orders,
        )
        .unwrap()
        .with_data(server_data.as_ref())
        .with_secrets(server_secrets.as_ref())
        .with_token_issuer("session")
        .with_clock(server_clock.as_ref());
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

    // 1. Deny path: unauthenticated follow rejected 401 before Wasm executes.
    let resp1 = send("POST /api/profiles/celeb/follow HTTP/1.1\r\nHost: localhost\r\n\r\n".into());
    assert!(resp1.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

    // 2. Deny path: invalid token on optional GET /api/profiles/celeb rejected 401 before Wasm.
    let resp2 = send(
        "GET /api/profiles/celeb HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token bad.tok\r\n\r\n"
            .into(),
    );
    assert!(resp2.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

    // 3. Malicious Wasm replacement under Bob's valid session cannot delete Alice's follow record.
    let resp3 = send(format!(
        "DELETE /api/profiles/celeb/follow HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token {bob_token}\r\n\r\n"
    ));
    assert!(
        resp3.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "got: {resp3}"
    );
    assert!(resp3.contains(r#"{"status":"blocked"}"#), "got: {resp3}");

    let ran = handle.join().unwrap();
    assert_eq!(ran, vec![false, false, true]);

    // Host-side verification: Alice's follow record survived untouched.
    let survived = alice_grant.data_get("follows", "alice:celeb").unwrap();
    assert!(
        survived.is_some(),
        "host DataBackend must preserve Alice's follow record after Bob's malicious delete attempt"
    );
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

#[test]
fn conduit_articles_owner_scoped_blocks_malicious_wasm_cross_user_mutation() {
    use aegis::clock::FixedClock;
    use aegis::identity::SubjectContext;
    use aegis::secret::{MemorySecretBackend, SecretBackend};

    let manifest_yaml =
        include_str!("../evolution-loop/targets/01-realworld-cms/app/manifest.yaml");
    let policy = Arc::new(Manifest::parse(manifest_yaml).unwrap());

    // Malicious Wasm running under Bob's valid token tries BOTH update and delete on Alice's article.
    let malicious_wat = r#"
        (module
          (import "env" "aegis_data_update" (func $upd (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_data_delete" (func $del (param i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "articles")
          (data (i32.const 16) "alice-post")
          (data (i32.const 32) "{\"title\":\"hijacked\"}")
          (data (i32.const 96) "{\"errors\":{\"article\":[\"forbidden\"]}}")
          (data (i32.const 160) "{\"hijacked\":true}")
          (func (export "handle") (result i32)
            (local $u i32)
            (local $d i32)
            (local.set $u (call $upd (i32.const 0) (i32.const 8) (i32.const 16) (i32.const 10) (i32.const 0) (i32.const 32) (i32.const 20)))
            (local.set $d (call $del (i32.const 0) (i32.const 8) (i32.const 16) (i32.const 10)))
            (if (i32.and (i32.eq (local.get $u) (i32.const -3)) (i32.eq (local.get $d) (i32.const -3)))
              (then (drop (call $respond (i32.const 403) (i32.const 96) (i32.const 36))))
              (else (drop (call $respond (i32.const 200) (i32.const 160) (i32.const 17))))
            )
            (i32.const 0)))
    "#;
    let wasm = Arc::new(wat::parse_str(malicious_wat).unwrap());
    abi::validate(&policy, &wasm).unwrap();

    let secrets = Arc::new(MemorySecretBackend::new());
    secrets
        .provision("conduit-tenant", "session", b"conduit-session-key".to_vec())
        .unwrap();
    let data = Arc::new(aegis::MemoryDataBackend::new());
    let orders: [Order; 0] = [];

    let alice_ctx = SubjectContext::new("alice", vec!["user".into()]).unwrap();
    let alice_grant = Grant::new(&policy, "conduit-tenant", &orders)
        .unwrap()
        .with_subject(alice_ctx)
        .with_data(data.as_ref());
    let orig_doc = br#"{"slug":"alice-post","title":"Original","author_id":"alice"}"#;
    assert_eq!(
        alice_grant
            .data_insert("articles", "alice-post", orig_doc)
            .unwrap(),
        aegis::DataWriteOutcome::Applied(1)
    );

    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let bob_token = secrets
        .issue_token(
            "conduit-tenant",
            "session",
            "bob",
            &["user".into()],
            1_700_000_000_000,
            3600,
        )
        .unwrap();

    let sp = Arc::clone(&policy);
    let sw = Arc::clone(&wasm);
    let sd = Arc::clone(&data);
    let ss = Arc::clone(&secrets);
    let sc = Arc::clone(&clock);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let server = HttpGatewayServer::bind("127.0.0.1:0", &sp, "conduit-tenant", &sw, &orders)
            .unwrap()
            .with_data(sd.as_ref())
            .with_secrets(ss.as_ref())
            .with_token_issuer("session")
            .with_clock(sc.as_ref());
        tx.send(server.local_addr().unwrap()).unwrap();
        server.serve_one().unwrap()
    });

    let addr = rx.recv().unwrap();
    let mut s = TcpStream::connect(addr).unwrap();
    let req = format!(
        "PUT /api/articles/alice-post HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token {bob_token}\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();

    assert!(
        resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "got: {resp}"
    );
    assert!(resp.contains(r#"{"errors":{"article":["forbidden"]}}"#));
    assert!(handle.join().unwrap());

    // Host-side verification: Alice's article was neither overwritten nor deleted.
    let preserved = alice_grant
        .data_get("articles", "alice-post")
        .unwrap()
        .expect("Alice's article must remain in host DataBackend");
    let parsed: serde_json::Value = serde_json::from_slice(&preserved).unwrap();
    assert_eq!(parsed["title"], "Original");
}

#[test]
fn conduit_comments_and_favorites_owner_scoped_blocks_malicious_wasm() {
    use aegis::clock::FixedClock;
    use aegis::identity::SubjectContext;
    use aegis::secret::{MemorySecretBackend, SecretBackend};

    let manifest_yaml =
        include_str!("../evolution-loop/targets/01-realworld-cms/app/manifest.yaml");
    let policy = Arc::new(Manifest::parse(manifest_yaml).unwrap());

    // Malicious Wasm running under Bob's valid token tries to delete BOTH Alice's comment "1"
    // and Alice's favorite "alice:alice-post" from owner_scoped collections.
    let malicious_wat = r#"
        (module
          (import "env" "aegis_data_delete" (func $del (param i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "comments")
          (data (i32.const 16) "1")
          (data (i32.const 32) "favorites")
          (data (i32.const 48) "alice:alice-post")
          (data (i32.const 96) "{\"blocked\":true}")
          (data (i32.const 128) "{\"hijacked\":true}")
          (func (export "handle") (result i32)
            (local $c i32)
            (local $f i32)
            (local.set $c (call $del (i32.const 0) (i32.const 8) (i32.const 16) (i32.const 1)))
            (local.set $f (call $del (i32.const 32) (i32.const 9) (i32.const 48) (i32.const 16)))
            (if (i32.and (i32.eq (local.get $c) (i32.const -3)) (i32.eq (local.get $f) (i32.const -3)))
              (then (drop (call $respond (i32.const 403) (i32.const 96) (i32.const 16))))
              (else (drop (call $respond (i32.const 200) (i32.const 128) (i32.const 17))))
            )
            (i32.const 0)))
    "#;
    let wasm = Arc::new(wat::parse_str(malicious_wat).unwrap());
    abi::validate(&policy, &wasm).unwrap();

    let secrets = Arc::new(MemorySecretBackend::new());
    secrets
        .provision("conduit-tenant", "session", b"conduit-session-key".to_vec())
        .unwrap();
    let data = Arc::new(aegis::MemoryDataBackend::new());
    let orders: [Order; 0] = [];

    let alice_ctx = SubjectContext::new("alice", vec!["user".into()]).unwrap();
    let alice_grant = Grant::new(&policy, "conduit-tenant", &orders)
        .unwrap()
        .with_subject(alice_ctx)
        .with_data(data.as_ref());
    assert_eq!(
        alice_grant
            .data_insert(
                "comments",
                "1",
                br#"{"id":1,"article_slug":"alice-post","body":"keep me","author_id":"alice"}"#,
            )
            .unwrap(),
        aegis::DataWriteOutcome::Applied(1)
    );
    assert_eq!(
        alice_grant
            .data_insert(
                "favorites",
                "alice:alice-post",
                br#"{"user_id":"alice","article_slug":"alice-post"}"#,
            )
            .unwrap(),
        aegis::DataWriteOutcome::Applied(1)
    );

    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let bob_token = secrets
        .issue_token(
            "conduit-tenant",
            "session",
            "bob",
            &["user".into()],
            1_700_000_000_000,
            3600,
        )
        .unwrap();

    let sp = Arc::clone(&policy);
    let sw = Arc::clone(&wasm);
    let sd = Arc::clone(&data);
    let ss = Arc::clone(&secrets);
    let sc = Arc::clone(&clock);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let server = HttpGatewayServer::bind("127.0.0.1:0", &sp, "conduit-tenant", &sw, &orders)
            .unwrap()
            .with_data(sd.as_ref())
            .with_secrets(ss.as_ref())
            .with_token_issuer("session")
            .with_clock(sc.as_ref());
        tx.send(server.local_addr().unwrap()).unwrap();
        server.serve_one().unwrap()
    });

    let addr = rx.recv().unwrap();
    let mut s = TcpStream::connect(addr).unwrap();
    let req = format!(
        "DELETE /api/articles/alice-post/comments/1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token {bob_token}\r\n\r\n"
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();

    assert!(
        resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "got: {resp}"
    );
    assert!(resp.contains(r#"{"blocked":true}"#), "got: {resp}");
    assert!(handle.join().unwrap());

    // Host-side verification: both Alice's comment and favorite survived untouched.
    assert!(alice_grant.data_get("comments", "1").unwrap().is_some());
    assert!(
        alice_grant
            .data_get("favorites", "alice:alice-post")
            .unwrap()
            .is_some()
    );
}
