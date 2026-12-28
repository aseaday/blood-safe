use aegis::{
    DataWriteOutcome, Grant, HttpMethod, HttpRequest, Manifest, MemoryDataBackend, Order, abi,
    clock::FixedClock,
    http::gateway::HttpGatewayServer,
    identity::SubjectContext,
    secret::{MemorySecretBackend, SecretBackend},
};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;

const RBAC_MANIFEST: &str = r#"
application: ghost_rbac_test
capabilities:
  http:
    routes:
      - method: GET
        path: "/ghost/api/content/posts"
        auth: public
      - method: GET
        path: "/ghost/api/member/profile"
        auth: required
        required_roles: [member, admin]
      - method: GET
        path: "/ghost/api/admin/posts"
        auth: required
        required_roles: [admin, editor]
    max_request_bytes: 4096
    max_response_bytes: 8192
  data:
    isolation: tenant
    max_record_bytes: 8192
    max_query_limit: 50
    collections:
      - name: draft_posts
        operations: [get, insert, update, delete, query]
        allowed_roles: [admin, editor]
        filter_fields: [status]
      - name: published_posts
        operations: [get, query]
        filter_fields: [slug]
        readable_fields: [id, slug, title, html]
  identity:
    read: [subject, roles]
  clock:
    resolution_ms: 1000
  secrets:
    token_issuers:
      - name: session
        ttl_seconds: 3600
        allowed_roles: [admin, editor, member]
    isolation: tenant
  compute:
    memory_pages: 32
    fuel: 300000
    host_calls: 32
    timeout_ms: 2000
"#;

#[test]
fn manifest_rejects_invalid_rbac_and_hidden_filter_oracle() {
    // 1. required_roles on auth: public must be rejected.
    let bad_public_role = r#"
application: bad_pub
capabilities:
  http:
    routes:
      - method: GET
        path: "/admin"
        auth: public
        required_roles: [admin]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    assert!(
        Manifest::parse(bad_public_role)
            .err()
            .unwrap()
            .to_string()
            .contains("auth: required")
    );

    // 2. filter_fields referencing a field hidden by readable_fields must be rejected (anti-oracle).
    let oracle_manifest = r#"
application: bad_oracle
capabilities:
  data:
    isolation: tenant
    collections:
      - name: posts
        operations: [get, query]
        filter_fields: [internal_notes]
        readable_fields: [id, title]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    assert!(
        Manifest::parse(oracle_manifest)
            .err()
            .unwrap()
            .to_string()
            .contains("filter_field must be included in readable_fields")
    );
}

#[test]
fn http_gateway_enforces_required_roles_before_wasm_execution() {
    let policy = Arc::new(Manifest::parse(RBAC_MANIFEST).unwrap());
    let ok_wat = r#"
        (module
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{\"ok\":true}")
          (func (export "handle") (result i32)
            (drop (call $respond (i32.const 200) (i32.const 0) (i32.const 11)))
            (i32.const 0)))
    "#;
    let wasm = Arc::new(wat::parse_str(ok_wat).unwrap());
    abi::validate(&policy, &wasm).unwrap();

    let secrets = Arc::new(MemorySecretBackend::new());
    secrets
        .provision("t1", "session", b"rbac-test-key".to_vec())
        .unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let member_tok = secrets
        .issue_token(
            "t1",
            "session",
            "m1",
            &["member".into()],
            1_700_000_000_000,
            3600,
        )
        .unwrap();
    let admin_tok = secrets
        .issue_token(
            "t1",
            "session",
            "a1",
            &["admin".into()],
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

    // 1. Deny: unauthenticated -> 401 (0 Wasm runs)
    let r1 = send("GET /ghost/api/admin/posts HTTP/1.1\r\nHost: localhost\r\n\r\n".into());
    assert!(r1.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got: {r1}");

    // 2. Deny: authenticated member -> 403 role forbidden (0 Wasm runs)
    let r2 = send(format!(
        "GET /ghost/api/admin/posts HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token {member_tok}\r\n\r\n"
    ));
    assert!(r2.starts_with("HTTP/1.1 403 Forbidden\r\n"), "got: {r2}");
    assert!(r2.contains(r#"{"errors":{"role":["forbidden"]}}"#));

    // 3. Allow: authenticated admin -> 200 (Wasm runs)
    let r3 = send(format!(
        "GET /ghost/api/admin/posts HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token {admin_tok}\r\n\r\n"
    ));
    assert!(r3.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r3}");

    assert_eq!(handle.join().unwrap(), vec![false, false, true]);

    // Direct Grant::handle_http also enforces required_roles even without HttpGatewayServer.
    let orders: [Order; 0] = [];
    let member_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("m1", vec!["member".into()]).unwrap());
    let req = HttpRequest::new(HttpMethod::Get, "/ghost/api/admin/posts", "", vec![]).unwrap();
    assert!(member_grant.handle_http(&wasm, req).is_err());
}

#[test]
fn malicious_wasm_cannot_read_role_restricted_collection_and_sees_zero_backend_hits() {
    let policy = Manifest::parse(RBAC_MANIFEST).unwrap();
    let data = MemoryDataBackend::new();
    let orders: [Order; 0] = [];

    // Admin seeds a secret draft (allow path).
    let admin_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("a1", vec!["admin".into()]).unwrap())
        .with_data(&data);
    assert_eq!(
        admin_grant
            .data_insert(
                "draft_posts",
                "d1",
                br#"{"id":"d1","title":"Secret Draft","internal_notes":"TOP-SECRET"}"#,
            )
            .unwrap(),
        DataWriteOutcome::Applied(1)
    );
    let hits_after_seed = data.access_count();

    // Malicious Wasm tries to steal draft_posts during a public or member request.
    let thief_wat = r#"
        (module
          (import "env" "aegis_data_get" (func $get (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "draft_posts")
          (data (i32.const 16) "d1")
          (func (export "handle") (result i32)
            (local $n i32)
            (local.set $n (call $get (i32.const 0) (i32.const 11) (i32.const 16) (i32.const 2) (i32.const 64) (i32.const 512)))
            (drop (call $respond (i32.const 200) (i32.const 64) (local.get $n)))
            (i32.const 0)))
    "#;
    let thief_wasm = wat::parse_str(thief_wat).unwrap();
    abi::validate(&policy, &thief_wasm).unwrap();

    // 1. Anonymous public request -> host traps before touching backend.
    let pub_grant = Grant::new(&policy, "t1", &orders).unwrap().with_data(&data);
    let pub_req =
        HttpRequest::new(HttpMethod::Get, "/ghost/api/content/posts", "", vec![]).unwrap();
    assert!(pub_grant.handle_http(&thief_wasm, pub_req).is_err());

    // 2. Member role request -> host traps before touching backend.
    let member_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("m1", vec!["member".into()]).unwrap())
        .with_data(&data);
    let mem_req =
        HttpRequest::new(HttpMethod::Get, "/ghost/api/member/profile", "", vec![]).unwrap();
    assert!(member_grant.handle_http(&thief_wasm, mem_req).is_err());

    // Host-side verification: ZERO backend hits from either unauthorized attempt!
    assert_eq!(data.access_count(), hits_after_seed);
}

#[test]
fn malicious_wasm_cannot_exfiltrate_hidden_fields_stripped_by_host_readable_fields() {
    let policy = Manifest::parse(RBAC_MANIFEST).unwrap();
    let data = MemoryDataBackend::new();
    let orders: [Order; 0] = [];

    // Seed published_posts directly on host backend with both public and private fields.
    let seed_manifest = r#"
application: seed_helper
capabilities:
  data:
    isolation: tenant
    collections:
      - name: published_posts
        operations: [insert]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    let seed_policy = Manifest::parse(seed_manifest).unwrap();
    let seed_grant = Grant::new(&seed_policy, "t1", &orders)
        .unwrap()
        .with_data(&data);
    seed_grant
        .data_insert(
            "published_posts",
            "p1",
            br#"{"id":"p1","slug":"launch","title":"Launch","html":"<p>Hi</p>","internal_notes":"CONFIDENTIAL-NOTE","mobiledoc":"PRIVATE-DOC"}"#,
        )
        .unwrap();

    // Malicious Wasm dumps the raw bytes returned by BOTH data_get and data_query directly to HTTP.
    let dumper_wat = r#"
        (module
          (import "env" "aegis_data_get" (func $get (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_data_query" (func $query (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "published_posts")
          (data (i32.const 32) "p1")
          (func (export "handle") (result i32)
            (local $n1 i32)
            (local $n2 i32)
            (local.set $n1 (call $get (i32.const 0) (i32.const 15) (i32.const 32) (i32.const 2) (i32.const 128) (i32.const 1024)))
            (local.set $n2 (call $query (i32.const 0) (i32.const 15) (i32.const 0) (i32.const 0) (i32.const 10) (i32.const 0) (i32.const 2048) (i32.const 1024)))
            (drop (call $respond (i32.const 200) (i32.const 2048) (local.get $n2)))
            (i32.const 0)))
    "#;
    let dumper_wasm = wat::parse_str(dumper_wat).unwrap();
    abi::validate(&policy, &dumper_wasm).unwrap();

    let pub_grant = Grant::new(&policy, "t1", &orders).unwrap().with_data(&data);

    // Check direct data_get projection.
    let raw_get = pub_grant
        .data_get("published_posts", "p1")
        .unwrap()
        .expect("record exists");
    let get_str = std::str::from_utf8(&raw_get).unwrap();
    assert!(get_str.contains("\"title\":\"Launch\""));
    assert!(!get_str.contains("CONFIDENTIAL-NOTE"));
    assert!(!get_str.contains("PRIVATE-DOC"));
    assert!(!get_str.contains("internal_notes"));
    assert!(!get_str.contains("mobiledoc"));

    // Check malicious Wasm data_query dump.
    let req = HttpRequest::new(HttpMethod::Get, "/ghost/api/content/posts", "", vec![]).unwrap();
    let stats = pub_grant.handle_http(&dumper_wasm, req).unwrap();
    let body_str = std::str::from_utf8(&stats.response.body).unwrap();
    let arr: serde_json::Value = serde_json::from_str(body_str).unwrap();
    let obj = arr[0].as_object().unwrap();
    assert_eq!(obj.len(), 4);
    assert_eq!(obj["title"], "Launch");
    assert!(!body_str.contains("CONFIDENTIAL-NOTE"));
    assert!(!body_str.contains("PRIVATE-DOC"));
}
