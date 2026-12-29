use aegis::{
    Grant, HttpMethod, HttpRequest, Manifest, Order, abi,
    clock::FixedClock,
    http::gateway::HttpGatewayServer,
    identity::SubjectContext,
    secret::{MemorySecretBackend, SecretBackend},
};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;

const AUTH_MANIFEST: &str = r#"
application: conduit_auth
capabilities:
  http:
    routes:
      - method: GET
        path: "/api/tags"
        auth: public
      - method: GET
        path: "/api/user"
        auth: required
      - method: GET
        path: "/api/articles"
        auth: optional
    max_request_bytes: 4096
    max_response_bytes: 4096
  identity:
    read: [subject, roles]
  clock:
    resolution_ms: 1000
  secrets:
    password_auth: true
    token_issuers:
      - name: session
        ttl_seconds: 3600
        allowed_roles: [user]
    isolation: tenant
  compute:
    memory_pages: 64
    fuel: 300000
    host_calls: 20
    timeout_ms: 2000
"#;

#[test]
fn password_auth_and_tenant_isolated_token_lifecycle() {
    let policy = Manifest::parse(AUTH_MANIFEST).unwrap();
    let secrets = MemorySecretBackend::new();
    secrets
        .provision_password_pepper("alpha", b"alpha-secret-pepper-999".to_vec())
        .unwrap();
    secrets
        .provision_password_pepper("beta", b"beta-secret-pepper-888".to_vec())
        .unwrap();
    secrets
        .provision("alpha", "session", b"alpha-signing-key-xyz".to_vec())
        .unwrap();
    secrets
        .provision("beta", "session", b"beta-signing-key-uvw".to_vec())
        .unwrap();

    let clock = FixedClock::new(1_700_000_000_543);
    let orders: &[Order] = &[];
    let grant_alpha = Grant::new(&policy, "alpha", orders)
        .unwrap()
        .with_secrets(&secrets)
        .with_clock(&clock);

    // 1. Coarse-grained clock floors to 1000 ms boundary.
    assert_eq!(grant_alpha.clock_now_ms().unwrap(), 1_700_000_000_000);

    // 2. Password hash/verify uses tenant pepper and never leaks pepper into hash or audit.
    let hash1 = grant_alpha.secret_password_hash(b"bonjour1").unwrap();
    let hash2 = grant_alpha.secret_password_hash(b"bonjour1").unwrap();
    assert_ne!(hash1, hash2, "salted hashes must differ per call");
    assert!(!hash1.contains("alpha-secret-pepper"));
    assert!(
        grant_alpha
            .secret_password_verify(b"bonjour1", &hash1)
            .unwrap()
    );
    assert!(
        !grant_alpha
            .secret_password_verify(b"wrongpw1", &hash1)
            .unwrap()
    );

    // Cross-tenant verification with beta's pepper fails closed (returns false).
    let grant_beta = Grant::new(&policy, "beta", orders)
        .unwrap()
        .with_secrets(&secrets)
        .with_clock(&clock);
    assert!(
        !grant_beta
            .secret_password_verify(b"bonjour1", &hash1)
            .unwrap()
    );

    // 3. Token issuance enforces role allowlist (F01 + least privilege).
    let token = grant_alpha
        .secret_token_issue("session", "alice", "user")
        .unwrap();
    assert!(!token.contains("alpha-signing-key"));

    // Attempting to mint an unauthorized role (`admin`) is denied.
    assert!(
        grant_alpha
            .secret_token_issue("session", "alice", "user,admin")
            .unwrap_err()
            .to_string()
            .contains("role denied")
    );

    // Valid token verifies for tenant alpha before TTL expiry.
    let ctx = secrets
        .verify_token("alpha", "session", &token, 1_700_000_001_000)
        .unwrap();
    assert_eq!(ctx.subject_id(), "alice");
    assert_eq!(ctx.roles(), &["user".to_string()]);

    // Cross-tenant token verification is rejected.
    assert!(
        secrets
            .verify_token("beta", "session", &token, 1_700_000_001_000)
            .is_err()
    );

    // Tampered token signature is rejected.
    let mut tampered = token.clone();
    tampered.push('A');
    assert!(
        secrets
            .verify_token("alpha", "session", &tampered, 1_700_000_001_000)
            .is_err()
    );

    // Expired token is rejected.
    assert!(
        secrets
            .verify_token("alpha", "session", &token, 1_700_003_600_543)
            .is_err()
    );

    // Revoking signing key invalidates existing tokens immediately.
    secrets.revoke_key("alpha", "session");
    assert!(
        secrets
            .verify_token("alpha", "session", &token, 1_700_000_001_000)
            .is_err()
    );

    // Audit records never expose raw secrets or passwords.
    let audit_debug = format!("{:?}", secrets.audit());
    assert!(!audit_debug.contains("bonjour1"));
    assert!(!audit_debug.contains("alpha-secret-pepper"));
    assert!(!audit_debug.contains("alpha-signing-key"));
}

#[test]
fn clock_policy_rejects_high_resolution_side_channel_and_static_abi_blocks_unauthorized_imports() {
    let fine_clock_yaml = r#"
application: fine_clock
capabilities:
  clock:
    resolution_ms: 10
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
    assert!(
        Manifest::parse(fine_clock_yaml)
            .err()
            .unwrap()
            .to_string()
            .contains("invalid clock resolution_ms")
    );

    let compute_policy = Manifest::parse(include_str!("../examples/compute.yaml")).unwrap();
    for (import_name, sig) in [
        ("aegis_identity_subject", "(param i32 i32) (result i32)"),
        ("aegis_identity_roles", "(param i32 i32) (result i32)"),
        ("aegis_clock_now_ms", "(result i64)"),
        (
            "aegis_secret_password_hash",
            "(param i32 i32 i32 i32) (result i32)",
        ),
        (
            "aegis_secret_token_issue",
            "(param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)",
        ),
    ] {
        let wat_src = format!(
            r#"(module
                (import "env" "{import_name}" (func {sig}))
                (memory (export "memory") 1)
                (func (export "query") (param i32) (result i64) i64.const 0))"#
        );
        let wasm = wat::parse_str(&wat_src).unwrap();
        assert!(
            abi::validate(&compute_policy, &wasm)
                .unwrap_err()
                .to_string()
                .contains("unauthorized import"),
            "expected static rejection for {import_name}"
        );
    }
}

#[test]
fn malicious_wasm_cannot_escalate_roles_or_bypass_revocation_in_guest() {
    let policy = Manifest::parse(AUTH_MANIFEST).unwrap();
    let secrets = MemorySecretBackend::new();
    secrets
        .provision("alpha", "session", b"alpha-signing-key".to_vec())
        .unwrap();
    let clock = FixedClock::new(1_700_000_000_000);
    let orders: &[Order] = &[];

    // Malicious Wasm tries to mint an `admin` role token even though policy only allows `[user]`.
    let escalate_wasm = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_secret_token_issue" (func $issue (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "session")
          (data (i32.const 16) "mallory")
          (data (i32.const 32) "admin")
          (func (export "handle") (result i32)
            (local $n i32)
            (local.set $n (call $issue
              (i32.const 0) (i32.const 7)
              (i32.const 16) (i32.const 7)
              (i32.const 32) (i32.const 5)
              (i32.const 128) (i32.const 512)))
            (drop (call $respond (i32.const 200) (i32.const 128) (local.get $n)))
            (i32.const 0)))
        "#,
    )
    .unwrap();

    let grant = Grant::new(&policy, "alpha", orders)
        .unwrap()
        .with_secrets(&secrets)
        .with_clock(&clock);
    let req = HttpRequest::new(HttpMethod::Get, "/api/tags", "", vec![]).unwrap();
    assert!(grant.handle_http(&escalate_wasm, req.clone()).is_err());
    // Host-side verification: zero tokens issued in secret audit log.
    assert!(secrets.audit().is_empty());

    // Legitimate guest reads host-bound subject & coarse clock via Wasm imports.
    let whoami_wasm = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_identity_subject" (func $subj (param i32 i32) (result i32)))
          (import "env" "aegis_clock_now_ms" (func $now (result i64)))
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32)
            (local $n i32)
            (drop (call $now))
            (local.set $n (call $subj (i32.const 0) (i32.const 128)))
            (drop (call $respond (i32.const 200) (i32.const 0) (local.get $n)))
            (i32.const 0)))
        "#,
    )
    .unwrap();

    let authed_grant = Grant::new(&policy, "alpha", orders)
        .unwrap()
        .with_clock(&clock)
        .with_subject(SubjectContext::new("alice", vec!["user".into()]).unwrap());
    let stats = authed_grant.handle_http(&whoami_wasm, req).unwrap();
    assert_eq!(stats.response.status, 200);
    assert_eq!(stats.response.body, b"alice");
}

#[test]
fn http_gateway_enforces_required_and_optional_route_auth_before_running_wasm() {
    let policy = Arc::new(Manifest::parse(AUTH_MANIFEST).unwrap());
    let secrets = Arc::new(MemorySecretBackend::new());
    secrets
        .provision("alpha", "session", b"alpha-signing-key".to_vec())
        .unwrap();
    secrets
        .provision("beta", "session", b"beta-signing-key".to_vec())
        .unwrap();
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));

    let alpha_token = secrets
        .issue_token(
            "alpha",
            "session",
            "alice",
            &["user".into()],
            1_700_000_000_000,
            3600,
        )
        .unwrap();
    let beta_token = secrets
        .issue_token(
            "beta",
            "session",
            "bob",
            &["user".into()],
            1_700_000_000_000,
            3600,
        )
        .unwrap();

    let whoami_wasm = Arc::new(
        wat::parse_str(
            r#"
            (module
              (import "env" "aegis_identity_subject" (func $subj (param i32 i32) (result i32)))
              (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (func (export "handle") (result i32)
                (local $n i32)
                (local.set $n (call $subj (i32.const 0) (i32.const 128)))
                (drop (call $respond (i32.const 200) (i32.const 0) (local.get $n)))
                (i32.const 0)))
            "#,
        )
        .unwrap(),
    );

    let sp = Arc::clone(&policy);
    let sw = Arc::clone(&whoami_wasm);
    let ss = Arc::clone(&secrets);
    let sc = Arc::clone(&clock);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let orders: [Order; 0] = [];
        let server = HttpGatewayServer::bind("127.0.0.1:0", &sp, "alpha", &sw, &orders)
            .unwrap()
            .with_secrets(ss.as_ref())
            .with_token_issuer("session")
            .with_clock(sc.as_ref());
        let addr = server.local_addr().unwrap();
        tx.send(addr).unwrap();
        let mut ran = Vec::new();
        for _ in 0..5 {
            ran.push(server.serve_one().unwrap());
        }
        ran
    });

    let addr = rx.recv().unwrap();
    let send = |raw: String| -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        out
    };

    // 1. Required auth without token -> 401 token missing, guest NOT executed.
    let r1 = send("GET /api/user HTTP/1.1\r\nHost: localhost\r\n\r\n".into());
    assert!(r1.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got: {r1}");
    assert!(r1.contains(r#"{"errors":{"token":["is missing"]}}"#));

    // 2. Required auth with cross-tenant token (beta) -> 401 invalid, guest NOT executed.
    let r2 = send(format!(
        "GET /api/user HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token {beta_token}\r\n\r\n"
    ));
    assert!(r2.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got: {r2}");

    // 3. Required auth with valid alpha token -> 200 OK with authenticated subject `alice`.
    let r3 = send(format!(
        "GET /api/user HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token {alpha_token}\r\n\r\n"
    ));
    assert!(r3.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r3}");
    assert!(r3.ends_with("\r\n\r\nalice"), "got: {r3}");

    // 4. Optional auth without token -> 200 OK anonymous (empty subject), guest executed.
    let r4 = send("GET /api/articles HTTP/1.1\r\nHost: localhost\r\n\r\n".into());
    assert!(r4.starts_with("HTTP/1.1 200 OK\r\n"), "got: {r4}");
    assert!(r4.ends_with("\r\n\r\n"), "got: {r4}");

    // 5. Optional auth with invalid token -> 401 rejected before Wasm.
    let r5 = send(
        "GET /api/articles HTTP/1.1\r\nHost: localhost\r\nAuthorization: Token forged.bad.sig\r\n\r\n"
            .into(),
    );
    assert!(r5.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got: {r5}");

    let ran = handle.join().unwrap();
    assert_eq!(ran, vec![false, false, true, true, false]);
}
