use aegis::{
    Grant, Manifest, MemoryDataBackend, Order, OrderStore, abi,
    clock::FixedClock,
    defense::{RequestAuthenticator, SignedRequest},
    http::gateway::HttpGatewayServer,
    identity::{AuthSource, SessionRegistry, SessionVerifier, SqliteSessionRegistry},
    secret::{MemorySecretBackend, SecretBackend},
};
use anyhow::Result;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

const UNIFIED_IDENTITY_MANIFEST: &str = r#"
application: unified_id_test
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  http:
    routes:
      - method: GET
        path: "/api/profile"
        auth: required
        required_roles: [user]
    max_request_bytes: 4096
    max_response_bytes: 4096
  data:
    isolation: tenant
    collections:
      - name: profiles
        operations: [get, insert]
  secrets:
    token_issuers:
      - name: session
        ttl_seconds: 3600
        allowed_roles: [user]
    isolation: tenant
  clock:
    resolution_ms: 1000
  compute:
    memory_pages: 16
    fuel: 500000
    host_calls: 16
    timeout_ms: 2000
"#;

fn send_http(addr: SocketAddr, path: &str, token: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n");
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
fn http_gateway_unifies_tenant_binding_revocation_and_restart_persistence() {
    let db_path = std::env::temp_dir().join(format!("aegis_id_unified_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);

    let policy = Arc::new(Manifest::parse(UNIFIED_IDENTITY_MANIFEST).unwrap());
    let data = Arc::new(MemoryDataBackend::new());
    let secrets = Arc::new(MemorySecretBackend::new());
    secrets
        .provision(
            "tenant-a",
            "session",
            b"tenant-a-signing-key-012345".to_vec(),
        )
        .unwrap();
    let clock = Arc::new(FixedClock::new(1_735_689_600_000));

    // Seed tenant-a and tenant-b profile records so we can verify actual accessed tenant.
    let orders: [Order; 0] = [];
    Grant::new(&policy, "tenant-a", &orders)
        .unwrap()
        .with_data(data.as_ref())
        .data_insert("profiles", "p1", br#"{"tenant":"tenant-a"}"#)
        .unwrap();
    Grant::new(&policy, "tenant-b", &orders)
        .unwrap()
        .with_data(data.as_ref())
        .data_insert("profiles", "p1", br#"{"tenant":"tenant-b"}"#)
        .unwrap();

    let alice_tok = secrets
        .issue_token(
            "tenant-a",
            "session",
            "alice",
            &["user".into()],
            1_735_689_600_000,
            3600,
        )
        .unwrap();
    let bob_tok = secrets
        .issue_token(
            "tenant-a",
            "session",
            "bob",
            &["user".into()],
            1_735_689_600_000,
            3600,
        )
        .unwrap();

    let wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_data_get" (func $get (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "profiles")
          (data (i32.const 16) "p1")
          (func (export "handle") (result i32)
            (local $n i32)
            (local.set $n (call $get (i32.const 0) (i32.const 8) (i32.const 16) (i32.const 2) (i32.const 128) (i32.const 128)))
            (drop (call $resp (i32.const 200) (i32.const 128) (local.get $n)))
            (i32.const 0)))"#,
    )
    .unwrap();
    abi::validate(&policy, &wasm).unwrap();

    // Open persistent SqliteSessionRegistry: bind alice -> tenant-a, bob -> tenant-b (tenant mismatch!).
    let reg = Arc::new(SqliteSessionRegistry::open(&db_path).unwrap());
    let alice_v1 = reg.bind("alice", "tenant-a").unwrap();
    reg.bind("bob", "tenant-b").unwrap();

    let run_req =
        |reg_ref: Arc<SqliteSessionRegistry>, tok: Option<String>| -> (u16, String, bool) {
            let p = Arc::clone(&policy);
            let d = Arc::clone(&data);
            let s = Arc::clone(&secrets);
            let c = Arc::clone(&clock);
            let w = wasm.clone();
            let (tx, rx) = mpsc::channel();
            let h = thread::spawn(move || {
                let orders: [Order; 0] = [];
                let srv = HttpGatewayServer::bind("127.0.0.1:0", &p, "tenant-a", &w, &orders)
                    .unwrap()
                    .with_data(d.as_ref())
                    .with_secrets(s.as_ref())
                    .with_token_issuer("session")
                    .with_clock(c.as_ref())
                    .with_session_resolver(reg_ref.as_ref());
                tx.send(srv.local_addr().unwrap()).unwrap();
                srv.serve_one().unwrap()
            });
            let addr = rx.recv().unwrap();
            let (st, body) = send_http(addr, "/api/profile", tok.as_deref());
            let ran = h.join().unwrap();
            (st, body, ran)
        };

    // 1. Valid identity bound to tenant-a -> 200 and reads strictly tenant-a record.
    let (st, body, ran) = run_req(Arc::clone(&reg), Some(alice_tok.clone()));
    assert_eq!(st, 200);
    assert!(ran);
    assert_eq!(body, r#"{"tenant":"tenant-a"}"#);

    let hits_before_denials = data.access_count();

    // 2. Missing credentials -> 401, Wasm does NOT run, 0 backend hits.
    let (st, _, ran) = run_req(Arc::clone(&reg), None);
    assert_eq!(st, 401);
    assert!(!ran);

    // 3. Invalid credentials -> 401, Wasm does NOT run, 0 backend hits.
    let (st, _, ran) = run_req(Arc::clone(&reg), Some("forged.bad.token".into()));
    assert_eq!(st, 401);
    assert!(!ran);

    // 4. Tenant mismatch: bob has a valid token signed by tenant-a issuer, but registry binds bob -> tenant-b -> 401!
    let (st, body, ran) = run_req(Arc::clone(&reg), Some(bob_tok));
    assert_eq!(st, 401);
    assert!(!ran);
    assert!(body.contains("revoked or tenant mismatch"));

    // 5. Revoke alice -> unbind -> restart (drop and reopen SqliteSessionRegistry from disk).
    assert!(reg.unbind("alice").unwrap());
    let old_alice_session = aegis::identity::SessionRegistry::new();
    let _ = old_alice_session;
    drop(reg);

    let reg_restarted = Arc::new(SqliteSessionRegistry::open(&db_path).unwrap());
    // After restart, alice remains revoked -> 401, Wasm does NOT run!
    let (st, _, ran) = run_req(Arc::clone(&reg_restarted), Some(alice_tok.clone()));
    assert_eq!(st, 401);
    assert!(!ran);
    assert_eq!(
        data.access_count(),
        hits_before_denials,
        "all denied/revoked/mismatched requests must touch zero data records"
    );

    // Rebinding alice to tenant-a after restart strictly increments mapping_version (> alice_v1),
    // so any persisted SessionContext from before restart stays permanently invalid.
    let alice_v2 = reg_restarted.bind("alice", "tenant-a").unwrap();
    assert!(alice_v2 > alice_v1);
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn inflight_mapping_change_and_restart_invalidate_sessions_and_record_actual_tenant() {
    struct RecordingStore {
        seen_tenants: Mutex<Vec<String>>,
    }
    impl OrderStore for RecordingStore {
        fn lookup(&self, tenant: &str, id: i32) -> Result<Option<u32>> {
            self.seen_tenants.lock().unwrap().push(tenant.to_owned());
            Ok((id == 1).then_some(500))
        }
    }

    let db_path = std::env::temp_dir().join(format!("aegis_id_inflight_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);

    let policy = Manifest::parse(UNIFIED_IDENTITY_MANIFEST).unwrap();
    let store = RecordingStore {
        seen_tenants: Mutex::new(Vec::new()),
    };

    let reg = SqliteSessionRegistry::open(&db_path).unwrap();
    let v1 = reg.bind("svc-client", "alpha").unwrap();
    let session_v1 = reg
        .issue("svc-client", AuthSource::Custom("hmac-v1".into()))
        .unwrap();
    assert_eq!(session_v1.mapping_version(), v1);

    // Tenant mismatch rejected immediately at Grant::with_session.
    assert!(
        Grant::with_store(&policy, "beta", &store)
            .unwrap()
            .with_session(session_v1.clone(), &reg)
            .is_err()
    );

    // Active grant reads from alpha.
    let grant = Grant::with_store(&policy, "alpha", &store)
        .unwrap()
        .with_session(session_v1.clone(), &reg)
        .unwrap();
    assert_eq!(grant.read_order(1).unwrap(), 500);
    assert_eq!(*store.seen_tenants.lock().unwrap(), vec!["alpha"]);

    // Mid-flight mapping change: rebind svc-client -> beta while grant is still alive.
    let v2 = reg.bind("svc-client", "beta").unwrap();
    assert!(v2 > v1);
    assert!(
        grant
            .read_order(1)
            .unwrap_err()
            .to_string()
            .contains("epoch invalidated")
    );
    // Even if rebound back to alpha, old session_v1 remains invalid across restart!
    let v3 = reg.bind("svc-client", "alpha").unwrap();
    assert!(v3 > v2);
    drop(reg);

    let reg_restarted = SqliteSessionRegistry::open(&db_path).unwrap();
    assert!(reg_restarted.verify(&session_v1).is_err());

    // Also verify RequestAuthenticator + SessionRegistry end-to-end binding.
    let mem_reg = SessionRegistry::new();
    mem_reg.bind("ext-1", "alpha").unwrap();
    let auth = RequestAuthenticator::new(5_000, 64).unwrap();
    let key = b"0123456789abcdef0123456789abcdef".to_vec();
    auth.register_client_key("ext-1", key.clone()).unwrap();
    let signed = SignedRequest::sign(&key, "ext-1", 1_000_000, "n1", b"ok".to_vec());
    let sess = auth.authenticate(&signed, 1_000_000, &mem_reg).unwrap();
    assert_eq!(sess.tenant(), "alpha");
    mem_reg.unbind("ext-1");
    assert!(mem_reg.verify(&sess).is_err());

    let _ = std::fs::remove_file(&db_path);
}
