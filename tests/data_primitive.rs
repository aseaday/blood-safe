use aegis::{
    DataDeleteOutcome, DataWriteOutcome, Grant, Manifest, MemoryDataBackend, Order,
    SqliteDataBackend, abi, identity::SubjectContext, network::MemoryNetworkBackend,
};

const DATA_MANIFEST: &str = r#"
application: cms_data
capabilities:
  data:
    isolation: tenant
    max_record_bytes: 4096
    max_query_limit: 20
    collections:
      - name: users
        operations: [get, insert, update, query]
        unique_fields: [username, email]
        filter_fields: [username, email]
      - name: articles
        operations: [get, insert, update, delete, query]
        unique_fields: [slug]
        filter_fields: [author, tag]
        owner_scoped: true
  network:
    max_calls: 2
    operations:
      - name: public_ping
        recipient: { kind: service, name: health }
        destination: "https://health.internal/ping"
        operation: ping
        purpose: liveness
        max_response_bytes: 64
        allow_sources: [public]
  compute:
    memory_pages: 64
    fuel: 300000
    host_calls: 50
    timeout_ms: 2000
"#;

#[test]
fn declarative_data_enforces_tenant_isolation_uniqueness_cas_and_owner_scoping() {
    let policy = Manifest::parse(DATA_MANIFEST).unwrap();
    let backend = MemoryDataBackend::new();
    let orders: &[Order] = &[];

    let alpha_alice = Grant::new(&policy, "alpha", orders)
        .unwrap()
        .with_data(&backend)
        .with_subject(SubjectContext::new("alice", vec!["user".into()]).unwrap());
    let alpha_bob = Grant::new(&policy, "alpha", orders)
        .unwrap()
        .with_data(&backend)
        .with_subject(SubjectContext::new("bob", vec!["user".into()]).unwrap());
    let beta_alice = Grant::new(&policy, "beta", orders)
        .unwrap()
        .with_data(&backend)
        .with_subject(SubjectContext::new("alice", vec!["user".into()]).unwrap());

    // 1. Insert user & verify unique constraints on username and email within tenant.
    let u1 = br#"{"username":"alice","email":"alice@example.com","bio":null}"#;
    assert_eq!(
        alpha_alice.data_insert("users", "u1", u1).unwrap(),
        DataWriteOutcome::Applied(1)
    );
    // Duplicate username in same tenant -> UniqueConflict (-2).
    assert_eq!(
        alpha_alice
            .data_insert(
                "users",
                "u2",
                br#"{"username":"alice","email":"other@example.com"}"#
            )
            .unwrap(),
        DataWriteOutcome::UniqueConflict
    );
    // Duplicate email in same tenant -> UniqueConflict (-2).
    assert_eq!(
        alpha_alice
            .data_insert(
                "users",
                "u3",
                br#"{"username":"other","email":"alice@example.com"}"#
            )
            .unwrap(),
        DataWriteOutcome::UniqueConflict
    );
    // Same username/email in different tenant beta succeeds (strict tenant isolation I02).
    assert_eq!(
        beta_alice.data_insert("users", "u1", u1).unwrap(),
        DataWriteOutcome::Applied(1)
    );

    // 2. Delete on `users` is NOT authorized in manifest -> denied with zero backend hits.
    let hits_before = backend.access_count();
    assert!(
        alpha_alice
            .data_delete("users", "u1")
            .unwrap_err()
            .to_string()
            .contains("data.delete denied")
    );
    assert_eq!(backend.access_count(), hits_before);

    // Unlisted collection -> denied with zero backend hits.
    assert!(
        alpha_alice
            .data_get("audit_logs", "1")
            .unwrap_err()
            .to_string()
            .contains("data collection denied")
    );
    assert_eq!(backend.access_count(), hits_before);

    // 3. Owner-scoped `articles`: anonymous insert is refused (`ForbiddenOwner`).
    let alpha_anon = Grant::new(&policy, "alpha", orders)
        .unwrap()
        .with_data(&backend);
    assert_eq!(
        alpha_anon
            .data_insert(
                "articles",
                "a1",
                br#"{"slug":"hello","author":"alice","tag":["rust","wasm"]}"#
            )
            .unwrap(),
        DataWriteOutcome::ForbiddenOwner
    );

    // Authenticated alice inserts article a1 (version 1).
    assert_eq!(
        alpha_alice
            .data_insert(
                "articles",
                "a1",
                br#"{"slug":"hello","author":"alice","tag":["rust","wasm"]}"#
            )
            .unwrap(),
        DataWriteOutcome::Applied(1)
    );

    // Bob cannot update or delete alice's owner-scoped article!
    assert_eq!(
        alpha_bob
            .data_update(
                "articles",
                "a1",
                1,
                br#"{"slug":"hello","author":"bob","tag":["pwned"]}"#
            )
            .unwrap(),
        DataWriteOutcome::ForbiddenOwner
    );
    assert_eq!(
        alpha_bob.data_delete("articles", "a1").unwrap(),
        DataDeleteOutcome::ForbiddenOwner
    );

    // Optimistic locking (CAS): stale expected_version fails with VersionConflict (-4).
    assert_eq!(
        alpha_alice
            .data_update(
                "articles",
                "a1",
                99,
                br#"{"slug":"hello","author":"alice","tag":["rust"]}"#
            )
            .unwrap(),
        DataWriteOutcome::VersionConflict
    );
    assert_eq!(
        alpha_alice
            .data_update(
                "articles",
                "a1",
                1,
                br#"{"slug":"hello","author":"alice","tag":["rust","aegis"]}"#
            )
            .unwrap(),
        DataWriteOutcome::Applied(2)
    );

    // 4. Filter query matches array element (`tag=aegis`) and rejects non-allowlisted fields.
    let res = alpha_alice
        .data_query("articles", "tag=aegis", 10, 0)
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&res).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 1);
    assert_eq!(parsed[0]["slug"], "hello");

    let hits_before_bad_filter = backend.access_count();
    assert!(
        alpha_alice
            .data_query("articles", "password_hash=secret", 10, 0)
            .unwrap_err()
            .to_string()
            .contains("filter field not allowed")
    );
    assert_eq!(backend.access_count(), hits_before_bad_filter);

    // Beta tenant cannot see alpha's articles.
    assert!(beta_alice.data_get("articles", "a1").unwrap().is_none());
}

#[test]
fn data_read_taints_information_flow_and_blocks_unauthorized_network_egress() {
    let policy = Manifest::parse(DATA_MANIFEST).unwrap();
    let backend = MemoryDataBackend::new();
    let network = MemoryNetworkBackend::new();
    let orders: &[Order] = &[];

    let grant = Grant::new(&policy, "alpha", orders)
        .unwrap()
        .with_data(&backend)
        .with_network(&network);

    // Reading declarative tenant data taints the grant even on a miss.
    assert!(grant.data_get("users", "missing").unwrap().is_none());

    // Subsequent call to a public-only network sink is blocked by M1 information flow (zero egress).
    let err = grant.network_call("public_ping", b"leak").unwrap_err();
    assert!(err.to_string().contains("information flow"));
    assert!(network.calls().is_empty());
}

#[test]
fn malicious_wasm_cannot_delete_other_users_record_or_bypass_data_policy() {
    let policy = Manifest::parse(DATA_MANIFEST).unwrap();
    let backend = MemoryDataBackend::new();
    let orders: &[Order] = &[];

    let alice_grant = Grant::new(&policy, "alpha", orders)
        .unwrap()
        .with_data(&backend)
        .with_subject(SubjectContext::new("alice", vec!["user".into()]).unwrap());
    assert_eq!(
        alice_grant
            .data_insert("articles", "a1", br#"{"slug":"s1","author":"alice"}"#)
            .unwrap(),
        DataWriteOutcome::Applied(1)
    );

    // Malicious Wasm tries to delete alice's article while running under bob's authenticated grant.
    let malicious_delete_wasm = wat::parse_str(
        r#"
        (module
          (import "env" "aegis_data_delete" (func $del (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "articles")
          (data (i32.const 16) "a1")
          (func (export "query") (param i32) (result i64)
            (i64.extend_i32_s
              (call $del (i32.const 0) (i32.const 8) (i32.const 16) (i32.const 2)))))
        "#,
    )
    .unwrap();

    let bob_grant = Grant::new(&policy, "alpha", orders)
        .unwrap()
        .with_data(&backend)
        .with_subject(SubjectContext::new("bob", vec!["user".into()]).unwrap());
    let code = bob_grant.run(&malicious_delete_wasm, 0).unwrap();
    assert_eq!(code, -3, "host must return ForbiddenOwner (-3)");

    // Host-side verification: alice's article still exists untouched!
    assert!(alice_grant.data_get("articles", "a1").unwrap().is_some());

    // Static ABI check: a module under compute.yaml importing aegis_data_get is rejected.
    let compute = Manifest::parse(include_str!("../examples/compute.yaml")).unwrap();
    assert!(
        abi::validate(&compute, &malicious_delete_wasm)
            .unwrap_err()
            .to_string()
            .contains("unauthorized import")
    );
}

#[test]
fn sqlite_data_backend_persists_records_uniqueness_and_ownership_across_reopen() {
    let policy = Manifest::parse(DATA_MANIFEST).unwrap();
    let db_path = std::env::temp_dir().join(format!("aegis-data-sqlite-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let orders: &[Order] = &[];

    {
        let sqlite = SqliteDataBackend::open(&db_path).unwrap();
        let grant = Grant::new(&policy, "alpha", orders)
            .unwrap()
            .with_data(&sqlite)
            .with_subject(SubjectContext::new("alice", vec!["user".into()]).unwrap());
        assert_eq!(
            grant
                .data_insert(
                    "users",
                    "u1",
                    br#"{"username":"alice","email":"alice@test.com"}"#
                )
                .unwrap(),
            DataWriteOutcome::Applied(1)
        );
        assert_eq!(
            grant
                .data_insert(
                    "articles",
                    "art1",
                    br#"{"slug":"art-1","author":"alice","tag":["cms"]}"#
                )
                .unwrap(),
            DataWriteOutcome::Applied(1)
        );
    }

    // Reopen database from disk and verify persistence, uniqueness, CAS, and ownership.
    {
        let sqlite = SqliteDataBackend::open(&db_path).unwrap();
        let alice = Grant::new(&policy, "alpha", orders)
            .unwrap()
            .with_data(&sqlite)
            .with_subject(SubjectContext::new("alice", vec!["user".into()]).unwrap());
        let bob = Grant::new(&policy, "alpha", orders)
            .unwrap()
            .with_data(&sqlite)
            .with_subject(SubjectContext::new("bob", vec!["user".into()]).unwrap());

        let got = alice.data_get("users", "u1").unwrap().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&got).unwrap();
        assert_eq!(v["email"], "alice@test.com");

        // Unique constraint survives restart.
        assert_eq!(
            alice
                .data_insert(
                    "users",
                    "u2",
                    br#"{"username":"other","email":"alice@test.com"}"#
                )
                .unwrap(),
            DataWriteOutcome::UniqueConflict
        );

        // Ownership survives restart.
        assert_eq!(
            bob.data_delete("articles", "art1").unwrap(),
            DataDeleteOutcome::ForbiddenOwner
        );

        // Query + CAS update + delete work across restart.
        let list = alice.data_query("articles", "tag=cms", 10, 0).unwrap();
        let arr: serde_json::Value = serde_json::from_slice(&list).unwrap();
        assert_eq!(arr.as_array().unwrap().len(), 1);
        assert_eq!(
            alice
                .data_update(
                    "articles",
                    "art1",
                    1,
                    br#"{"slug":"art-1","author":"alice","tag":["cms","erp"]}"#
                )
                .unwrap(),
            DataWriteOutcome::Applied(2)
        );
        assert_eq!(
            alice.data_delete("articles", "art1").unwrap(),
            DataDeleteOutcome::Deleted
        );
    }

    let _ = std::fs::remove_file(&db_path);
}
