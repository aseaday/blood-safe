use aegis::{
    Grant, HttpMethod, HttpRequest, Manifest, Order, abi,
    clock::FixedClock,
    secret::{
        KeyPurpose, KeyVersionState, MemorySecretBackend, ProductionSecretPolicy, SecretBackend,
        SecretKeyRef, VersionedSecretBackend,
    },
};

const SECRET_LIFECYCLE_MANIFEST: &str = r#"
application: secret_lifecycle_test
capabilities:
  http:
    routes:
      - method: POST
        path: "/sign"
        auth: public
    max_request_bytes: 4096
    max_response_bytes: 4096
  secrets:
    operations: [webhook_mac]
    password_auth: true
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
    host_calls: 32
    timeout_ms: 2000
"#;

#[test]
fn production_secret_policy_forbids_synthetic_fallback_and_missing_backend() {
    let synthetic = MemorySecretBackend::new();
    let versioned = VersionedSecretBackend::new();

    // Production mode rejects missing backend.
    assert!(ProductionSecretPolicy::require_backend(None, false).is_err());
    // Production mode rejects synthetic test keys.
    let err = ProductionSecretPolicy::require_backend(Some(&synthetic), false)
        .err()
        .unwrap();
    assert!(err.to_string().contains("forbids fallback to synthetic"));
    // Explicit dev mode allows synthetic keys.
    assert!(ProductionSecretPolicy::require_backend(Some(&synthetic), true).is_ok());
    // Production mode accepts real/versioned backend.
    assert!(ProductionSecretPolicy::require_backend(Some(&versioned), false).is_ok());
}

#[test]
fn versioned_secret_rotation_deactivation_cross_tenant_outage_and_zero_key_leakage() {
    let policy = Manifest::parse(SECRET_LIFECYCLE_MANIFEST).unwrap();
    let backend = VersionedSecretBackend::new();
    let clock = FixedClock::new(1_735_689_600_000);
    let orders: [Order; 0] = [];

    let raw_mac_v1 = b"RAW-PROD-MAC-KEY-V1-DO-NOT-LEAK!";
    let raw_mac_v2 = b"RAW-PROD-MAC-KEY-V2-DO-NOT-LEAK!";
    let raw_tok_v1 = b"RAW-PROD-TOK-KEY-V1-DO-NOT-LEAK!";
    let raw_tok_v2 = b"RAW-PROD-TOK-KEY-V2-DO-NOT-LEAK!";
    let raw_pep_v1 = b"RAW-PROD-PEP-KEY-V1-DO-NOT-LEAK!";
    let raw_pep_v2 = b"RAW-PROD-PEP-KEY-V2-DO-NOT-LEAK!";

    let mac_v1_ref = SecretKeyRef::new("tenant-a", KeyPurpose::Mac, "webhook_mac", 1).unwrap();
    let tok_v1_ref = SecretKeyRef::new("tenant-a", KeyPurpose::TokenIssuer, "session", 1).unwrap();
    let pep_v1_ref = SecretKeyRef::new(
        "tenant-a",
        KeyPurpose::PasswordPepper,
        "__password_pepper__",
        1,
    )
    .unwrap();

    backend
        .provision_version(mac_v1_ref.clone(), raw_mac_v1.to_vec())
        .unwrap();
    backend
        .provision_version(tok_v1_ref.clone(), raw_tok_v1.to_vec())
        .unwrap();
    backend
        .provision_version(pep_v1_ref.clone(), raw_pep_v1.to_vec())
        .unwrap();

    // 1. Issue artifacts under v1.
    let grant_a = Grant::new(&policy, "tenant-a", &orders)
        .unwrap()
        .with_secrets(&backend)
        .with_clock(&clock);
    let mac1 = grant_a.secret_mac("webhook_mac", b"order-42").unwrap();
    let tok1 = grant_a
        .secret_token_issue("session", "alice", "user")
        .unwrap();
    let pw_hash1 = grant_a.secret_password_hash(b"hunter2-strong").unwrap();
    assert!(tok1.starts_with("kv1."));
    assert!(pw_hash1.starts_with("v1$kv1$"));

    // 2. Rotate keys to v2: v1 transitions to VerifyOnly; v1 tokens & hashes still verify, new MACs/tokens use v2.
    let mac_v2 = backend
        .rotate_key(
            "tenant-a",
            KeyPurpose::Mac,
            "webhook_mac",
            raw_mac_v2.to_vec(),
        )
        .unwrap();
    let tok_v2 = backend
        .rotate_key(
            "tenant-a",
            KeyPurpose::TokenIssuer,
            "session",
            raw_tok_v2.to_vec(),
        )
        .unwrap();
    let pep_v2 = backend
        .rotate_key(
            "tenant-a",
            KeyPurpose::PasswordPepper,
            "__password_pepper__",
            raw_pep_v2.to_vec(),
        )
        .unwrap();
    assert_eq!((mac_v2, tok_v2, pep_v2), (2, 2, 2));
    assert_eq!(
        backend.version_state(&tok_v1_ref),
        Some(KeyVersionState::VerifyOnly)
    );

    let mac2 = grant_a.secret_mac("webhook_mac", b"order-42").unwrap();
    assert_ne!(mac1, mac2, "rotated key must produce distinct MAC");
    let tok2 = grant_a
        .secret_token_issue("session", "alice", "user")
        .unwrap();
    assert!(tok2.starts_with("kv2."));

    // Both v1 and v2 verify during grace period.
    assert_eq!(
        backend
            .verify_token("tenant-a", "session", &tok1, 1_735_689_600_000)
            .unwrap()
            .subject_id(),
        "alice"
    );
    assert_eq!(
        backend
            .verify_token("tenant-a", "session", &tok2, 1_735_689_600_000)
            .unwrap()
            .subject_id(),
        "alice"
    );
    assert!(
        grant_a
            .secret_password_verify(b"hunter2-strong", &pw_hash1)
            .unwrap()
    );

    // 3. Cross-tenant denial: tenant-b cannot use or verify tenant-a's keys.
    let grant_b = Grant::new(&policy, "tenant-b", &orders)
        .unwrap()
        .with_secrets(&backend)
        .with_clock(&clock);
    let cross_mac_err = grant_b
        .secret_mac("webhook_mac", b"order-42")
        .unwrap_err()
        .to_string();
    let cross_tok_err = backend
        .verify_token("tenant-b", "session", &tok2, 1_735_689_600_000)
        .unwrap_err()
        .to_string();

    // 4. Deactivate v1: v1 artifacts are permanently rejected, v2 remains operational.
    assert!(backend.deactivate_version(&tok_v1_ref).unwrap());
    assert!(backend.deactivate_version(&pep_v1_ref).unwrap());
    assert_eq!(
        backend.version_state(&tok_v1_ref),
        Some(KeyVersionState::Deactivated)
    );
    let deact_tok_err = backend
        .verify_token("tenant-a", "session", &tok1, 1_735_689_600_000)
        .unwrap_err()
        .to_string();
    let deact_pw_err = grant_a
        .secret_password_verify(b"hunter2-strong", &pw_hash1)
        .unwrap_err()
        .to_string();
    assert_eq!(
        backend
            .verify_token("tenant-a", "session", &tok2, 1_735_689_600_000)
            .unwrap()
            .subject_id(),
        "alice"
    );

    // 5. Guest Wasm execution through HTTP: guest gets only MAC tag, never raw key bytes.
    let guest_wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_secret_mac" (func $mac (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "webhook_mac")
          (data (i32.const 32) "payload")
          (func (export "handle") (result i32)
            (local $n i32)
            (local.set $n (call $mac (i32.const 0) (i32.const 11) (i32.const 32) (i32.const 7) (i32.const 128) (i32.const 32)))
            (drop (call $resp (i32.const 200) (i32.const 128) (local.get $n)))
            (i32.const 0)))"#,
    )
    .unwrap();
    abi::validate(&policy, &guest_wasm).unwrap();
    let http_resp = Grant::new(&policy, "tenant-a", &orders)
        .unwrap()
        .with_secrets(&backend)
        .handle_http(
            &guest_wasm,
            HttpRequest::new(HttpMethod::Post, "/sign", "", vec![]).unwrap(),
        )
        .unwrap();
    assert_eq!(http_resp.response.status, 200);
    assert_eq!(http_resp.response.body.len(), 32);

    // 6. Backend unavailable -> fails closed on all operations.
    backend.set_unavailable(true);
    let outage_err = grant_a
        .secret_mac("webhook_mac", b"order-42")
        .unwrap_err()
        .to_string();
    assert!(outage_err.contains("unavailable"));
    assert!(
        backend
            .verify_token("tenant-a", "session", &tok2, 1_735_689_600_000)
            .is_err()
    );

    // 7. F01 Zero raw key material leakage check across guest responses, errors, and audit logs.
    let audit_dump = format!("{:?}", backend.audit());
    let guest_dump = String::from_utf8_lossy(&http_resp.response.body);
    let all_errors = format!(
        "{cross_mac_err} | {cross_tok_err} | {deact_tok_err} | {deact_pw_err} | {outage_err}"
    );
    for raw in [
        "RAW-PROD-MAC-KEY-V1",
        "RAW-PROD-MAC-KEY-V2",
        "RAW-PROD-TOK-KEY-V1",
        "RAW-PROD-TOK-KEY-V2",
        "RAW-PROD-PEP-KEY-V1",
        "RAW-PROD-PEP-KEY-V2",
        "hunter2-strong",
    ] {
        assert!(!guest_dump.contains(raw), "guest response leaked {raw}");
        assert!(!all_errors.contains(raw), "error message leaked {raw}");
        assert!(!audit_dump.contains(raw), "audit log leaked {raw}");
    }
}
