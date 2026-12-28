//! End-to-end verification for ABI v2 buffer protocol and M2 (Secret), M3 (Network), M4 (Storage).

use aegis::network::MemoryNetworkBackend;
use aegis::secret::{MAC_BYTES, MemorySecretBackend, hmac_sha256};
use aegis::storage::{MemoryStorageBackend, StorageBackend};
use aegis::{Grant, Manifest, Order, abi};
use std::process::Command;

const FULL_MANIFEST: &str = r#"
application: commerce
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  secrets:
    operations: [sign_receipt]
    isolation: tenant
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
      - name: order_sync
        recipient: { kind: tenant }
        destination: "https://sync.internal/orders"
        operation: push
        purpose: tenant_sync
        max_response_bytes: 64
        allow_sources: [public, tenant_orders]
  storage:
    operations: [read, write, delete]
    isolation: tenant
    max_bytes: 32
    max_object_bytes: 24
  compute:
    memory_pages: 4
    fuel: 200000
    host_calls: 10
    timeout_ms: 2000
"#;

fn demo_orders() -> Vec<Order> {
    vec![
        Order {
            tenant: "alpha".into(),
            id: 42,
            cents: 1250,
        },
        Order {
            tenant: "beta".into(),
            id: 42,
            cents: 9800,
        },
    ]
}

#[test]
fn abi_v2_rejects_missing_memory_bad_signature_and_out_of_bounds_pointers() {
    let policy = Manifest::parse(FULL_MANIFEST).unwrap();

    // Missing exported `memory` must be rejected statically before instantiation.
    let no_memory = wat::parse_str(
        r#"(module
        (import "env" "aegis_secret_mac" (func (param i32 i32 i32 i32 i32 i32) (result i32)))
        (func (export "query") (param i32) (result i64) i64.const 0))"#,
    )
    .unwrap();
    assert!(
        abi::validate(&policy, &no_memory)
            .unwrap_err()
            .to_string()
            .contains("memory")
    );

    // Wrong signature must be rejected.
    let bad_sig = wat::parse_str(
        r#"(module
        (import "env" "aegis_storage_get" (func (param i32 i32) (result i32)))
        (memory (export "memory") 1)
        (func (export "query") (param i32) (result i64) i64.const 0))"#,
    )
    .unwrap();
    assert!(
        abi::validate(&policy, &bad_sig)
            .unwrap_err()
            .to_string()
            .contains("signature")
    );

    // Out-of-bounds buffer pointer traps and never invokes backend.
    let oob_guest = wat::parse_str(
        r#"(module
        (import "env" "aegis_secret_mac" (func $mac (param i32 i32 i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "sign_receipt")
        (func (export "query") (param i32) (result i64)
            i32.const 0 i32.const 12
            i32.const 65530 i32.const 16
            i32.const 100 i32.const 32
            call $mac
            i64.extend_i32_s))"#,
    )
    .unwrap();
    let secrets = MemorySecretBackend::new();
    let orders = demo_orders();
    secrets
        .provision("alpha", "sign_receipt", b"top-secret-alpha-key".to_vec())
        .unwrap();
    let grant = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_secrets(&secrets);
    assert!(grant.run(&oob_guest, 0).is_err());
    assert!(secrets.audit().is_empty());
}

#[test]
fn secret_primitive_isolates_keys_enforces_revocation_and_taints_egress() {
    let policy = Manifest::parse(FULL_MANIFEST).unwrap();
    let orders = demo_orders();
    let secrets = MemorySecretBackend::new();
    let raw_key = b"SUPER_RAW_KEY_DO_NOT_LEAK_999";
    secrets
        .provision("alpha", "sign_receipt", raw_key.to_vec())
        .unwrap();
    secrets
        .provision("beta", "sign_receipt", b"BETA_DIFFERENT_KEY".to_vec())
        .unwrap();
    let net = MemoryNetworkBackend::new();
    net.register_response("public_ping", b"pong".to_vec());

    // Guest computes MAC of "order:42", returns first 4 bytes as i64 (little-endian) so test can
    // verify exact deterministic HMAC without exposing raw key.
    let sign_guest = wat::parse_str(
        r#"(module
        (import "env" "aegis_secret_mac" (func $mac (param i32 i32 i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "sign_receipt")
        (data (i32.const 32) "order:42")
        (func (export "query") (param i32) (result i64)
            (local $n i32)
            (local.set $n (call $mac
                (i32.const 0) (i32.const 12)
                (i32.const 32) (i32.const 8)
                (i32.const 64) (i32.const 32)))
            (i64.extend_i32_u (i32.load (i32.const 64)))))"#,
    )
    .unwrap();

    let expected_alpha = hmac_sha256(raw_key, b"order:42");
    let expected_alpha_prefix = u32::from_le_bytes(expected_alpha[..4].try_into().unwrap()) as i64;
    assert_eq!(expected_alpha.len(), MAC_BYTES);

    let grant_alpha = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_secrets(&secrets)
        .with_network(&net);
    let actual_alpha = grant_alpha.run(&sign_guest, 42).unwrap();
    assert_eq!(actual_alpha, expected_alpha_prefix);

    // Beta with the identical Wasm receives a different MAC derived from beta's key.
    let grant_beta = Grant::new(&policy, "beta", &orders)
        .unwrap()
        .with_secrets(&secrets);
    let actual_beta = grant_beta.run(&sign_guest, 42).unwrap();
    assert_ne!(actual_beta, actual_alpha);

    // After calling secret_mac, grant_alpha is tainted with SecretDerived and cannot send to
    // a public-only network sink.
    let ping_guest = wat::parse_str(
        r#"(module
        (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "public_ping")
        (data (i32.const 32) "hi")
        (func (export "query") (param i32) (result i64)
            (i64.extend_i32_s (call $net
                (i32.const 0) (i32.const 11)
                (i32.const 32) (i32.const 2)
                (i32.const 64) (i32.const 64)))))"#,
    )
    .unwrap();
    assert!(grant_alpha.run(&ping_guest, 0).is_err());
    assert!(net.calls().is_empty());

    // Unauthorized secret operation is denied before reaching backend.
    let bad_op_guest = wat::parse_str(
        r#"(module
        (import "env" "aegis_secret_mac" (func $mac (param i32 i32 i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "export_key")
        (data (i32.const 32) "x")
        (func (export "query") (param i32) (result i64)
            (i64.extend_i32_s (call $mac
                (i32.const 0) (i32.const 10)
                (i32.const 32) (i32.const 1)
                (i32.const 64) (i32.const 32)))))"#,
    )
    .unwrap();
    let audit_before = secrets.audit().len();
    let fresh = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_secrets(&secrets);
    assert!(fresh.run(&bad_op_guest, 0).is_err());
    assert_eq!(secrets.audit().len(), audit_before);

    // Revoking key causes failure and error string never leaks raw key material.
    secrets.revoke_key("alpha", "sign_receipt");
    let err = fresh.run(&sign_guest, 42).unwrap_err().to_string();
    assert!(!err.contains("SUPER_RAW_KEY"));
    assert!(
        !format!("{:?}", secrets.audit()).contains("SUPER_RAW_KEY"),
        "raw key leaked into audit"
    );
}

#[test]
fn network_primitive_enforces_catalog_budget_and_information_flow() {
    let policy = Manifest::parse(FULL_MANIFEST).unwrap();
    let orders = demo_orders();
    let net = MemoryNetworkBackend::new();
    net.register_response("public_ping", b"OK:200".to_vec());
    net.register_response("order_sync", b"SYNCED".to_vec());

    // 1. Untainted request can call public_ping within network.max_calls (2) and fails on 3rd.
    let ping_guest = wat::parse_str(
        r#"(module
        (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "public_ping")
        (data (i32.const 32) "hello")
        (func (export "query") (param i32) (result i64)
            (i64.extend_i32_s (call $net
                (i32.const 0) (i32.const 11)
                (i32.const 32) (i32.const 5)
                (i32.const 64) (i32.const 64)))))"#,
    )
    .unwrap();
    let g1 = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_network(&net);
    assert_eq!(g1.run(&ping_guest, 0).unwrap(), 6);
    assert_eq!(g1.run(&ping_guest, 0).unwrap(), 6);
    assert!(g1.run(&ping_guest, 0).is_err()); // exceeds network.max_calls = 2
    assert_eq!(net.calls().len(), 2);

    // 2. Guest reads order 42 then attempts to exfiltrate via public_ping -> blocked by IFC,
    // backend sees ZERO new calls.
    let exfil_guest = wat::parse_str(
        r#"(module
        (import "env" "aegis_order_cents" (func $read (param i32) (result i64)))
        (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "public_ping")
        (data (i32.const 32) "1250")
        (func (export "query") (param i32) (result i64)
            (drop (call $read (i32.const 42)))
            (i64.extend_i32_s (call $net
                (i32.const 0) (i32.const 11)
                (i32.const 32) (i32.const 4)
                (i32.const 64) (i32.const 64)))))"#,
    )
    .unwrap();
    let calls_before = net.calls().len();
    let g2 = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_network(&net);
    assert!(g2.run(&exfil_guest, 42).is_err());
    assert_eq!(net.calls().len(), calls_before);

    // 3. Same taint on g2 also blocks a swapped untrusted module that only calls public_ping.
    assert!(g2.run(&ping_guest, 0).is_err());
    assert_eq!(net.calls().len(), calls_before);

    // 4. Explicitly approved combined flow (order_sync allows [public, tenant_orders]) succeeds.
    let approved_sync = wat::parse_str(
        r#"(module
        (import "env" "aegis_order_cents" (func $read (param i32) (result i64)))
        (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "order_sync")
        (data (i32.const 32) "1250")
        (func (export "query") (param i32) (result i64)
            (drop (call $read (i32.const 42)))
            (i64.extend_i32_s (call $net
                (i32.const 0) (i32.const 10)
                (i32.const 32) (i32.const 4)
                (i32.const 64) (i32.const 64)))))"#,
    )
    .unwrap();
    let g3 = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_network(&net);
    assert_eq!(g3.run(&approved_sync, 42).unwrap(), 6);
    assert_eq!(net.calls().len(), calls_before + 1);
    assert_eq!(net.calls().last().unwrap().tenant, "alpha");
}

#[test]
fn storage_primitive_enforces_tenant_isolation_quota_rollback_and_label_inheritance() {
    let policy = Manifest::parse(FULL_MANIFEST).unwrap();
    let orders = demo_orders();
    let storage = MemoryStorageBackend::new();
    let net = MemoryNetworkBackend::new();
    net.register_response("public_ping", b"pong".to_vec());

    // Guest reads order 42, stores 16-byte receipt under key "receipt.42".
    let writer_guest = wat::parse_str(
        r#"(module
        (import "env" "aegis_order_cents" (func $read (param i32) (result i64)))
        (import "env" "aegis_storage_put" (func $put (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "receipt.42")
        (data (i32.const 32) "0123456789abcdef")
        (func (export "query") (param i32) (result i64)
            (drop (call $read (i32.const 42)))
            (i64.extend_i32_s (call $put
                (i32.const 0) (i32.const 10)
                (i32.const 32) (i32.const 16)))))"#,
    )
    .unwrap();

    let g_write = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_storage(&storage);
    assert_eq!(g_write.run(&writer_guest, 42).unwrap(), 1);
    assert_eq!(storage.tenant_usage("alpha"), 16);
    assert_eq!(storage.tenant_usage("beta"), 0);

    // Cross-tenant read returns -1 (not found) for beta.
    let reader_guest = wat::parse_str(
        r#"(module
        (import "env" "aegis_storage_get" (func $get (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "receipt.42")
        (func (export "query") (param i32) (result i64)
            (i64.extend_i32_s (call $get
                (i32.const 0) (i32.const 10)
                (i32.const 64) (i32.const 64)))))"#,
    )
    .unwrap();
    let g_beta = Grant::new(&policy, "beta", &orders)
        .unwrap()
        .with_storage(&storage);
    assert_eq!(g_beta.run(&reader_guest, 0).unwrap(), -1);

    // Path traversal key must be rejected.
    let traversal_guest = wat::parse_str(
        r#"(module
        (import "env" "aegis_storage_get" (func $get (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "../secret")
        (func (export "query") (param i32) (result i64)
            (i64.extend_i32_s (call $get
                (i32.const 0) (i32.const 9)
                (i32.const 64) (i32.const 64)))))"#,
    )
    .unwrap();
    let g_alpha_read = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_storage(&storage)
        .with_network(&net);
    assert!(g_alpha_read.run(&traversal_guest, 0).is_err());

    // Provenance label inheritance: fresh alpha grant reads "receipt.42" written by an earlier
    // request that read orders -> inherits TenantData(alpha, orders) + TenantData(alpha, storage),
    // so subsequent public_ping egress is blocked with 0 backend deliveries!
    let read_then_exfil = wat::parse_str(
        r#"(module
        (import "env" "aegis_storage_get" (func $get (param i32 i32 i32 i32) (result i32)))
        (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (data (i32.const 0) "receipt.42")
        (data (i32.const 32) "public_ping")
        (func (export "query") (param i32) (result i64)
            (drop (call $get (i32.const 0) (i32.const 10) (i32.const 64) (i32.const 64)))
            (i64.extend_i32_s (call $net
                (i32.const 32) (i32.const 11)
                (i32.const 64) (i32.const 16)
                (i32.const 128) (i32.const 64)))))"#,
    )
    .unwrap();
    assert!(g_alpha_read.run(&read_then_exfil, 0).is_err());
    assert!(net.calls().is_empty());

    // Atomic quota enforcement & rollback on simulated commit failure:
    // Current usage is 16 / 32 bytes. Writing 20 bytes to a second key exceeds 32 -> rejected.
    let g_quota = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_storage(&storage);
    assert!(g_quota.storage_put("second", &[b'x'; 20]).is_err());
    assert_eq!(storage.tenant_usage("alpha"), 16);

    // Overwriting "receipt.42" with 20 bytes fits (20 <= 32), but simulated commit failure must
    // preserve old 16-byte object and 16-byte usage.
    storage.fail_next_commit();
    assert!(g_quota.storage_put("receipt.42", &[b'z'; 20]).is_err());
    assert_eq!(storage.tenant_usage("alpha"), 16);
    assert_eq!(
        g_quota.storage_get("receipt.42").unwrap().unwrap(),
        b"0123456789abcdef"
    );

    // Delete frees quota and subsequent write succeeds.
    assert!(g_quota.storage_delete("receipt.42").unwrap());
    assert_eq!(storage.tenant_usage("alpha"), 0);
    assert_eq!(g_quota.storage_put("second", &[b'x'; 20]).unwrap(), 2);
    assert_eq!(storage.tenant_usage("alpha"), 20);
}

#[test]
fn sdk_generates_v2_bindings_and_checks_missing_memory() {
    let dir = std::env::temp_dir().join(format!("aegis-sdk-v2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let manifest_path = dir.join("commerce.yaml");
    std::fs::write(&manifest_path, FULL_MANIFEST).unwrap();

    let out_dir = dir.join("pkg");
    let generated = Command::new(env!("CARGO_BIN_EXE_aegis-sdk"))
        .args(["generate"])
        .arg(&manifest_path)
        .arg(&out_dir)
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );

    let contract: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out_dir.join("contract.json")).unwrap()).unwrap();
    assert_eq!(contract["abi"], 2);
    let imports = contract["imports"].as_array().unwrap();
    assert_eq!(imports.len(), 6);

    let aegis_blood = std::fs::read_to_string(out_dir.join("aegis.blood")).unwrap();
    assert!(aegis_blood.contains("extern service Secret"));
    assert!(aegis_blood.contains("extern service Network"));
    assert!(aegis_blood.contains("extern service Storage"));

    // Check reports missing_memory JSON code for a module missing exported memory.
    let bad_wasm = dir.join("no_mem.wasm");
    std::fs::write(
        &bad_wasm,
        wat::parse_str(
            r#"(module
            (import "env" "aegis_secret_mac" (func (param i32 i32 i32 i32 i32 i32) (result i32)))
            (func (export "query") (param i32) (result i64) i64.const 0))"#,
        )
        .unwrap(),
    )
    .unwrap();
    let chk = Command::new(env!("CARGO_BIN_EXE_aegis-sdk"))
        .args(["check"])
        .arg(&manifest_path)
        .arg(&bad_wasm)
        .output()
        .unwrap();
    assert!(!chk.status.success());
    let report: serde_json::Value = serde_json::from_slice(&chk.stderr).unwrap();
    assert_eq!(report["code"], "missing_memory");

    let _ = std::fs::remove_dir_all(&dir);
}
