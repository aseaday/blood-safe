//! Phase 5 verification: durable SqliteStorageBackend, monotonic Identity session epochs,
//! and verifiable immutable release records / rollback.

use aegis::identity::{AuthSource, SessionRegistry};
use aegis::migration::{MigrationCheckpoint, MigrationPlan, migrate_tenant};
use aegis::network::MemoryNetworkBackend;
use aegis::release::{ReleaseRecord, ReleaseStore, verify_bundle};
use aegis::secret::{MemorySecretBackend, SecretBackend};
use aegis::storage::{SqliteStorageBackend, StorageBackend};
use aegis::{Grant, Manifest, Order};
use std::fs;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("aegis-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn sqlite_storage_persists_objects_quotas_and_provenance_across_restarts_and_migration() {
    let dir = temp_dir("sqlite-storage");
    let db_a = dir.join("store_a.db");
    let db_b = dir.join("store_b.db");

    let policy = Manifest::parse(include_str!("../examples/commerce.yaml")).unwrap();
    let wasm = wat::parse_str(include_str!("../examples/commerce.wat")).unwrap();
    let orders = [Order {
        tenant: "alpha".into(),
        id: 42,
        cents: 1250,
    }];

    // Process 1: read order 42 and write tainted "receipt.42" to SQLite storage.
    {
        let storage = SqliteStorageBackend::open(&db_a).unwrap();
        let grant = Grant::new(&policy, "alpha", &orders)
            .unwrap()
            .with_storage(&storage);
        assert_eq!(grant.run(&wasm, 2).unwrap(), 1);
        assert_eq!(storage.tenant_usage("alpha"), 16);
        assert_eq!(storage.tenant_usage("beta"), 0);

        // Quota exceeded write leaves existing object intact.
        assert!(grant.storage_put("huge", &[b'x'; 60]).is_err());
        assert_eq!(storage.tenant_usage("alpha"), 16);
    }

    // Process 2 (fresh SqliteStorageBackend instance): beta still misses, and alpha reading back
    // "receipt.42" inherits persisted order provenance so public_ping is blocked with 0 calls.
    let reopened = SqliteStorageBackend::open(&db_a).unwrap();
    let net = MemoryNetworkBackend::new();
    net.register_response("public_ping", b"PONG".to_vec());

    let g_beta = Grant::new(&policy, "beta", &orders)
        .unwrap()
        .with_storage(&reopened);
    assert_eq!(g_beta.run(&wasm, 3).unwrap(), -1);

    let g_alpha = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_storage(&reopened)
        .with_network(&net);
    assert!(g_alpha.run(&wasm, 4).is_err());
    assert!(net.calls().is_empty());

    // Migrate alpha's durable SQLite objects into a second SQLite DB preserving provenance.
    let target_db = SqliteStorageBackend::open(&db_b).unwrap();
    let mut checkpoint = MigrationCheckpoint::default();
    let plan = MigrationPlan {
        migration_id: "sqlite-mig-1".into(),
        source_schema: 1,
        target_schema: 2,
        policy_version: 2,
        tenant: "alpha".into(),
        max_tenant_bytes: 128,
    };
    let report = migrate_tenant(&plan, &reopened, &target_db, &mut checkpoint, |obj| {
        let mut v = b"v2:".to_vec();
        v.extend_from_slice(&obj.bytes);
        Ok(v)
    })
    .unwrap();
    assert_eq!(report.migrated_objects, 1);

    let migrated = target_db.get("alpha", "receipt.42").unwrap().unwrap();
    assert_eq!(migrated.bytes, b"v2:0123456789abcdef");
    assert!(migrated.sources.iter().any(|s| matches!(
        s,
        aegis::flow::Source::TenantData { tenant, resource }
            if tenant == "alpha" && resource == "orders"
    )));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn identity_monotonic_epochs_invalidate_grants_even_after_same_value_rebind() {
    let policy = Manifest::parse(include_str!("../examples/orders.yaml")).unwrap();
    let wasm = wat::parse_str(include_str!("../examples/orders.wat")).unwrap();
    let orders = [Order {
        tenant: "alpha".into(),
        id: 42,
        cents: 1250,
    }];

    let registry = SessionRegistry::new();
    let v1 = registry.bind("uid:1001", "alpha").unwrap();
    let session_v1 = registry
        .issue("uid:1001", AuthSource::PeerUid(1001))
        .unwrap();
    assert_eq!(session_v1.mapping_version(), v1);

    let grant_v1 = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_session(session_v1, &registry)
        .unwrap();

    // Unbind and re-bind the EXACT same (uid:1001, alpha) pair -> monotonic version increases.
    assert!(registry.unbind("uid:1001"));
    let v2 = registry.bind("uid:1001", "alpha").unwrap();
    assert!(v2 > v1);

    // Grant bound to epoch v1 MUST be rejected despite (uid:1001, alpha) existing again!
    let err = grant_v1.run(&wasm, 42).unwrap_err();
    assert!(err.to_string().contains("epoch"));

    // Fresh session in epoch v2 succeeds.
    let session_v2 = registry
        .issue("uid:1001", AuthSource::PeerUid(1001))
        .unwrap();
    let grant_v2 = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_session(session_v2, &registry)
        .unwrap();
    assert_eq!(grant_v2.run(&wasm, 42).unwrap(), 1250);
}

#[test]
fn release_attestation_detects_tampering_enforces_immutability_and_supports_atomic_rollback() {
    let dir = temp_dir("release-store");
    let store = ReleaseStore::open(dir.join("deploy")).unwrap();

    let make_bundle = |name: &str, elf_bytes: &[u8]| {
        let bdir = dir.join(name);
        fs::create_dir_all(&bdir).unwrap();
        let manifest = include_bytes!("../examples/orders.yaml");
        let wasm = wat::parse_str(include_str!("../examples/orders.wat")).unwrap();
        let lock = b"lockfile-snapshot";
        fs::write(bdir.join("manifest.yaml"), manifest).unwrap();
        fs::write(bdir.join("module.wasm"), &wasm).unwrap();
        fs::write(bdir.join("aegis.elf"), elf_bytes).unwrap();
        fs::write(bdir.join("plan.json"), b"{}").unwrap();
        let record = ReleaseRecord::compute(
            "orders",
            vec!["orders".into()],
            manifest,
            &wasm,
            lock,
            "78b970a3856e4d1cc97f1dc89f66ea33e270e5ca",
            elf_bytes,
        );
        fs::write(
            bdir.join("release.json"),
            serde_json::to_vec_pretty(&record).unwrap(),
        )
        .unwrap();
        bdir
    };

    let b1 = make_bundle("b1", b"ELF_V1_BYTES");
    let b2 = make_bundle("b2", b"ELF_V2_BYTES");

    store.stage_immutable("v1", &b1).unwrap();
    // Overwriting an existing immutable release slot fails closed.
    assert!(store.stage_immutable("v1", &b2).is_err());

    store.stage_immutable("v2", &b2).unwrap();
    store.activate("v1").unwrap();
    assert_eq!(store.current().unwrap().as_deref(), Some("v1"));

    store.activate("v2").unwrap();
    assert_eq!(store.current().unwrap().as_deref(), Some("v2"));

    // Revoking a secret key before rollback MUST NOT be undone by rolling back the release pointer.
    let secrets = MemorySecretBackend::new();
    secrets
        .provision("alpha", "sign_receipt", b"key-v1".to_vec())
        .unwrap();
    secrets.revoke_key("alpha", "sign_receipt");

    store.activate("v1").unwrap();
    assert_eq!(store.current().unwrap().as_deref(), Some("v1"));
    assert!(secrets.compute_mac("alpha", "sign_receipt", b"m").is_err());

    // Tampering with an artifact causes verify_bundle to fail closed.
    fs::write(b1.join("aegis.elf"), b"TAMPERED_ELF").unwrap();
    assert!(verify_bundle(&b1).is_err());

    let _ = fs::remove_dir_all(&dir);
}
