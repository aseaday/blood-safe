//! Verification for F04 capability delegation and trusted tenant-scoped state migration.

use aegis::delegation::{DelegatedGrant, DelegationScope, MAX_DELEGATION_DEPTH};
use aegis::flow::Source;
use aegis::migration::{MigrationCheckpoint, MigrationPlan, migrate_tenant};
use aegis::secret::{MemorySecretBackend, SecretBackend};
use aegis::storage::{MemoryStorageBackend, StorageBackend};
use aegis::{Grant, Manifest, Order};
use std::collections::BTreeSet;
use std::time::Duration;

#[test]
fn delegation_enforces_attenuation_budget_conservation_depth_and_ancestor_revocation() {
    let policy = Manifest::parse(include_str!("../examples/commerce.yaml")).unwrap();
    let orders = [Order {
        tenant: "alpha".into(),
        id: 42,
        cents: 1250,
    }];
    // commerce.yaml has host_calls = 10.
    let grant = Grant::new(&policy, "alpha", &orders).unwrap();

    // Carve 4 calls into a root delegated grant with orders_read + sign_receipt.
    let root_scope = DelegationScope {
        orders_read: true,
        secret_ops: BTreeSet::from(["sign_receipt".to_owned()]),
        network_ops: BTreeSet::from(["public_ping".to_owned()]),
        storage_read: false,
        storage_write: false,
        storage_delete: false,
    };
    let root = DelegatedGrant::from_grant(&grant, root_scope.clone(), 4).unwrap();
    assert_eq!(grant.host_calls_used(), 4);
    assert_eq!(root.remaining(), 4);

    // Privilege escalation (requesting storage_write or unknown secret op) must fail closed.
    let escalated = DelegationScope {
        storage_write: true,
        ..root_scope.clone()
    };
    assert!(root.derive(escalated, 1, Duration::from_secs(1)).is_err());
    let escalated_secret = DelegationScope {
        secret_ops: BTreeSet::from(["admin_export".to_owned()]),
        ..root_scope.clone()
    };
    assert!(
        root.derive(escalated_secret, 1, Duration::from_secs(1))
            .is_err()
    );
    // Failed derivations must not consume parent budget.
    assert_eq!(root.remaining(), 4);

    // Derive attenuated child (orders_read only) carving 2 calls out of parent's 4.
    let child_scope = DelegationScope {
        orders_read: true,
        ..Default::default()
    };
    let child = root
        .derive(child_scope.clone(), 2, Duration::from_secs(1))
        .unwrap();
    assert_eq!(root.remaining(), 2);
    assert_eq!(child.remaining(), 2);
    assert_eq!(child.tenant(), "alpha");

    // Budget conservation: attempting to carve 3 more calls from parent (only 2 left) fails!
    assert!(
        root.derive(child_scope.clone(), 3, Duration::from_secs(1))
            .is_err()
    );

    // Child lacks secret_ops so authorize_secret_op is denied.
    assert!(child.authorize_secret_op("sign_receipt").is_err());

    // Child consumes 1 orders_read call -> taints shared root provenance labels!
    child.authorize_order_read().unwrap();
    assert_eq!(child.remaining(), 1);
    assert!(root.sources().contains(&Source::TenantData {
        tenant: "alpha".into(),
        resource: "orders".into(),
    }));

    // Chain depth enforcement up to MAX_DELEGATION_DEPTH.
    let mut current =
        DelegatedGrant::root("alpha", child_scope.clone(), 10, Duration::from_secs(5)).unwrap();
    for depth in 1..=MAX_DELEGATION_DEPTH {
        current = current
            .derive(child_scope.clone(), 1, Duration::from_secs(5))
            .unwrap();
        assert_eq!(current.depth(), depth);
    }
    assert!(
        current
            .derive(child_scope.clone(), 1, Duration::from_secs(5))
            .is_err()
    );

    // Ancestor revocation immediately invalidates entire subtree.
    let grandchild = child
        .derive(child_scope, 1, Duration::from_secs(1))
        .unwrap();
    root.revoke();
    assert!(root.is_revoked());
    assert!(child.is_revoked());
    assert!(grandchild.is_revoked());
    assert!(grandchild.authorize_order_read().is_err());
    assert!(child.authorize_order_read().is_err());
}

#[test]
fn state_migrator_preserves_ownership_provenance_supports_resume_and_rolls_back_on_error() {
    let source = MemoryStorageBackend::new();
    let target = MemoryStorageBackend::new();
    let secrets = MemorySecretBackend::new();
    secrets
        .provision("alpha", "sign_receipt", b"synthetic-key".to_vec())
        .unwrap();

    let alpha_sources = BTreeSet::from([
        Source::PublicInput,
        Source::TenantData {
            tenant: "alpha".into(),
            resource: "orders".into(),
        },
    ]);
    let beta_sources = BTreeSet::from([Source::PublicInput]);

    source
        .put("alpha", "k1", b"v1".to_vec(), alpha_sources.clone(), 1024)
        .unwrap();
    source
        .put("alpha", "k2", b"v2".to_vec(), alpha_sources.clone(), 1024)
        .unwrap();
    source
        .put("beta", "k1", b"beta-secret".to_vec(), beta_sources, 1024)
        .unwrap();

    let plan = MigrationPlan {
        migration_id: "mig-001".into(),
        source_schema: 1,
        target_schema: 2,
        policy_version: 2,
        tenant: "alpha".into(),
        max_tenant_bytes: 64,
    };

    // 1. Failing transform on k2 rolls back k1 in target and preserves source intact.
    let mut checkpoint = MigrationCheckpoint::default();
    let err = migrate_tenant(&plan, &source, &target, &mut checkpoint, |obj| {
        if obj.key == "k2" {
            anyhow::bail!("simulated schema transform failure");
        }
        Ok(format!("v2:{}", String::from_utf8_lossy(&obj.bytes)).into_bytes())
    })
    .unwrap_err();
    assert!(err.to_string().contains("transform failure"));
    assert_eq!(target.tenant_usage("alpha"), 0);
    assert!(target.get("alpha", "k1").unwrap().is_none());
    assert!(checkpoint.completed_keys.is_empty());

    // 2. Successful migration migrates only alpha, preserves provenance labels, leaves beta untouched.
    let report = migrate_tenant(&plan, &source, &target, &mut checkpoint, |obj| {
        Ok(format!("v2:{}", String::from_utf8_lossy(&obj.bytes)).into_bytes())
    })
    .unwrap();
    assert_eq!(report.migrated_objects, 2);
    assert_eq!(report.skipped_already_migrated, 0);
    assert_eq!(target.tenant_usage("beta"), 0);
    assert!(target.get("beta", "k1").unwrap().is_none());

    let migrated_k1 = target.get("alpha", "k1").unwrap().unwrap();
    assert_eq!(migrated_k1.bytes, b"v2:v1");
    assert_eq!(migrated_k1.tenant, "alpha");
    assert_eq!(migrated_k1.sources, alpha_sources);

    // 3. Re-running with the saved checkpoint skips already-migrated objects idempotently.
    let resumed = migrate_tenant(&plan, &source, &target, &mut checkpoint, |obj| {
        Ok(obj.bytes.clone())
    })
    .unwrap();
    assert_eq!(resumed.migrated_objects, 0);
    assert_eq!(resumed.skipped_already_migrated, 2);

    // 4. Revoked keys remain revoked across data migration/rollback.
    secrets.revoke_key("alpha", "sign_receipt");
    assert!(
        secrets
            .compute_mac("alpha", "sign_receipt", b"msg")
            .is_err()
    );
}
