//! Trusted tenant-scoped state migrator with provenance preservation, quota verification,
//! checkpointed resume, and rollback safety (see docs/13-ai-evolution.md).

use crate::storage::{StorageBackend, StoredObject};
use anyhow::{Result, ensure};
use std::collections::BTreeSet;

/// Parameters binding a state migration to a single authenticated tenant and schema transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPlan {
    pub migration_id: String,
    pub source_schema: u32,
    pub target_schema: u32,
    pub policy_version: u64,
    pub tenant: String,
    pub max_tenant_bytes: usize,
}

/// Persistent progress checkpoint allowing safe resume after interruption.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MigrationCheckpoint {
    pub completed_keys: BTreeSet<String>,
}

/// Summary of a verified migration batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationReport {
    pub migration_id: String,
    pub tenant: String,
    pub migrated_objects: usize,
    pub skipped_already_migrated: usize,
    pub total_target_bytes: usize,
}

/// Migrate all objects belonging to `plan.tenant` from `source` to `target` using a trusted
/// host-side transformation function.
///
/// Guarantees:
/// - Only `plan.tenant`'s objects are read or written (no cross-tenant reassignment).
/// - Every migrated object preserves its owner (`tenant`) and full provenance label set (`sources`).
/// - If any transformation or quota check fails, newly written keys in this batch are rolled back
///   so `source` remains intact and `target` does not retain partial state from the failed run.
pub fn migrate_tenant<F>(
    plan: &MigrationPlan,
    source: &dyn StorageBackend,
    target: &dyn StorageBackend,
    checkpoint: &mut MigrationCheckpoint,
    mut transform: F,
) -> Result<MigrationReport>
where
    F: FnMut(&StoredObject) -> Result<Vec<u8>>,
{
    ensure!(!plan.migration_id.trim().is_empty(), "missing migration_id");
    ensure!(!plan.tenant.trim().is_empty(), "missing tenant");
    ensure!(plan.max_tenant_bytes > 0, "invalid max_tenant_bytes");

    let objects = source.list_tenant(&plan.tenant);
    let mut written_in_batch = Vec::new();
    let mut migrated_objects = 0;
    let mut skipped_already_migrated = 0;

    for obj in &objects {
        ensure!(
            obj.tenant == plan.tenant,
            "cross-tenant object encountered during migration"
        );
        if checkpoint.completed_keys.contains(&obj.key) {
            skipped_already_migrated += 1;
            continue;
        }
        let next_bytes = match transform(obj) {
            Ok(b) => b,
            Err(err) => {
                rollback_keys(target, &plan.tenant, &written_in_batch);
                return Err(err);
            }
        };
        if let Err(err) = target.put(
            &plan.tenant,
            &obj.key,
            next_bytes,
            obj.sources.clone(),
            plan.max_tenant_bytes,
        ) {
            rollback_keys(target, &plan.tenant, &written_in_batch);
            return Err(err);
        }
        written_in_batch.push(obj.key.clone());
        migrated_objects += 1;
    }

    // Verify target object count, ownership, and label preservation before committing checkpoint.
    for key in &written_in_batch {
        let Some(migrated) = target.get(&plan.tenant, key)? else {
            rollback_keys(target, &plan.tenant, &written_in_batch);
            anyhow::bail!("migrated key missing during verification");
        };
        let orig = objects
            .iter()
            .find(|o| &o.key == key)
            .expect("key came from source list");
        if migrated.tenant != plan.tenant || migrated.sources != orig.sources {
            rollback_keys(target, &plan.tenant, &written_in_batch);
            anyhow::bail!("migrated object failed ownership or provenance verification");
        }
    }

    for key in written_in_batch {
        checkpoint.completed_keys.insert(key);
    }

    Ok(MigrationReport {
        migration_id: plan.migration_id.clone(),
        tenant: plan.tenant.clone(),
        migrated_objects,
        skipped_already_migrated,
        total_target_bytes: target.tenant_usage(&plan.tenant),
    })
}

fn rollback_keys(target: &dyn StorageBackend, tenant: &str, keys: &[String]) {
    for key in keys {
        let _ = target.delete(tenant, key);
    }
}
