//! Trusted Storage primitive (M4 / F03): tenant-isolated logical objects with provenance label
//! inheritance, atomic quota reservation, overwrite accounting, and rollback-safe writes.

use crate::flow::Source;
use anyhow::{Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Persisted logical object bound to a tenant owner and its accumulated provenance labels.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredObject {
    pub tenant: String,
    pub key: String,
    pub bytes: Vec<u8>,
    pub sources: BTreeSet<Source>,
    pub version: u64,
}

/// Validate that a storage key is a safe logical identifier (no host path separators or traversal).
pub fn validate_key(key: &str) -> Result<()> {
    ensure!(
        !key.is_empty() && key.len() <= 64,
        "invalid storage key length"
    );
    ensure!(
        key != "." && key != ".." && !key.contains(".."),
        "invalid storage key traversal"
    );
    ensure!(
        key.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "invalid storage key characters"
    );
    Ok(())
}

/// Trusted tenant-isolated storage backend.
pub trait StorageBackend: Sync {
    fn get(&self, tenant: &str, key: &str) -> Result<Option<StoredObject>>;
    fn put(
        &self,
        tenant: &str,
        key: &str,
        bytes: Vec<u8>,
        sources: BTreeSet<Source>,
        max_tenant_bytes: usize,
    ) -> Result<u64>;
    fn delete(&self, tenant: &str, key: &str) -> Result<bool>;
    fn tenant_usage(&self, tenant: &str) -> usize;
    fn list_tenant(&self, tenant: &str) -> Vec<StoredObject>;
}

#[derive(Default)]
struct TenantBucket {
    objects: BTreeMap<String, StoredObject>,
    used_bytes: usize,
    next_version: u64,
}

/// In-memory atomic tenant-isolated storage backend with optional simulated commit failure for
/// crash-recovery tests.
#[derive(Default)]
pub struct MemoryStorageBackend {
    buckets: Mutex<BTreeMap<String, TenantBucket>>,
    fail_next_commit: Mutex<bool>,
}

impl MemoryStorageBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Force the next `put` to fail after quota reservation and staging, verifying rollback leaves
    /// previous objects and quota accounting intact.
    pub fn fail_next_commit(&self) {
        *self.fail_next_commit.lock().unwrap() = true;
    }
}

impl StorageBackend for MemoryStorageBackend {
    fn get(&self, tenant: &str, key: &str) -> Result<Option<StoredObject>> {
        validate_key(key)?;
        let buckets = self.buckets.lock().unwrap();
        Ok(buckets
            .get(tenant)
            .and_then(|b| b.objects.get(key))
            .cloned())
    }

    fn put(
        &self,
        tenant: &str,
        key: &str,
        bytes: Vec<u8>,
        sources: BTreeSet<Source>,
        max_tenant_bytes: usize,
    ) -> Result<u64> {
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        validate_key(key)?;

        let mut buckets = self.buckets.lock().unwrap();
        let bucket = buckets.entry(tenant.to_owned()).or_default();

        let old_len = bucket.objects.get(key).map_or(0, |obj| obj.bytes.len());
        let new_len = bytes.len();
        let projected = bucket
            .used_bytes
            .checked_sub(old_len)
            .and_then(|base| base.checked_add(new_len))
            .ok_or_else(|| anyhow::anyhow!("storage quota arithmetic overflow"))?;
        ensure!(projected <= max_tenant_bytes, "storage quota exceeded");

        // Stage candidate object before commit.
        let version = bucket.next_version + 1;
        let staged = StoredObject {
            tenant: tenant.to_owned(),
            key: key.to_owned(),
            bytes,
            sources,
            version,
        };

        // Simulate crash/failure before commit: old object and used_bytes must remain untouched.
        let mut fail_flag = self.fail_next_commit.lock().unwrap();
        if *fail_flag {
            *fail_flag = false;
            bail!("simulated storage commit failure");
        }
        drop(fail_flag);

        // Atomic commit & quota update.
        bucket.objects.insert(key.to_owned(), staged);
        bucket.used_bytes = projected;
        bucket.next_version = version;
        Ok(version)
    }

    fn delete(&self, tenant: &str, key: &str) -> Result<bool> {
        validate_key(key)?;
        let mut buckets = self.buckets.lock().unwrap();
        let Some(bucket) = buckets.get_mut(tenant) else {
            return Ok(false);
        };
        let Some(removed) = bucket.objects.remove(key) else {
            return Ok(false);
        };
        bucket.used_bytes = bucket.used_bytes.saturating_sub(removed.bytes.len());
        Ok(true)
    }

    fn tenant_usage(&self, tenant: &str) -> usize {
        self.buckets
            .lock()
            .unwrap()
            .get(tenant)
            .map_or(0, |b| b.used_bytes)
    }

    fn list_tenant(&self, tenant: &str) -> Vec<StoredObject> {
        self.buckets
            .lock()
            .unwrap()
            .get(tenant)
            .map(|b| b.objects.values().cloned().collect())
            .unwrap_or_default()
    }
}
