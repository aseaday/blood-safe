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

#[cfg(not(target_os = "hermit"))]
mod sqlite_backend {
    use super::{StorageBackend, StoredObject, validate_key};
    use crate::flow::Source;
    use anyhow::{Result, ensure};
    use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    /// Durable SQLite-backed tenant storage preserving object ownership, atomic quota
    /// reservation, and provenance label sets across restarts.
    pub struct SqliteStorageBackend {
        path: PathBuf,
        lock: Mutex<()>,
    }

    impl SqliteStorageBackend {
        pub fn open(path: impl AsRef<Path>) -> Result<Self> {
            let path = path.as_ref().to_path_buf();
            let conn = Self::connect(&path)?;
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS storage_objects (
                    tenant TEXT NOT NULL,
                    obj_key TEXT NOT NULL,
                    payload BLOB NOT NULL,
                    sources_json TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    PRIMARY KEY (tenant, obj_key)
                ) STRICT;",
            )?;
            Ok(Self {
                path,
                lock: Mutex::new(()),
            })
        }

        fn connect(path: &Path) -> Result<Connection> {
            let conn = Connection::open(path)?;
            conn.pragma_update(None, "trusted_schema", "OFF")?;
            conn.pragma_update(None, "synchronous", "FULL")?;
            conn.busy_timeout(std::time::Duration::from_millis(200))?;
            Ok(conn)
        }
    }

    impl StorageBackend for SqliteStorageBackend {
        fn get(&self, tenant: &str, key: &str) -> Result<Option<StoredObject>> {
            validate_key(key)?;
            let _guard = self.lock.lock().unwrap();
            let conn = Self::connect(&self.path)?;
            let row: Option<(Vec<u8>, String, i64)> = conn
                .query_row(
                    "SELECT payload, sources_json, version FROM storage_objects WHERE tenant = ?1 AND obj_key = ?2",
                    params![tenant, key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((bytes, sources_json, version)) = row else {
                return Ok(None);
            };
            let sources: BTreeSet<Source> = serde_json::from_str(&sources_json)?;
            Ok(Some(StoredObject {
                tenant: tenant.to_owned(),
                key: key.to_owned(),
                bytes,
                sources,
                version: u64::try_from(version)?,
            }))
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
            let _guard = self.lock.lock().unwrap();
            let mut conn = Self::connect(&self.path)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let current_total: i64 = tx.query_row(
                "SELECT COALESCE(SUM(length(payload)), 0) FROM storage_objects WHERE tenant = ?1",
                params![tenant],
                |r| r.get(0),
            )?;
            let old_len: i64 = tx
                .query_row(
                    "SELECT length(payload) FROM storage_objects WHERE tenant = ?1 AND obj_key = ?2",
                    params![tenant, key],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(0);
            let next_ver: i64 = tx.query_row(
                "SELECT COALESCE(MAX(version), 0) + 1 FROM storage_objects WHERE tenant = ?1",
                params![tenant],
                |r| r.get(0),
            )?;

            let projected = usize::try_from(current_total)?
                .checked_sub(usize::try_from(old_len)?)
                .and_then(|base| base.checked_add(bytes.len()))
                .ok_or_else(|| anyhow::anyhow!("storage quota arithmetic overflow"))?;
            ensure!(projected <= max_tenant_bytes, "storage quota exceeded");

            let sources_json = serde_json::to_string(&sources)?;
            tx.execute(
                "INSERT INTO storage_objects (tenant, obj_key, payload, sources_json, version)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(tenant, obj_key) DO UPDATE SET
                   payload = excluded.payload,
                   sources_json = excluded.sources_json,
                   version = excluded.version",
                params![tenant, key, bytes, sources_json, next_ver],
            )?;
            tx.commit()?;
            Ok(u64::try_from(next_ver)?)
        }

        fn delete(&self, tenant: &str, key: &str) -> Result<bool> {
            validate_key(key)?;
            let _guard = self.lock.lock().unwrap();
            let conn = Self::connect(&self.path)?;
            let changed = conn.execute(
                "DELETE FROM storage_objects WHERE tenant = ?1 AND obj_key = ?2",
                params![tenant, key],
            )?;
            Ok(changed > 0)
        }

        fn tenant_usage(&self, tenant: &str) -> usize {
            let _guard = self.lock.lock().unwrap();
            let Ok(conn) = Self::connect(&self.path) else {
                return 0;
            };
            conn.query_row(
                "SELECT COALESCE(SUM(length(payload)), 0) FROM storage_objects WHERE tenant = ?1",
                params![tenant],
                |r| r.get::<_, i64>(0),
            )
            .ok()
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0)
        }

        fn list_tenant(&self, tenant: &str) -> Vec<StoredObject> {
            let _guard = self.lock.lock().unwrap();
            let Ok(conn) = Self::connect(&self.path) else {
                return Vec::new();
            };
            let Ok(mut stmt) = conn.prepare(
                "SELECT obj_key, payload, sources_json, version FROM storage_objects WHERE tenant = ?1 ORDER BY obj_key",
            ) else {
                return Vec::new();
            };
            let Ok(rows) = stmt.query_map(params![tenant], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            }) else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for row in rows.flatten() {
                if let (Ok(sources), Ok(version)) = (
                    serde_json::from_str::<BTreeSet<Source>>(&row.2),
                    u64::try_from(row.3),
                ) {
                    out.push(StoredObject {
                        tenant: tenant.to_owned(),
                        key: row.0,
                        bytes: row.1,
                        sources,
                        version,
                    });
                }
            }
            out
        }
    }
}

#[cfg(not(target_os = "hermit"))]
pub use sqlite_backend::SqliteStorageBackend;
