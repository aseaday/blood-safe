//! Declarative generic Data resource primitive (ADR 0010 / GAP-004).
//!
//! Security boundary:
//! - Untrusted Wasm guests never execute arbitrary SQL or select their own tenant.
//! - Every collection, operation, unique constraint, filter field allowlist, record size cap,
//!   and `owner_scoped` ownership check is enforced exclusively by the trusted host.

use crate::policy::DataCollectionPolicy;
use anyhow::{Result, ensure};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_RECORD_ID_BYTES: usize = 128;
pub const MAX_FILTER_BYTES: usize = 1024;
pub const MAX_FILTER_CLAUSES: usize = 8;

/// Structured outcome for `insert` / `update` operations.
/// Distinguishes expected domain conflicts from authorization/protocol traps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataWriteOutcome {
    /// Mutation succeeded; contains the new monotonic record version (`>= 1`).
    Applied(u64),
    /// Target record did not exist (`update` only). Maps to `-1` across Wasm ABI.
    NotFound,
    /// Primary key or declared unique field conflicted. Maps to `-2` across Wasm ABI.
    UniqueConflict,
    /// Caller lacks authenticated subject or does not own the record (`owner_scoped`). Maps to `-3`.
    ForbiddenOwner,
    /// Optimistic locking `expected_version` mismatch. Maps to `-4`.
    VersionConflict,
}

impl DataWriteOutcome {
    pub fn to_abi_code(self) -> Result<i32> {
        match self {
            Self::Applied(v) => i32::try_from(v).map_err(|_| anyhow::anyhow!("version overflow")),
            Self::NotFound => Ok(-1),
            Self::UniqueConflict => Ok(-2),
            Self::ForbiddenOwner => Ok(-3),
            Self::VersionConflict => Ok(-4),
        }
    }
}

/// Structured outcome for `delete` operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataDeleteOutcome {
    /// Record existed and was deleted. Maps to `1` across Wasm ABI.
    Deleted,
    /// Record did not exist. Maps to `0` across Wasm ABI.
    NotFound,
    /// Caller does not own the record (`owner_scoped`). Maps to `-3`.
    ForbiddenOwner,
}

impl DataDeleteOutcome {
    pub fn to_abi_code(self) -> i32 {
        match self {
            Self::Deleted => 1,
            Self::NotFound => 0,
            Self::ForbiddenOwner => -3,
        }
    }
}

/// Validate a logical record identifier (no path traversal or control characters).
pub fn validate_record_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty() && id.len() <= MAX_RECORD_ID_BYTES,
        "invalid record id length"
    );
    ensure!(
        id != "." && id != ".." && !id.contains(".."),
        "invalid record id traversal"
    );
    ensure!(
        id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'@')
        }),
        "invalid record id characters"
    );
    Ok(())
}

/// Parse a bounded JSON object document. Rejects non-object top-level JSON.
pub fn parse_json_object(raw: &[u8], max_bytes: usize) -> Result<Value> {
    ensure!(raw.len() <= max_bytes, "record exceeds max_record_bytes");
    let value: Value = serde_json::from_slice(raw)?;
    ensure!(value.is_object(), "record payload must be a JSON object");
    Ok(value)
}

/// Project a single JSON object to only the whitelisted top-level fields (ADR 0011).
pub fn project_json_object(value: Value, allowed_fields: &[String]) -> Result<Value> {
    let Value::Object(map) = value else {
        anyhow::bail!("stored record is not a JSON object");
    };
    let mut projected = serde_json::Map::new();
    for (k, v) in map {
        if allowed_fields.iter().any(|f| f == &k) {
            projected.insert(k, v);
        }
    }
    Ok(Value::Object(projected))
}

/// Project serialized JSON object bytes to only the whitelisted top-level fields.
pub fn project_json_object_bytes(raw: &[u8], allowed_fields: &[String]) -> Result<Vec<u8>> {
    let val: Value = serde_json::from_slice(raw)?;
    let projected = project_json_object(val, allowed_fields)?;
    Ok(serde_json::to_vec(&projected)?)
}

/// Project serialized JSON array of object bytes to only the whitelisted top-level fields.
pub fn project_json_array_bytes(raw: &[u8], allowed_fields: &[String]) -> Result<Vec<u8>> {
    let val: Value = serde_json::from_slice(raw)?;
    let Value::Array(items) = val else {
        anyhow::bail!("query result is not a JSON array");
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(project_json_object(item, allowed_fields)?);
    }
    Ok(serde_json::to_vec(&Value::Array(out))?)
}

/// Format epoch milliseconds as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.SSSZ`) using pure integer math.
pub fn format_utc_iso8601_ms(epoch_ms: i64) -> String {
    let ms_clamped = epoch_ms.max(0);
    let total_secs = ms_clamped / 1000;
    let millis = ms_clamped % 1000;
    let days = total_secs / 86_400;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Parse `k1=v1&k2=v2` filter string and verify every field is in the collection's allowlist.
pub fn parse_filter(raw: &str, allowed_fields: &[String]) -> Result<Vec<(String, String)>> {
    ensure!(raw.len() <= MAX_FILTER_BYTES, "query filter too large");
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut clauses = Vec::new();
    for part in trimmed.split('&') {
        ensure!(
            clauses.len() < MAX_FILTER_CLAUSES,
            "too many filter clauses"
        );
        let (field, val) = part
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("malformed filter clause"))?;
        ensure!(
            allowed_fields.iter().any(|allowed| allowed == field),
            "query filter field not allowed by policy"
        );
        clauses.push((field.to_owned(), val.to_owned()));
    }
    Ok(clauses)
}

fn value_as_scalar_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn matches_filter(doc: &Value, filters: &[(String, String)]) -> bool {
    let Some(obj) = doc.as_object() else {
        return false;
    };
    for (field, expected) in filters {
        let Some(actual) = obj.get(field) else {
            return false;
        };
        let matched = match actual {
            Value::String(s) => s == expected,
            Value::Number(n) => n.to_string() == *expected,
            Value::Bool(b) => b.to_string() == *expected,
            Value::Array(items) => items
                .iter()
                .any(|item| value_as_scalar_string(item).as_deref() == Some(expected.as_str())),
            _ => false,
        };
        if !matched {
            return false;
        }
    }
    true
}

fn unique_conflict(existing_doc: &Value, candidate_doc: &Value, unique_fields: &[String]) -> bool {
    let (Some(ex_obj), Some(cand_obj)) = (existing_doc.as_object(), candidate_doc.as_object())
    else {
        return false;
    };
    for field in unique_fields {
        let (Some(ex_val), Some(cand_val)) = (ex_obj.get(field), cand_obj.get(field)) else {
            continue;
        };
        if ex_val.is_null() || cand_val.is_null() {
            continue;
        }
        if ex_val == cand_val {
            return true;
        }
    }
    false
}

/// Structured outcome for atomic multi-record `aegis_data_tx` batches (ADR 0014).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataTxOutcome {
    /// Entire transaction batch committed atomically; contains number of applied ops (`>= 1`).
    Committed(usize),
    /// An `update` or `delete` target did not exist; entire batch rolled back. Maps to `-1`.
    NotFound,
    /// Primary key or unique field conflicted; entire batch rolled back. Maps to `-2`.
    UniqueConflict,
    /// Caller lacks subject or does not own an `owner_scoped` record; rolled back. Maps to `-3`.
    ForbiddenOwner,
    /// `expected_version` or `if_match` precondition failed; entire batch rolled back. Maps to `-4`.
    VersionConflict,
}

impl DataTxOutcome {
    pub fn to_abi_code(self) -> Result<i32> {
        match self {
            Self::Committed(n) => {
                i32::try_from(n).map_err(|_| anyhow::anyhow!("tx count overflow"))
            }
            Self::NotFound => Ok(-1),
            Self::UniqueConflict => Ok(-2),
            Self::ForbiddenOwner => Ok(-3),
            Self::VersionConflict => Ok(-4),
        }
    }
}

/// Raw JSON transaction op deserialized from guest linear memory (strictly rejects unknown fields).
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawDataTxOp {
    Insert {
        collection: String,
        id: String,
        doc: Value,
    },
    Update {
        collection: String,
        id: String,
        #[serde(default)]
        expected_version: u64,
        #[serde(default)]
        if_match: Option<serde_json::Map<String, Value>>,
        doc: Value,
    },
    Delete {
        collection: String,
        id: String,
    },
}

/// Pre-validated transaction op bound to its manifest `DataCollectionPolicy`.
pub enum ValidatedTxOp<'a> {
    Insert {
        policy: &'a DataCollectionPolicy,
        id: String,
        doc: Value,
    },
    Update {
        policy: &'a DataCollectionPolicy,
        id: String,
        expected_version: u64,
        if_match: Vec<(String, Value)>,
        doc: Value,
    },
    Delete {
        policy: &'a DataCollectionPolicy,
        id: String,
    },
}

fn matches_if_match(existing_doc: &Value, if_match: &[(String, Value)]) -> bool {
    if if_match.is_empty() {
        return true;
    }
    let Some(obj) = existing_doc.as_object() else {
        return false;
    };
    for (k, expected) in if_match {
        if obj.get(k) != Some(expected) {
            return false;
        }
    }
    true
}

/// Trusted tenant-isolated declarative Data backend.
pub trait DataBackend: Sync {
    fn get(&self, tenant: &str, collection: &str, id: &str) -> Result<Option<Vec<u8>>>;

    fn insert(
        &self,
        tenant: &str,
        policy: &DataCollectionPolicy,
        id: &str,
        owner: Option<&str>,
        doc: Value,
    ) -> Result<DataWriteOutcome>;

    fn update(
        &self,
        tenant: &str,
        policy: &DataCollectionPolicy,
        id: &str,
        expected_version: u64,
        caller_subject: Option<&str>,
        doc: Value,
    ) -> Result<DataWriteOutcome>;

    fn delete(
        &self,
        tenant: &str,
        policy: &DataCollectionPolicy,
        id: &str,
        caller_subject: Option<&str>,
    ) -> Result<DataDeleteOutcome>;

    fn query(
        &self,
        tenant: &str,
        collection: &str,
        filters: &[(String, String)],
        limit: usize,
        offset: usize,
    ) -> Result<Vec<u8>>;

    fn execute_tx(
        &self,
        tenant: &str,
        ops: &[ValidatedTxOp<'_>],
        caller_subject: Option<&str>,
    ) -> Result<DataTxOutcome>;
}

#[derive(Clone, Debug)]
struct StoredRecord {
    owner: Option<String>,
    version: u64,
    seq: u64,
    doc: Value,
}

#[derive(Clone, Default)]
struct MemoryDataState {
    next_seq: u64,
    /// Keyed by `(tenant, collection)` -> `id` -> `StoredRecord`.
    collections: BTreeMap<(String, String), BTreeMap<String, StoredRecord>>,
}

/// In-memory tenant-isolated declarative Data backend with host-observable access counter.
#[derive(Default)]
pub struct MemoryDataBackend {
    state: Mutex<MemoryDataState>,
    access_count: AtomicU64,
}

impl MemoryDataBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Total number of backend operations invoked (for negative tests verifying zero backend hits).
    pub fn access_count(&self) -> u64 {
        self.access_count.load(Ordering::Acquire)
    }
}

impl DataBackend for MemoryDataBackend {
    fn get(&self, tenant: &str, collection: &str, id: &str) -> Result<Option<Vec<u8>>> {
        self.access_count.fetch_add(1, Ordering::AcqRel);
        let state = self.state.lock().unwrap();
        let Some(records) = state
            .collections
            .get(&(tenant.to_owned(), collection.to_owned()))
        else {
            return Ok(None);
        };
        let Some(rec) = records.get(id) else {
            return Ok(None);
        };
        Ok(Some(serde_json::to_vec(&rec.doc)?))
    }

    fn insert(
        &self,
        tenant: &str,
        policy: &DataCollectionPolicy,
        id: &str,
        owner: Option<&str>,
        doc: Value,
    ) -> Result<DataWriteOutcome> {
        self.access_count.fetch_add(1, Ordering::AcqRel);
        if policy.owner_scoped && owner.is_none() {
            return Ok(DataWriteOutcome::ForbiddenOwner);
        }
        let mut state = self.state.lock().unwrap();
        state.next_seq += 1;
        let seq = state.next_seq;
        let records = state
            .collections
            .entry((tenant.to_owned(), policy.name.clone()))
            .or_default();
        if records.contains_key(id) {
            return Ok(DataWriteOutcome::UniqueConflict);
        }
        if !policy.unique_fields.is_empty() {
            for existing in records.values() {
                if unique_conflict(&existing.doc, &doc, &policy.unique_fields) {
                    return Ok(DataWriteOutcome::UniqueConflict);
                }
            }
        }
        records.insert(
            id.to_owned(),
            StoredRecord {
                owner: owner.map(str::to_owned),
                version: 1,
                seq,
                doc,
            },
        );
        Ok(DataWriteOutcome::Applied(1))
    }

    fn update(
        &self,
        tenant: &str,
        policy: &DataCollectionPolicy,
        id: &str,
        expected_version: u64,
        caller_subject: Option<&str>,
        doc: Value,
    ) -> Result<DataWriteOutcome> {
        self.access_count.fetch_add(1, Ordering::AcqRel);
        let mut state = self.state.lock().unwrap();
        let Some(records) = state
            .collections
            .get_mut(&(tenant.to_owned(), policy.name.clone()))
        else {
            return Ok(DataWriteOutcome::NotFound);
        };
        let Some(existing) = records.get(id) else {
            return Ok(DataWriteOutcome::NotFound);
        };
        if policy.owner_scoped && existing.owner.as_deref() != caller_subject {
            return Ok(DataWriteOutcome::ForbiddenOwner);
        }
        if expected_version > 0 && existing.version != expected_version {
            return Ok(DataWriteOutcome::VersionConflict);
        }
        let new_version = existing.version + 1;
        let preserved_owner = existing.owner.clone();
        let preserved_seq = existing.seq;

        if !policy.unique_fields.is_empty() {
            for (other_id, other_rec) in records.iter() {
                if other_id != id && unique_conflict(&other_rec.doc, &doc, &policy.unique_fields) {
                    return Ok(DataWriteOutcome::UniqueConflict);
                }
            }
        }
        records.insert(
            id.to_owned(),
            StoredRecord {
                owner: preserved_owner,
                version: new_version,
                seq: preserved_seq,
                doc,
            },
        );
        Ok(DataWriteOutcome::Applied(new_version))
    }

    fn delete(
        &self,
        tenant: &str,
        policy: &DataCollectionPolicy,
        id: &str,
        caller_subject: Option<&str>,
    ) -> Result<DataDeleteOutcome> {
        self.access_count.fetch_add(1, Ordering::AcqRel);
        let mut state = self.state.lock().unwrap();
        let Some(records) = state
            .collections
            .get_mut(&(tenant.to_owned(), policy.name.clone()))
        else {
            return Ok(DataDeleteOutcome::NotFound);
        };
        let Some(existing) = records.get(id) else {
            return Ok(DataDeleteOutcome::NotFound);
        };
        if policy.owner_scoped && existing.owner.as_deref() != caller_subject {
            return Ok(DataDeleteOutcome::ForbiddenOwner);
        }
        records.remove(id);
        Ok(DataDeleteOutcome::Deleted)
    }

    fn query(
        &self,
        tenant: &str,
        collection: &str,
        filters: &[(String, String)],
        limit: usize,
        offset: usize,
    ) -> Result<Vec<u8>> {
        self.access_count.fetch_add(1, Ordering::AcqRel);
        let state = self.state.lock().unwrap();
        let Some(records) = state
            .collections
            .get(&(tenant.to_owned(), collection.to_owned()))
        else {
            return Ok(b"[]".to_vec());
        };
        let mut matched: Vec<&StoredRecord> = records
            .values()
            .filter(|rec| matches_filter(&rec.doc, filters))
            .collect();
        // Deterministic newest-first ordering.
        matched.sort_by_key(|a| std::cmp::Reverse(a.seq));
        let page: Vec<&Value> = matched
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|rec| &rec.doc)
            .collect();
        Ok(serde_json::to_vec(&page)?)
    }

    fn execute_tx(
        &self,
        tenant: &str,
        ops: &[ValidatedTxOp<'_>],
        caller_subject: Option<&str>,
    ) -> Result<DataTxOutcome> {
        self.access_count.fetch_add(1, Ordering::AcqRel);
        let mut state = self.state.lock().unwrap();
        let mut staged = state.clone();

        for op in ops {
            match op {
                ValidatedTxOp::Insert { policy, id, doc } => {
                    if policy.owner_scoped && caller_subject.is_none() {
                        return Ok(DataTxOutcome::ForbiddenOwner);
                    }
                    staged.next_seq += 1;
                    let seq = staged.next_seq;
                    let records = staged
                        .collections
                        .entry((tenant.to_owned(), policy.name.clone()))
                        .or_default();
                    if records.contains_key(id.as_str()) {
                        return Ok(DataTxOutcome::UniqueConflict);
                    }
                    if !policy.unique_fields.is_empty() {
                        for existing in records.values() {
                            if unique_conflict(&existing.doc, doc, &policy.unique_fields) {
                                return Ok(DataTxOutcome::UniqueConflict);
                            }
                        }
                    }
                    records.insert(
                        id.clone(),
                        StoredRecord {
                            owner: caller_subject.map(str::to_owned),
                            version: 1,
                            seq,
                            doc: doc.clone(),
                        },
                    );
                }
                ValidatedTxOp::Update {
                    policy,
                    id,
                    expected_version,
                    if_match,
                    doc,
                } => {
                    let Some(records) = staged
                        .collections
                        .get_mut(&(tenant.to_owned(), policy.name.clone()))
                    else {
                        return Ok(DataTxOutcome::NotFound);
                    };
                    let Some(existing) = records.get(id.as_str()) else {
                        return Ok(DataTxOutcome::NotFound);
                    };
                    if policy.owner_scoped && existing.owner.as_deref() != caller_subject {
                        return Ok(DataTxOutcome::ForbiddenOwner);
                    }
                    if *expected_version > 0 && existing.version != *expected_version {
                        return Ok(DataTxOutcome::VersionConflict);
                    }
                    if !matches_if_match(&existing.doc, if_match) {
                        return Ok(DataTxOutcome::VersionConflict);
                    }
                    let new_version = existing.version + 1;
                    let preserved_owner = existing.owner.clone();
                    let preserved_seq = existing.seq;
                    if !policy.unique_fields.is_empty() {
                        for (other_id, other_rec) in records.iter() {
                            if other_id != id
                                && unique_conflict(&other_rec.doc, doc, &policy.unique_fields)
                            {
                                return Ok(DataTxOutcome::UniqueConflict);
                            }
                        }
                    }
                    records.insert(
                        id.clone(),
                        StoredRecord {
                            owner: preserved_owner,
                            version: new_version,
                            seq: preserved_seq,
                            doc: doc.clone(),
                        },
                    );
                }
                ValidatedTxOp::Delete { policy, id } => {
                    let Some(records) = staged
                        .collections
                        .get_mut(&(tenant.to_owned(), policy.name.clone()))
                    else {
                        return Ok(DataTxOutcome::NotFound);
                    };
                    let Some(existing) = records.get(id.as_str()) else {
                        return Ok(DataTxOutcome::NotFound);
                    };
                    if policy.owner_scoped && existing.owner.as_deref() != caller_subject {
                        return Ok(DataTxOutcome::ForbiddenOwner);
                    }
                    records.remove(id.as_str());
                }
            }
        }

        // Atomic commit: replace live state only after every op succeeded.
        *state = staged;
        Ok(DataTxOutcome::Committed(ops.len()))
    }
}

/// Durable SQLite-backed declarative Data backend using strictly parameterized SQL.
pub struct SqliteDataBackend {
    path: PathBuf,
    lock: Mutex<()>,
}

impl SqliteDataBackend {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let backend = Self {
            path,
            lock: Mutex::new(()),
        };
        let conn = backend.connect()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS aegis_data_records (
                tenant TEXT NOT NULL,
                collection TEXT NOT NULL,
                id TEXT NOT NULL,
                owner TEXT,
                version INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                doc TEXT NOT NULL,
                PRIMARY KEY (tenant, collection, id)
            );",
        )?;
        Ok(backend)
    }

    fn connect(&self) -> Result<rusqlite::Connection> {
        let conn = rusqlite::Connection::open(&self.path)?;
        conn.busy_timeout(std::time::Duration::from_millis(500))?;
        conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;")?;
        Ok(conn)
    }
}

impl DataBackend for SqliteDataBackend {
    fn get(&self, tenant: &str, collection: &str, id: &str) -> Result<Option<Vec<u8>>> {
        let _guard = self.lock.lock().unwrap();
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT doc FROM aegis_data_records WHERE tenant = ?1 AND collection = ?2 AND id = ?3",
        )?;
        let mut rows = stmt.query(rusqlite::params![tenant, collection, id])?;
        if let Some(row) = rows.next()? {
            let doc: String = row.get(0)?;
            Ok(Some(doc.into_bytes()))
        } else {
            Ok(None)
        }
    }

    fn insert(
        &self,
        tenant: &str,
        policy: &DataCollectionPolicy,
        id: &str,
        owner: Option<&str>,
        doc: Value,
    ) -> Result<DataWriteOutcome> {
        if policy.owner_scoped && owner.is_none() {
            return Ok(DataWriteOutcome::ForbiddenOwner);
        }
        let _guard = self.lock.lock().unwrap();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let exists: i64 = tx.query_row(
            "SELECT COUNT(1) FROM aegis_data_records WHERE tenant = ?1 AND collection = ?2 AND id = ?3",
            rusqlite::params![tenant, &policy.name, id],
            |r| r.get(0),
        )?;
        if exists > 0 {
            return Ok(DataWriteOutcome::UniqueConflict);
        }

        if !policy.unique_fields.is_empty() {
            let mut stmt = tx.prepare(
                "SELECT doc FROM aegis_data_records WHERE tenant = ?1 AND collection = ?2",
            )?;
            let docs = stmt.query_map(rusqlite::params![tenant, &policy.name], |row| {
                row.get::<_, String>(0)
            })?;
            for existing_str in docs {
                let existing_val: Value = serde_json::from_str(&existing_str?)?;
                if unique_conflict(&existing_val, &doc, &policy.unique_fields) {
                    return Ok(DataWriteOutcome::UniqueConflict);
                }
            }
        }

        let max_seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM aegis_data_records",
            [],
            |r| r.get(0),
        )?;
        let next_seq = max_seq + 1;
        let doc_str = serde_json::to_string(&doc)?;
        tx.execute(
            "INSERT INTO aegis_data_records (tenant, collection, id, owner, version, seq, doc)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)",
            rusqlite::params![tenant, &policy.name, id, owner, next_seq, doc_str],
        )?;
        tx.commit()?;
        Ok(DataWriteOutcome::Applied(1))
    }

    fn update(
        &self,
        tenant: &str,
        policy: &DataCollectionPolicy,
        id: &str,
        expected_version: u64,
        caller_subject: Option<&str>,
        doc: Value,
    ) -> Result<DataWriteOutcome> {
        let _guard = self.lock.lock().unwrap();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let existing: Option<(Option<String>, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT owner, version FROM aegis_data_records
                 WHERE tenant = ?1 AND collection = ?2 AND id = ?3",
            )?;
            let mut rows = stmt.query(rusqlite::params![tenant, &policy.name, id])?;
            if let Some(row) = rows.next()? {
                Some((row.get(0)?, row.get(1)?))
            } else {
                None
            }
        };
        let Some((stored_owner, stored_version)) = existing else {
            return Ok(DataWriteOutcome::NotFound);
        };
        if policy.owner_scoped && stored_owner.as_deref() != caller_subject {
            return Ok(DataWriteOutcome::ForbiddenOwner);
        }
        let stored_version_u64 = u64::try_from(stored_version)?;
        if expected_version > 0 && stored_version_u64 != expected_version {
            return Ok(DataWriteOutcome::VersionConflict);
        }

        if !policy.unique_fields.is_empty() {
            let mut stmt = tx.prepare(
                "SELECT id, doc FROM aegis_data_records WHERE tenant = ?1 AND collection = ?2",
            )?;
            let rows = stmt.query_map(rusqlite::params![tenant, &policy.name], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for entry in rows {
                let (other_id, other_str) = entry?;
                if other_id != id {
                    let other_val: Value = serde_json::from_str(&other_str)?;
                    if unique_conflict(&other_val, &doc, &policy.unique_fields) {
                        return Ok(DataWriteOutcome::UniqueConflict);
                    }
                }
            }
        }

        let new_version = stored_version_u64 + 1;
        let doc_str = serde_json::to_string(&doc)?;
        tx.execute(
            "UPDATE aegis_data_records SET version = ?1, doc = ?2
             WHERE tenant = ?3 AND collection = ?4 AND id = ?5",
            rusqlite::params![
                i64::try_from(new_version)?,
                doc_str,
                tenant,
                &policy.name,
                id
            ],
        )?;
        tx.commit()?;
        Ok(DataWriteOutcome::Applied(new_version))
    }

    fn delete(
        &self,
        tenant: &str,
        policy: &DataCollectionPolicy,
        id: &str,
        caller_subject: Option<&str>,
    ) -> Result<DataDeleteOutcome> {
        let _guard = self.lock.lock().unwrap();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let existing: Option<Option<String>> = {
            let mut stmt = tx.prepare(
                "SELECT owner FROM aegis_data_records
                 WHERE tenant = ?1 AND collection = ?2 AND id = ?3",
            )?;
            let mut rows = stmt.query(rusqlite::params![tenant, &policy.name, id])?;
            if let Some(row) = rows.next()? {
                Some(row.get(0)?)
            } else {
                None
            }
        };
        let Some(stored_owner) = existing else {
            return Ok(DataDeleteOutcome::NotFound);
        };
        if policy.owner_scoped && stored_owner.as_deref() != caller_subject {
            return Ok(DataDeleteOutcome::ForbiddenOwner);
        }
        tx.execute(
            "DELETE FROM aegis_data_records WHERE tenant = ?1 AND collection = ?2 AND id = ?3",
            rusqlite::params![tenant, &policy.name, id],
        )?;
        tx.commit()?;
        Ok(DataDeleteOutcome::Deleted)
    }

    fn query(
        &self,
        tenant: &str,
        collection: &str,
        filters: &[(String, String)],
        limit: usize,
        offset: usize,
    ) -> Result<Vec<u8>> {
        let _guard = self.lock.lock().unwrap();
        let conn = self.connect()?;
        let mut stmt = conn.prepare(
            "SELECT doc FROM aegis_data_records
             WHERE tenant = ?1 AND collection = ?2
             ORDER BY seq DESC",
        )?;
        let rows = stmt.query_map(rusqlite::params![tenant, collection], |row| {
            row.get::<_, String>(0)
        })?;
        let mut matched = Vec::new();
        for row in rows {
            let val: Value = serde_json::from_str(&row?)?;
            if matches_filter(&val, filters) {
                matched.push(val);
            }
        }
        let page: Vec<Value> = matched.into_iter().skip(offset).take(limit).collect();
        Ok(serde_json::to_vec(&page)?)
    }

    fn execute_tx(
        &self,
        tenant: &str,
        ops: &[ValidatedTxOp<'_>],
        caller_subject: Option<&str>,
    ) -> Result<DataTxOutcome> {
        let _guard = self.lock.lock().unwrap();
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        for op in ops {
            match op {
                ValidatedTxOp::Insert { policy, id, doc } => {
                    if policy.owner_scoped && caller_subject.is_none() {
                        return Ok(DataTxOutcome::ForbiddenOwner);
                    }
                    let exists: i64 = tx.query_row(
                        "SELECT COUNT(1) FROM aegis_data_records WHERE tenant = ?1 AND collection = ?2 AND id = ?3",
                        rusqlite::params![tenant, &policy.name, id],
                        |r| r.get(0),
                    )?;
                    if exists > 0 {
                        return Ok(DataTxOutcome::UniqueConflict);
                    }
                    if !policy.unique_fields.is_empty() {
                        let mut stmt = tx.prepare(
                            "SELECT doc FROM aegis_data_records WHERE tenant = ?1 AND collection = ?2",
                        )?;
                        let docs = stmt
                            .query_map(rusqlite::params![tenant, &policy.name], |row| {
                                row.get::<_, String>(0)
                            })?;
                        for existing_str in docs {
                            let existing_val: Value = serde_json::from_str(&existing_str?)?;
                            if unique_conflict(&existing_val, doc, &policy.unique_fields) {
                                return Ok(DataTxOutcome::UniqueConflict);
                            }
                        }
                    }
                    let max_seq: i64 = tx.query_row(
                        "SELECT COALESCE(MAX(seq), 0) FROM aegis_data_records",
                        [],
                        |r| r.get(0),
                    )?;
                    let next_seq = max_seq + 1;
                    let doc_str = serde_json::to_string(doc)?;
                    tx.execute(
                        "INSERT INTO aegis_data_records (tenant, collection, id, owner, version, seq, doc)
                         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6)",
                        rusqlite::params![tenant, &policy.name, id, caller_subject, next_seq, doc_str],
                    )?;
                }
                ValidatedTxOp::Update {
                    policy,
                    id,
                    expected_version,
                    if_match,
                    doc,
                } => {
                    let existing: Option<(Option<String>, i64, String)> = {
                        let mut stmt = tx.prepare(
                            "SELECT owner, version, doc FROM aegis_data_records
                             WHERE tenant = ?1 AND collection = ?2 AND id = ?3",
                        )?;
                        let mut rows = stmt.query(rusqlite::params![tenant, &policy.name, id])?;
                        if let Some(row) = rows.next()? {
                            Some((row.get(0)?, row.get(1)?, row.get(2)?))
                        } else {
                            None
                        }
                    };
                    let Some((stored_owner, stored_version, stored_doc_str)) = existing else {
                        return Ok(DataTxOutcome::NotFound);
                    };
                    if policy.owner_scoped && stored_owner.as_deref() != caller_subject {
                        return Ok(DataTxOutcome::ForbiddenOwner);
                    }
                    let stored_version_u64 = u64::try_from(stored_version)?;
                    if *expected_version > 0 && stored_version_u64 != *expected_version {
                        return Ok(DataTxOutcome::VersionConflict);
                    }
                    if !if_match.is_empty() {
                        let stored_val: Value = serde_json::from_str(&stored_doc_str)?;
                        if !matches_if_match(&stored_val, if_match) {
                            return Ok(DataTxOutcome::VersionConflict);
                        }
                    }
                    if !policy.unique_fields.is_empty() {
                        let mut stmt = tx.prepare(
                            "SELECT id, doc FROM aegis_data_records WHERE tenant = ?1 AND collection = ?2",
                        )?;
                        let rows = stmt
                            .query_map(rusqlite::params![tenant, &policy.name], |row| {
                                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                            })?;
                        for entry in rows {
                            let (other_id, other_str) = entry?;
                            if other_id != *id {
                                let other_val: Value = serde_json::from_str(&other_str)?;
                                if unique_conflict(&other_val, doc, &policy.unique_fields) {
                                    return Ok(DataTxOutcome::UniqueConflict);
                                }
                            }
                        }
                    }
                    let new_version = stored_version_u64 + 1;
                    let doc_str = serde_json::to_string(doc)?;
                    tx.execute(
                        "UPDATE aegis_data_records SET version = ?1, doc = ?2
                         WHERE tenant = ?3 AND collection = ?4 AND id = ?5",
                        rusqlite::params![
                            i64::try_from(new_version)?,
                            doc_str,
                            tenant,
                            &policy.name,
                            id
                        ],
                    )?;
                }
                ValidatedTxOp::Delete { policy, id } => {
                    let existing: Option<Option<String>> = {
                        let mut stmt = tx.prepare(
                            "SELECT owner FROM aegis_data_records
                             WHERE tenant = ?1 AND collection = ?2 AND id = ?3",
                        )?;
                        let mut rows = stmt.query(rusqlite::params![tenant, &policy.name, id])?;
                        if let Some(row) = rows.next()? {
                            Some(row.get(0)?)
                        } else {
                            None
                        }
                    };
                    let Some(stored_owner) = existing else {
                        return Ok(DataTxOutcome::NotFound);
                    };
                    if policy.owner_scoped && stored_owner.as_deref() != caller_subject {
                        return Ok(DataTxOutcome::ForbiddenOwner);
                    }
                    tx.execute(
                        "DELETE FROM aegis_data_records WHERE tenant = ?1 AND collection = ?2 AND id = ?3",
                        rusqlite::params![tenant, &policy.name, id],
                    )?;
                }
            }
        }

        tx.commit()?;
        Ok(DataTxOutcome::Committed(ops.len()))
    }
}
