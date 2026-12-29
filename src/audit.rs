//! Durable, access-controlled, hash-chained SQLite audit log with off-box append-only archiving
//! and tamper detection (#21).

use crate::hash::sha256_hex;
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
#[cfg(feature = "http")]
use std::time::{SystemTime, UNIX_EPOCH};

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Minimal, sanitized audit record (never stores raw secrets, passwords, or full request payloads).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditChainEntry {
    pub seq: i64,
    pub ts_ms: i64,
    pub request_id: i64,
    pub application: String,
    pub actor: String,
    pub tenant: String,
    pub event: String,
    pub outcome: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditChainEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn compute_hash(
        seq: i64,
        ts_ms: i64,
        request_id: i64,
        application: &str,
        actor: &str,
        tenant: &str,
        event: &str,
        outcome: &str,
        prev_hash: &str,
    ) -> String {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"aegis-audit-v1\0");
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.extend_from_slice(&ts_ms.to_le_bytes());
        buf.extend_from_slice(&request_id.to_le_bytes());
        for field in [application, actor, tenant, event, outcome, prev_hash] {
            buf.extend_from_slice(&(field.len() as u32).to_le_bytes());
            buf.extend_from_slice(field.as_bytes());
        }
        sha256_hex(&buf)
    }
}

/// External append-only off-box archive sink for independent tamper/truncation verification (#21).
pub trait AuditArchiveSink: Sync {
    fn append(&self, entry: &AuditChainEntry) -> Result<()>;
    fn latest_checkpoint(&self) -> Option<(i64, String)>;
}

/// In-memory append-only archive stand-in with fault injection for outage & recovery tests.
#[derive(Default)]
pub struct MemoryAuditArchive {
    entries: Mutex<Vec<AuditChainEntry>>,
    failing: AtomicBool,
}

impl MemoryAuditArchive {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    pub fn entries(&self) -> Vec<AuditChainEntry> {
        self.entries.lock().unwrap().clone()
    }
}

impl AuditArchiveSink for MemoryAuditArchive {
    fn append(&self, entry: &AuditChainEntry) -> Result<()> {
        if self.failing.load(Ordering::SeqCst) {
            bail!("off-box audit archive unavailable");
        }
        let mut list = self.entries.lock().unwrap();
        if let Some(last) = list.last() {
            ensure!(
                entry.seq == last.seq + 1 && entry.prev_hash == last.entry_hash,
                "archive chain continuity violated"
            );
        } else {
            ensure!(
                entry.seq == 1 && entry.prev_hash == GENESIS_PREV_HASH,
                "archive genesis violated"
            );
        }
        list.push(entry.clone());
        Ok(())
    }

    fn latest_checkpoint(&self) -> Option<(i64, String)> {
        self.entries
            .lock()
            .unwrap()
            .last()
            .map(|e| (e.seq, e.entry_hash.clone()))
    }
}

/// Behavior when off-box archive replication is temporarily unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveMode {
    /// Fail the audit write immediately if off-box archive fails (zero unarchived loss window).
    StrictFailClosed,
    /// Commit durably to local SQLite, raise alert counter, and record lag window for catch-up flush.
    LocalDurableWithAlert,
}

/// Outcome of hash-chain and checkpoint verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditVerificationReport {
    pub verified_entries: usize,
    pub last_seq: i64,
    pub last_hash: String,
}

/// Durable, 0600-hardened, hash-chained SQLite audit store with optional off-box archiving (#21).
pub struct SqliteAuditLog<'a> {
    conn: Mutex<Connection>,
    archive: Option<(&'a dyn AuditArchiveSink, ArchiveMode)>,
    archive_alerts: AtomicU64,
}

impl<'a> SqliteAuditLog<'a> {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let conn = Connection::open(path_ref)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path_ref, std::fs::Permissions::from_mode(0o600));
        }
        Self::init(conn)
    }

    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(Self {
            conn: Mutex::new(conn),
            archive: None,
            archive_alerts: AtomicU64::new(0),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    pub fn with_archive(mut self, archive: &'a dyn AuditArchiveSink, mode: ArchiveMode) -> Self {
        self.archive = Some((archive, mode));
        self
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.busy_timeout(Duration::from_millis(250))?;
        conn.execute_batch(
            "PRAGMA trusted_schema = OFF;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS aegis_audit_chain (
                 seq INTEGER PRIMARY KEY,
                 ts_ms INTEGER NOT NULL,
                 request_id INTEGER NOT NULL,
                 application TEXT NOT NULL,
                 actor TEXT NOT NULL,
                 tenant TEXT NOT NULL,
                 event TEXT NOT NULL,
                 outcome TEXT NOT NULL,
                 prev_hash TEXT NOT NULL,
                 entry_hash TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS aegis_audit_archive_state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 archived_seq INTEGER NOT NULL
             );
             INSERT OR IGNORE INTO aegis_audit_archive_state(id, archived_seq) VALUES (1, 0);
             CREATE TRIGGER IF NOT EXISTS aegis_audit_no_update
             BEFORE UPDATE ON aegis_audit_chain
             BEGIN
                 SELECT RAISE(ABORT, 'audit chain is append-only');
             END;
             CREATE TRIGGER IF NOT EXISTS aegis_audit_no_delete
             BEFORE DELETE ON aegis_audit_chain
             BEGIN
                 SELECT RAISE(ABORT, 'audit chain is append-only');
             END;",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            archive: None,
            archive_alerts: AtomicU64::new(0),
        })
    }

    /// Append a sanitized audit event into the hash-chained SQLite log (and optional off-box archive).
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &self,
        ts_ms: i64,
        request_id: i64,
        application: &str,
        actor: &str,
        tenant: &str,
        event: &str,
        outcome: &str,
    ) -> Result<AuditChainEntry> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM aegis_audit_chain ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (seq, prev_hash) = match prev {
            Some((last_seq, last_hash)) => (last_seq + 1, last_hash),
            None => (1, GENESIS_PREV_HASH.to_owned()),
        };
        let entry_hash = AuditChainEntry::compute_hash(
            seq,
            ts_ms,
            request_id,
            application,
            actor,
            tenant,
            event,
            outcome,
            &prev_hash,
        );
        let entry = AuditChainEntry {
            seq,
            ts_ms,
            request_id,
            application: application.to_owned(),
            actor: actor.to_owned(),
            tenant: tenant.to_owned(),
            event: event.to_owned(),
            outcome: outcome.to_owned(),
            prev_hash,
            entry_hash,
        };
        tx.execute(
            "INSERT INTO aegis_audit_chain
             (seq, ts_ms, request_id, application, actor, tenant, event, outcome, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                entry.seq,
                entry.ts_ms,
                entry.request_id,
                entry.application,
                entry.actor,
                entry.tenant,
                entry.event,
                entry.outcome,
                entry.prev_hash,
                entry.entry_hash
            ],
        )?;

        if let Some((archive, mode)) = self.archive {
            match archive.append(&entry) {
                Ok(()) => {
                    tx.execute(
                        "UPDATE aegis_audit_archive_state SET archived_seq = ?1 WHERE id = 1",
                        [entry.seq],
                    )?;
                }
                Err(err) => {
                    self.archive_alerts.fetch_add(1, Ordering::SeqCst);
                    if mode == ArchiveMode::StrictFailClosed {
                        return Err(err);
                    }
                }
            }
        }
        tx.commit()?;
        Ok(entry)
    }

    pub fn archive_alerts(&self) -> u64 {
        self.archive_alerts.load(Ordering::SeqCst)
    }

    /// Returns `(archived_seq, local_last_seq)` describing any unarchived loss/lag window.
    pub fn unarchived_window(&self) -> Result<(i64, i64)> {
        let conn = self.conn.lock().unwrap();
        let archived: i64 = conn.query_row(
            "SELECT archived_seq FROM aegis_audit_archive_state WHERE id = 1",
            [],
            |r| r.get(0),
        )?;
        let last: i64 = conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM aegis_audit_chain",
            [],
            |r| r.get(0),
        )?;
        Ok((archived, last))
    }

    /// Replay all unarchived local records to the off-box archive after an archive outage recovers.
    pub fn flush_pending_archive(&self) -> Result<usize> {
        let Some((archive, _)) = self.archive else {
            return Ok(0);
        };
        let conn = self.conn.lock().unwrap();
        let archived: i64 = conn.query_row(
            "SELECT archived_seq FROM aegis_audit_archive_state WHERE id = 1",
            [],
            |r| r.get(0),
        )?;
        let mut stmt = conn.prepare(
            "SELECT seq, ts_ms, request_id, application, actor, tenant, event, outcome, prev_hash, entry_hash
             FROM aegis_audit_chain WHERE seq > ?1 ORDER BY seq ASC",
        )?;
        let rows: Vec<AuditChainEntry> = stmt
            .query_map([archived], |r| {
                Ok(AuditChainEntry {
                    seq: r.get(0)?,
                    ts_ms: r.get(1)?,
                    request_id: r.get(2)?,
                    application: r.get(3)?,
                    actor: r.get(4)?,
                    tenant: r.get(5)?,
                    event: r.get(6)?,
                    outcome: r.get(7)?,
                    prev_hash: r.get(8)?,
                    entry_hash: r.get(9)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut flushed = 0usize;
        for entry in rows {
            archive.append(&entry)?;
            conn.execute(
                "UPDATE aegis_audit_archive_state SET archived_seq = ?1 WHERE id = 1",
                [entry.seq],
            )?;
            flushed += 1;
        }
        Ok(flushed)
    }

    /// Verify complete chain integrity (contiguous sequence, recalculation of every SHA-256 hash)
    /// and optionally compare against an independent off-box checkpoint to detect tail truncation.
    pub fn verify_integrity(
        &self,
        expected_checkpoint: Option<(i64, &str)>,
    ) -> Result<AuditVerificationReport> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT seq, ts_ms, request_id, application, actor, tenant, event, outcome, prev_hash, entry_hash
             FROM aegis_audit_chain ORDER BY seq ASC",
        )?;
        let mut expected_prev = GENESIS_PREV_HASH.to_owned();
        let mut count = 0usize;
        let mut last_seq = 0i64;
        let mut last_hash = GENESIS_PREV_HASH.to_owned();

        let rows = stmt.query_map([], |r| {
            Ok(AuditChainEntry {
                seq: r.get(0)?,
                ts_ms: r.get(1)?,
                request_id: r.get(2)?,
                application: r.get(3)?,
                actor: r.get(4)?,
                tenant: r.get(5)?,
                event: r.get(6)?,
                outcome: r.get(7)?,
                prev_hash: r.get(8)?,
                entry_hash: r.get(9)?,
            })
        })?;
        for (expected_seq, row) in (1_i64..).zip(rows) {
            let e = row?;
            ensure!(
                e.seq == expected_seq,
                "audit sequence gap or deletion detected: expected seq {expected_seq}, found {}",
                e.seq
            );
            ensure!(
                e.prev_hash == expected_prev,
                "audit prev_hash broken at seq {}",
                e.seq
            );
            let recomputed = AuditChainEntry::compute_hash(
                e.seq,
                e.ts_ms,
                e.request_id,
                &e.application,
                &e.actor,
                &e.tenant,
                &e.event,
                &e.outcome,
                &e.prev_hash,
            );
            ensure!(
                recomputed == e.entry_hash,
                "audit content tampering detected at seq {}",
                e.seq
            );
            expected_prev = e.entry_hash.clone();
            last_seq = e.seq;
            last_hash = e.entry_hash;
            count += 1;
        }

        if let Some((cp_seq, cp_hash)) = expected_checkpoint {
            ensure!(
                last_seq >= cp_seq,
                "audit tail truncation detected: local last_seq={last_seq} < checkpoint seq={cp_seq}"
            );
            if last_seq == cp_seq {
                ensure!(
                    last_hash == cp_hash,
                    "audit tip hash mismatch against off-box checkpoint at seq {cp_seq}"
                );
            } else {
                let stored_at_cp: Option<String> = conn
                    .query_row(
                        "SELECT entry_hash FROM aegis_audit_chain WHERE seq = ?1",
                        [cp_seq],
                        |r| r.get(0),
                    )
                    .optional()?;
                ensure!(
                    stored_at_cp.as_deref() == Some(cp_hash),
                    "audit history rewritten before checkpoint seq {cp_seq}"
                );
            }
        }

        Ok(AuditVerificationReport {
            verified_entries: count,
            last_seq,
            last_hash,
        })
    }
}

#[cfg(feature = "http")]
impl crate::http::HttpAuditSink for SqliteAuditLog<'_> {
    fn record(&self, entry: crate::http::HttpAuditRecord) -> Result<()> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let actor = entry.subject.unwrap_or_else(|| "anonymous".to_owned());
        let event = format!("http:{:?}:{}:{}", entry.method, entry.path, entry.status);
        self.append(
            now_ms,
            now_ms,
            "http_gateway",
            &actor,
            &entry.tenant,
            &event,
            &entry.outcome,
        )?;
        Ok(())
    }
}
