use aegis::audit::{ArchiveMode, AuditArchiveSink, MemoryAuditArchive, SqliteAuditLog};
use rusqlite::Connection;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[test]
fn sqlite_audit_persists_across_restarts_enforces_0600_and_detects_tampering_and_truncation() {
    let db_path =
        std::env::temp_dir().join(format!("aegis_audit_tamper_{}.db", std::process::id()));
    let _ = fs::remove_file(&db_path);
    let _ = fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = fs::remove_file(format!("{}-shm", db_path.display()));

    let archive = MemoryAuditArchive::new();

    // 1. Append 2 records, verify 0600 permissions, drop & reopen (restart recovery).
    {
        let log = SqliteAuditLog::open(&db_path)
            .unwrap()
            .with_archive(&archive, ArchiveMode::StrictFailClosed);
        #[cfg(unix)]
        {
            let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "SQLite audit file must be restricted to 0600");
        }
        let e1 = log
            .append(1000, 101, "orders", "uid:1000", "alpha", "grant", "issued")
            .unwrap();
        let e2 = log
            .append(1001, 101, "orders", "uid:1000", "alpha", "query", "ok")
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);
    }

    // Restart recovery: reopen and append record 3, verify chain + archive checkpoint.
    let checkpoint = {
        let log = SqliteAuditLog::open(&db_path)
            .unwrap()
            .with_archive(&archive, ArchiveMode::StrictFailClosed);
        let e3 = log
            .append(1002, 102, "orders", "uid:1000", "alpha", "query", "ok")
            .unwrap();
        assert_eq!(e3.seq, 3);
        let cp = archive.latest_checkpoint().unwrap();
        let rep = log.verify_integrity(Some((cp.0, &cp.1))).unwrap();
        assert_eq!(rep.verified_entries, 3);
        assert_eq!(rep.last_seq, 3);
        cp
    };

    // 2. Disk/write failure (read-only connection) fails closed.
    {
        let ro_log = SqliteAuditLog::open_read_only(&db_path).unwrap();
        assert!(
            ro_log
                .append(1003, 103, "orders", "uid:1000", "alpha", "query", "ok")
                .is_err()
        );
    }

    // 3. Default SQLite append-only triggers reject direct UPDATE/DELETE.
    {
        let raw = Connection::open(&db_path).unwrap();
        assert!(
            raw.execute(
                "UPDATE aegis_audit_chain SET outcome='forged' WHERE seq=2",
                []
            )
            .is_err()
        );
        assert!(
            raw.execute("DELETE FROM aegis_audit_chain WHERE seq=2", [])
                .is_err()
        );
    }

    // 4. Simulate rogue DBA dropping triggers and modifying row 2 -> verify_integrity catches tampering!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "DROP TRIGGER aegis_audit_no_update;
             DROP TRIGGER aegis_audit_no_delete;
             UPDATE aegis_audit_chain SET outcome='forged' WHERE seq=2;",
        )
        .unwrap();
    }
    {
        let log = SqliteAuditLog::open(&db_path).unwrap();
        let err = log
            .verify_integrity(Some((checkpoint.0, &checkpoint.1)))
            .unwrap_err();
        assert!(
            err.to_string().contains("tampering detected at seq 2"),
            "expected tampering error, got: {err}"
        );
    }

    // 5. Restore row 2, then simulate tail truncation (deleting seq=3) -> detected via off-box checkpoint!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "DROP TRIGGER IF EXISTS aegis_audit_no_update;
             DROP TRIGGER IF EXISTS aegis_audit_no_delete;
             UPDATE aegis_audit_chain SET outcome='ok' WHERE seq=2;
             DELETE FROM aegis_audit_chain WHERE seq=3;",
        )
        .unwrap();
    }
    {
        let log = SqliteAuditLog::open(&db_path).unwrap();
        // Local chain alone (rows 1..=2) looks internally consistent, so off-box checkpoint is essential!
        assert!(log.verify_integrity(None).is_ok());
        let err = log
            .verify_integrity(Some((checkpoint.0, &checkpoint.1)))
            .unwrap_err();
        assert!(
            err.to_string().contains("tail truncation detected"),
            "expected tail truncation error, got: {err}"
        );
    }

    let _ = fs::remove_file(&db_path);
    let _ = fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = fs::remove_file(format!("{}-shm", db_path.display()));
}

#[test]
fn archive_outage_tracks_loss_window_alerts_and_recovers_via_flush() {
    let archive = MemoryAuditArchive::new();

    // Part A: StrictFailClosed mode fails write immediately when archive is down (0 unarchived gap).
    let strict_log = SqliteAuditLog::open_in_memory()
        .unwrap()
        .with_archive(&archive, ArchiveMode::StrictFailClosed);
    strict_log
        .append(1000, 1, "app", "u1", "t1", "query", "ok")
        .unwrap();
    archive.set_failing(true);
    assert!(
        strict_log
            .append(1001, 2, "app", "u1", "t1", "query", "ok")
            .is_err()
    );
    assert_eq!(strict_log.archive_alerts(), 1);
    assert_eq!(strict_log.unarchived_window().unwrap(), (1, 1));

    // Part B: LocalDurableWithAlert commits locally during outage, tracks exact lag window & alerts,
    // then catches up completely via flush_pending_archive() once archive recovers.
    let archive2 = MemoryAuditArchive::new();
    let alert_log = SqliteAuditLog::open_in_memory()
        .unwrap()
        .with_archive(&archive2, ArchiveMode::LocalDurableWithAlert);
    alert_log
        .append(2000, 10, "app", "u1", "t1", "query", "ok")
        .unwrap();
    archive2.set_failing(true);
    alert_log
        .append(2001, 11, "app", "u1", "t1", "query", "ok")
        .unwrap();
    alert_log
        .append(2002, 12, "app", "u1", "t1", "query", "ok")
        .unwrap();
    assert_eq!(alert_log.archive_alerts(), 2);
    assert_eq!(
        alert_log.unarchived_window().unwrap(),
        (1, 3),
        "loss/lag window must accurately report archived=1, local=3"
    );

    // Archive recovers -> flush replays seq 2 and 3 in order, closing the window cleanly.
    archive2.set_failing(false);
    let flushed = alert_log.flush_pending_archive().unwrap();
    assert_eq!(flushed, 2);
    assert_eq!(alert_log.unarchived_window().unwrap(), (3, 3));
    let cp = archive2.latest_checkpoint().unwrap();
    let rep = alert_log.verify_integrity(Some((cp.0, &cp.1))).unwrap();
    assert_eq!(rep.verified_entries, 3);
}
