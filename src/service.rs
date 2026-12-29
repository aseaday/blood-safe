use super::{Audit, query};
use aegis::{Grant, Manifest, OrderStore, worker::bounded};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{
    fs::{File, Permissions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    sync::Mutex,
    time::Duration,
};

#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> Result<u32> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: the socket remains open and both outputs are valid uid_t/gid_t pointers.
    ensure!(
        unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } == 0,
        "peer credentials unavailable"
    );
    Ok(uid)
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let size = std::mem::size_of_val(&cred) as libc::socklen_t;
    let mut len = size;
    // SAFETY: kernel writes at most len bytes to an aligned ucred.
    ensure!(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } == 0
            && len == size,
        "peer credentials unavailable"
    );
    Ok(cred.uid)
}

pub struct Database {
    conn: Mutex<Connection>,
    uid: u32,
}

impl Database {
    fn conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock poisoned"))
    }
    pub fn log(
        &self,
        request: i64,
        ms: u128,
        app: &str,
        tenant: &str,
        event: &str,
        outcome: &str,
    ) -> Result<()> {
        let inserted = self.conn()?.execute(
            "INSERT INTO audit(request_id,ts_ms,application,uid,tenant,event,outcome)
             VALUES(?,?,?,?,?,?,?)",
            params![
                request,
                i64::try_from(ms)?,
                app,
                self.uid,
                (!tenant.is_empty()).then_some(tenant),
                event,
                outcome
            ],
        )?;
        ensure!(inserted == 1, "audit event not recorded");
        Ok(())
    }
}

impl OrderStore for Database {
    fn lookup(&self, tenant: &str, id: i32) -> Result<Option<u32>> {
        // Recheck the binding in the same statement as the read.
        let row: Option<Option<u32>> = self
            .conn()?
            .query_row(
                "SELECT o.cents FROM principals p
             LEFT JOIN orders o ON o.tenant=p.tenant AND o.id=?1
             WHERE p.uid=?2 AND p.tenant=?3",
                params![id, self.uid, tenant],
                |row| row.get(0),
            )
            .optional()?;
        row.context("tenant binding revoked")
    }
}

fn handle(
    stream: &mut UnixStream,
    yaml: &str,
    policy: &Manifest,
    module: &str,
    expected_sha256: &str,
    limiter: &aegis::defense::RateLimiter,
    path: &str,
) -> Result<i64> {
    let req_deadline = std::time::Instant::now() + policy.timeout();
    let uid = peer_uid(stream)?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let _permit = limiter.acquire(&format!("uid:{uid}"), now_ms)?;
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.busy_timeout(Duration::from_millis(100))?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
    let request: i64 = conn.query_row("SELECT random()", [], |r| r.get(0))?;
    let tenant: String = conn
        .query_row("SELECT tenant FROM principals WHERE uid=?", [uid], |r| {
            r.get(0)
        })
        .optional()?
        .unwrap_or_default();
    let db = Database {
        conn: Mutex::new(conn),
        uid,
    };
    let audit = Audit {
        app: policy.application(),
        tenant: &tenant,
        request,
        db: Some(&db),
    };
    if tenant.is_empty() {
        audit.log("grant", "denied")?;
        anyhow::bail!("unknown caller")
    }
    let mut bytes = [0; 4];
    stream.read_exact(&mut bytes)?;
    let grant = Grant::with_store(policy, &tenant, &db)?.with_deadline(req_deadline);
    query(
        yaml,
        module,
        Some(expected_sha256),
        i32::from_le_bytes(bytes),
        &grant,
        &audit,
    )
}

pub fn serve(args: &[String]) -> Result<()> {
    let [_, manifest, module, path, socket, rest @ ..] = args else {
        anyhow::bail!(
            "usage: aegis serve <manifest> <module> <db> <socket> [--once] [--dev-no-isolate]"
        )
    };
    let mut once = false;
    let mut mode = aegis::isolation::DeploymentMode::Production;
    for opt in rest {
        match opt.as_str() {
            "--once" => once = true,
            "--dev-no-isolate" => mode = aegis::isolation::DeploymentMode::Development,
            _ => anyhow::bail!("unexpected option: {opt}"),
        }
    }
    let yaml = String::from_utf8(bounded(File::open(manifest)?, 16384)?)?;
    let policy = Manifest::parse(&yaml)?;
    aegis::isolation::validate_startup_isolation(
        mode,
        aegis::isolation::EntrypointKind::NativeWorkerService,
        &policy,
        aegis::isolation::current_platform_support(),
    )?;
    // Pin module SHA-256 at startup so on-disk tampering cannot silently swap guest code.
    let initial_wasm = bounded(File::open(module)?, aegis::MAX_MODULE_BYTES)?;
    aegis::abi::validate(&policy, &initial_wasm)?;
    let expected_sha256 = aegis::hash::sha256_hex(&initial_wasm);
    let limiter = std::sync::Arc::new(aegis::defense::RateLimiter::new(
        aegis::defense::RateLimitConfig {
            max_requests_per_window: 120,
            window_ms: 60_000,
            max_inflight_per_principal: 4,
            max_total_inflight: 32,
        },
    )?);
    let pool =
        aegis::defense::BoundedConcurrencyPool::new(aegis::defense::ConcurrencyPoolConfig {
            max_concurrent: 8,
            max_queue_depth: 16,
            queue_timeout: Duration::from_millis(250),
        })?;
    let yaml = std::sync::Arc::new(yaml);
    let policy = std::sync::Arc::new(policy);
    let module = std::sync::Arc::new(module.to_owned());
    let expected_sha256 = std::sync::Arc::new(expected_sha256);
    let db_path = std::sync::Arc::new(path.to_owned());
    let listener = UnixListener::bind(socket)?;
    std::fs::set_permissions(socket, Permissions::from_mode(0o600))?;
    for stream in listener.incoming() {
        let mut stream = stream?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        let permit = match pool.acquire() {
            Ok(permit) => permit,
            Err(reason) => {
                let metrics = pool.metrics();
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "event": "overloaded",
                        "reason": reason.to_string(),
                        "in_flight": metrics.in_flight,
                        "queued": metrics.queued,
                        "rejected_queue_full": metrics.rejected_queue_full,
                        "rejected_queue_timeout": metrics.rejected_queue_timeout
                    })
                );
                let mut reply = [0; 9];
                reply[0] = 2;
                let _ = stream.write_all(&reply);
                if once {
                    break;
                }
                continue;
            }
        };
        if once {
            let mut reply = [0; 9];
            match handle(
                &mut stream,
                &yaml,
                &policy,
                &module,
                &expected_sha256,
                &limiter,
                &db_path,
            ) {
                Ok(value) => {
                    reply[0] = 1;
                    reply[1..].copy_from_slice(&value.to_le_bytes());
                }
                Err(error) => eprintln!(
                    "{}",
                    serde_json::json!({"event":"request_failed","message":error.to_string()})
                ),
            }
            let _ = stream.write_all(&reply);
            drop(permit);
            break;
        }
        let yaml = std::sync::Arc::clone(&yaml);
        let policy = std::sync::Arc::clone(&policy);
        let module = std::sync::Arc::clone(&module);
        let expected_sha256 = std::sync::Arc::clone(&expected_sha256);
        let limiter = std::sync::Arc::clone(&limiter);
        let db_path = std::sync::Arc::clone(&db_path);
        std::thread::spawn(move || {
            let _permit = permit;
            let mut reply = [0; 9];
            match handle(
                &mut stream,
                &yaml,
                &policy,
                &module,
                &expected_sha256,
                &limiter,
                &db_path,
            ) {
                Ok(value) => {
                    reply[0] = 1;
                    reply[1..].copy_from_slice(&value.to_le_bytes());
                }
                Err(error) => eprintln!(
                    "{}",
                    serde_json::json!({"event":"request_failed","message":error.to_string()})
                ),
            }
            let _ = stream.write_all(&reply);
        });
    }
    std::fs::remove_file(socket)?;
    Ok(())
}

pub fn client(socket: &str, id: i32) -> Result<()> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(65)))?;
    stream.write_all(&id.to_le_bytes())?;
    let mut reply = [0; 9];
    stream.read_exact(&mut reply)?;
    ensure!(reply[0] != 2, "service overloaded");
    ensure!(reply[0] == 1, "request denied or failed");
    println!("{}", i64::from_le_bytes(reply[1..].try_into()?));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebind_invalidates_existing_grant() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../examples/schema.sql"))
            .unwrap();
        conn.execute_batch(
            "INSERT INTO principals VALUES(7,'alpha');
            INSERT INTO orders VALUES('alpha',42,100),('beta',42,200);",
        )
        .unwrap();
        let db = Database {
            conn: Mutex::new(conn),
            uid: 7,
        };
        let policy = Manifest::parse(include_str!("../examples/orders.yaml")).unwrap();
        let grant = Grant::with_store(&policy, "alpha", &db).unwrap();
        db.conn()
            .unwrap()
            .execute("UPDATE principals SET tenant='beta' WHERE uid=7", [])
            .unwrap();
        assert!(
            grant
                .read_order(42)
                .unwrap_err()
                .to_string()
                .contains("revoked")
        );
    }
}
