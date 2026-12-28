//! Local trusted HTTP/1.1 gateway runner for Ghost CMS Core conformance suites.
//!
//! Provisions synthetic in-memory session keys for local conformance testing (never production
//! secrets), prints `READY`, `ADMIN_TOKEN`, and `MEMBER_TOKEN` to stdout, and serves requests
//! through Aegis `HttpGatewayServer` with SQLite or in-memory Data persistence.

use aegis::clock::{ClockBackend, SystemClock};
use aegis::http::gateway::HttpGatewayServer;
use aegis::network::{NetworkBackend, NetworkCallRecord};
use aegis::secret::{MemorySecretBackend, SecretBackend};
use aegis::storage::{MemoryStorageBackend, SqliteStorageBackend, StorageBackend};
use aegis::{DataBackend, Manifest, MemoryDataBackend, SqliteDataBackend};
use anyhow::{Context, Result, bail};
use std::env;
use std::fs;
use std::io::{self, Write};

struct LoggingWebhookBackend;

impl NetworkBackend for LoggingWebhookBackend {
    fn call(&self, record: NetworkCallRecord) -> Result<Vec<u8>> {
        if record.catalog_name != "publish_webhook" {
            bail!("unexpected webhook catalog operation");
        }
        let body = String::from_utf8_lossy(&record.request);
        println!("WEBHOOK_DELIVERED {} {}", record.catalog_name, body);
        let _ = io::stdout().flush();
        Ok(br#"{"delivered":true}"#.to_vec())
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 || args.len() > 4 {
        bail!("usage: ghost_gateway <manifest.yaml> <module.wasm> [sqlite_db_path]");
    }

    let manifest_raw = fs::read_to_string(&args[1])
        .with_context(|| format!("failed to read manifest {}", args[1]))?;
    let policy = Manifest::parse(&manifest_raw)?;
    let wasm = fs::read(&args[2]).with_context(|| format!("failed to read wasm {}", args[2]))?;

    let tenant = "ghost-local";
    let secrets = MemorySecretBackend::new();
    secrets.provision(
        tenant,
        "session",
        b"local-ghost-conformance-key-not-a-prod-secret".to_vec(),
    )?;
    let clock = SystemClock;
    let now_ms = clock.now_ms()?;

    let admin_token = secrets.issue_token(
        tenant,
        "session",
        "admin-1",
        &["admin".to_owned()],
        now_ms,
        3600,
    )?;
    let member_token = secrets.issue_token(
        tenant,
        "session",
        "member-1",
        &["member".to_owned()],
        now_ms,
        3600,
    )?;

    let sqlite_backend;
    let memory_backend;
    let sqlite_storage;
    let memory_storage;
    let (data_backend, storage_backend): (&dyn DataBackend, &dyn StorageBackend) =
        if let Some(db_path) = args.get(3) {
            sqlite_backend = SqliteDataBackend::open(db_path)?;
            sqlite_storage = SqliteStorageBackend::open(db_path)?;
            (&sqlite_backend, &sqlite_storage)
        } else {
            memory_backend = MemoryDataBackend::new();
            memory_storage = MemoryStorageBackend::new();
            (&memory_backend, &memory_storage)
        };
    let webhook_backend = LoggingWebhookBackend;

    let server = HttpGatewayServer::bind("127.0.0.1:0", &policy, tenant, &wasm, &[])?
        .with_data(data_backend)
        .with_storage(storage_backend)
        .with_network(&webhook_backend)
        .with_secrets(&secrets)
        .with_token_issuer("session")
        .with_clock(&clock);

    let addr = server.local_addr()?;
    println!("ADMIN_TOKEN {admin_token}");
    println!("MEMBER_TOKEN {member_token}");
    println!("READY http://{addr}");
    io::stdout().flush()?;

    loop {
        if let Err(err) = server.serve_one() {
            eprintln!("ghost gateway request error: {err:#}");
        }
    }
}
