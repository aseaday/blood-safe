//! Local trusted HTTP/1.1 gateway runner for Conduit CMS conformance suites.
//!
//! Binds `127.0.0.1:0`, prints `READY http://127.0.0.1:<port>` to stdout, and serves requests
//! through Aegis `HttpGatewayServer` using declarative Data, Secret, Identity, and Clock
//! primitives. Synthetic in-memory signing/pepper keys are provisioned strictly for local test
//! runs (never production secrets).

use aegis::clock::SystemClock;
use aegis::http::gateway::HttpGatewayServer;
use aegis::secret::MemorySecretBackend;
use aegis::{DataBackend, Manifest, MemoryDataBackend, SqliteDataBackend};
use anyhow::{Context, Result, bail};
use std::env;
use std::fs;
use std::io::{self, Write};

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 || args.len() > 4 {
        bail!("usage: conduit_gateway <manifest.yaml> <module.wasm> [sqlite_db_path]");
    }

    let manifest_raw = fs::read_to_string(&args[1])
        .with_context(|| format!("failed to read manifest {}", args[1]))?;
    let policy = Manifest::parse(&manifest_raw)?;
    let wasm = fs::read(&args[2]).with_context(|| format!("failed to read wasm {}", args[2]))?;

    let tenant = "conduit-local";
    let secrets = MemorySecretBackend::new();
    secrets.provision_password_pepper(
        tenant,
        b"local-conformance-pepper-not-a-prod-secret".to_vec(),
    )?;
    secrets.provision(
        tenant,
        "session",
        b"local-conformance-token-key-not-a-prod-secret".to_vec(),
    )?;
    let clock = SystemClock;

    let sqlite_backend;
    let memory_backend;
    let data_backend: &dyn DataBackend = if let Some(db_path) = args.get(3) {
        sqlite_backend = SqliteDataBackend::open(db_path)?;
        &sqlite_backend
    } else {
        memory_backend = MemoryDataBackend::new();
        &memory_backend
    };

    let server = HttpGatewayServer::bind("127.0.0.1:0", &policy, tenant, &wasm, &[])?
        .with_data(data_backend)
        .with_secrets(&secrets)
        .with_token_issuer("session")
        .with_clock(&clock);

    let addr = server.local_addr()?;
    println!("READY http://{addr}");
    io::stdout().flush()?;

    loop {
        if let Err(err) = server.serve_one() {
            eprintln!("gateway request error: {err:#}");
        }
    }
}
