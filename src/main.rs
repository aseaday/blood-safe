mod service;
use aegis::{Grant, Manifest, Order};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    env,
    fs::File,
    io::{self, Write},
    process::{Child, Command, Stdio},
    sync::mpsc::{RecvTimeoutError, sync_channel},
    time::{SystemTime, UNIX_EPOCH},
};

use aegis::worker::{WorkerMsg, bounded, read_worker_msg, worker, write_bytes_reply};

struct Audit<'a> {
    app: &'a str,
    tenant: &'a str,
    request: i64,
    db: Option<&'a service::Database>,
}
impl Audit<'_> {
    fn log(&self, event: &str, outcome: &str) -> Result<()> {
        let ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        if let Some(db) = self.db {
            db.log(self.request, ms, self.app, self.tenant, event, outcome)?;
        }
        writeln!(
            io::stderr().lock(),
            "{}",
            json!({"ts_ms":ms,"pid":std::process::id(),"request_id":self.request,"app":self.app,"tenant":self.tenant,"event":event,"outcome":outcome})
        )?;
        Ok(())
    }
}

fn broker(child: &mut Child, grant: &Grant<'_>, audit: &Audit<'_>) -> Result<i64> {
    let mut output = child.stdout.take().context("missing worker output")?;
    let mut input = child.stdin.take().context("missing worker input")?;
    let (tx, rx) = sync_channel(1);
    // Never block the deadline monitor on an incomplete worker frame.
    std::thread::Builder::new().spawn(move || {
        while let Ok(Some(msg)) = read_worker_msg(&mut output) {
            if tx.send(msg).is_err() {
                break;
            }
        }
    })?;
    loop {
        let msg = match rx.recv_timeout(grant.time_left()?) {
            Ok(msg) => msg,
            Err(RecvTimeoutError::Timeout) => bail!("wall clock timeout"),
            Err(RecvTimeoutError::Disconnected) => bail!("worker exited without result"),
        };
        match msg {
            WorkerMsg::Read(value) => {
                let result = grant.read_order(value.try_into()?);
                audit.log(
                    "orders.read",
                    if result.is_ok() { "allowed" } else { "denied" },
                )?;
                let cents = result?;
                grant.time_left()?;
                input.write_all(&cents.to_le_bytes())?;
            }
            WorkerMsg::SecretMac { op, msg } => {
                let result = grant.secret_mac(&op, &msg);
                audit.log(
                    "secrets.mac",
                    if result.is_ok() { "allowed" } else { "denied" },
                )?;
                let tag = result?;
                grant.time_left()?;
                write_bytes_reply(&mut input, Some(&tag))?;
            }
            WorkerMsg::NetCall { op, req } => {
                let result = grant.network_call(&op, &req);
                audit.log(
                    "network.call",
                    if result.is_ok() { "allowed" } else { "denied" },
                )?;
                let resp = result?;
                grant.time_left()?;
                write_bytes_reply(&mut input, Some(&resp))?;
            }
            WorkerMsg::StorageGet { key } => {
                let result = grant.storage_get(&key);
                audit.log(
                    "storage.read",
                    if result.is_ok() { "allowed" } else { "denied" },
                )?;
                let data = result?;
                grant.time_left()?;
                write_bytes_reply(&mut input, data.as_deref())?;
            }
            WorkerMsg::StoragePut { key, val } => {
                let result = grant.storage_put(&key, &val);
                audit.log(
                    "storage.write",
                    if result.is_ok() { "allowed" } else { "denied" },
                )?;
                let version = result?;
                grant.time_left()?;
                input.write_all(&version.to_le_bytes())?;
            }
            WorkerMsg::StorageDelete { key } => {
                let result = grant.storage_delete(&key);
                audit.log(
                    "storage.delete",
                    if result.is_ok() { "allowed" } else { "denied" },
                )?;
                let removed = result?;
                grant.time_left()?;
                input.write_all(&[u8::from(removed)])?;
            }
            WorkerMsg::Failed(1) => bail!("cannot load module or file too large"),
            WorkerMsg::Failed(3) => bail!("worker isolation unavailable"),
            WorkerMsg::Failed(4) => bail!("module digest mismatch (tampered on disk)"),
            WorkerMsg::Failed(_) => bail!("module rejected or execution trapped"),
            WorkerMsg::Done(value) => loop {
                let left = grant.time_left()?;
                if let Some(status) = child.try_wait()? {
                    ensure!(status.success(), "worker failed");
                    return Ok(value);
                }
                std::thread::sleep(left.min(std::time::Duration::from_millis(1)));
            },
        }
    }
}

fn supervise(
    yaml: &str,
    path: &str,
    expected_sha256: Option<&str>,
    id: i32,
    grant: &Grant<'_>,
    audit: &Audit<'_>,
) -> Result<i64> {
    let mut cmd = Command::new(env::current_exe()?);
    cmd.args(["--worker", path, &id.to_string()])
        .env_clear()
        .env("AEGIS_POLICY", yaml)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(digest) = expected_sha256 {
        cmd.env("AEGIS_WASM_SHA256", digest);
    }
    let mut child = cmd.spawn()?;
    let result = broker(&mut child, grant, audit);
    if result.is_err() {
        let _ = child.kill();
        child.wait()?;
    }
    result
}

fn dispatch() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "serve") {
        return service::serve(&args);
    }
    if args.first().is_some_and(|a| a == "query") {
        ensure!(args.len() == 3, "usage: aegis query <socket> <order-id>");
        return service::client(&args[1], args[2].parse()?);
    }
    if args.len() == 3 && args[0] == "--worker" {
        return worker(&args[1], args[2].parse()?);
    }
    ensure!(
        args.len() == 4,
        "usage: aegis <manifest.yaml> <module.wasm> <tenant> <order-id>"
    );
    let yaml = String::from_utf8(bounded(File::open(&args[0])?, 16384)?)?;
    let policy = Manifest::parse(&yaml)?;
    let orders = [
        Order {
            tenant: "alpha".into(),
            id: 42,
            cents: 1250,
        },
        Order {
            tenant: "beta".into(),
            id: 42,
            cents: 9800,
        },
        Order {
            tenant: "beta".into(),
            id: 99,
            cents: 700,
        },
    ];
    let id = args[3].parse()?;
    let grant = Grant::new(&policy, &args[2], &orders)?;
    let audit = Audit {
        app: policy.application(),
        tenant: &args[2],
        request: std::process::id().into(),
        db: None,
    };
    println!("{}", query(&yaml, &args[1], None, id, &grant, &audit)?);
    Ok(())
}

fn query(
    yaml: &str,
    module: &str,
    expected_sha256: Option<&str>,
    id: i32,
    grant: &Grant<'_>,
    audit: &Audit<'_>,
) -> Result<i64> {
    audit.log("grant", "issued")?;
    let result = supervise(yaml, module, expected_sha256, id, grant, audit);
    let outcome = if result.is_ok() {
        "ok"
    } else if grant.time_left().is_err() {
        "timeout"
    } else {
        "failed"
    };
    grant.revoke();
    audit.log("query", outcome)?;
    result
}

fn main() -> std::process::ExitCode {
    if let Err(error) = dispatch() {
        let _ = writeln!(
            io::stderr().lock(),
            "{}",
            json!({"event":"error","message":error.to_string()})
        );
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
