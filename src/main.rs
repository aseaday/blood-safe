mod service;
use aegis::{Grant, Manifest, Order};
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    process::{Child, Command, Stdio},
    sync::mpsc::{RecvTimeoutError, sync_channel},
    time::{SystemTime, UNIX_EPOCH},
};

use aegis::worker::{DONE, FAILED, READ, bounded, worker};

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
        let mut frame = [0; 9];
        while output.read_exact(&mut frame).is_ok() {
            if tx.send(frame).is_err() {
                break;
            }
        }
    })?;
    loop {
        let frame = match rx.recv_timeout(grant.time_left()?) {
            Ok(frame) => frame,
            Err(RecvTimeoutError::Timeout) => bail!("wall clock timeout"),
            Err(RecvTimeoutError::Disconnected) => bail!("worker exited without result"),
        };
        let value = i64::from_le_bytes(frame[1..].try_into()?);
        match frame[0] {
            READ => {
                let result = grant.read_order(value.try_into()?);
                audit.log(
                    "orders.read",
                    if result.is_ok() { "allowed" } else { "denied" },
                )?;
                let cents = result?;
                grant.time_left()?;
                input.write_all(&cents.to_le_bytes())?;
            }
            FAILED if value == 1 => bail!("cannot load module or file too large"),
            FAILED if value == 3 => bail!("worker isolation unavailable"),
            FAILED => bail!("module rejected or execution trapped"),
            DONE => loop {
                let left = grant.time_left()?;
                if let Some(status) = child.try_wait()? {
                    ensure!(status.success(), "worker failed");
                    return Ok(value);
                }
                std::thread::sleep(left.min(std::time::Duration::from_millis(1)));
            },
            _ => bail!("invalid worker message"),
        }
    }
}

fn supervise(yaml: &str, path: &str, id: i32, grant: &Grant<'_>, audit: &Audit<'_>) -> Result<i64> {
    let mut child = Command::new(env::current_exe()?)
        .args(["--worker", path, &id.to_string()])
        .env_clear()
        .env("AEGIS_POLICY", yaml)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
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
    println!("{}", query(&yaml, &args[1], id, &grant, &audit)?);
    Ok(())
}

fn query(yaml: &str, module: &str, id: i32, grant: &Grant<'_>, audit: &Audit<'_>) -> Result<i64> {
    audit.log("grant", "issued")?;
    let result = supervise(yaml, module, id, grant, audit);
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
