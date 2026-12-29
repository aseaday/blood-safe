#![cfg(unix)]
use rusqlite::Connection;
use std::{
    fs,
    process::{Command, Stdio},
    thread,
    time::Duration,
};
const BIN: &str = env!("CARGO_BIN_EXE_aegis");

#[test]
fn service_uses_peer_credentials_and_requires_durable_audit() {
    let dir = std::env::current_dir()
        .unwrap()
        .join(format!("target/service-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let db = Connection::open(dir.join("orders.db")).unwrap();
    db.execute_batch(include_str!("../examples/schema.sql"))
        .unwrap();
    db.execute_batch("INSERT INTO orders VALUES('alpha',42,123),('beta',42,456),('beta',99,789);")
        .unwrap();
    fs::write(
        dir.join("app.wasm"),
        wat::parse_str(include_str!("../examples/orders.wat")).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("policy.yaml"),
        format!(
            "{}    isolate: true\n",
            include_str!("../examples/orders.yaml")
        ),
    )
    .unwrap();

    let query = |key: &str, expected: Option<&str>| {
        let mut server = Command::new(BIN)
            .current_dir(&dir)
            .args([
                "serve",
                "policy.yaml",
                "app.wasm",
                "orders.db",
                "api.sock",
                "--once",
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if dir.join("api.sock").exists() || server.try_wait().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let output = Command::new(BIN)
            .current_dir(&dir)
            .args(["query", "api.sock", key])
            .env("USER", "beta")
            .output()
            .unwrap();
        for _ in 0..300 {
            if server.try_wait().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        if server.try_wait().unwrap().is_none() {
            server.kill().unwrap();
        }
        let status = server.wait_with_output().unwrap();
        let log = String::from_utf8_lossy(&status.stderr);
        assert!(status.status.success(), "{log}");
        assert_eq!(output.status.success(), expected.is_some(), "{log}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim(),
            expected.unwrap_or(""),
            "{log}"
        );
    };
    query("42", None);
    // SAFETY: geteuid takes no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    db.execute("INSERT INTO principals VALUES(?,'alpha')", [uid])
        .unwrap();
    query("42", Some("123"));
    query("99", Some("-1"));
    db.execute("UPDATE principals SET tenant='beta'", [])
        .unwrap();
    query("42", Some("456"));
    db.execute("DELETE FROM principals", []).unwrap();
    query("42", None);
    let count = |sql| {
        db.query_row::<i64, _, _>(sql, [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(
        count("SELECT count(*) FROM audit WHERE outcome='denied'"),
        2
    );
    assert_eq!(
        count("SELECT count(*) FROM audit WHERE event='query' AND outcome='ok'"),
        3
    );
    assert_eq!(count("SELECT count(DISTINCT request_id) FROM audit"), 5);
    db.execute("INSERT INTO principals VALUES(?,'alpha')", [uid])
        .unwrap();
    db.execute_batch("CREATE TRIGGER reject_audit BEFORE INSERT ON audit WHEN NEW.event='query' BEGIN SELECT RAISE(ABORT,'audit failure'); END;").unwrap();
    query("42", None);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
