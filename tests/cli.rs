use serde_json::Value;
use std::{
    fs,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const POLICY: &str = include_str!("../examples/orders.yaml");
const GUEST: &str = include_str!("../examples/orders.wat");

fn invoke(policy: &str, guest: &str, expected: Option<&str>) -> Vec<Value> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "aegis-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let manifest = dir.join("policy.yaml");
    let wasm = dir.join("guest.wasm");
    fs::write(&manifest, policy).unwrap();
    fs::write(&wasm, wat::parse_str(guest).unwrap()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_aegis"))
        .arg(manifest)
        .arg(wasm)
        .args(["alpha", "42"])
        .output()
        .unwrap();
    fs::remove_dir_all(dir).unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.success(), expected.is_some(), "{log}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        expected.unwrap_or(""),
        "{log}"
    );
    log.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn supervisor_audits_without_record_values() {
    for (guest, result) in [
        (GUEST.to_string(), "1250"),
        (GUEST.replace("local.get 0", "i32.const 99"), "-1"),
    ] {
        let log = invoke(POLICY, &guest, Some(result));
        assert_eq!(log[0]["outcome"], "issued");
        assert_eq!(log[1]["event"], "orders.read");
        assert_eq!(log[1]["outcome"], "allowed");
        assert_eq!(log[2]["outcome"], "ok");
        assert!(
            log.iter()
                .all(|row| row["tenant"] == "alpha" && row.get("cents").is_none())
        );
    }
}

#[test]
fn broker_denies_second_call() {
    let twice = GUEST.replace(
        "(call $read",
        "(drop (call $read (i32.const 99))) (call $read",
    );
    let log = invoke(POLICY, &twice, None);
    assert_eq!(log[2]["outcome"], "denied");
    assert_eq!(log[3]["outcome"], "failed");
}

#[test]
fn deadline_interrupts_infinite_start() {
    let policy = POLICY
        .replace("timeout_ms: 2000", "timeout_ms: 5")
        .replace("fuel: 100000", "fuel: 100000000");
    let guest = r#"(module (func $start (loop br 0)) (start $start) (func (export "query") (param i32) (result i64) i64.const 1))"#;
    let log = invoke(&policy, guest, None);
    assert_eq!(log[1]["outcome"], "timeout", "{log:?}");
}

#[test]
fn missing_capability_fails_before_data_access() {
    let log = invoke(&POLICY.replace("[read]", "[]"), GUEST, None);
    assert_eq!(log[1]["outcome"], "failed");
    assert!(!log.iter().any(|row| row["event"] == "orders.read"));
}
