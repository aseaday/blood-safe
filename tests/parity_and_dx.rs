//! M5 platform parity scenario tests and developer tooling (SDK sync, RunStats) tests.

use aegis::{Grant, Manifest, Order, parity};
use std::process::Command;

#[test]
fn native_commerce_scenario_matches_hermit_parity_contract() {
    let policy = Manifest::parse(include_str!("../examples/commerce.yaml")).unwrap();
    let wasm = wat::parse_str(include_str!("../examples/commerce.wat")).unwrap();
    let report = parity::run_controlled_scenario(&policy, &wasm).unwrap();
    assert_ne!(report.alpha_mac_prefix, report.beta_mac_prefix);
    assert_eq!(report.beta_storage_miss, -1);
    assert_eq!(report.exfil_denied_calls, 0);
    assert_eq!(report.approved_sync_bytes, 6);
    assert_eq!(report.total_network_calls, 1);
    assert!(report.revoked_denied);
}

#[test]
fn run_with_stats_reports_fuel_memory_and_host_calls() {
    let policy = Manifest::parse(include_str!("../examples/orders.yaml")).unwrap();
    let wasm = wat::parse_str(include_str!("../examples/orders.wat")).unwrap();
    let orders = [Order {
        tenant: "alpha".into(),
        id: 42,
        cents: 1250,
    }];
    let grant = Grant::new(&policy, "alpha", &orders).unwrap();
    let stats = grant.run_with_stats(&wasm, 42).unwrap();
    assert_eq!(stats.value, 1250);
    assert!(stats.fuel_consumed > 0);
    assert_eq!(stats.host_calls_used, 1);
}

#[test]
fn sdk_sync_updates_generated_files_without_touching_handwritten_sources() {
    let dir = std::env::temp_dir().join(format!("aegis-sdk-sync-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pkg = dir.join("app");

    // 1. Initial generate from compute.yaml
    let generated = Command::new(env!("CARGO_BIN_EXE_aegis-sdk"))
        .args(["generate", "examples/compute.yaml"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(generated.status.success());

    // Add handwritten Blood source files.
    let lib_blood = pkg.join("lib.blood");
    let helper_blood = pkg.join("helper.blood");
    std::fs::write(&lib_blood, "// custom business code\n").unwrap();
    std::fs::write(&helper_blood, "// helper module\n").unwrap();

    // 2. Sync with orders.yaml updates bindings but preserves handwritten files.
    let sync = Command::new(env!("CARGO_BIN_EXE_aegis-sdk"))
        .args(["sync", "examples/orders.yaml"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        sync.status.success(),
        "{}",
        String::from_utf8_lossy(&sync.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&lib_blood).unwrap(),
        "// custom business code\n"
    );
    assert_eq!(
        std::fs::read_to_string(&helper_blood).unwrap(),
        "// helper module\n"
    );
    assert!(
        std::fs::read_to_string(pkg.join("aegis.blood"))
            .unwrap()
            .contains("aegis_order_cents")
    );

    // 3. Sync against a non-existent directory fails closed.
    let missing = Command::new(env!("CARGO_BIN_EXE_aegis-sdk"))
        .args(["sync", "examples/orders.yaml"])
        .arg(dir.join("does-not-exist"))
        .output()
        .unwrap();
    assert!(!missing.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}
