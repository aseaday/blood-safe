use aegis::{Grant, Manifest, abi};
use serde_json::Value;
use std::{fs, process::Command};

const ORDERS: &str = include_str!("../examples/orders.yaml");
const GUEST: &str = include_str!("../examples/orders.wat");
const SDK: &str = env!("CARGO_BIN_EXE_aegis-sdk");

#[test]
fn invalid_exports_cannot_consume_a_grant_in_start() {
    let policy = Manifest::parse(ORDERS).unwrap();
    let guest = GUEST.replace(
        "(func (export",
        "(func $init (drop (call $read (i32.const 1)))) (start $init) (func (export",
    );
    for invalid in [
        guest.replace("query", "other"),
        guest.replace(
            "(start $init)",
            r#"(start $init) (global (export "__wasm_call_ctors") i32 (i32.const 0))"#,
        ),
    ] {
        let grant = Grant::new(&policy, "alpha", &[]).unwrap();
        let wasm = wat::parse_str(invalid).unwrap();
        let err = abi::validate(&policy, &wasm).unwrap_err();
        assert_eq!(
            err.to_string(),
            grant.run(&wasm, 42).unwrap_err().to_string()
        );
        assert_eq!(grant.read_order(1).unwrap(), -1);
    }
}

#[test]
fn generated_bindings_match_both_sample_packages() {
    for (app, expected_abi, expected_imports) in
        [("orders", 1, 1), ("compute", 1, 0), ("commerce", 2, 6)]
    {
        let dest = std::env::temp_dir().join(format!("sdk-{}-{app}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        let mut command = Command::new(SDK);
        command
            .arg("generate")
            .arg(format!("examples/{app}.yaml"))
            .arg(&dest);
        let output = command.output().unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        let contract: Value =
            serde_json::from_slice(&fs::read(dest.join("contract.json")).unwrap()).unwrap();
        assert_eq!(contract["application"], app);
        assert_eq!(contract["abi"], expected_abi);
        assert_eq!(
            contract["imports"].as_array().unwrap().len(),
            expected_imports
        );
        if app == "orders" {
            assert_eq!(
                fs::read_to_string(dest.join("imports.txt")).unwrap(),
                "aegis_order_cents\n"
            );
        } else if app == "compute" {
            assert_eq!(fs::read_to_string(dest.join("imports.txt")).unwrap(), "");
        }
        for name in ["package.blood", "aegis.blood"] {
            assert_eq!(
                fs::read(dest.join(name)).unwrap(),
                fs::read(format!("examples/{app}/{name}")).unwrap()
            );
        }
        assert!(!command.output().unwrap().status.success());
        fs::remove_dir_all(dest).unwrap();
    }
}

#[test]
fn sdk_diagnoses_missing_permission_without_running_wasm() {
    let file = std::env::temp_dir().join(format!("aegis-check-{}.wasm", std::process::id()));
    let guest = GUEST.replace(
        "(func (export",
        "(func $trap unreachable) (start $trap) (func (export",
    );
    fs::write(&file, wat::parse_str(guest).unwrap()).unwrap();
    let check = |policy: &str| {
        Command::new(SDK)
            .args(["check", policy])
            .arg(&file)
            .output()
            .unwrap()
    };
    assert!(check("examples/orders.yaml").status.success());
    let denied = check("examples/compute.yaml");
    assert!(!denied.status.success());
    let diag: Value = serde_json::from_slice(&denied.stderr).unwrap();
    assert_eq!(diag["code"], "denied_import");
    assert_eq!(diag["import"]["name"], "aegis_order_cents");
    fs::remove_file(file).unwrap();
}
