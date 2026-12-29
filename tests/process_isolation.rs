#![cfg(unix)]
use aegis::{
    Manifest, Order,
    http::gateway::HttpGatewayServer,
    isolation::{
        DeploymentMode, EntrypointKind, PlatformIsolationSupport, apply_with_platform,
        current_platform_support, validate_startup_isolation,
    },
};
use rusqlite::Connection;
use std::fs;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_aegis");

const HTTP_BASE_MANIFEST: &str = r#"
application: iso_http_test
capabilities:
  http:
    routes:
      - method: GET
        path: "/ping"
        auth: public
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 8
    timeout_ms: 2000
"#;

#[test]
fn isolation_startup_policy_enforces_production_defaults_unsupported_platforms_and_http_incompatibility()
 {
    let unisolated = Manifest::parse(include_str!("../examples/orders.yaml")).unwrap();
    let isolated = Manifest::parse(&format!(
        "{}    isolate: true\n",
        include_str!("../examples/orders.yaml")
    ))
    .unwrap();

    // 1. Production mode rejects compute.isolate: false on native service.
    let err = validate_startup_isolation(
        DeploymentMode::Production,
        EntrypointKind::NativeWorkerService,
        &unisolated,
        current_platform_support(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("compute.isolate: true"));

    // 2. Explicit Development mode permits unisolated native service.
    validate_startup_isolation(
        DeploymentMode::Development,
        EntrypointKind::NativeWorkerService,
        &unisolated,
        current_platform_support(),
    )
    .unwrap();

    // 3. Supported platform accepts production isolated native service.
    validate_startup_isolation(
        DeploymentMode::Production,
        EntrypointKind::NativeWorkerService,
        &isolated,
        current_platform_support(),
    )
    .unwrap();

    // 4. Unsupported platform rejects required isolation fail-closed.
    let unsup_err = validate_startup_isolation(
        DeploymentMode::Production,
        EntrypointKind::NativeWorkerService,
        &isolated,
        PlatformIsolationSupport::Unsupported {
            target_os: "freebsd".into(),
        },
    )
    .unwrap_err();
    assert!(
        unsup_err
            .to_string()
            .contains("unsupported worker platform")
    );

    // 5. Isolation initializer failure propagates fail-closed.
    let init_err =
        apply_with_platform(|| anyhow::bail!("simulated sandbox_init failure")).unwrap_err();
    assert!(
        init_err
            .to_string()
            .contains("simulated sandbox_init failure")
    );

    // 6. Incompatible HTTP configurations rejected at bind time.
    let http_unisolated = Manifest::parse(HTTP_BASE_MANIFEST).unwrap();
    let http_isolated =
        Manifest::parse(&format!("{HTTP_BASE_MANIFEST}    isolate: true\n")).unwrap();
    let http_wasm = wat::parse_str(
        r#"(module
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32)
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))"#,
    )
    .unwrap();
    let orders: [Order; 0] = [];

    // Production mode rejects in-process HTTP gateway.
    let prod_http_err = HttpGatewayServer::bind_with_mode(
        "127.0.0.1:0",
        &http_unisolated,
        "t1",
        &http_wasm,
        &orders,
        DeploymentMode::Production,
    )
    .err()
    .unwrap();
    assert!(
        prod_http_err
            .to_string()
            .contains("incompatible with production")
    );

    // Even in Development mode, HTTP gateway rejects compute.isolate: true at bind time.
    let iso_http_err =
        HttpGatewayServer::bind("127.0.0.1:0", &http_isolated, "t1", &http_wasm, &orders)
            .err()
            .unwrap();
    assert!(
        iso_http_err
            .to_string()
            .contains("cannot enforce compute.isolate: true")
    );
}

#[test]
fn native_serve_cli_rejects_unisolated_manifest_by_default_and_allows_explicit_dev_flag() {
    let dir = std::env::temp_dir().join(format!("aegis-iso-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let manifest_path = dir.join("unisolated.yaml");
    let wasm_path = dir.join("orders.wasm");
    let db_path = dir.join("orders.db");
    let sock_path = dir.join("api.sock");

    fs::write(&manifest_path, include_str!("../examples/orders.yaml")).unwrap();
    fs::write(
        &wasm_path,
        wat::parse_str(include_str!("../examples/orders.wat")).unwrap(),
    )
    .unwrap();
    let db = Connection::open(&db_path).unwrap();
    db.execute_batch(include_str!("../examples/schema.sql"))
        .unwrap();
    let uid = unsafe { libc::geteuid() };
    db.execute("INSERT INTO principals VALUES(?1, 'alpha')", [uid])
        .unwrap();
    db.execute("INSERT INTO orders VALUES('alpha', 42, 777)", [])
        .unwrap();
    drop(db);

    // 1. Default production mode refuses to start with unisolated manifest (socket never created).
    let denied = Command::new(BIN)
        .args(["serve"])
        .arg(&manifest_path)
        .arg(&wasm_path)
        .arg(&db_path)
        .arg(&sock_path)
        .arg("--once")
        .output()
        .unwrap();
    assert!(!denied.status.success());
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(
        stderr.contains("compute.isolate: true"),
        "expected production isolation error, got: {stderr}"
    );
    assert!(!sock_path.exists());

    // 2. Explicit --dev-no-isolate permits local dev startup and serves the query.
    let mut dev_srv = Command::new(BIN)
        .args(["serve"])
        .arg(&manifest_path)
        .arg(&wasm_path)
        .arg(&db_path)
        .arg(&sock_path)
        .args(["--once", "--dev-no-isolate"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if sock_path.exists() || dev_srv.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(sock_path.exists());
    let q = Command::new(BIN)
        .args(["query"])
        .arg(&sock_path)
        .arg("42")
        .output()
        .unwrap();
    assert!(q.status.success());
    assert_eq!(String::from_utf8_lossy(&q.stdout).trim(), "777");
    let srv_out = dev_srv.wait_with_output().unwrap();
    assert!(srv_out.status.success());

    let _ = fs::remove_dir_all(&dir);
}
