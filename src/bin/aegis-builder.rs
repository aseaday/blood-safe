//! Trusted host tool. Only explicitly mapped features reach Cargo.
use aegis::{MAX_MODULE_BYTES, Manifest, worker::bounded};
use anyhow::{Context, Result, ensure};
use std::{
    env,
    fs::{self, File},
    path::Path,
    process::Command,
};
fn plan(policy: &Manifest, wasm: &[u8]) -> Result<Vec<&'static str>> {
    ensure!(
        !policy.requires_worker(),
        "native process isolation is unavailable on Hermit"
    );
    ensure!(
        !policy.uses_http(),
        "http gateway is not yet supported on Hermit"
    );
    ensure!(
        !policy.uses_identity() && !policy.uses_clock(),
        "identity and clock primitives are not yet supported on Hermit"
    );
    ensure!(
        !policy.secrets_password_auth() && !policy.uses_token_issuers(),
        "password auth and token issuers are not yet supported on Hermit"
    );
    ensure!(
        !policy.uses_data(),
        "declarative data primitive is not yet supported on Hermit"
    );
    ensure!(
        policy.storage_max_object_bytes() <= aegis::MAX_IO_BYTES
            && policy.storage_write_roles().is_empty(),
        "large storage objects (>4096 bytes) and storage write_roles are not yet supported on Hermit"
    );
    aegis::abi::validate(policy, wasm)?;
    let mut features = vec![];
    if policy.reads_orders() {
        features.push("orders");
    }
    if policy.uses_secrets() {
        features.push("secrets");
    }
    if policy.uses_network() {
        features.push("network");
    }
    if policy.uses_storage() {
        features.push("storage");
    }
    if policy.allocation_stats() {
        features.push("allocation-stats");
    }
    if policy.tcp_loopback() {
        features.push("tcp-loopback");
    }
    if policy.virtio_fs() {
        features.push("virtio-fs");
    }
    Ok(features)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3,
        "usage: aegis-builder <manifest.yaml> <module.wasm> <output-dir>"
    );
    let yaml = String::from_utf8(bounded(File::open(&args[0])?, 16384)?)?;
    let policy = Manifest::parse(&yaml)?;
    let wasm = bounded(File::open(&args[1])?, MAX_MODULE_BYTES)?;
    let features = plan(&policy, &wasm)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let package = root.join("platform/hermit");
    // Cargo reuses a single ELF path across feature selections. Serialize through the copy.
    let lock = File::options()
        .create(true)
        .append(true)
        .open(root.join("target/aegis-builder.lock"))?;
    lock.lock()?;
    let out = Path::new(&args[2]);
    fs::create_dir_all(out)?;
    let out = out.canonicalize()?;
    // Keep the last successful bundle intact if compilation fails.
    let staging = out.join(".building");
    fs::create_dir_all(&staging)?;
    let snapshot = staging.join("manifest.yaml");
    let guest = staging.join("module.wasm");
    fs::write(&snapshot, &yaml)?;
    fs::write(&guest, &wasm)?;
    let mut cargo = Command::new("rustup");
    cargo
        .current_dir(&package)
        .args([
            "run",
            "nightly-2026-12-26",
            "cargo",
            "build",
            "--locked",
            "--release",
            "--target",
            "aarch64-unknown-hermit",
            "-Zbuild-std=std,panic_abort",
            "--no-default-features",
        ])
        .env("AEGIS_MANIFEST", snapshot)
        .env("AEGIS_WASM", guest)
        .env("CARGO_TARGET_DIR", package.join("target"));
    if !features.is_empty() {
        cargo.arg("--features").arg(features.join(","));
    }
    ensure!(cargo.status()?.success(), "Hermit build failed");
    let image = staging.join("aegis.elf");
    let size = fs::copy(
        package.join("target/aarch64-unknown-hermit/release/aegis-hermit"),
        &image,
    )
    .context("copying Hermit ELF")?;
    let report = serde_json::json!({"application":policy.application(),"features":features,"image_bytes":size});
    fs::write(
        staging.join("plan.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    let cargo_lock = fs::read(package.join("Cargo.lock")).unwrap_or_default();
    let kernel_rev = Command::new("git")
        .args([
            "-C",
            &root.join("target/hermit/kernel").to_string_lossy(),
            "rev-parse",
            "HEAD",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_else(|| "unknown".into());
    let elf_bytes = fs::read(&image)?;
    let release = aegis::release::ReleaseRecord::compute(
        policy.application(),
        features.iter().map(|s| (*s).to_owned()).collect(),
        yaml.as_bytes(),
        &wasm,
        &cargo_lock,
        &kernel_rev,
        &elf_bytes,
    );
    fs::write(
        staging.join("release.json"),
        serde_json::to_vec_pretty(&release)?,
    )?;
    for file in [
        "module.wasm",
        "manifest.yaml",
        "aegis.elf",
        "plan.json",
        "release.json",
    ] {
        fs::rename(staging.join(file), out.join(file))?;
    }
    println!("{report}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ORDERS: &str = include_str!("../../examples/orders.yaml");
    const COMPUTE: &str = include_str!("../../examples/compute.yaml");
    const GUEST: &str = include_str!("../../examples/orders.wat");

    fn select(yaml: &str, wat: &str) -> Result<Vec<&'static str>> {
        plan(&Manifest::parse(yaml)?, &wat::parse_str(wat).unwrap())
    }

    #[test]
    fn capabilities_select_components_independent_of_application_name() {
        let pure = r#"(module (func (export "query") (param i32) (result i64) i64.const 1))"#;
        assert!(
            select(&COMPUTE.replace("compute\n", "orders\n"), pure)
                .unwrap()
                .is_empty()
        );
        assert_eq!(select(ORDERS, GUEST).unwrap(), ["orders"]);
        assert_eq!(
            select(include_str!("../../examples/orders-stats.yaml"), GUEST).unwrap(),
            ["orders", "allocation-stats"]
        );
        assert_eq!(
            select(
                &format!("{COMPUTE}kernel: {{allocation_stats: true}}"),
                pure
            )
            .unwrap(),
            ["allocation-stats"]
        );
    }

    #[test]
    fn kernel_components_are_independent_of_guest_permissions() {
        for (yaml, expected) in [
            (
                include_str!("../../examples/orders-tcp.yaml"),
                vec!["orders", "tcp-loopback"],
            ),
            (
                include_str!("../../examples/orders-fs.yaml"),
                vec!["orders", "virtio-fs"],
            ),
            (
                include_str!("../../examples/orders-both.yaml"),
                vec!["orders", "tcp-loopback", "virtio-fs"],
            ),
        ] {
            assert_eq!(select(yaml, GUEST).unwrap(), expected);
            for name in ["connect", "open", "path_open", "sock_open"] {
                let guest = GUEST.replace("aegis_order_cents", name);
                assert!(
                    select(yaml, &guest)
                        .unwrap_err()
                        .to_string()
                        .contains("unauthorized")
                );
            }
        }
        let disabled = format!("{ORDERS}kernel: {{tcp_loopback: false, virtio_fs: false}}");
        assert_eq!(select(&disabled, GUEST).unwrap(), ["orders"]);
    }

    #[test]
    fn refuses_unsupported_components_and_native_isolation() {
        assert!(select(&format!("{ORDERS}kernel: {{network: true}}"), GUEST).is_err());
        assert!(select(&format!("{ORDERS}    isolate: true"), GUEST).is_err());
        let commerce = include_str!("../../examples/commerce.yaml");
        let commerce_wat = include_str!("../../examples/commerce.wat");
        assert_eq!(
            select(commerce, commerce_wat).unwrap(),
            vec!["orders", "secrets", "network", "storage"]
        );
        let http_yaml = r#"
application: cms
capabilities:
  http:
    routes:
      - method: GET
        path: "/api/tags"
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
        let http_wat = r#"(module (memory (export "memory") 1) (func (export "handle") (result i32) i32.const 0))"#;
        assert!(
            select(http_yaml, http_wat)
                .unwrap_err()
                .to_string()
                .contains("http gateway is not yet supported on Hermit")
        );
        let clock_yaml = r#"
application: clockapp
capabilities:
  clock:
    resolution_ms: 1000
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
        let pure_v1 = r#"(module (func (export "query") (param i32) (result i64) i64.const 0))"#;
        assert!(
            select(clock_yaml, pure_v1)
                .unwrap_err()
                .to_string()
                .contains("identity and clock primitives are not yet supported on Hermit")
        );
        let pw_yaml = r#"
application: authapp
capabilities:
  secrets:
    password_auth: true
    isolation: tenant
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
        assert!(
            select(pw_yaml, pure_v1)
                .unwrap_err()
                .to_string()
                .contains("password auth and token issuers are not yet supported on Hermit")
        );
        let data_yaml = r#"
application: dataapp
capabilities:
  data:
    isolation: tenant
    collections:
      - name: users
        operations: [get]
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
        assert!(
            select(data_yaml, pure_v1)
                .unwrap_err()
                .to_string()
                .contains("declarative data primitive is not yet supported on Hermit")
        );
        let declassify_yaml = r#"
application: declassifyapp
capabilities:
  data:
    isolation: tenant
    collections:
      - name: drafts
        operations: [get, insert]
      - name: published
        operations: [get]
        readable_fields: [id, title]
    declassifications:
      - name: publish_post
        from_collection: drafts
        to_collection: published
        allowed_fields: [id, title]
        required_roles: [admin]
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
        assert!(
            select(declassify_yaml, pure_v1)
                .unwrap_err()
                .to_string()
                .contains("declarative data primitive is not yet supported on Hermit")
        );
        let large_storage_yaml = r#"
application: mediaapp
capabilities:
  storage:
    operations: [read, write, delete]
    isolation: tenant
    max_bytes: 65536
    max_object_bytes: 16384
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
        assert!(
            select(large_storage_yaml, pure_v1)
                .unwrap_err()
                .to_string()
                .contains("large storage objects (>4096 bytes)")
        );
        let storage_roles_yaml = r#"
application: mediaroles
capabilities:
  storage:
    operations: [read, write]
    isolation: tenant
    max_bytes: 4096
    write_roles: [admin]
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
        assert!(
            select(storage_roles_yaml, pure_v1)
                .unwrap_err()
                .to_string()
                .contains("storage write_roles")
        );
        let data_tx_yaml = r#"
application: erptx
capabilities:
  data:
    isolation: tenant
    transactions: true
    max_tx_ops: 8
    collections:
      - name: stock
        operations: [get, insert, update]
  compute:
    memory_pages: 64
    fuel: 100000
    host_calls: 10
"#;
        assert!(
            select(data_tx_yaml, pure_v1)
                .unwrap_err()
                .to_string()
                .contains("declarative data primitive is not yet supported on Hermit")
        );
    }

    #[test]
    fn rejects_unauthorized_imports_before_packaging() {
        assert!(
            select(COMPUTE, GUEST)
                .unwrap_err()
                .to_string()
                .contains("aegis_order_cents")
        );
        assert!(select(ORDERS, &GUEST.replace("env", "unknown")).is_err());
        assert!(select(ORDERS, &GUEST.replace("query", "wrong")).is_err());
        let bad = r#"(module (import "env" "aegis_order_cents" (func (param i64))) (func (export "query") (param i32) (result i64) i64.const 1))"#;
        assert!(select(ORDERS, bad).is_err());
    }
}
