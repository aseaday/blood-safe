//! Developer tooling. Generated files never grant runtime authority.
use aegis::{
    MAX_MODULE_BYTES, Manifest,
    abi::{self, Rejection},
    worker::bounded,
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, File},
    path::Path,
    process::ExitCode,
};

fn describe(policy: &Manifest) -> Value {
    json!({
        "abi": abi::version(policy),
        "application": policy.application(),
        "entry": {
            "name": abi::entry_name(policy),
            "signature": abi::entry_signature(policy)
        },
        "imports": abi::import_specs(policy).iter().map(|spec| json!({
            "module": abi::HOST,
            "name": spec.name,
            "signature": spec.signature,
            "permission": spec.permission
        })).collect::<Vec<_>>()
    })
}

fn generate(policy: &Manifest, out: &Path, allow_existing: bool) -> Result<()> {
    let name = policy.application();
    ensure!(
        name.len() <= 64
            && name.starts_with(|c: char| c.is_ascii_lowercase())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        "expected a lowercase Blood package identifier"
    );
    let mut sdk = format!("namespace {name}\n");
    let mut symbols = vec![abi::entry_name(policy)];
    let mut imports = String::new();
    let specs = abi::import_specs(policy);
    let mut data_fns = Vec::new();
    let mut secret_fns = Vec::new();
    let mut network_fns = Vec::new();
    let mut storage_fns = Vec::new();
    let mut http_fns = Vec::new();
    let mut identity_fns = Vec::new();
    let mut clock_fns = Vec::new();
    for spec in &specs {
        match spec.name {
            #[cfg(feature = "orders")]
            abi::ORDER_CENTS => data_fns.push(format!(
                "    fn cents(id: i32) -> i64 = \"{}\";",
                spec.name
            )),
            #[cfg(all(feature = "data", not(target_os = "hermit")))]
            abi::DATA_GET => data_fns.push(format!(
                "    fn get(col: [u8], id: [u8], mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(all(feature = "data", not(target_os = "hermit")))]
            abi::DATA_INSERT => data_fns.push(format!(
                "    fn insert(col: [u8], id: [u8], doc: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(all(feature = "data", not(target_os = "hermit")))]
            abi::DATA_UPDATE => data_fns.push(format!(
                "    fn update(col: [u8], id: [u8], expected_ver: i32, doc: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(all(feature = "data", not(target_os = "hermit")))]
            abi::DATA_DELETE => data_fns.push(format!(
                "    fn delete(col: [u8], id: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(all(feature = "data", not(target_os = "hermit")))]
            abi::DATA_QUERY => data_fns.push(format!(
                "    fn query(col: [u8], filter: [u8], limit: i32, offset: i32, mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(all(feature = "data", not(target_os = "hermit")))]
            abi::DATA_DECLASSIFY => data_fns.push(format!(
                "    fn declassify(rule: [u8], id: [u8], mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(all(feature = "data", not(target_os = "hermit")))]
            abi::DATA_TX => data_fns.push(format!(
                "    fn tx(ops: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "secrets")]
            abi::SECRET_MAC => secret_fns.push(format!(
                "    fn mac(op: [u8], msg: [u8], mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "secrets")]
            abi::SECRET_PASSWORD_HASH => secret_fns.push(format!(
                "    fn password_hash(password: [u8], mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "secrets")]
            abi::SECRET_PASSWORD_VERIFY => secret_fns.push(format!(
                "    fn password_verify(password: [u8], stored_hash: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "secrets")]
            abi::SECRET_TOKEN_ISSUE => secret_fns.push(format!(
                "    fn token_issue(issuer: [u8], subject: [u8], roles: [u8], mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "network")]
            abi::NET_CALL => network_fns.push(format!(
                "    fn call(op: [u8], req: [u8], mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "storage")]
            abi::STORAGE_GET => storage_fns.push(format!(
                "    fn get(key: [u8], mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "storage")]
            abi::STORAGE_PUT => storage_fns.push(format!(
                "    fn put(key: [u8], val: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "storage")]
            abi::STORAGE_DELETE => storage_fns.push(format!(
                "    fn delete(key: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "http")]
            abi::HTTP_METHOD => http_fns.push(format!(
                "    fn method(mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "http")]
            abi::HTTP_PATH => http_fns.push(format!(
                "    fn path(mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "http")]
            abi::HTTP_QUERY => http_fns.push(format!(
                "    fn query(mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "http")]
            abi::HTTP_BODY => http_fns.push(format!(
                "    fn body(mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            #[cfg(feature = "http")]
            abi::HTTP_RESPOND => http_fns.push(format!(
                "    fn respond(status: i32, body: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            abi::IDENTITY_SUBJECT => identity_fns.push(format!(
                "    fn subject(mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            abi::IDENTITY_ROLES => identity_fns.push(format!(
                "    fn roles(mut out: [u8]) -> i32 = \"{}\";",
                spec.name
            )),
            abi::CLOCK_NOW_MS => clock_fns.push(format!(
                "    fn now_ms() -> i64 = \"{}\";",
                spec.name
            )),
            _ => anyhow::bail!("unsupported SDK import {}", spec.name),
        }
        imports.push_str(spec.name);
        imports.push('\n');
        symbols.push(spec.name);
    }
    if !data_fns.is_empty() {
        sdk.push_str("\nextern service Data {\n");
        for line in data_fns {
            sdk.push_str(&line);
            sdk.push('\n');
        }
        sdk.push_str("}\n");
    }
    if !secret_fns.is_empty() {
        sdk.push_str("\nextern service Secret {\n");
        for line in secret_fns {
            sdk.push_str(&line);
            sdk.push('\n');
        }
        sdk.push_str("}\n");
    }
    if !network_fns.is_empty() {
        sdk.push_str("\nextern service Network {\n");
        for line in network_fns {
            sdk.push_str(&line);
            sdk.push('\n');
        }
        sdk.push_str("}\n");
    }
    if !storage_fns.is_empty() {
        sdk.push_str("\nextern service Storage {\n");
        for line in storage_fns {
            sdk.push_str(&line);
            sdk.push('\n');
        }
        sdk.push_str("}\n");
    }
    if !http_fns.is_empty() {
        sdk.push_str("\nextern service Http {\n");
        for line in http_fns {
            sdk.push_str(&line);
            sdk.push('\n');
        }
        sdk.push_str("}\n");
    }
    if !identity_fns.is_empty() {
        sdk.push_str("\nextern service Identity {\n");
        for line in identity_fns {
            sdk.push_str(&line);
            sdk.push('\n');
        }
        sdk.push_str("}\n");
    }
    if !clock_fns.is_empty() {
        sdk.push_str("\nextern service Clock {\n");
        for line in clock_fns {
            sdk.push_str(&line);
            sdk.push('\n');
        }
        sdk.push_str("}\n");
    }
    let package = format!(
        "Package {{\n    name: \"{name}\"\n    version: \"0.1.0\"\n    ffi: Ffi {{\n        symbols: {symbols:?}\n    }}\n}}\n"
    );
    if allow_existing {
        ensure!(out.is_dir(), "sync target must be an existing directory");
    } else {
        // Refuse existing directories so a previous SDK or handwritten sources cannot be overwritten.
        fs::create_dir(out)?;
    }
    fs::write(out.join("package.blood"), package)?;
    fs::write(out.join("aegis.blood"), sdk)?;
    fs::write(out.join("imports.txt"), imports)?;
    fs::write(
        out.join("contract.json"),
        serde_json::to_vec_pretty(&describe(policy))?,
    )?;
    Ok(())
}

fn dispatch() -> Result<Value> {
    let args: Vec<_> = env::args().skip(1).collect();
    ensure!(
        args.len() == 3 && matches!(args[0].as_str(), "generate" | "sync" | "check"),
        "usage: aegis-sdk generate <manifest> <new-directory> | sync <manifest> <existing-directory> | check <manifest> <wasm>"
    );
    let yaml = String::from_utf8(bounded(File::open(&args[1])?, 16384)?)?;
    let policy = Manifest::parse(&yaml)?;
    match args[0].as_str() {
        "generate" => generate(&policy, Path::new(&args[2]), false)?,
        "sync" => generate(&policy, Path::new(&args[2]), true)?,
        "check" => {
            let bytes = bounded(File::open(&args[2])?, MAX_MODULE_BYTES)?;
            abi::validate(&policy, &bytes)?;
        }
        _ => unreachable!(),
    }
    Ok(json!({"ok":true,"contract":describe(&policy)}))
}

fn main() -> ExitCode {
    match dispatch() {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            let code = match error.downcast_ref::<Rejection>() {
                Some(Rejection::Entry) => "invalid_entry",
                Some(Rejection::Constructor) => "invalid_constructor",
                Some(Rejection::Memory) => "missing_memory",
                Some(Rejection::Import { .. }) => "denied_import",
                Some(Rejection::Signature { .. }) => "invalid_signature",
                None => "invalid_input",
            };
            let mut report = json!({"ok":false,"code":code,"message":error.to_string()});
            if let Some(
                Rejection::Import { module, name } | Rejection::Signature { module, name },
            ) = error.downcast_ref::<Rejection>()
            {
                report["import"] = json!({"module":module,"name":name});
            }
            eprintln!("{report}");
            ExitCode::FAILURE
        }
    }
}
