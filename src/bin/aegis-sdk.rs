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
    json!({"abi":abi::VERSION,"application":policy.application(),
        "entry":{"name":abi::ENTRY,"signature":"(i32)->i64"},
        "imports":abi::imports(policy).iter().map(|name|json!({
            "module":abi::HOST,"name":name,"signature":"(i32)->i64","permission":"orders.read"
        })).collect::<Vec<_>>()})
}

fn generate(policy: &Manifest, out: &Path) -> Result<()> {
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
    let mut symbols = vec![abi::ENTRY];
    let mut imports = String::new();
    for symbol in abi::imports(policy) {
        match *symbol {
            #[cfg(feature = "orders")]
            abi::ORDER_CENTS => sdk.push_str(&format!(
                "\nextern service Data {{\n    fn cents(id: i32) -> i64 = \"{symbol}\";\n}}\n"
            )),
            _ => anyhow::bail!("unsupported SDK import {symbol}"),
        }
        imports.push_str(symbol);
        imports.push('\n');
        symbols.push(symbol);
    }
    let package = format!(
        "Package {{\n    name: \"{name}\"\n    version: \"0.1.0\"\n    ffi: Ffi {{\n        symbols: {symbols:?}\n    }}\n}}\n"
    );
    // Refuse existing directories so a previous SDK or handwritten sources cannot be overwritten.
    fs::create_dir(out)?;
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
        args.len() == 3 && matches!(args[0].as_str(), "generate" | "check"),
        "usage: aegis-sdk generate <manifest> <new-directory> | check <manifest> <wasm>"
    );
    let yaml = String::from_utf8(bounded(File::open(&args[1])?, 16384)?)?;
    let policy = Manifest::parse(&yaml)?;
    if args[0] == "generate" {
        generate(&policy, Path::new(&args[2]))?;
    } else {
        let bytes = bounded(File::open(&args[2])?, MAX_MODULE_BYTES)?;
        abi::validate(&policy, &bytes)?;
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
