//! The SDK, packager and both execution platforms accept the same guest contract.
use crate::{MAX_MODULE_BYTES, Manifest};
use anyhow::{Result, ensure};
use wasmi::{Engine, ExternType, Module, ValType};

pub const VERSION: u32 = 1;
pub const ENTRY: &str = "query";
pub const HOST: &str = "env";
#[cfg(feature = "orders")]
pub const ORDER_CENTS: &str = "aegis_order_cents";

/// Only operations authorized by this deployment can be linked.
pub fn imports(policy: &Manifest) -> &'static [&'static str] {
    #[cfg(feature = "orders")]
    if policy.reads_orders() {
        return &[ORDER_CENTS];
    }
    #[cfg(not(feature = "orders"))]
    let _ = policy;
    &[]
}

fn scalar(ty: &ExternType) -> bool {
    ty.func()
        .is_some_and(|f| f.params() == [ValType::I32] && f.results() == [ValType::I64])
}

#[derive(Debug)]
pub enum Rejection {
    Entry,
    Constructor,
    Import { module: String, name: String },
    Signature { module: String, name: String },
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entry => write!(f, "expected {ENTRY}(i32) -> i64"),
            Self::Constructor => write!(f, "expected __wasm_call_ctors() -> ()"),
            Self::Import { module, name } => write!(f, "unauthorized import {module}.{name}"),
            Self::Signature { module, name } => write!(f, "invalid signature for {module}.{name}"),
        }
    }
}
impl std::error::Error for Rejection {}

/// Check exports before instantiation so malformed guests cannot use a start function
/// to consume a grant before an incompatible entry point is detected.
pub(crate) fn check(policy: &Manifest, module: &Module) -> Result<()> {
    ensure!(
        module.get_export(ENTRY).is_some_and(|ty| scalar(&ty)),
        Rejection::Entry
    );
    if let Some(ctors) = module.get_export("__wasm_call_ctors") {
        ensure!(
            ctors
                .func()
                .is_some_and(|f| f.params().is_empty() && f.results().is_empty()),
            Rejection::Constructor
        );
    }
    for import in module.imports() {
        let (module, name) = (import.module(), import.name());
        ensure!(
            module == HOST && imports(policy).contains(&name),
            Rejection::Import {
                module: module.into(),
                name: name.into()
            }
        );
        ensure!(
            scalar(import.ty()),
            Rejection::Signature {
                module: module.into(),
                name: name.into()
            }
        );
    }
    Ok(())
}

/// Static validation only. No instance is created and no guest code runs.
pub fn validate(policy: &Manifest, wasm: &[u8]) -> Result<()> {
    ensure!(wasm.len() <= MAX_MODULE_BYTES, "module too large");
    ensure!(wasm.starts_with(b"\0asm"), "expected binary WebAssembly");
    check(policy, &Module::new(&Engine::default(), wasm)?)
}
