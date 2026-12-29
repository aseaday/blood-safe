//! The SDK, packager and both execution platforms accept the same guest contract.
//!
//! ABI v1 covers scalar `query(i32) -> i64` and `env.aegis_order_cents(i32) -> i64`.
//! ABI v2 extends the contract backwards-compatibly with bounded linear-memory buffer imports
//! for Secret, Network, and Storage capabilities (requiring an exported `memory`).

use crate::{MAX_MODULE_BYTES, Manifest};
use anyhow::{Result, ensure};
use wasmi::{Engine, ExternType, Module, ValType};

pub const VERSION: u32 = 1;
pub const VERSION_V2: u32 = 2;
pub const VERSION_V3: u32 = 3;
pub const ENTRY: &str = "query";
pub const HTTP_ENTRY: &str = "handle";
pub const MEMORY: &str = "memory";
pub const HOST: &str = "env";

#[cfg(feature = "orders")]
pub const ORDER_CENTS: &str = "aegis_order_cents";
#[cfg(all(feature = "data", not(target_os = "hermit")))]
pub const DATA_GET: &str = "aegis_data_get";
#[cfg(all(feature = "data", not(target_os = "hermit")))]
pub const DATA_INSERT: &str = "aegis_data_insert";
#[cfg(all(feature = "data", not(target_os = "hermit")))]
pub const DATA_UPDATE: &str = "aegis_data_update";
#[cfg(all(feature = "data", not(target_os = "hermit")))]
pub const DATA_DELETE: &str = "aegis_data_delete";
#[cfg(all(feature = "data", not(target_os = "hermit")))]
pub const DATA_QUERY: &str = "aegis_data_query";
#[cfg(all(feature = "data", not(target_os = "hermit")))]
pub const DATA_DECLASSIFY: &str = "aegis_data_declassify";
#[cfg(all(feature = "data", not(target_os = "hermit")))]
pub const DATA_TX: &str = "aegis_data_tx";
#[cfg(feature = "secrets")]
pub const SECRET_MAC: &str = "aegis_secret_mac";
#[cfg(feature = "secrets")]
pub const SECRET_PASSWORD_HASH: &str = "aegis_secret_password_hash";
#[cfg(feature = "secrets")]
pub const SECRET_PASSWORD_VERIFY: &str = "aegis_secret_password_verify";
#[cfg(feature = "secrets")]
pub const SECRET_TOKEN_ISSUE: &str = "aegis_secret_token_issue";
#[cfg(feature = "network")]
pub const NET_CALL: &str = "aegis_net_call";
#[cfg(feature = "storage")]
pub const STORAGE_GET: &str = "aegis_storage_get";
#[cfg(feature = "storage")]
pub const STORAGE_PUT: &str = "aegis_storage_put";
#[cfg(feature = "storage")]
pub const STORAGE_DELETE: &str = "aegis_storage_delete";
#[cfg(feature = "http")]
pub const HTTP_METHOD: &str = "aegis_http_method";
#[cfg(feature = "http")]
pub const HTTP_PATH: &str = "aegis_http_path";
#[cfg(feature = "http")]
pub const HTTP_QUERY: &str = "aegis_http_query";
#[cfg(feature = "http")]
pub const HTTP_BODY: &str = "aegis_http_body";
#[cfg(feature = "http")]
pub const HTTP_RESPOND: &str = "aegis_http_respond";
pub const IDENTITY_SUBJECT: &str = "aegis_identity_subject";
pub const IDENTITY_ROLES: &str = "aegis_identity_roles";
pub const CLOCK_NOW_MS: &str = "aegis_clock_now_ms";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImportSpec {
    pub name: &'static str,
    pub signature: &'static str,
    pub permission: &'static str,
    pub needs_memory: bool,
}

/// Active ABI version for a deployment manifest:
/// - 3 when structured HTTP gateway capability (`capabilities.http`) is authorized;
/// - 2 when any bounded linear-memory primitive (secrets, network, storage, identity, data) or clock is authorized;
/// - 1 for scalar-only policies.
pub fn version(policy: &Manifest) -> u32 {
    if policy.uses_http() {
        VERSION_V3
    } else if policy.uses_secrets()
        || policy.uses_network()
        || policy.uses_storage()
        || policy.uses_identity()
        || policy.uses_clock()
        || policy.uses_data()
    {
        VERSION_V2
    } else {
        VERSION
    }
}

pub fn entry_name(policy: &Manifest) -> &'static str {
    if policy.uses_http() {
        HTTP_ENTRY
    } else {
        ENTRY
    }
}

pub fn entry_signature(policy: &Manifest) -> &'static str {
    if policy.uses_http() {
        "()->i32"
    } else {
        "(i32)->i64"
    }
}

/// Authorized host import descriptors for this deployment policy.
pub fn import_specs(policy: &Manifest) -> Vec<ImportSpec> {
    let mut specs = Vec::new();
    #[cfg(feature = "orders")]
    if policy.reads_orders() {
        specs.push(ImportSpec {
            name: ORDER_CENTS,
            signature: "(i32)->i64",
            permission: "orders.read",
            needs_memory: false,
        });
    }
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    {
        use crate::policy::DataOp;
        if policy.data_allows_any(DataOp::Get) {
            specs.push(ImportSpec {
                name: DATA_GET,
                signature: "(i32,i32,i32,i32,i32,i32)->i32",
                permission: "data.get",
                needs_memory: true,
            });
        }
        if policy.data_allows_any(DataOp::Insert) {
            specs.push(ImportSpec {
                name: DATA_INSERT,
                signature: "(i32,i32,i32,i32,i32,i32)->i32",
                permission: "data.insert",
                needs_memory: true,
            });
        }
        if policy.data_allows_any(DataOp::Update) {
            specs.push(ImportSpec {
                name: DATA_UPDATE,
                signature: "(i32,i32,i32,i32,i32,i32,i32)->i32",
                permission: "data.update",
                needs_memory: true,
            });
        }
        if policy.data_allows_any(DataOp::Delete) {
            specs.push(ImportSpec {
                name: DATA_DELETE,
                signature: "(i32,i32,i32,i32)->i32",
                permission: "data.delete",
                needs_memory: true,
            });
        }
        if policy.data_allows_any(DataOp::Query) {
            specs.push(ImportSpec {
                name: DATA_QUERY,
                signature: "(i32,i32,i32,i32,i32,i32,i32,i32)->i32",
                permission: "data.query",
                needs_memory: true,
            });
        }
        if policy.uses_data_declassify() {
            specs.push(ImportSpec {
                name: DATA_DECLASSIFY,
                signature: "(i32,i32,i32,i32,i32,i32)->i32",
                permission: "data.declassify",
                needs_memory: true,
            });
        }
        if policy.uses_data_tx() {
            specs.push(ImportSpec {
                name: DATA_TX,
                signature: "(i32,i32)->i32",
                permission: "data.tx",
                needs_memory: true,
            });
        }
    }
    #[cfg(feature = "secrets")]
    {
        if policy.uses_secret_mac() {
            specs.push(ImportSpec {
                name: SECRET_MAC,
                signature: "(i32,i32,i32,i32,i32,i32)->i32",
                permission: "secrets.mac",
                needs_memory: true,
            });
        }
        if policy.secrets_password_auth() {
            specs.push(ImportSpec {
                name: SECRET_PASSWORD_HASH,
                signature: "(i32,i32,i32,i32)->i32",
                permission: "secrets.password",
                needs_memory: true,
            });
            specs.push(ImportSpec {
                name: SECRET_PASSWORD_VERIFY,
                signature: "(i32,i32,i32,i32)->i32",
                permission: "secrets.password",
                needs_memory: true,
            });
        }
        if policy.uses_token_issuers() {
            specs.push(ImportSpec {
                name: SECRET_TOKEN_ISSUE,
                signature: "(i32,i32,i32,i32,i32,i32,i32,i32)->i32",
                permission: "secrets.token",
                needs_memory: true,
            });
        }
    }
    #[cfg(feature = "network")]
    if policy.uses_network() {
        specs.push(ImportSpec {
            name: NET_CALL,
            signature: "(i32,i32,i32,i32,i32,i32)->i32",
            permission: "network.call",
            needs_memory: true,
        });
    }
    #[cfg(feature = "storage")]
    {
        if policy.storage_read() {
            specs.push(ImportSpec {
                name: STORAGE_GET,
                signature: "(i32,i32,i32,i32)->i32",
                permission: "storage.read",
                needs_memory: true,
            });
        }
        if policy.storage_write() {
            specs.push(ImportSpec {
                name: STORAGE_PUT,
                signature: "(i32,i32,i32,i32)->i32",
                permission: "storage.write",
                needs_memory: true,
            });
        }
        if policy.storage_delete() {
            specs.push(ImportSpec {
                name: STORAGE_DELETE,
                signature: "(i32,i32)->i32",
                permission: "storage.delete",
                needs_memory: true,
            });
        }
    }
    #[cfg(feature = "http")]
    if policy.uses_http() {
        for name in [HTTP_METHOD, HTTP_PATH, HTTP_QUERY, HTTP_BODY] {
            specs.push(ImportSpec {
                name,
                signature: "(i32,i32)->i32",
                permission: "http.request",
                needs_memory: true,
            });
        }
        specs.push(ImportSpec {
            name: HTTP_RESPOND,
            signature: "(i32,i32,i32)->i32",
            permission: "http.respond",
            needs_memory: true,
        });
    }
    if policy.identity_read_subject() {
        specs.push(ImportSpec {
            name: IDENTITY_SUBJECT,
            signature: "(i32,i32)->i32",
            permission: "identity.subject",
            needs_memory: true,
        });
    }
    if policy.identity_read_roles() {
        specs.push(ImportSpec {
            name: IDENTITY_ROLES,
            signature: "(i32,i32)->i32",
            permission: "identity.roles",
            needs_memory: true,
        });
    }
    if policy.uses_clock() {
        specs.push(ImportSpec {
            name: CLOCK_NOW_MS,
            signature: "()->i64",
            permission: "clock.read",
            needs_memory: false,
        });
    }
    specs
}

/// Only operations authorized by this deployment can be linked.
pub fn imports(policy: &Manifest) -> Vec<&'static str> {
    import_specs(policy).into_iter().map(|s| s.name).collect()
}

fn scalar(ty: &ExternType) -> bool {
    ty.func()
        .is_some_and(|f| f.params() == [ValType::I32] && f.results() == [ValType::I64])
}

fn http_entry_sig(ty: &ExternType) -> bool {
    ty.func()
        .is_some_and(|f| f.params().is_empty() && f.results() == [ValType::I32])
}

fn matches_import_signature(name: &str, ty: &ExternType) -> bool {
    let Some(func) = ty.func() else {
        return false;
    };
    match name {
        #[cfg(feature = "orders")]
        ORDER_CENTS => func.params() == [ValType::I32] && func.results() == [ValType::I64],
        #[cfg(all(feature = "data", not(target_os = "hermit")))]
        DATA_GET | DATA_INSERT | DATA_DECLASSIFY => {
            func.params()
                == [
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ]
                && func.results() == [ValType::I32]
        }
        #[cfg(all(feature = "data", not(target_os = "hermit")))]
        DATA_UPDATE => {
            func.params()
                == [
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ]
                && func.results() == [ValType::I32]
        }
        #[cfg(all(feature = "data", not(target_os = "hermit")))]
        DATA_DELETE => {
            func.params() == [ValType::I32, ValType::I32, ValType::I32, ValType::I32]
                && func.results() == [ValType::I32]
        }
        #[cfg(all(feature = "data", not(target_os = "hermit")))]
        DATA_QUERY => {
            func.params()
                == [
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ]
                && func.results() == [ValType::I32]
        }
        #[cfg(all(feature = "data", not(target_os = "hermit")))]
        DATA_TX => {
            func.params() == [ValType::I32, ValType::I32] && func.results() == [ValType::I32]
        }
        #[cfg(feature = "secrets")]
        SECRET_MAC => {
            func.params()
                == [
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ]
                && func.results() == [ValType::I32]
        }
        #[cfg(feature = "secrets")]
        SECRET_PASSWORD_HASH | SECRET_PASSWORD_VERIFY => {
            func.params() == [ValType::I32, ValType::I32, ValType::I32, ValType::I32]
                && func.results() == [ValType::I32]
        }
        #[cfg(feature = "secrets")]
        SECRET_TOKEN_ISSUE => {
            func.params()
                == [
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ]
                && func.results() == [ValType::I32]
        }
        #[cfg(feature = "network")]
        NET_CALL => {
            func.params()
                == [
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ]
                && func.results() == [ValType::I32]
        }
        #[cfg(feature = "storage")]
        STORAGE_GET | STORAGE_PUT => {
            func.params() == [ValType::I32, ValType::I32, ValType::I32, ValType::I32]
                && func.results() == [ValType::I32]
        }
        #[cfg(feature = "storage")]
        STORAGE_DELETE => {
            func.params() == [ValType::I32, ValType::I32] && func.results() == [ValType::I32]
        }
        #[cfg(feature = "http")]
        HTTP_METHOD | HTTP_PATH | HTTP_QUERY | HTTP_BODY => {
            func.params() == [ValType::I32, ValType::I32] && func.results() == [ValType::I32]
        }
        #[cfg(feature = "http")]
        HTTP_RESPOND => {
            func.params() == [ValType::I32, ValType::I32, ValType::I32]
                && func.results() == [ValType::I32]
        }
        IDENTITY_SUBJECT | IDENTITY_ROLES => {
            func.params() == [ValType::I32, ValType::I32] && func.results() == [ValType::I32]
        }
        CLOCK_NOW_MS => func.params().is_empty() && func.results() == [ValType::I64],
        _ => false,
    }
}

#[derive(Debug)]
pub enum Rejection {
    Entry,
    Constructor,
    Memory,
    Import { module: String, name: String },
    Signature { module: String, name: String },
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Entry => write!(
                f,
                "expected {ENTRY}(i32) -> i64 or {HTTP_ENTRY}() -> i32 for ABI v3"
            ),
            Self::Constructor => write!(f, "expected __wasm_call_ctors() -> ()"),
            Self::Memory => write!(
                f,
                "expected exported linear memory `{MEMORY}` for ABI v2/v3"
            ),
            Self::Import { module, name } => write!(f, "unauthorized import {module}.{name}"),
            Self::Signature { module, name } => write!(f, "invalid signature for {module}.{name}"),
        }
    }
}
impl std::error::Error for Rejection {}

/// Check exports before instantiation so malformed guests cannot use a start function
/// to consume a grant before an incompatible entry point is detected.
pub(crate) fn check(policy: &Manifest, module: &Module) -> Result<()> {
    if policy.uses_http() {
        ensure!(
            module
                .get_export(HTTP_ENTRY)
                .is_some_and(|ty| http_entry_sig(&ty)),
            Rejection::Entry
        );
    } else {
        ensure!(
            module.get_export(ENTRY).is_some_and(|ty| scalar(&ty)),
            Rejection::Entry
        );
    }
    if let Some(ctors) = module.get_export("__wasm_call_ctors") {
        ensure!(
            ctors
                .func()
                .is_some_and(|f| f.params().is_empty() && f.results().is_empty()),
            Rejection::Constructor
        );
    }
    let specs = import_specs(policy);
    let mut requires_memory = policy.uses_http();
    for import in module.imports() {
        let (module_name, name) = (import.module(), import.name());
        let Some(spec) = specs.iter().find(|s| module_name == HOST && s.name == name) else {
            anyhow::bail!(Rejection::Import {
                module: module_name.into(),
                name: name.into(),
            });
        };
        ensure!(
            matches_import_signature(name, import.ty()),
            Rejection::Signature {
                module: module_name.into(),
                name: name.into(),
            }
        );
        requires_memory |= spec.needs_memory;
    }
    if requires_memory {
        ensure!(
            module
                .get_export(MEMORY)
                .is_some_and(|ty| ty.memory().is_some()),
            Rejection::Memory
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
