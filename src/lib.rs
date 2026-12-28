#[cfg(not(target_os = "hermit"))]
mod isolation;
#[cfg(not(target_os = "hermit"))]
pub mod worker;

pub mod abi;
pub mod flow;
mod grant;
#[cfg(feature = "network")]
pub mod network;
mod policy;
mod runtime;
#[cfg(feature = "secrets")]
pub mod secret;
#[cfg(feature = "storage")]
pub mod storage;

pub use grant::{Grant, Order, OrderStore};
pub use policy::{FlowSourceSpec, MAX_IO_BYTES, Manifest, NetworkOperationPolicy, RecipientSpec};

use anyhow::{Result, ensure};
use runtime::{HostOps, execute};
pub const MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;

struct GrantHost<'a>(&'a Grant<'a>);

impl HostOps for GrantHost<'_> {
    #[cfg(feature = "orders")]
    fn read_order(&mut self, id: i32) -> Result<i64> {
        self.0.read_order(id)
    }

    #[cfg(feature = "secrets")]
    fn secret_mac(&mut self, op: &str, msg: &[u8]) -> Result<[u8; secret::MAC_BYTES]> {
        self.0.secret_mac(op, msg)
    }

    #[cfg(feature = "network")]
    fn network_call(&mut self, op: &str, req: &[u8]) -> Result<Vec<u8>> {
        self.0.network_call(op, req)
    }

    #[cfg(feature = "storage")]
    fn storage_get(&mut self, key: &str) -> Result<Option<Vec<u8>>> {
        self.0.storage_get(key)
    }

    #[cfg(feature = "storage")]
    fn storage_put(&mut self, key: &str, val: &[u8]) -> Result<u64> {
        self.0.storage_put(key, val)
    }

    #[cfg(feature = "storage")]
    fn storage_delete(&mut self, key: &str) -> Result<bool> {
        self.0.storage_delete(key)
    }
}

impl Grant<'_> {
    pub fn run(&self, wasm: &[u8], id: i32) -> Result<i64> {
        ensure!(
            !self.policy.compute.isolate,
            "isolation requires a worker process"
        );
        self.time_left()?;
        let value = execute(self.policy, wasm, id, GrantHost(self))?;
        self.time_left()?;
        Ok(value)
    }
}

pub fn run(policy: &Manifest, tenant: &str, orders: &[Order], wasm: &[u8], id: i32) -> Result<i64> {
    Grant::new(policy, tenant, orders)?.run(wasm, id)
}
