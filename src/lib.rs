#[cfg(not(target_os = "hermit"))]
mod isolation;
#[cfg(not(target_os = "hermit"))]
pub mod worker;

pub mod abi;
pub mod flow;
mod grant;
mod policy;
mod runtime;
pub use grant::{Grant, Order, OrderStore};
pub use policy::Manifest;

use anyhow::{Result, ensure};
use runtime::execute;
pub const MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;

impl Grant<'_> {
    pub fn run(&self, wasm: &[u8], id: i32) -> Result<i64> {
        ensure!(
            !self.policy.compute.isolate,
            "isolation requires a worker process"
        );
        self.time_left()?;
        let value = execute(self.policy, wasm, id, |key| self.read_order(key))?;
        self.time_left()?;
        Ok(value)
    }
}

pub fn run(policy: &Manifest, tenant: &str, orders: &[Order], wasm: &[u8], id: i32) -> Result<i64> {
    Grant::new(policy, tenant, orders)?.run(wasm, id)
}
