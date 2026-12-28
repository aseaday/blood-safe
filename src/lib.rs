#[cfg(not(target_os = "hermit"))]
mod isolation;
#[cfg(not(target_os = "hermit"))]
pub mod release;
#[cfg(not(target_os = "hermit"))]
pub mod worker;

pub mod abi;
pub mod defense;
pub mod delegation;
pub mod flow;
mod grant;
pub mod hash;
pub mod identity;
#[cfg(feature = "storage")]
pub mod migration;
pub mod model;
#[cfg(feature = "network")]
pub mod network;
#[cfg(all(
    feature = "orders",
    feature = "secrets",
    feature = "network",
    feature = "storage"
))]
pub mod parity;
mod policy;
mod runtime;
#[cfg(feature = "secrets")]
pub mod secret;
#[cfg(feature = "storage")]
pub mod storage;

pub use grant::{Grant, Order, OrderStore};
pub use policy::{FlowSourceSpec, MAX_IO_BYTES, Manifest, NetworkOperationPolicy, RecipientSpec};
pub use runtime::RunMetrics;

use anyhow::{Result, ensure};
use runtime::{HostOps, execute, execute_with_metrics};
pub const MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;

/// Local execution diagnostics combining runtime fuel/memory usage with host call count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunStats {
    pub value: i64,
    pub fuel_consumed: u64,
    pub memory_bytes: usize,
    pub host_calls_used: u32,
}

#[allow(dead_code)]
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
        Ok(self.run_with_stats(wasm, id)?.value)
    }

    /// Execute `wasm` under this grant and return both the business result and resource usage
    /// diagnostics (fuel consumed, linear memory size, and delta host calls).
    pub fn run_with_stats(&self, wasm: &[u8], id: i32) -> Result<RunStats> {
        ensure!(
            !self.policy.compute.isolate,
            "isolation requires a worker process"
        );
        self.time_left()?;
        let before_calls = self.host_calls_used();
        let metrics = execute_with_metrics(self.policy, wasm, id, GrantHost(self))?;
        self.time_left()?;
        Ok(RunStats {
            value: metrics.value,
            fuel_consumed: metrics.fuel_consumed,
            memory_bytes: metrics.memory_bytes,
            host_calls_used: self.host_calls_used().saturating_sub(before_calls),
        })
    }
}

pub fn run(policy: &Manifest, tenant: &str, orders: &[Order], wasm: &[u8], id: i32) -> Result<i64> {
    Grant::new(policy, tenant, orders)?.run(wasm, id)
}

#[allow(dead_code)]
fn _keep_execute_visible() {
    let _ = execute::<GrantHost<'_>>;
}
