use anyhow::{Result, ensure};
use serde::Deserialize;
use std::time::Duration;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    application: String,
    capabilities: Capabilities,
    #[serde(default)]
    kernel: Kernel,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kernel {
    #[serde(default)]
    allocation_stats: bool,
    #[serde(default)]
    tcp_loopback: bool,
    #[serde(default)]
    virtio_fs: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capabilities {
    database: Option<Database>,
    pub(crate) compute: Budget,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Database {
    resources: Vec<Resource>,
    operations: Vec<Operation>,
    isolation: Isolation,
}

#[derive(Deserialize)]
enum Resource {
    #[serde(rename = "orders")]
    Orders,
}
#[derive(Deserialize)]
enum Operation {
    #[serde(rename = "read")]
    Read,
}
#[derive(Deserialize)]
enum Isolation {
    #[serde(rename = "tenant")]
    Tenant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Budget {
    pub(crate) memory_pages: usize,
    pub(crate) fuel: u64,
    pub(crate) host_calls: u32,
    #[serde(default = "default_timeout")]
    pub(crate) timeout_ms: u64,
    #[serde(default)]
    pub(crate) isolate: bool,
}

fn default_timeout() -> u64 {
    5000
}

pub struct Manifest {
    application: String,
    pub(crate) read_orders: bool,
    kernel: Kernel,
    pub(crate) compute: Budget,
}

impl Manifest {
    pub fn application(&self) -> &str {
        &self.application
    }
    pub fn reads_orders(&self) -> bool {
        self.read_orders
    }
    pub fn allocation_stats(&self) -> bool {
        self.kernel.allocation_stats
    }
    pub fn tcp_loopback(&self) -> bool {
        self.kernel.tcp_loopback
    }
    pub fn virtio_fs(&self) -> bool {
        self.kernel.virtio_fs
    }
    pub fn requires_worker(&self) -> bool {
        self.compute.isolate
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.compute.timeout_ms)
    }

    pub fn parse(yaml: &str) -> Result<Self> {
        let policy: RawManifest = serde_yaml_ng::from_str(yaml)?;
        ensure!(
            !policy.application.trim().is_empty(),
            "missing application name"
        );
        let budget = &policy.capabilities.compute;
        ensure!(
            (1..=2048).contains(&budget.memory_pages),
            "invalid memory_pages"
        );
        ensure!((1..=100_000_000).contains(&budget.fuel), "invalid fuel");
        ensure!(budget.host_calls <= 10000, "invalid host_calls");
        ensure!(
            (1..=60000).contains(&budget.timeout_ms),
            "invalid timeout_ms"
        );
        let read_orders = policy.capabilities.database.is_some_and(|db| {
            matches!(db.isolation, Isolation::Tenant)
                && db.resources.iter().any(|r| matches!(r, Resource::Orders))
                && db.operations.iter().any(|op| matches!(op, Operation::Read))
        });
        ensure!(
            !read_orders || cfg!(feature = "orders"),
            "orders component unavailable"
        );
        Ok(Self {
            application: policy.application,
            kernel: policy.kernel,
            read_orders,
            compute: policy.capabilities.compute,
        })
    }
}
