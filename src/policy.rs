use crate::flow::{Recipient, Sink, Source as FlowSource};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::time::Duration;

/// Maximum single buffer length accepted across ABI v2 host calls (4 KiB).
pub const MAX_IO_BYTES: usize = 4096;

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
    secrets: Option<RawSecrets>,
    network: Option<RawNetwork>,
    storage: Option<RawStorage>,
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
struct RawSecrets {
    operations: Vec<String>,
    isolation: Isolation,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum FlowSourceSpec {
    Public,
    TenantOrders,
    TenantStorage,
    SecretDerived,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecipientSpec {
    Tenant,
    Service { name: String },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkOperation {
    name: String,
    recipient: RecipientSpec,
    destination: String,
    operation: String,
    purpose: String,
    #[serde(default = "default_max_response_bytes")]
    max_response_bytes: usize,
    #[serde(default = "default_allow_sources")]
    allow_sources: Vec<FlowSourceSpec>,
}

fn default_max_response_bytes() -> usize {
    MAX_IO_BYTES
}

fn default_allow_sources() -> Vec<FlowSourceSpec> {
    vec![FlowSourceSpec::Public]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetwork {
    operations: Vec<RawNetworkOperation>,
    max_calls: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum StorageOp {
    Read,
    Write,
    Delete,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorage {
    operations: Vec<StorageOp>,
    isolation: Isolation,
    max_bytes: usize,
    #[serde(default)]
    max_object_bytes: Option<usize>,
}

#[derive(Clone, Debug)]
pub struct NetworkOperationPolicy {
    pub name: String,
    pub recipient: RecipientSpec,
    pub destination: String,
    pub operation: String,
    pub purpose: String,
    pub max_response_bytes: usize,
    pub allow_sources: Vec<FlowSourceSpec>,
}

impl NetworkOperationPolicy {
    pub fn sink_for_tenant(&self, tenant: &str) -> Sink {
        let recipient = match &self.recipient {
            RecipientSpec::Tenant => Recipient::Tenant(tenant.to_owned()),
            RecipientSpec::Service { name } => Recipient::Service(name.clone()),
        };
        Sink {
            recipient,
            destination: self.destination.clone(),
            operation: self.operation.clone(),
            purpose: self.purpose.clone(),
        }
    }

    pub fn allows_source(&self, tenant: &str, source: &FlowSource) -> bool {
        match source {
            FlowSource::PublicInput => self.allow_sources.contains(&FlowSourceSpec::Public),
            FlowSource::TenantData {
                tenant: src_tenant,
                resource,
            } => {
                src_tenant == tenant
                    && match resource.as_str() {
                        "orders" => self.allow_sources.contains(&FlowSourceSpec::TenantOrders),
                        "storage" => self.allow_sources.contains(&FlowSourceSpec::TenantStorage),
                        _ => false,
                    }
            }
            FlowSource::SecretDerived {
                tenant: src_tenant, ..
            } => {
                src_tenant == tenant && self.allow_sources.contains(&FlowSourceSpec::SecretDerived)
            }
            FlowSource::Declassified { .. } => false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SecretsPolicy {
    pub(crate) operations: BTreeSet<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct NetworkPolicy {
    pub(crate) operations: Vec<NetworkOperationPolicy>,
    pub(crate) max_calls: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct StoragePolicy {
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) delete: bool,
    pub(crate) max_bytes: usize,
    pub(crate) max_object_bytes: usize,
}

#[derive(Clone, Debug, Deserialize)]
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

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

pub struct Manifest {
    application: String,
    pub(crate) read_orders: bool,
    pub(crate) secrets: SecretsPolicy,
    pub(crate) network: NetworkPolicy,
    pub(crate) storage: StoragePolicy,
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
    pub fn uses_secrets(&self) -> bool {
        !self.secrets.operations.is_empty()
    }
    pub fn allows_secret_op(&self, op: &str) -> bool {
        self.secrets.operations.contains(op)
    }
    pub fn uses_network(&self) -> bool {
        !self.network.operations.is_empty()
    }
    pub fn network_operation(&self, name: &str) -> Option<&NetworkOperationPolicy> {
        self.network.operations.iter().find(|op| op.name == name)
    }
    pub fn network_max_calls(&self) -> u32 {
        self.network.max_calls
    }
    pub fn storage_read(&self) -> bool {
        self.storage.read
    }
    pub fn storage_write(&self) -> bool {
        self.storage.write
    }
    pub fn storage_delete(&self) -> bool {
        self.storage.delete
    }
    pub fn uses_storage(&self) -> bool {
        self.storage.read || self.storage.write || self.storage.delete
    }
    pub fn storage_max_bytes(&self) -> usize {
        self.storage.max_bytes
    }
    pub fn storage_max_object_bytes(&self) -> usize {
        self.storage.max_object_bytes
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

        let mut secrets = SecretsPolicy::default();
        if let Some(raw) = policy.capabilities.secrets {
            ensure!(
                matches!(raw.isolation, Isolation::Tenant),
                "invalid secrets isolation"
            );
            for op in raw.operations {
                ensure!(valid_identifier(&op), "invalid secret operation name");
                secrets.operations.insert(op);
            }
        }
        ensure!(
            secrets.operations.is_empty() || cfg!(feature = "secrets"),
            "secrets component unavailable"
        );

        let mut network = NetworkPolicy::default();
        if let Some(raw) = policy.capabilities.network {
            ensure!(raw.max_calls <= 1000, "invalid network max_calls");
            let mut seen = BTreeSet::new();
            for op in raw.operations {
                ensure!(valid_identifier(&op.name), "invalid network operation name");
                ensure!(
                    seen.insert(op.name.clone()),
                    "duplicate network operation name"
                );
                if let RecipientSpec::Service { ref name } = op.recipient {
                    ensure!(!name.trim().is_empty(), "missing service recipient name");
                }
                ensure!(
                    !op.destination.trim().is_empty(),
                    "missing network destination"
                );
                ensure!(!op.operation.trim().is_empty(), "missing network operation");
                ensure!(!op.purpose.trim().is_empty(), "missing network purpose");
                ensure!(
                    (1..=MAX_IO_BYTES).contains(&op.max_response_bytes),
                    "invalid network max_response_bytes"
                );
                network.operations.push(NetworkOperationPolicy {
                    name: op.name,
                    recipient: op.recipient,
                    destination: op.destination,
                    operation: op.operation,
                    purpose: op.purpose,
                    max_response_bytes: op.max_response_bytes,
                    allow_sources: op.allow_sources,
                });
            }
            if !network.operations.is_empty() {
                network.max_calls = raw.max_calls;
            }
        }
        ensure!(
            network.operations.is_empty() || cfg!(feature = "network"),
            "network component unavailable"
        );

        let mut storage = StoragePolicy::default();
        if let Some(raw) = policy.capabilities.storage {
            ensure!(
                matches!(raw.isolation, Isolation::Tenant),
                "invalid storage isolation"
            );
            ensure!(
                (1..=16 * 1024 * 1024).contains(&raw.max_bytes),
                "invalid storage max_bytes"
            );
            let max_object_bytes = raw
                .max_object_bytes
                .unwrap_or_else(|| raw.max_bytes.min(MAX_IO_BYTES));
            ensure!(
                (1..=MAX_IO_BYTES).contains(&max_object_bytes) && max_object_bytes <= raw.max_bytes,
                "invalid storage max_object_bytes"
            );
            let read = raw.operations.contains(&StorageOp::Read);
            let write = raw.operations.contains(&StorageOp::Write);
            let delete = raw.operations.contains(&StorageOp::Delete);
            if read || write || delete {
                storage = StoragePolicy {
                    read,
                    write,
                    delete,
                    max_bytes: raw.max_bytes,
                    max_object_bytes,
                };
            }
        }
        ensure!(
            !(storage.read || storage.write || storage.delete) || cfg!(feature = "storage"),
            "storage component unavailable"
        );

        Ok(Self {
            application: policy.application,
            kernel: policy.kernel,
            read_orders,
            secrets,
            network,
            storage,
            compute: policy.capabilities.compute,
        })
    }
}
