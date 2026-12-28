use crate::Manifest;
use crate::flow::Source as FlowSource;
use crate::identity::{SessionContext, SessionVerifier};
#[cfg(feature = "network")]
use crate::network::{NetworkBackend, NetworkCallRecord};
#[cfg(any(feature = "secrets", feature = "network"))]
use crate::policy::MAX_IO_BYTES;
#[cfg(feature = "secrets")]
use crate::secret::{MAC_BYTES, SecretBackend};
#[cfg(feature = "storage")]
use crate::storage::{StorageBackend, validate_key};
use anyhow::{Result, ensure};
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub struct Order {
    pub tenant: String,
    pub id: i32,
    pub cents: u32,
}

pub trait OrderStore: Sync {
    fn lookup(&self, tenant: &str, id: i32) -> Result<Option<u32>>;
}

enum Source<'a> {
    Demo(&'a [Order]),
    Store(&'a dyn OrderStore),
}

/// A trusted caller binds the authenticated tenant and policy once per request.
pub struct Grant<'a> {
    pub(crate) policy: &'a Manifest,
    tenant: &'a str,
    orders: Source<'a>,
    session: Option<(SessionContext, &'a dyn SessionVerifier)>,
    #[cfg(feature = "secrets")]
    secrets: Option<&'a dyn SecretBackend>,
    #[cfg(feature = "network")]
    network: Option<&'a dyn NetworkBackend>,
    #[cfg(feature = "storage")]
    storage: Option<&'a dyn StorageBackend>,
    deadline: Instant,
    revoked: AtomicBool,
    remaining: AtomicU32,
    #[cfg(feature = "network")]
    network_remaining: AtomicU32,
    sources: Mutex<BTreeSet<FlowSource>>,
}

impl<'a> Grant<'a> {
    pub fn new(policy: &'a Manifest, tenant: &'a str, orders: &'a [Order]) -> Result<Self> {
        Self::bind(policy, tenant, Source::Demo(orders))
    }

    pub fn with_store(
        policy: &'a Manifest,
        tenant: &'a str,
        store: &'a dyn OrderStore,
    ) -> Result<Self> {
        Self::bind(policy, tenant, Source::Store(store))
    }

    /// Bind an authenticated session context with a monotonic epoch verifier.
    /// Rejects immediately if the session tenant mismatches the grant tenant or epoch is invalid.
    pub fn with_session(
        mut self,
        session: SessionContext,
        verifier: &'a dyn SessionVerifier,
    ) -> Result<Self> {
        ensure!(
            session.tenant() == self.tenant,
            "session tenant does not match grant tenant"
        );
        verifier.verify(&session)?;
        self.session = Some((session, verifier));
        Ok(self)
    }

    #[cfg(feature = "secrets")]
    pub fn with_secrets(mut self, secrets: &'a dyn SecretBackend) -> Self {
        self.secrets = Some(secrets);
        self
    }

    #[cfg(feature = "network")]
    pub fn with_network(mut self, network: &'a dyn NetworkBackend) -> Self {
        self.network = Some(network);
        self
    }

    #[cfg(feature = "storage")]
    pub fn with_storage(mut self, storage: &'a dyn StorageBackend) -> Self {
        self.storage = Some(storage);
        self
    }

    fn bind(policy: &'a Manifest, tenant: &'a str, orders: Source<'a>) -> Result<Self> {
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        let mut initial_sources = BTreeSet::new();
        initial_sources.insert(FlowSource::PublicInput);
        Ok(Self {
            policy,
            tenant,
            orders,
            session: None,
            #[cfg(feature = "secrets")]
            secrets: None,
            #[cfg(feature = "network")]
            network: None,
            #[cfg(feature = "storage")]
            storage: None,
            deadline: Instant::now() + policy.timeout(),
            revoked: AtomicBool::new(false),
            remaining: policy.compute.host_calls.into(),
            #[cfg(feature = "network")]
            network_remaining: policy.network_max_calls().into(),
            sources: Mutex::new(initial_sources),
        })
    }

    pub fn tenant(&self) -> &str {
        self.tenant
    }

    pub fn host_calls_used(&self) -> u32 {
        self.policy
            .compute
            .host_calls
            .saturating_sub(self.remaining.load(Ordering::Relaxed))
    }

    /// Snapshot of conservative provenance sources accumulated on this grant.
    /// Replacing the guest module on the same grant never clears these labels.
    pub fn sources(&self) -> BTreeSet<FlowSource> {
        self.sources.lock().unwrap().clone()
    }

    pub(crate) fn record_source(&self, source: FlowSource) {
        self.sources.lock().unwrap().insert(source);
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub fn time_left(&self) -> Result<Duration> {
        ensure!(!self.revoked.load(Ordering::Acquire), "grant revoked");
        if let Some((ref session, verifier)) = self.session {
            verifier.verify(session)?;
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| anyhow::anyhow!("wall clock timeout"))
    }

    fn reserve_host_call(&self) -> Result<()> {
        self.reserve_calls_for_delegation(1)
    }

    pub(crate) fn reserve_calls_for_delegation(&self, count: u32) -> Result<()> {
        self.remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_sub(count)
            })
            .map_err(|_| anyhow::anyhow!("host call budget exhausted"))?;
        Ok(())
    }

    #[cfg(feature = "http")]
    pub(crate) fn authorize_http_step(&self) -> Result<()> {
        self.time_left()?;
        ensure!(self.policy.uses_http(), "http capability denied");
        self.reserve_host_call()?;
        Ok(())
    }

    pub fn read_order(&self, id: i32) -> Result<i64> {
        self.time_left()?;
        ensure!(self.policy.read_orders, "orders.read denied");
        self.reserve_host_call()?;
        // Conservatively taint before hitting the backing store so misses and observable errors
        // still mark the request as having accessed tenant order data.
        self.record_source(FlowSource::TenantData {
            tenant: self.tenant.to_owned(),
            resource: "orders".into(),
        });
        let value = match self.orders {
            Source::Demo(rows) => rows
                .iter()
                .find(|row| row.tenant == self.tenant && row.id == id)
                .map(|row| row.cents),
            Source::Store(store) => store.lookup(self.tenant, id)?,
        }
        .map_or(-1, i64::from);
        self.time_left()?;
        Ok(value)
    }

    #[cfg(feature = "secrets")]
    pub fn secret_mac(&self, operation: &str, message: &[u8]) -> Result<[u8; MAC_BYTES]> {
        self.time_left()?;
        ensure!(
            self.policy.allows_secret_op(operation),
            "secrets.mac denied"
        );
        ensure!(message.len() <= MAX_IO_BYTES, "secret message too large");
        let backend = self
            .secrets
            .ok_or_else(|| anyhow::anyhow!("secret backend unavailable"))?;
        self.reserve_host_call()?;
        self.record_source(FlowSource::SecretDerived {
            tenant: self.tenant.to_owned(),
            operation: operation.to_owned(),
        });
        let tag = backend.compute_mac(self.tenant, operation, message)?;
        self.time_left()?;
        Ok(tag)
    }

    #[cfg(feature = "network")]
    pub fn network_call(&self, op_name: &str, request: &[u8]) -> Result<Vec<u8>> {
        self.time_left()?;
        let op = self
            .policy
            .network_operation(op_name)
            .ok_or_else(|| anyhow::anyhow!("network operation denied"))?;
        ensure!(request.len() <= MAX_IO_BYTES, "network request too large");
        let backend = self
            .network
            .ok_or_else(|| anyhow::anyhow!("network backend unavailable"))?;

        // Evaluate flow control atomically against the current conservative source set before
        // reserving budgets or invoking the transport backend.
        let sources = self.sources();
        for src in &sources {
            ensure!(
                op.allows_source(self.tenant, src),
                "network egress denied by information flow policy"
            );
        }

        // Reserve both network-specific and global host call budgets before I/O.
        self.network_remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|_| anyhow::anyhow!("network call budget exhausted"))?;
        self.reserve_host_call()?;

        let record = NetworkCallRecord {
            tenant: self.tenant.to_owned(),
            catalog_name: op.name.clone(),
            sink: op.sink_for_tenant(self.tenant),
            request: request.to_vec(),
            sources,
        };
        let response = backend.call(record)?;
        ensure!(
            response.len() <= op.max_response_bytes,
            "network response exceeds max_response_bytes"
        );
        self.time_left()?;
        Ok(response)
    }

    #[cfg(feature = "storage")]
    pub fn storage_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.time_left()?;
        ensure!(self.policy.storage_read(), "storage.read denied");
        validate_key(key)?;
        let backend = self
            .storage
            .ok_or_else(|| anyhow::anyhow!("storage backend unavailable"))?;
        self.reserve_host_call()?;
        self.record_source(FlowSource::TenantData {
            tenant: self.tenant.to_owned(),
            resource: "storage".into(),
        });
        let obj = backend.get(self.tenant, key)?;
        if let Some(obj) = obj {
            ensure!(
                obj.bytes.len() <= crate::policy::MAX_IO_BYTES,
                "stored object too large"
            );
            // Inherit all provenance labels stored with this object.
            let mut guard = self.sources.lock().unwrap();
            for src in obj.sources {
                guard.insert(src);
            }
            drop(guard);
            self.time_left()?;
            return Ok(Some(obj.bytes));
        }
        self.time_left()?;
        Ok(None)
    }

    #[cfg(feature = "storage")]
    pub fn storage_put(&self, key: &str, value: &[u8]) -> Result<u64> {
        self.time_left()?;
        ensure!(self.policy.storage_write(), "storage.write denied");
        validate_key(key)?;
        ensure!(
            value.len() <= self.policy.storage_max_object_bytes(),
            "storage object exceeds max_object_bytes"
        );
        let backend = self
            .storage
            .ok_or_else(|| anyhow::anyhow!("storage backend unavailable"))?;
        self.reserve_host_call()?;
        let sources = self.sources();
        let version = backend.put(
            self.tenant,
            key,
            value.to_vec(),
            sources,
            self.policy.storage_max_bytes(),
        )?;
        self.time_left()?;
        Ok(version)
    }

    #[cfg(feature = "storage")]
    pub fn storage_delete(&self, key: &str) -> Result<bool> {
        self.time_left()?;
        ensure!(self.policy.storage_delete(), "storage.delete denied");
        validate_key(key)?;
        let backend = self
            .storage
            .ok_or_else(|| anyhow::anyhow!("storage backend unavailable"))?;
        self.reserve_host_call()?;
        let removed = backend.delete(self.tenant, key)?;
        self.time_left()?;
        Ok(removed)
    }
}
