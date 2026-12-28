use crate::Manifest;
use crate::flow::Source as FlowSource;
use anyhow::{Result, ensure};
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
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
    deadline: Instant,
    revoked: AtomicBool,
    remaining: std::sync::atomic::AtomicU32,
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

    fn bind(policy: &'a Manifest, tenant: &'a str, orders: Source<'a>) -> Result<Self> {
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        let mut initial_sources = BTreeSet::new();
        initial_sources.insert(FlowSource::PublicInput);
        Ok(Self {
            policy,
            tenant,
            orders,
            deadline: Instant::now() + policy.timeout(),
            revoked: AtomicBool::new(false),
            remaining: policy.compute.host_calls.into(),
            sources: Mutex::new(initial_sources),
        })
    }

    pub fn tenant(&self) -> &str {
        self.tenant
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
        self.deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| anyhow::anyhow!("wall clock timeout"))
    }

    pub fn read_order(&self, id: i32) -> Result<i64> {
        self.time_left()?;
        ensure!(self.policy.read_orders, "orders.read denied");
        self.remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|_| anyhow::anyhow!("host call budget exhausted"))?;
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
}
