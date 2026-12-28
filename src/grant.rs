use crate::Manifest;
use anyhow::{Result, ensure};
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
        Ok(Self {
            policy,
            tenant,
            orders,
            deadline: Instant::now() + policy.timeout(),
            revoked: AtomicBool::new(false),
            remaining: policy.compute.host_calls.into(),
        })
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
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|_| anyhow::anyhow!("host call budget exhausted"))?;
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
