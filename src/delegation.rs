//! Trusted capability delegation (F04): attenuating child grants with strict permission
//! intersection, monotonic deadlines, atomic budget reservation (no budget amplification),
//! bounded depth, and ancestor revocation propagation.

use crate::Grant;
use crate::flow::Source as FlowSource;
use anyhow::{Result, ensure};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum permitted delegation chain depth (root = 0).
pub const MAX_DELEGATION_DEPTH: u8 = 4;

/// Attenuation mask requested when deriving a child capability.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DelegationScope {
    pub orders_read: bool,
    pub secret_ops: BTreeSet<String>,
    pub network_ops: BTreeSet<String>,
    pub storage_read: bool,
    pub storage_write: bool,
    pub storage_delete: bool,
}

impl DelegationScope {
    /// Full scope allowed by a root `Grant`'s manifest.
    pub fn from_grant(grant: &Grant<'_>) -> Self {
        Self {
            orders_read: grant.policy.reads_orders(),
            secret_ops: grant.policy.secrets.operations.clone(),
            network_ops: grant
                .policy
                .network
                .operations
                .iter()
                .map(|o| o.name.clone())
                .collect(),
            storage_read: grant.policy.storage_read(),
            storage_write: grant.policy.storage_write(),
            storage_delete: grant.policy.storage_delete(),
        }
    }

    /// Verify that `self` is a strict subset of `parent` (no privilege escalation).
    pub fn is_subset_of(&self, parent: &Self) -> bool {
        (!self.orders_read || parent.orders_read)
            && self.secret_ops.is_subset(&parent.secret_ops)
            && self.network_ops.is_subset(&parent.network_ops)
            && (!self.storage_read || parent.storage_read)
            && (!self.storage_write || parent.storage_write)
            && (!self.storage_delete || parent.storage_delete)
    }
}

struct NodeInner {
    tenant: String,
    scope: DelegationScope,
    deadline: Instant,
    depth: u8,
    revoked: AtomicBool,
    remaining: AtomicU32,
    parent: Option<Arc<NodeInner>>,
    /// Shared provenance set anchored at the root so child reads conservatively taint ancestors.
    root_sources: Arc<Mutex<BTreeSet<FlowSource>>>,
}

impl NodeInner {
    fn is_revoked_chain(&self) -> bool {
        if self.revoked.load(Ordering::Acquire) {
            return true;
        }
        match &self.parent {
            Some(p) => p.is_revoked_chain(),
            None => false,
        }
    }

    fn time_left(&self) -> Result<Duration> {
        ensure!(!self.is_revoked_chain(), "delegated grant revoked");
        self.deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| anyhow::anyhow!("delegated grant expired"))
    }

    fn reserve_calls(&self, count: u32) -> Result<()> {
        self.time_left()?;
        self.remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_sub(count)
            })
            .map_err(|_| anyhow::anyhow!("delegated budget exhausted"))?;
        Ok(())
    }
}

/// Trusted handle representing a root or attenuated delegated capability.
/// Untrusted Wasm guests never receive this handle.
#[derive(Clone)]
pub struct DelegatedGrant {
    inner: Arc<NodeInner>,
}

impl DelegatedGrant {
    /// Mint a root delegation node anchored to an authenticated tenant, scope, budget, and TTL.
    pub fn root(
        tenant: &str,
        scope: DelegationScope,
        initial_calls: u32,
        ttl: Duration,
    ) -> Result<Self> {
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        ensure!(ttl > Duration::ZERO, "invalid delegation ttl");
        let mut sources = BTreeSet::new();
        sources.insert(FlowSource::PublicInput);
        Ok(Self {
            inner: Arc::new(NodeInner {
                tenant: tenant.to_owned(),
                scope,
                deadline: Instant::now() + ttl,
                depth: 0,
                revoked: AtomicBool::new(false),
                remaining: AtomicU32::new(initial_calls),
                parent: None,
                root_sources: Arc::new(Mutex::new(sources)),
            }),
        })
    }

    /// Derive a root delegation node directly from an existing `Grant` (consuming `reserved_calls`
    /// atomically from the grant so total budget cannot be duplicated).
    pub fn from_grant(
        grant: &Grant<'_>,
        scope: DelegationScope,
        reserved_calls: u32,
    ) -> Result<Self> {
        let left = grant.time_left()?;
        let max_scope = DelegationScope::from_grant(grant);
        ensure!(
            scope.is_subset_of(&max_scope),
            "delegation scope exceeds parent grant"
        );
        grant.reserve_calls_for_delegation(reserved_calls)?;
        let root_sources = Arc::new(Mutex::new(grant.sources()));
        Ok(Self {
            inner: Arc::new(NodeInner {
                tenant: grant.tenant().to_owned(),
                scope,
                deadline: Instant::now() + left,
                depth: 0,
                revoked: AtomicBool::new(false),
                remaining: AtomicU32::new(reserved_calls),
                parent: None,
                root_sources,
            }),
        })
    }

    /// Derive an attenuated child capability.
    ///
    /// Enforces F04 invariants:
    /// 1. Child depth <= `MAX_DELEGATION_DEPTH`.
    /// 2. Child permissions are a subset of parent permissions (fail closed on escalation).
    /// 3. Child deadline = `min(parent.deadline, now + ttl)`.
    /// 4. Child budget is atomically deducted from parent's remaining budget (no amplification).
    /// 5. Revoking any ancestor immediately invalidates the entire subtree.
    pub fn derive(
        &self,
        requested_scope: DelegationScope,
        reserved_calls: u32,
        ttl: Duration,
    ) -> Result<Self> {
        let parent_left = self.inner.time_left()?;
        ensure!(ttl > Duration::ZERO, "invalid child ttl");
        ensure!(
            self.inner.depth < MAX_DELEGATION_DEPTH,
            "delegation chain depth limit exceeded"
        );
        ensure!(
            requested_scope.is_subset_of(&self.inner.scope),
            "delegation scope exceeds parent permissions"
        );
        // Atomically carve budget out of parent so repeated derivation cannot amplify calls.
        self.inner.reserve_calls(reserved_calls)?;
        let child_ttl = parent_left.min(ttl);
        Ok(Self {
            inner: Arc::new(NodeInner {
                tenant: self.inner.tenant.clone(),
                scope: requested_scope,
                deadline: Instant::now() + child_ttl,
                depth: self.inner.depth + 1,
                revoked: AtomicBool::new(false),
                remaining: AtomicU32::new(reserved_calls),
                parent: Some(Arc::clone(&self.inner)),
                root_sources: Arc::clone(&self.inner.root_sources),
            }),
        })
    }

    pub fn tenant(&self) -> &str {
        &self.inner.tenant
    }

    pub fn depth(&self) -> u8 {
        self.inner.depth
    }

    pub fn remaining(&self) -> u32 {
        self.inner.remaining.load(Ordering::Relaxed)
    }

    pub fn scope(&self) -> &DelegationScope {
        &self.inner.scope
    }

    pub fn sources(&self) -> BTreeSet<FlowSource> {
        self.inner.root_sources.lock().unwrap().clone()
    }

    /// Monotonically revoke this node and all of its descendants.
    pub fn revoke(&self) {
        self.inner.revoked.store(true, Ordering::Release);
    }

    pub fn is_revoked(&self) -> bool {
        self.inner.is_revoked_chain()
    }

    /// Consume one call for an authorized `orders.read` under this delegated grant and record
    /// provenance on the shared root label set.
    pub fn authorize_order_read(&self) -> Result<()> {
        self.inner.time_left()?;
        ensure!(
            self.inner.scope.orders_read,
            "delegated grant lacks orders.read"
        );
        self.inner.reserve_calls(1)?;
        self.inner
            .root_sources
            .lock()
            .unwrap()
            .insert(FlowSource::TenantData {
                tenant: self.inner.tenant.clone(),
                resource: "orders".into(),
            });
        Ok(())
    }

    /// Consume one call for an authorized secret operation.
    pub fn authorize_secret_op(&self, op: &str) -> Result<()> {
        self.inner.time_left()?;
        ensure!(
            self.inner.scope.secret_ops.contains(op),
            "delegated grant lacks secret operation"
        );
        self.inner.reserve_calls(1)?;
        self.inner
            .root_sources
            .lock()
            .unwrap()
            .insert(FlowSource::SecretDerived {
                tenant: self.inner.tenant.clone(),
                operation: op.to_owned(),
            });
        Ok(())
    }

    /// Consume one call for an authorized network operation.
    pub fn authorize_network_op(&self, op: &str) -> Result<()> {
        self.inner.time_left()?;
        ensure!(
            self.inner.scope.network_ops.contains(op),
            "delegated grant lacks network operation"
        );
        self.inner.reserve_calls(1)?;
        Ok(())
    }
}
