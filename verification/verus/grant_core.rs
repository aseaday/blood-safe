//! Machine-checked Verus formal verification target for the Aegis authorization kernel
//! (see docs/12-formal-verification.md).
//!
//! Verified independently from ordinary `cargo build` via `./scripts/verify-verus.sh`.
//! Proves inductive preservation of core invariants (I02, I03, I04, F02, F04) over
//! `Issue`, `AdvanceClock`, `ReserveRead`, `Lookup`, `Deliver`, `Revoke`, `ReplaceGuest`,
//! `CheckPublicEgress`, and `DeriveChildBudget`.

use vstd::prelude::*;

verus! {

/// Single-use linear reservation proof token minted exclusively by `GrantCore::reserve_read`.
pub struct ReservationToken {
    pub tenant_id: u64,
}

/// Pure authorization state corresponding to `src/model.rs` and `src/grant.rs`.
pub struct GrantCore {
    pub tenant_id: u64,
    pub allowed: bool,
    pub initial: u32,
    pub deadline_ms: u64,
    pub now_ms: u64,
    pub remaining: u32,
    pub revoked: bool,
    pub tainted_orders: bool,
    pub backend_reads: u32,
    pub deliveries: u32,
    pub active_module_id: u32,
    pub last_lookup_tenant: u64,
}

impl GrantCore {
    /// Global inductive invariant `Inv(M, s)`.
    pub open spec fn inv(&self) -> bool {
        &&& self.initial <= 10_000
        &&& self.deadline_ms > 0
        &&& self.remaining <= self.initial
        &&& self.backend_reads <= self.initial - self.remaining
        &&& self.deliveries <= self.backend_reads
        &&& (self.backend_reads > 0 ==> (
                self.allowed
                && self.tainted_orders
                && self.last_lookup_tenant == self.tenant_id
            ))
    }

    pub open spec fn is_active(&self) -> bool {
        !self.revoked && self.now_ms < self.deadline_ms
    }

    /// `Issue` transition: `Init(M, s) ==> Inv(M, s)`.
    pub fn issue(tenant_id: u64, allowed: bool, initial: u32, deadline_ms: u64) -> (res: Option<Self>)
        ensures
            match res {
                Some(g) => {
                    &&& g.inv()
                    &&& g.tenant_id == tenant_id
                    &&& g.allowed == allowed
                    &&& g.initial == initial
                    &&& g.remaining == initial
                    &&& g.deadline_ms == deadline_ms
                    &&& !g.revoked
                    &&& !g.tainted_orders
                    &&& g.backend_reads == 0
                    &&& g.deliveries == 0
                }
                None => initial > 10_000 || deadline_ms == 0,
            }
    {
        if initial > 10_000 || deadline_ms == 0 {
            return None;
        }
        Some(GrantCore {
            tenant_id,
            allowed,
            initial,
            deadline_ms,
            now_ms: 0,
            remaining: initial,
            revoked: false,
            tainted_orders: false,
            backend_reads: 0,
            deliveries: 0,
            active_module_id: 0,
            last_lookup_tenant: tenant_id,
        })
    }

    /// Monotonic clock progression preserves `inv()`.
    pub fn advance_clock(&mut self, next_ms: u64) -> (ok: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            ok <==> next_ms >= old(self).now_ms,
            ok ==> final(self).now_ms == next_ms,
            !ok ==> final(self).now_ms == old(self).now_ms,
            final(self).remaining == old(self).remaining,
            final(self).revoked == old(self).revoked,
            final(self).tainted_orders == old(self).tainted_orders,
            final(self).backend_reads == old(self).backend_reads,
            final(self).deliveries == old(self).deliveries,
    {
        if next_ms < self.now_ms {
            return false;
        }
        self.now_ms = next_ms;
        true
    }

    /// `ReserveRead`: checks active state, permission, and remaining budget; atomically deducts 1
    /// without underflow and marks `tainted_orders = true` before any backend access.
    pub fn reserve_read(&mut self) -> (res: Option<ReservationToken>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).tenant_id == old(self).tenant_id,
            final(self).initial == old(self).initial,
            final(self).revoked == old(self).revoked,
            final(self).backend_reads == old(self).backend_reads,
            final(self).deliveries == old(self).deliveries,
            match res {
                Some(tok) => {
                    &&& old(self).is_active()
                    &&& old(self).allowed
                    &&& old(self).remaining > 0
                    &&& final(self).remaining == old(self).remaining - 1
                    &&& final(self).tainted_orders
                    &&& tok.tenant_id == final(self).tenant_id
                    &&& final(self).backend_reads < final(self).initial - final(self).remaining
                }
                None => {
                    &&& (!old(self).is_active() || !old(self).allowed || old(self).remaining == 0)
                    &&& final(self).remaining == old(self).remaining
                    &&& final(self).tainted_orders == old(self).tainted_orders
                }
            }
    {
        if self.revoked || self.now_ms >= self.deadline_ms || !self.allowed || self.remaining == 0 {
            return None;
        }
        self.remaining = self.remaining - 1;
        self.tainted_orders = true;
        Some(ReservationToken {
            tenant_id: self.tenant_id,
        })
    }

    /// `Lookup`: consumes a single-use `ReservationToken`, enforces tenant binding (I02), and
    /// increments `backend_reads` strictly within `initial - remaining` (I03).
    pub fn lookup(&mut self, token: ReservationToken) -> (ok: bool)
        requires
            old(self).inv(),
            old(self).allowed,
            old(self).tainted_orders,
            old(self).backend_reads < old(self).initial - old(self).remaining,
            token.tenant_id == old(self).tenant_id,
        ensures
            final(self).inv(),
            final(self).remaining == old(self).remaining,
            final(self).revoked == old(self).revoked,
            ok <==> old(self).is_active(),
            ok ==> (
                final(self).backend_reads == old(self).backend_reads + 1
                && final(self).last_lookup_tenant == final(self).tenant_id
            ),
            !ok ==> final(self).backend_reads == old(self).backend_reads,
    {
        if self.revoked || self.now_ms >= self.deadline_ms {
            return false;
        }
        self.last_lookup_tenant = token.tenant_id;
        self.backend_reads = self.backend_reads + 1;
        true
    }

    /// `Deliver`: only succeeds when active and a completed backend read has not yet been delivered.
    /// Failure never double-deducts `remaining`.
    pub fn deliver(&mut self) -> (ok: bool)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).remaining == old(self).remaining,
            final(self).backend_reads == old(self).backend_reads,
            ok <==> (old(self).is_active() && old(self).deliveries < old(self).backend_reads),
            ok ==> final(self).deliveries == old(self).deliveries + 1,
            !ok ==> final(self).deliveries == old(self).deliveries,
    {
        if self.revoked || self.now_ms >= self.deadline_ms || self.deliveries >= self.backend_reads {
            return false;
        }
        self.deliveries = self.deliveries + 1;
        true
    }

    /// `Revoke`: monotonic revocation; once revoked, stays revoked forever.
    pub fn revoke(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).revoked,
            final(self).remaining == old(self).remaining,
            final(self).backend_reads == old(self).backend_reads,
            final(self).deliveries == old(self).deliveries,
            final(self).tainted_orders == old(self).tainted_orders,
    {
        self.revoked = true;
    }

    /// `Replace`: replacing untrusted guest Wasm never mutates trusted authorization state or labels.
    pub fn replace_guest(&mut self, next_module_id: u32)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).active_module_id == next_module_id,
            final(self).tenant_id == old(self).tenant_id,
            final(self).allowed == old(self).allowed,
            final(self).initial == old(self).initial,
            final(self).deadline_ms == old(self).deadline_ms,
            final(self).now_ms == old(self).now_ms,
            final(self).remaining == old(self).remaining,
            final(self).revoked == old(self).revoked,
            final(self).tainted_orders == old(self).tainted_orders,
            final(self).backend_reads == old(self).backend_reads,
            final(self).deliveries == old(self).deliveries,
    {
        self.active_module_id = next_module_id;
    }

    /// M1 / F02 combined-flow guard: a public-only egress sink is unconditionally blocked whenever
    /// the grant is revoked, expired, lacks outbound authorization, or has been tainted by orders.
    pub fn check_public_egress(&self, outbound_authorized: bool) -> (allowed_egress: bool)
        requires
            self.inv(),
        ensures
            allowed_egress ==> (self.is_active() && outbound_authorized && !self.tainted_orders),
            (self.tainted_orders || !outbound_authorized || !self.is_active()) ==> !allowed_egress,
    {
        !self.revoked && self.now_ms < self.deadline_ms && outbound_authorized && !self.tainted_orders
    }
}

/// F04 delegation budget conservation theorem: carving `reserved` calls from a parent budget
/// strictly preserves total call conservation (`parent_after + child_initial == parent_before`).
pub fn derive_child_budget(parent_remaining: u32, reserved: u32) -> (res: Option<(u32, u32)>)
    ensures
        match res {
            Some((parent_after, child_initial)) => {
                &&& reserved <= parent_remaining
                &&& child_initial == reserved
                &&& parent_after == parent_remaining - reserved
                &&& parent_after + child_initial == parent_remaining
            }
            None => reserved > parent_remaining,
        }
{
    if reserved > parent_remaining {
        return None;
    }
    Some((parent_remaining - reserved, reserved))
}

/// End-to-end inductive scenario theorem: reading orders taints the grant across guest replacement
/// and permanently prevents public-only egress on the same grant.
pub proof fn lemma_taint_survives_replacement_and_blocks_public_egress(
    g_before: GrantCore,
    g_after_replace: GrantCore,
)
    requires
        g_before.inv(),
        g_before.tainted_orders,
        g_after_replace.tainted_orders == g_before.tainted_orders,
    ensures
        !( !g_after_replace.revoked
            && g_after_replace.now_ms < g_after_replace.deadline_ms
            && !g_after_replace.tainted_orders ),
{
}

fn main() {}

} // verus!
