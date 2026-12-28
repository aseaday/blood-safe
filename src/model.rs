//! Pure, deterministic reference state machine for the Grant authorization kernel
//! (see docs/12-formal-verification.md).
//!
//! Models `Issue`, `ReserveRead`, `Lookup`, `Deliver`, `Revoke`, and `Replace` with an explicit
//! monotonic clock so bounded exhaustive verification and differential testing against the real
//! `Grant` implementation require no I/O or wall-clock assumptions.

use anyhow::{Result, bail, ensure};
use std::collections::BTreeMap;

/// Events recorded by the reference transition system.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelEvent {
    Issued { tenant: String, initial: u32 },
    Reserved { remaining: u32 },
    BackendLookup { tenant: String, id: i32 },
    Delivered { value: i64 },
    Denied { reason: &'static str },
    Revoked,
    GuestReplaced { module_id: u32 },
}

/// Pending reservation token proving that one host call was atomically deducted before lookup.
/// Move-only linear token (cannot be cloned or reused).
#[derive(Debug)]
pub struct ReservationToken {
    _private: (),
}

/// Pure reference model of `Grant` state.
#[derive(Clone, Debug)]
pub struct GrantModel {
    pub tenant: String,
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
    pub events: Vec<ModelEvent>,
}

impl GrantModel {
    /// `Issue` transition.
    pub fn issue(tenant: &str, allowed: bool, initial: u32, deadline_ms: u64) -> Result<Self> {
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        ensure!(initial <= 10_000, "invalid initial budget");
        ensure!(deadline_ms > 0, "invalid deadline");
        let model = Self {
            tenant: tenant.to_owned(),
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
            events: vec![ModelEvent::Issued {
                tenant: tenant.to_owned(),
                initial,
            }],
        };
        model.check_invariants()?;
        Ok(model)
    }

    /// Advance the explicit monotonic clock.
    pub fn advance_clock(&mut self, next_ms: u64) -> Result<()> {
        ensure!(next_ms >= self.now_ms, "clock must be monotonic");
        self.now_ms = next_ms;
        self.check_invariants()
    }

    fn check_active(&mut self) -> Result<()> {
        if self.revoked {
            self.events.push(ModelEvent::Denied { reason: "revoked" });
            bail!("grant revoked");
        }
        if self.now_ms >= self.deadline_ms {
            self.events.push(ModelEvent::Denied { reason: "expired" });
            bail!("wall clock timeout");
        }
        Ok(())
    }

    /// `ReserveRead` transition: checks revocation, deadline, policy allowance, and deducts 1 call.
    pub fn reserve_read(&mut self) -> Result<ReservationToken> {
        self.check_active()?;
        if !self.allowed {
            self.events.push(ModelEvent::Denied {
                reason: "orders.read denied",
            });
            bail!("orders.read denied");
        }
        let Some(next) = self.remaining.checked_sub(1) else {
            self.events.push(ModelEvent::Denied { reason: "budget" });
            bail!("host call budget exhausted");
        };
        self.remaining = next;
        self.tainted_orders = true;
        self.events.push(ModelEvent::Reserved { remaining: next });
        self.check_invariants()?;
        Ok(ReservationToken { _private: () })
    }

    /// `Lookup` transition: consumes a single-use `ReservationToken` and queries only `self.tenant`.
    pub fn lookup(
        &mut self,
        token: ReservationToken,
        db: &BTreeMap<(String, i32), u32>,
        id: i32,
        backend_error: bool,
    ) -> Result<i64> {
        let ReservationToken { .. } = token;
        self.backend_reads += 1;
        self.events.push(ModelEvent::BackendLookup {
            tenant: self.tenant.clone(),
            id,
        });
        self.check_invariants()?;
        if backend_error {
            self.events.push(ModelEvent::Denied {
                reason: "backend_error",
            });
            bail!("backend lookup error");
        }
        let value = db
            .get(&(self.tenant.clone(), id))
            .copied()
            .map_or(-1, i64::from);
        Ok(value)
    }

    /// `Deliver` transition: delivers a value only if still active and not revoked/expired.
    pub fn deliver(&mut self, value: i64) -> Result<i64> {
        self.check_active()?;
        self.deliveries += 1;
        self.events.push(ModelEvent::Delivered { value });
        self.check_invariants()?;
        Ok(value)
    }

    /// Complete atomic read step (`ReserveRead` -> `Lookup` -> `Deliver`) matching `Grant::read_order`.
    pub fn read_order(
        &mut self,
        db: &BTreeMap<(String, i32), u32>,
        id: i32,
        backend_error: bool,
    ) -> Result<i64> {
        let token = self.reserve_read()?;
        let val = self.lookup(token, db, id, backend_error)?;
        self.deliver(val)
    }

    /// `Revoke` transition: monotonic revocation.
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.events.push(ModelEvent::Revoked);
    }

    /// `Replace` transition: swaps the untrusted guest module without modifying any trusted state.
    pub fn replace_guest(&mut self, next_module_id: u32) -> Result<()> {
        let snap = (
            self.remaining,
            self.deadline_ms,
            self.revoked,
            self.tainted_orders,
            self.backend_reads,
            self.deliveries,
        );
        self.active_module_id = next_module_id;
        self.events.push(ModelEvent::GuestReplaced {
            module_id: next_module_id,
        });
        ensure!(
            snap == (
                self.remaining,
                self.deadline_ms,
                self.revoked,
                self.tainted_orders,
                self.backend_reads,
                self.deliveries,
            ),
            "guest replacement must not alter trusted state"
        );
        self.check_invariants()
    }

    /// Assert core security and arithmetic invariants (I02, I03, I04).
    pub fn check_invariants(&self) -> Result<()> {
        ensure!(
            self.remaining <= self.initial,
            "remaining exceeded initial budget"
        );
        ensure!(
            self.backend_reads <= self.initial - self.remaining,
            "backend reads exceeded reserved calls"
        );
        ensure!(
            self.deliveries <= self.backend_reads,
            "deliveries exceeded backend reads"
        );
        for ev in &self.events {
            if let ModelEvent::BackendLookup { tenant, .. } = ev {
                ensure!(tenant == &self.tenant, "cross-tenant backend lookup");
            }
        }
        // Monotonic revocation: once Revoked appears, no subsequent BackendLookup or Delivered may occur.
        let mut seen_revoke = false;
        for ev in &self.events {
            match ev {
                ModelEvent::Revoked => seen_revoke = true,
                ModelEvent::BackendLookup { .. } | ModelEvent::Delivered { .. } if seen_revoke => {
                    bail!("operation observed after revocation");
                }
                _ => {}
            }
        }
        Ok(())
    }
}
