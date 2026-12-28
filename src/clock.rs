//! Controlled coarse-grained clock primitive (ADR 0009 / GAP-005).
//!
//! Security boundary:
//! - Guest timestamps are coarsened down to `resolution_ms` (minimum 100 ms) to suppress
//!   high-resolution timing side channels.
//! - Host callers may inject a deterministic `FixedClock` for reproducible tests.

use anyhow::{Result, ensure};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Trusted clock source consulted by `Grant::clock_now_ms` and token expiration checks.
pub trait ClockBackend: Sync {
    fn now_ms(&self) -> Result<i64>;
}

/// Real wall-clock backend backed by `SystemTime::now()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl ClockBackend for SystemClock {
    fn now_ms(&self) -> Result<i64> {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| anyhow::anyhow!("system clock before unix epoch"))?;
        i64::try_from(dur.as_millis()).map_err(|_| anyhow::anyhow!("clock overflow"))
    }
}

/// Deterministic mutable clock for unit and conformance tests.
pub struct FixedClock {
    now_ms: AtomicI64,
}

impl FixedClock {
    pub fn new(initial_ms: i64) -> Self {
        Self {
            now_ms: AtomicI64::new(initial_ms),
        }
    }

    pub fn set_ms(&self, ms: i64) {
        self.now_ms.store(ms, Ordering::Release);
    }

    pub fn advance_ms(&self, delta_ms: i64) {
        self.now_ms.fetch_add(delta_ms, Ordering::AcqRel);
    }
}

impl ClockBackend for FixedClock {
    fn now_ms(&self) -> Result<i64> {
        Ok(self.now_ms.load(Ordering::Acquire))
    }
}

/// Floor a raw epoch millisecond timestamp to a multiple of `resolution_ms`.
pub fn coarsen_ms(raw_ms: i64, resolution_ms: u64) -> Result<i64> {
    ensure!(resolution_ms > 0, "invalid clock resolution");
    let step = i64::try_from(resolution_ms).map_err(|_| anyhow::anyhow!("resolution overflow"))?;
    Ok(raw_ms.div_euclid(step) * step)
}
