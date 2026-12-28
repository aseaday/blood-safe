//! Trusted Secret primitive (M2 / F01): restricted host-side cryptographic operations using
//! synthetic keys without ever exposing raw key material to guests, errors, or audit logs.

use anyhow::{Result, bail, ensure};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Length of an HMAC-SHA256 authentication tag in bytes.
pub const MAC_BYTES: usize = 32;

/// Trusted backend executing restricted secret operations on behalf of an authenticated tenant.
pub trait SecretBackend: Sync {
    fn compute_mac(&self, tenant: &str, operation: &str, message: &[u8])
    -> Result<[u8; MAC_BYTES]>;
}

/// Audit record emitted by `MemorySecretBackend` (never contains raw key material).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretAuditEntry {
    pub tenant: String,
    pub operation: String,
    pub message_len: usize,
    pub allowed: bool,
}

#[derive(Default)]
struct SecretState {
    keys: BTreeMap<(String, String), Vec<u8>>,
    revoked: BTreeMap<(String, String), bool>,
    audit: Vec<SecretAuditEntry>,
}

/// In-memory synthetic key provider for verifying F01 authorization, revocation, and isolation.
#[derive(Default)]
pub struct MemorySecretBackend {
    state: Mutex<SecretState>,
}

impl MemorySecretBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Provision a synthetic key for a `(tenant, operation)` pair.
    pub fn provision(&self, tenant: &str, operation: &str, key: Vec<u8>) -> Result<()> {
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        ensure!(!operation.trim().is_empty(), "missing secret operation");
        ensure!(!key.is_empty(), "empty secret key");
        let mut state = self.state.lock().unwrap();
        let k = (tenant.to_owned(), operation.to_owned());
        state.keys.insert(k.clone(), key);
        state.revoked.insert(k, false);
        Ok(())
    }

    /// Permanently revoke a provisioned synthetic key so future operations fail closed.
    pub fn revoke_key(&self, tenant: &str, operation: &str) {
        let mut state = self.state.lock().unwrap();
        let k = (tenant.to_owned(), operation.to_owned());
        state.revoked.insert(k.clone(), true);
        if let Some(mut old) = state.keys.remove(&k) {
            old.fill(0);
        }
    }

    /// Snapshot of sanitized secret operation audit entries (no key material).
    pub fn audit(&self) -> Vec<SecretAuditEntry> {
        self.state.lock().unwrap().audit.clone()
    }
}

impl SecretBackend for MemorySecretBackend {
    fn compute_mac(
        &self,
        tenant: &str,
        operation: &str,
        message: &[u8],
    ) -> Result<[u8; MAC_BYTES]> {
        let mut state = self.state.lock().unwrap();
        let k = (tenant.to_owned(), operation.to_owned());
        let is_revoked = state.revoked.get(&k).copied().unwrap_or(false);
        let key_opt = if is_revoked {
            None
        } else {
            state.keys.get(&k).cloned()
        };
        let Some(key) = key_opt else {
            state.audit.push(SecretAuditEntry {
                tenant: tenant.to_owned(),
                operation: operation.to_owned(),
                message_len: message.len(),
                allowed: false,
            });
            // Error intentionally omits key identifiers or material.
            bail!("secret operation unavailable");
        };
        let tag = hmac_sha256(&key, message);
        state.audit.push(SecretAuditEntry {
            tenant: tenant.to_owned(),
            operation: operation.to_owned(),
            message_len: message.len(),
            allowed: true,
        });
        Ok(tag)
    }
}

/// Pure-Rust HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; MAC_BYTES] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = crate::hash::sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = crate::hash::sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for b in k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    crate::hash::sha256(&outer)
}
