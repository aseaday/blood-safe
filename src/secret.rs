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

/// Pure-Rust SHA-256 (FIPS 180-4) so `aegis` stays `--locked` with zero new external crates.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure-Rust HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; MAC_BYTES] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    for b in k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}
