//! Trusted Secret primitive (M2 / F01 + ADR 0009): restricted host-side cryptographic operations
//! using synthetic keys without ever exposing raw key material to guests, errors, or audit logs.

use crate::identity::{SubjectContext, valid_role_name, valid_subject_id};
use anyhow::{Result, bail, ensure};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Length of an HMAC-SHA256 authentication tag in bytes.
pub const MAC_BYTES: usize = 32;
const PASSWORD_PEPPER_OP: &str = "__password_pepper__";
const PBKDF2_ITERATIONS: u32 = 10_000;
const SALT_BYTES: usize = 16;
const MAX_PASSWORD_BYTES: usize = 256;

static SALT_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Trusted backend executing restricted secret operations on behalf of an authenticated tenant.
pub trait SecretBackend: Sync {
    fn compute_mac(&self, tenant: &str, operation: &str, message: &[u8])
    -> Result<[u8; MAC_BYTES]>;

    fn hash_password(&self, _tenant: &str, _password: &[u8]) -> Result<String> {
        bail!("password auth unavailable")
    }

    fn verify_password(&self, _tenant: &str, _password: &[u8], _stored_hash: &str) -> Result<bool> {
        bail!("password auth unavailable")
    }

    fn issue_token(
        &self,
        _tenant: &str,
        _issuer: &str,
        _subject: &str,
        _roles: &[String],
        _issued_at_ms: i64,
        _ttl_seconds: u64,
    ) -> Result<String> {
        bail!("token issuer unavailable")
    }

    fn verify_token(
        &self,
        _tenant: &str,
        _issuer: &str,
        _token: &str,
        _now_ms: i64,
    ) -> Result<SubjectContext> {
        bail!("token verifier unavailable")
    }
}

/// Audit record emitted by `MemorySecretBackend` (never contains raw key material or passwords).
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

    /// Provision a tenant-isolated password pepper key for `password_hash` / `password_verify`.
    pub fn provision_password_pepper(&self, tenant: &str, pepper: Vec<u8>) -> Result<()> {
        self.provision(tenant, PASSWORD_PEPPER_OP, pepper)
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

    /// Revoke the password pepper for `tenant`.
    pub fn revoke_password_pepper(&self, tenant: &str) {
        self.revoke_key(tenant, PASSWORD_PEPPER_OP);
    }

    /// Snapshot of sanitized secret operation audit entries (no key material or passwords).
    pub fn audit(&self) -> Vec<SecretAuditEntry> {
        self.state.lock().unwrap().audit.clone()
    }

    fn fetch_key(
        state: &mut SecretState,
        tenant: &str,
        operation: &str,
        audit_op: &str,
        payload_len: usize,
    ) -> Result<Vec<u8>> {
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
                operation: audit_op.to_owned(),
                message_len: payload_len,
                allowed: false,
            });
            // Error intentionally omits key identifiers or material.
            bail!("secret operation unavailable");
        };
        Ok(key)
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
        let key = Self::fetch_key(&mut state, tenant, operation, operation, message.len())?;
        let tag = hmac_sha256(&key, message);
        state.audit.push(SecretAuditEntry {
            tenant: tenant.to_owned(),
            operation: operation.to_owned(),
            message_len: message.len(),
            allowed: true,
        });
        Ok(tag)
    }

    fn hash_password(&self, tenant: &str, password: &[u8]) -> Result<String> {
        ensure!(
            !password.is_empty() && password.len() <= MAX_PASSWORD_BYTES,
            "invalid password length"
        );
        let mut state = self.state.lock().unwrap();
        let pepper = Self::fetch_key(
            &mut state,
            tenant,
            PASSWORD_PEPPER_OP,
            "password_hash",
            password.len(),
        )?;
        let counter = SALT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut seed = Vec::with_capacity(pepper.len() + tenant.len() + 16);
        seed.extend_from_slice(&pepper);
        seed.extend_from_slice(tenant.as_bytes());
        seed.extend_from_slice(&counter.to_le_bytes());
        if let Ok(dur) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            seed.extend_from_slice(&dur.as_nanos().to_le_bytes());
        }
        let salt_digest = crate::hash::sha256(&seed);
        let salt = &salt_digest[..SALT_BYTES];

        let mut peppered_salt = Vec::with_capacity(salt.len() + pepper.len());
        peppered_salt.extend_from_slice(salt);
        peppered_salt.extend_from_slice(&pepper);
        let dk = pbkdf2_hmac_sha256(password, &peppered_salt, PBKDF2_ITERATIONS);

        state.audit.push(SecretAuditEntry {
            tenant: tenant.to_owned(),
            operation: "password_hash".to_owned(),
            message_len: password.len(),
            allowed: true,
        });
        Ok(format!("v1${}${}", hex_encode(salt), hex_encode(&dk)))
    }

    fn verify_password(&self, tenant: &str, password: &[u8], stored_hash: &str) -> Result<bool> {
        ensure!(
            !password.is_empty() && password.len() <= MAX_PASSWORD_BYTES,
            "invalid password length"
        );
        let mut state = self.state.lock().unwrap();
        let pepper = Self::fetch_key(
            &mut state,
            tenant,
            PASSWORD_PEPPER_OP,
            "password_verify",
            password.len(),
        )?;
        let matched = (|| -> Option<bool> {
            let mut parts = stored_hash.split('$');
            if parts.next()? != "v1" {
                return None;
            }
            let salt = hex_decode(parts.next()?)?;
            let expected = hex_decode(parts.next()?)?;
            if parts.next().is_some() || salt.len() != SALT_BYTES || expected.len() != MAC_BYTES {
                return None;
            }
            let mut peppered_salt = Vec::with_capacity(salt.len() + pepper.len());
            peppered_salt.extend_from_slice(&salt);
            peppered_salt.extend_from_slice(&pepper);
            let actual = pbkdf2_hmac_sha256(password, &peppered_salt, PBKDF2_ITERATIONS);
            Some(constant_time_eq(&actual, &expected))
        })()
        .unwrap_or(false);

        state.audit.push(SecretAuditEntry {
            tenant: tenant.to_owned(),
            operation: "password_verify".to_owned(),
            message_len: password.len(),
            allowed: matched,
        });
        Ok(matched)
    }

    fn issue_token(
        &self,
        tenant: &str,
        issuer: &str,
        subject: &str,
        roles: &[String],
        issued_at_ms: i64,
        ttl_seconds: u64,
    ) -> Result<String> {
        ensure!(valid_subject_id(subject), "invalid token subject");
        for role in roles {
            ensure!(valid_role_name(role), "invalid token role");
        }
        let exp_ms = issued_at_ms
            .checked_add(i64::try_from(ttl_seconds.saturating_mul(1000))?)
            .ok_or_else(|| anyhow::anyhow!("token expiry overflow"))?;
        let mut state = self.state.lock().unwrap();
        let key = Self::fetch_key(&mut state, tenant, issuer, "token_issue", subject.len())?;

        let roles_csv = roles.join(",");
        let payload = format!("{tenant}|{issuer}|{subject}|{roles_csv}|{issued_at_ms}|{exp_ms}");
        let payload_b64 = b64url_encode(payload.as_bytes());
        let mac = hmac_sha256(&key, payload_b64.as_bytes());
        let mac_b64 = b64url_encode(&mac);

        state.audit.push(SecretAuditEntry {
            tenant: tenant.to_owned(),
            operation: format!("token_issue:{issuer}"),
            message_len: subject.len(),
            allowed: true,
        });
        Ok(format!("v1.{payload_b64}.{mac_b64}"))
    }

    fn verify_token(
        &self,
        tenant: &str,
        issuer: &str,
        token: &str,
        now_ms: i64,
    ) -> Result<SubjectContext> {
        let mut state = self.state.lock().unwrap();
        let key = Self::fetch_key(&mut state, tenant, issuer, "token_verify", token.len())?;

        let parsed = (|| -> Result<SubjectContext> {
            let mut parts = token.split('.');
            ensure!(parts.next() == Some("v1"), "invalid token version");
            let payload_b64 = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("malformed token"))?;
            let mac_b64 = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("malformed token"))?;
            ensure!(parts.next().is_none(), "malformed token");

            let provided_mac = b64url_decode(mac_b64)?;
            let expected_mac = hmac_sha256(&key, payload_b64.as_bytes());
            ensure!(
                constant_time_eq(&provided_mac, &expected_mac),
                "invalid token signature"
            );

            let payload_bytes = b64url_decode(payload_b64)?;
            let payload = String::from_utf8(payload_bytes)?;
            let fields: Vec<&str> = payload.split('|').collect();
            ensure!(fields.len() == 6, "malformed token payload");
            let (tok_tenant, tok_issuer, subject, roles_csv, _iat_str, exp_str) = (
                fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
            );
            ensure!(tok_tenant == tenant, "token tenant mismatch");
            ensure!(tok_issuer == issuer, "token issuer mismatch");
            let exp_ms: i64 = exp_str.parse()?;
            ensure!(now_ms < exp_ms, "token expired");

            let roles: Vec<String> = if roles_csv.is_empty() {
                Vec::new()
            } else {
                roles_csv.split(',').map(str::to_owned).collect()
            };
            SubjectContext::new(subject, roles)
        })();

        state.audit.push(SecretAuditEntry {
            tenant: tenant.to_owned(),
            operation: format!("token_verify:{issuer}"),
            message_len: token.len(),
            allowed: parsed.is_ok(),
        });
        parsed
    }
}

/// Constant-time equality comparison for fixed-length MACs and digests.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; MAC_BYTES] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (dst, src) in out.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = (hi_b as char).to_digit(16)?;
        let lo = (lo_b as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn b64url_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    ensure!(bytes.len() % 4 != 1, "invalid base64url length");
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let v0 = b64url_val(chunk[0]).ok_or_else(|| anyhow::anyhow!("invalid base64url"))?;
        let v1 = b64url_val(chunk[1]).ok_or_else(|| anyhow::anyhow!("invalid base64url"))?;
        out.push(((v0 << 2) | (v1 >> 4)) as u8);
        if chunk.len() > 2 {
            let v2 = b64url_val(chunk[2]).ok_or_else(|| anyhow::anyhow!("invalid base64url"))?;
            out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
            if chunk.len() > 3 {
                let v3 =
                    b64url_val(chunk[3]).ok_or_else(|| anyhow::anyhow!("invalid base64url"))?;
                out.push((((v2 & 0x03) << 6) | v3) as u8);
            }
        }
    }
    Ok(out)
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
