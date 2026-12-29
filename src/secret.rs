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

    /// Returns `true` for in-memory synthetic/test secret providers.
    /// Production deployment guards reject synthetic providers so deployments cannot silently
    /// fall back to test keys (#16).
    fn is_synthetic(&self) -> bool {
        false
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
    fn is_synthetic(&self) -> bool {
        true
    }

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
pub use crate::hash::hmac_sha256;

// ============================================================================
// Production Versioned Secret Lifecycle: Versioning, Rotation & Deactivation (#16)
// ============================================================================

/// Authorized cryptographic purpose for a versioned tenant key reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum KeyPurpose {
    Mac,
    PasswordPepper,
    TokenIssuer,
}

/// Authorized key reference scoped by `(tenant, purpose, operation, version)`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct SecretKeyRef {
    pub tenant: String,
    pub purpose: KeyPurpose,
    pub operation: String,
    pub version: u32,
}

impl SecretKeyRef {
    pub fn new(
        tenant: impl Into<String>,
        purpose: KeyPurpose,
        operation: impl Into<String>,
        version: u32,
    ) -> Result<Self> {
        let tenant = tenant.into();
        let operation = operation.into();
        ensure!(!tenant.trim().is_empty(), "missing key tenant");
        ensure!(!operation.trim().is_empty(), "missing key operation");
        ensure!(version >= 1, "key version must be >= 1");
        Ok(Self {
            tenant,
            purpose,
            operation,
            version,
        })
    }
}

/// Lifecycle state of an individual key version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyVersionState {
    /// Currently used for new MACs, password hashes, and issued tokens, as well as verification.
    Active,
    /// Rotated out: rejected for new signing/hashing, still accepted for verifying legacy artifacts.
    VerifyOnly,
    /// Permanently deactivated and zeroized; rejected for all operations.
    Deactivated,
}

/// Sanitized audit entry emitted by `VersionedSecretBackend` (never contains raw key material).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionedSecretAuditEntry {
    pub tenant: String,
    pub purpose: KeyPurpose,
    pub operation: String,
    pub version: Option<u32>,
    pub message_len: usize,
    pub allowed: bool,
}

/// Enforces production secret backend requirements, forbidding fallback to synthetic test keys (#16).
pub struct ProductionSecretPolicy;

impl ProductionSecretPolicy {
    pub fn require_backend(
        backend: Option<&dyn SecretBackend>,
        allow_synthetic_dev: bool,
    ) -> Result<&dyn SecretBackend> {
        let Some(backend) = backend else {
            bail!("secret backend unavailable");
        };
        if !allow_synthetic_dev && backend.is_synthetic() {
            bail!("production configuration forbids fallback to synthetic test keys");
        }
        Ok(backend)
    }
}

struct VersionedKeySlot {
    state: KeyVersionState,
    material: Vec<u8>,
}

#[derive(Default)]
struct VersionedState {
    unavailable: bool,
    slots: BTreeMap<(String, KeyPurpose, String), BTreeMap<u32, VersionedKeySlot>>,
    audit: Vec<VersionedSecretAuditEntry>,
}

/// Versioned, tenant- and purpose-scoped secret backend supporting rotation, old-version
/// deactivation with zeroization, and backend outage fail-closed behavior (#16).
#[derive(Default)]
pub struct VersionedSecretBackend {
    state: Mutex<VersionedState>,
}

impl VersionedSecretBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulate external KMS/HSM unavailability (all operations fail closed).
    pub fn set_unavailable(&self, unavailable: bool) {
        self.state.lock().unwrap().unavailable = unavailable;
    }

    /// Provision an explicit key version (minimum 32 bytes for production key strength).
    pub fn provision_version(&self, key_ref: SecretKeyRef, material: Vec<u8>) -> Result<()> {
        ensure!(
            material.len() >= 32,
            "production key material must be at least 32 bytes"
        );
        let mut st = self.state.lock().unwrap();
        let versions = st
            .slots
            .entry((key_ref.tenant, key_ref.purpose, key_ref.operation))
            .or_default();
        ensure!(
            !versions.contains_key(&key_ref.version),
            "key version already exists"
        );
        for slot in versions.values_mut() {
            if slot.state == KeyVersionState::Active {
                slot.state = KeyVersionState::VerifyOnly;
            }
        }
        versions.insert(
            key_ref.version,
            VersionedKeySlot {
                state: KeyVersionState::Active,
                material,
            },
        );
        Ok(())
    }

    /// Rotate `(tenant, purpose, operation)` to a new strictly higher version.
    /// Existing active version becomes `VerifyOnly` for graceful verification until deactivated.
    pub fn rotate_key(
        &self,
        tenant: &str,
        purpose: KeyPurpose,
        operation: &str,
        new_material: Vec<u8>,
    ) -> Result<u32> {
        ensure!(
            new_material.len() >= 32,
            "production key material must be at least 32 bytes"
        );
        ensure!(!tenant.trim().is_empty(), "missing key tenant");
        ensure!(!operation.trim().is_empty(), "missing key operation");
        let mut st = self.state.lock().unwrap();
        let versions = st
            .slots
            .entry((tenant.to_owned(), purpose, operation.to_owned()))
            .or_default();
        let next_ver = versions
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("key version overflow"))?;
        for slot in versions.values_mut() {
            if slot.state == KeyVersionState::Active {
                slot.state = KeyVersionState::VerifyOnly;
            }
        }
        versions.insert(
            next_ver,
            VersionedKeySlot {
                state: KeyVersionState::Active,
                material: new_material,
            },
        );
        Ok(next_ver)
    }

    /// Permanently deactivate a specific key version and zeroize its bytes in memory.
    pub fn deactivate_version(&self, key_ref: &SecretKeyRef) -> Result<bool> {
        let mut st = self.state.lock().unwrap();
        let Some(versions) = st.slots.get_mut(&(
            key_ref.tenant.clone(),
            key_ref.purpose,
            key_ref.operation.clone(),
        )) else {
            return Ok(false);
        };
        let Some(slot) = versions.get_mut(&key_ref.version) else {
            return Ok(false);
        };
        slot.state = KeyVersionState::Deactivated;
        slot.material.fill(0);
        slot.material.clear();
        Ok(true)
    }

    pub fn version_state(&self, key_ref: &SecretKeyRef) -> Option<KeyVersionState> {
        self.state
            .lock()
            .unwrap()
            .slots
            .get(&(
                key_ref.tenant.clone(),
                key_ref.purpose,
                key_ref.operation.clone(),
            ))
            .and_then(|v| v.get(&key_ref.version))
            .map(|s| s.state)
    }

    pub fn audit(&self) -> Vec<VersionedSecretAuditEntry> {
        self.state.lock().unwrap().audit.clone()
    }

    fn active_key(
        st: &mut VersionedState,
        tenant: &str,
        purpose: KeyPurpose,
        operation: &str,
        payload_len: usize,
    ) -> Result<(u32, Vec<u8>)> {
        if st.unavailable {
            st.audit.push(VersionedSecretAuditEntry {
                tenant: tenant.to_owned(),
                purpose,
                operation: operation.to_owned(),
                version: None,
                message_len: payload_len,
                allowed: false,
            });
            bail!("secret backend unavailable");
        }
        let found = st
            .slots
            .get(&(tenant.to_owned(), purpose, operation.to_owned()))
            .and_then(|versions| {
                versions
                    .iter()
                    .rev()
                    .find(|(_, slot)| slot.state == KeyVersionState::Active)
                    .map(|(&ver, slot)| (ver, slot.material.clone()))
            });
        let Some((ver, key)) = found else {
            st.audit.push(VersionedSecretAuditEntry {
                tenant: tenant.to_owned(),
                purpose,
                operation: operation.to_owned(),
                version: None,
                message_len: payload_len,
                allowed: false,
            });
            bail!("secret operation unavailable");
        };
        Ok((ver, key))
    }

    fn verify_key_version(
        st: &mut VersionedState,
        tenant: &str,
        purpose: KeyPurpose,
        operation: &str,
        version: u32,
        payload_len: usize,
    ) -> Result<Vec<u8>> {
        if st.unavailable {
            st.audit.push(VersionedSecretAuditEntry {
                tenant: tenant.to_owned(),
                purpose,
                operation: operation.to_owned(),
                version: Some(version),
                message_len: payload_len,
                allowed: false,
            });
            bail!("secret backend unavailable");
        }
        let found = st
            .slots
            .get(&(tenant.to_owned(), purpose, operation.to_owned()))
            .and_then(|versions| versions.get(&version))
            .filter(|slot| {
                matches!(
                    slot.state,
                    KeyVersionState::Active | KeyVersionState::VerifyOnly
                )
            })
            .map(|slot| slot.material.clone());
        let Some(key) = found else {
            st.audit.push(VersionedSecretAuditEntry {
                tenant: tenant.to_owned(),
                purpose,
                operation: operation.to_owned(),
                version: Some(version),
                message_len: payload_len,
                allowed: false,
            });
            bail!("secret operation unavailable");
        };
        Ok(key)
    }
}

impl SecretBackend for VersionedSecretBackend {
    fn is_synthetic(&self) -> bool {
        false
    }

    fn compute_mac(
        &self,
        tenant: &str,
        operation: &str,
        message: &[u8],
    ) -> Result<[u8; MAC_BYTES]> {
        let mut st = self.state.lock().unwrap();
        let (ver, key) =
            Self::active_key(&mut st, tenant, KeyPurpose::Mac, operation, message.len())?;
        let tag = hmac_sha256(&key, message);
        st.audit.push(VersionedSecretAuditEntry {
            tenant: tenant.to_owned(),
            purpose: KeyPurpose::Mac,
            operation: operation.to_owned(),
            version: Some(ver),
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
        let mut st = self.state.lock().unwrap();
        let (ver, pepper) = Self::active_key(
            &mut st,
            tenant,
            KeyPurpose::PasswordPepper,
            PASSWORD_PEPPER_OP,
            password.len(),
        )?;
        let counter = SALT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut seed = Vec::with_capacity(pepper.len() + tenant.len() + 16);
        seed.extend_from_slice(&pepper);
        seed.extend_from_slice(tenant.as_bytes());
        seed.extend_from_slice(&counter.to_le_bytes());
        let salt_digest = crate::hash::sha256(&seed);
        let salt = &salt_digest[..SALT_BYTES];
        let mut peppered_salt = Vec::with_capacity(salt.len() + pepper.len());
        peppered_salt.extend_from_slice(salt);
        peppered_salt.extend_from_slice(&pepper);
        let dk = pbkdf2_hmac_sha256(password, &peppered_salt, PBKDF2_ITERATIONS);
        st.audit.push(VersionedSecretAuditEntry {
            tenant: tenant.to_owned(),
            purpose: KeyPurpose::PasswordPepper,
            operation: "password_hash".to_owned(),
            version: Some(ver),
            message_len: password.len(),
            allowed: true,
        });
        Ok(format!(
            "v1$kv{ver}${}${}",
            hex_encode(salt),
            hex_encode(&dk)
        ))
    }

    fn verify_password(&self, tenant: &str, password: &[u8], stored_hash: &str) -> Result<bool> {
        ensure!(
            !password.is_empty() && password.len() <= MAX_PASSWORD_BYTES,
            "invalid password length"
        );
        let mut parts = stored_hash.split('$');
        let Some("v1") = parts.next() else {
            return Ok(false);
        };
        let Some(ver_tag) = parts.next() else {
            return Ok(false);
        };
        let Some(ver_str) = ver_tag.strip_prefix("kv") else {
            return Ok(false);
        };
        let Ok(ver) = ver_str.parse::<u32>() else {
            return Ok(false);
        };
        let (Some(salt_hex), Some(dk_hex), None) = (parts.next(), parts.next(), parts.next())
        else {
            return Ok(false);
        };
        let (Some(salt), Some(expected_dk)) = (hex_decode(salt_hex), hex_decode(dk_hex)) else {
            return Ok(false);
        };
        if salt.len() != SALT_BYTES || expected_dk.len() != MAC_BYTES {
            return Ok(false);
        }
        let mut st = self.state.lock().unwrap();
        let pepper = Self::verify_key_version(
            &mut st,
            tenant,
            KeyPurpose::PasswordPepper,
            PASSWORD_PEPPER_OP,
            ver,
            password.len(),
        )?;
        let mut peppered_salt = Vec::with_capacity(salt.len() + pepper.len());
        peppered_salt.extend_from_slice(&salt);
        peppered_salt.extend_from_slice(&pepper);
        let actual_dk = pbkdf2_hmac_sha256(password, &peppered_salt, PBKDF2_ITERATIONS);
        let matched = crate::hash::ct_eq(&actual_dk, &expected_dk);
        st.audit.push(VersionedSecretAuditEntry {
            tenant: tenant.to_owned(),
            purpose: KeyPurpose::PasswordPepper,
            operation: "password_verify".to_owned(),
            version: Some(ver),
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
        ensure!(valid_subject_id(subject), "invalid subject id");
        ensure!(roles.len() <= 32, "too many roles");
        for role in roles {
            ensure!(valid_role_name(role), "invalid role name");
        }
        let mut st = self.state.lock().unwrap();
        let (ver, key) = Self::active_key(
            &mut st,
            tenant,
            KeyPurpose::TokenIssuer,
            issuer,
            subject.len(),
        )?;
        let exp_ms = issued_at_ms
            .checked_add(i64::try_from(ttl_seconds.saturating_mul(1000))?)
            .ok_or_else(|| anyhow::anyhow!("token expiry overflow"))?;
        let payload = format!(
            "v1\n{tenant}\n{issuer}\n{subject}\n{}\n{exp_ms}",
            roles.join(",")
        );
        let payload_b64 = b64url_encode(payload.as_bytes());
        let signing_input = format!("kv{ver}.{payload_b64}");
        let sig = hmac_sha256(&key, signing_input.as_bytes());
        let sig_b64 = b64url_encode(&sig);
        st.audit.push(VersionedSecretAuditEntry {
            tenant: tenant.to_owned(),
            purpose: KeyPurpose::TokenIssuer,
            operation: format!("token_issue:{issuer}"),
            version: Some(ver),
            message_len: subject.len(),
            allowed: true,
        });
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    fn verify_token(
        &self,
        tenant: &str,
        issuer: &str,
        token: &str,
        now_ms: i64,
    ) -> Result<SubjectContext> {
        let mut parts = token.split('.');
        let (Some(ver_tag), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            bail!("invalid token format");
        };
        let ver: u32 = ver_tag
            .strip_prefix("kv")
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow::anyhow!("invalid token key version"))?;
        let mut st = self.state.lock().unwrap();
        let key = Self::verify_key_version(
            &mut st,
            tenant,
            KeyPurpose::TokenIssuer,
            issuer,
            ver,
            token.len(),
        )?;
        let signing_input = format!("{ver_tag}.{payload_b64}");
        let expected_sig = hmac_sha256(&key, signing_input.as_bytes());
        let actual_sig = b64url_decode(sig_b64)?;
        if actual_sig.len() != MAC_BYTES || !crate::hash::ct_eq(&actual_sig, &expected_sig) {
            st.audit.push(VersionedSecretAuditEntry {
                tenant: tenant.to_owned(),
                purpose: KeyPurpose::TokenIssuer,
                operation: format!("token_verify:{issuer}"),
                version: Some(ver),
                message_len: token.len(),
                allowed: false,
            });
            bail!("invalid token signature");
        }
        let payload_bytes = b64url_decode(payload_b64)?;
        let payload = std::str::from_utf8(&payload_bytes)?;
        let mut lines = payload.split('\n');
        let (
            Some("v1"),
            Some(tok_tenant),
            Some(tok_issuer),
            Some(subject),
            Some(roles_csv),
            Some(exp_s),
            None,
        ) = (
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
        )
        else {
            bail!("invalid token payload");
        };
        ensure!(
            tok_tenant == tenant && tok_issuer == issuer,
            "token scope mismatch"
        );
        let exp_ms: i64 = exp_s.parse()?;
        ensure!(now_ms <= exp_ms, "token expired");
        let roles: Vec<String> = if roles_csv.is_empty() {
            Vec::new()
        } else {
            roles_csv.split(',').map(ToOwned::to_owned).collect()
        };
        st.audit.push(VersionedSecretAuditEntry {
            tenant: tenant.to_owned(),
            purpose: KeyPurpose::TokenIssuer,
            operation: format!("token_verify:{issuer}"),
            version: Some(ver),
            message_len: token.len(),
            allowed: true,
        });
        SubjectContext::new(subject, roles)
    }
}
