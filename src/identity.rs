//! Trusted Identity primitive with monotonic principal-to-tenant mapping epochs
//! (see docs/04-capability-model.md and docs/06-trusted-primitives.md).
//!
//! Deleting and re-creating a principal binding with the exact same `(principal, tenant)` pair
//! increments the monotonic `mapping_version`, permanently invalidating grants issued under the
//! previous binding epoch.

use anyhow::{Result, ensure};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Trusted source that authenticated the caller identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthSource {
    PeerUid(u32),
    TrustedCli,
    HermitHarness,
    Custom(String),
}

/// Immutable request identity context minted exclusively by trusted host code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionContext {
    principal: String,
    tenant: String,
    auth_source: AuthSource,
    mapping_version: u64,
}

impl SessionContext {
    pub fn principal(&self) -> &str {
        &self.principal
    }

    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    pub fn auth_source(&self) -> &AuthSource {
        &self.auth_source
    }

    pub fn mapping_version(&self) -> u64 {
        self.mapping_version
    }
}

/// Authenticated subject and roles within a tenant, constructed exclusively by trusted host code.
/// Guests may only read this context when explicitly authorized by `capabilities.identity`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectContext {
    subject_id: String,
    roles: Vec<String>,
}

impl SubjectContext {
    pub fn new(subject_id: impl Into<String>, roles: Vec<String>) -> Result<Self> {
        let subject_id = subject_id.into();
        ensure!(
            valid_subject_id(&subject_id),
            "invalid authenticated subject identifier"
        );
        ensure!(roles.len() <= 32, "too many subject roles");
        let mut normalized = Vec::with_capacity(roles.len());
        for role in roles {
            ensure!(valid_role_name(&role), "invalid subject role name");
            if !normalized.contains(&role) {
                normalized.push(role);
            }
        }
        Ok(Self {
            subject_id,
            roles: normalized,
        })
    }

    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    pub fn roles(&self) -> &[String] {
        &self.roles
    }

    pub fn roles_csv(&self) -> String {
        self.roles.join(",")
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
}

pub fn valid_subject_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'@'))
}

pub fn valid_role_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Trusted verifier checked on every controlled grant operation.
pub trait SessionVerifier: Sync {
    fn verify(&self, session: &SessionContext) -> Result<()>;
}

#[derive(Default)]
struct RegistryState {
    next_version: u64,
    active: BTreeMap<String, (String, u64)>,
}

/// Monotonic principal-to-tenant binding registry.
#[derive(Default)]
pub struct SessionRegistry {
    state: Mutex<RegistryState>,
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind (or rebind) `principal` to `tenant`, assigning a strictly greater monotonic version.
    pub fn bind(&self, principal: &str, tenant: &str) -> Result<u64> {
        ensure!(!principal.trim().is_empty(), "missing principal");
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        let mut state = self.state.lock().unwrap();
        state.next_version = state
            .next_version
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("session version overflow"))?;
        let ver = state.next_version;
        state
            .active
            .insert(principal.to_owned(), (tenant.to_owned(), ver));
        Ok(ver)
    }

    /// Remove a principal binding so all existing sessions fail closed.
    pub fn unbind(&self, principal: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .active
            .remove(principal)
            .is_some()
    }

    /// Mint a `SessionContext` for a currently active binding.
    pub fn issue(&self, principal: &str, auth_source: AuthSource) -> Result<SessionContext> {
        let state = self.state.lock().unwrap();
        let (tenant, mapping_version) = state
            .active
            .get(principal)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("principal not bound"))?;
        Ok(SessionContext {
            principal: principal.to_owned(),
            tenant,
            auth_source,
            mapping_version,
        })
    }
}

impl SessionVerifier for SessionRegistry {
    fn verify(&self, session: &SessionContext) -> Result<()> {
        let state = self.state.lock().unwrap();
        let Some((tenant, active_version)) = state.active.get(&session.principal) else {
            anyhow::bail!("principal binding revoked");
        };
        ensure!(
            tenant == &session.tenant && *active_version == session.mapping_version,
            "session mapping epoch invalidated"
        );
        Ok(())
    }
}
