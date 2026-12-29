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

/// Unified host-side resolver binding an authenticated principal into an epoch-checked
/// `SessionContext` scoped to an expected tenant across Native and HTTP entrypoints (#15).
pub trait SubjectSessionResolver: SessionVerifier + Sync {
    fn resolve_for_tenant(
        &self,
        principal: &str,
        expected_tenant: &str,
        auth_source: AuthSource,
    ) -> Result<SessionContext>;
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

impl SubjectSessionResolver for SessionRegistry {
    fn resolve_for_tenant(
        &self,
        principal: &str,
        expected_tenant: &str,
        auth_source: AuthSource,
    ) -> Result<SessionContext> {
        let session = self.issue(principal, auth_source)?;
        ensure!(
            session.tenant() == expected_tenant,
            "principal tenant binding does not match target tenant"
        );
        Ok(session)
    }
}

/// Restart-persistent SQLite principal-to-tenant binding and revocation registry (#15).
/// Persists monotonic `mapping_version` with `PRAGMA synchronous = FULL` so revocations
/// and rebindings remain enforced after process restart.
#[cfg(not(target_os = "hermit"))]
pub struct SqliteSessionRegistry {
    conn: Mutex<rusqlite::Connection>,
}

#[cfg(not(target_os = "hermit"))]
impl SqliteSessionRegistry {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let conn = rusqlite::Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = rusqlite::Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: rusqlite::Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_millis(200))?;
        conn.execute_batch(
            "PRAGMA trusted_schema = OFF;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS aegis_session_meta (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 next_version INTEGER NOT NULL
             );
             INSERT OR IGNORE INTO aegis_session_meta(id, next_version) VALUES (1, 0);
             CREATE TABLE IF NOT EXISTS aegis_principal_bindings (
                 principal TEXT PRIMARY KEY,
                 tenant TEXT NOT NULL,
                 mapping_version INTEGER NOT NULL
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn bind(&self, principal: &str, tenant: &str) -> Result<u64> {
        ensure!(!principal.trim().is_empty(), "missing principal");
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current: i64 = tx.query_row(
            "SELECT next_version FROM aegis_session_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )?;
        let next = current
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("session version overflow"))?;
        tx.execute(
            "UPDATE aegis_session_meta SET next_version = ?1 WHERE id = 1",
            [next],
        )?;
        tx.execute(
            "INSERT INTO aegis_principal_bindings(principal, tenant, mapping_version)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(principal) DO UPDATE SET tenant = excluded.tenant, mapping_version = excluded.mapping_version",
            rusqlite::params![principal, tenant, next],
        )?;
        tx.commit()?;
        Ok(u64::try_from(next)?)
    }

    pub fn unbind(&self, principal: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let deleted = conn.execute(
            "DELETE FROM aegis_principal_bindings WHERE principal = ?1",
            [principal],
        )?;
        Ok(deleted > 0)
    }

    pub fn issue(&self, principal: &str, auth_source: AuthSource) -> Result<SessionContext> {
        use rusqlite::OptionalExtension;
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT tenant, mapping_version FROM aegis_principal_bindings WHERE principal = ?1",
                [principal],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((tenant, ver)) = row else {
            anyhow::bail!("principal not bound");
        };
        Ok(SessionContext {
            principal: principal.to_owned(),
            tenant,
            auth_source,
            mapping_version: u64::try_from(ver)?,
        })
    }
}

#[cfg(not(target_os = "hermit"))]
impl SessionVerifier for SqliteSessionRegistry {
    fn verify(&self, session: &SessionContext) -> Result<()> {
        use rusqlite::OptionalExtension;
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT tenant, mapping_version FROM aegis_principal_bindings WHERE principal = ?1",
                [session.principal()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((tenant, active_ver)) = row else {
            anyhow::bail!("principal binding revoked");
        };
        ensure!(
            tenant == session.tenant() && u64::try_from(active_ver)? == session.mapping_version(),
            "session mapping epoch invalidated"
        );
        Ok(())
    }
}

#[cfg(not(target_os = "hermit"))]
impl SubjectSessionResolver for SqliteSessionRegistry {
    fn resolve_for_tenant(
        &self,
        principal: &str,
        expected_tenant: &str,
        auth_source: AuthSource,
    ) -> Result<SessionContext> {
        let session = self.issue(principal, auth_source)?;
        ensure!(
            session.tenant() == expected_tenant,
            "principal tenant binding does not match target tenant"
        );
        Ok(session)
    }
}
