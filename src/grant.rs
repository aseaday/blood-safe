use crate::Manifest;
use crate::clock::{ClockBackend, SystemClock, coarsen_ms};
#[cfg(all(feature = "data", not(target_os = "hermit")))]
use crate::data::{
    DataBackend, DataDeleteOutcome, DataWriteOutcome, parse_filter, parse_json_object,
    validate_record_id,
};
use crate::flow::Source as FlowSource;
use crate::identity::{SessionContext, SessionVerifier, SubjectContext};
#[cfg(feature = "network")]
use crate::network::{NetworkBackend, NetworkCallRecord};
#[cfg(all(feature = "data", not(target_os = "hermit")))]
use crate::policy::DataOp;
#[cfg(any(feature = "secrets", feature = "network"))]
use crate::policy::MAX_IO_BYTES;
#[cfg(feature = "secrets")]
use crate::secret::{MAC_BYTES, SecretBackend};
#[cfg(feature = "storage")]
use crate::storage::{StorageBackend, validate_key};
use anyhow::{Result, ensure};
use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub struct Order {
    pub tenant: String,
    pub id: i32,
    pub cents: u32,
}

pub trait OrderStore: Sync {
    fn lookup(&self, tenant: &str, id: i32) -> Result<Option<u32>>;
}

enum Source<'a> {
    Demo(&'a [Order]),
    Store(&'a dyn OrderStore),
}

/// A trusted caller binds the authenticated tenant and policy once per request.
pub struct Grant<'a> {
    pub(crate) policy: &'a Manifest,
    tenant: &'a str,
    orders: Source<'a>,
    session: Option<(SessionContext, &'a dyn SessionVerifier)>,
    subject: Option<SubjectContext>,
    clock: Option<&'a dyn ClockBackend>,
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    data: Option<&'a dyn DataBackend>,
    #[cfg(feature = "secrets")]
    secrets: Option<&'a dyn SecretBackend>,
    #[cfg(feature = "network")]
    network: Option<&'a dyn NetworkBackend>,
    #[cfg(feature = "storage")]
    storage: Option<&'a dyn StorageBackend>,
    deadline: Instant,
    revoked: AtomicBool,
    remaining: AtomicU32,
    #[cfg(feature = "network")]
    network_remaining: AtomicU32,
    flow_gate: Mutex<()>,
    sources: Mutex<BTreeSet<FlowSource>>,
}

impl<'a> Grant<'a> {
    pub fn new(policy: &'a Manifest, tenant: &'a str, orders: &'a [Order]) -> Result<Self> {
        Self::bind(policy, tenant, Source::Demo(orders))
    }

    pub fn with_store(
        policy: &'a Manifest,
        tenant: &'a str,
        store: &'a dyn OrderStore,
    ) -> Result<Self> {
        Self::bind(policy, tenant, Source::Store(store))
    }

    /// Bind an authenticated session context with a monotonic epoch verifier.
    /// Rejects immediately if the session tenant mismatches the grant tenant or epoch is invalid.
    pub fn with_session(
        mut self,
        session: SessionContext,
        verifier: &'a dyn SessionVerifier,
    ) -> Result<Self> {
        ensure!(
            session.tenant() == self.tenant,
            "session tenant does not match grant tenant"
        );
        verifier.verify(&session)?;
        self.session = Some((session, verifier));
        Ok(self)
    }

    /// Bind an immutable host-authenticated subject and roles within the grant's tenant.
    pub fn with_subject(mut self, subject: SubjectContext) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Bind a trusted clock backend (used by `clock_now_ms` and token issuance).
    pub fn with_clock(mut self, clock: &'a dyn ClockBackend) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Bind a declarative generic Data backend (`capabilities.data`).
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    pub fn with_data(mut self, data: &'a dyn DataBackend) -> Self {
        self.data = Some(data);
        self
    }

    #[cfg(feature = "secrets")]
    pub fn with_secrets(mut self, secrets: &'a dyn SecretBackend) -> Self {
        self.secrets = Some(secrets);
        self
    }

    #[cfg(feature = "network")]
    pub fn with_network(mut self, network: &'a dyn NetworkBackend) -> Self {
        self.network = Some(network);
        self
    }

    #[cfg(feature = "storage")]
    pub fn with_storage(mut self, storage: &'a dyn StorageBackend) -> Self {
        self.storage = Some(storage);
        self
    }

    fn bind(policy: &'a Manifest, tenant: &'a str, orders: Source<'a>) -> Result<Self> {
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        let mut initial_sources = BTreeSet::new();
        initial_sources.insert(FlowSource::PublicInput);
        Ok(Self {
            policy,
            tenant,
            orders,
            session: None,
            subject: None,
            clock: None,
            #[cfg(all(feature = "data", not(target_os = "hermit")))]
            data: None,
            #[cfg(feature = "secrets")]
            secrets: None,
            #[cfg(feature = "network")]
            network: None,
            #[cfg(feature = "storage")]
            storage: None,
            deadline: Instant::now() + policy.timeout(),
            revoked: AtomicBool::new(false),
            remaining: policy.compute.host_calls.into(),
            #[cfg(feature = "network")]
            network_remaining: policy.network_max_calls().into(),
            flow_gate: Mutex::new(()),
            sources: Mutex::new(initial_sources),
        })
    }

    pub fn tenant(&self) -> &str {
        self.tenant
    }

    /// Tighten this grant's wall-clock deadline to an earlier end-to-end request deadline (#19).
    /// Never extends the deadline beyond `policy.timeout()`.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        if deadline < self.deadline {
            self.deadline = deadline;
        }
        self
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn subject(&self) -> Option<&SubjectContext> {
        self.subject.as_ref()
    }

    pub fn host_calls_used(&self) -> u32 {
        self.policy
            .compute
            .host_calls
            .saturating_sub(self.remaining.load(Ordering::Relaxed))
    }

    /// Snapshot of conservative provenance sources accumulated on this grant.
    /// Replacing the guest module on the same grant never clears these labels.
    pub fn sources(&self) -> BTreeSet<FlowSource> {
        self.sources.lock().unwrap().clone()
    }

    /// Atomically merge a provenance source under `flow_gate` so no concurrent egress
    /// (`network_call` or HTTP response delivery) can overlap with taint transitions.
    pub(crate) fn record_source(&self, source: FlowSource) {
        let _gate = self.flow_gate.lock().unwrap();
        self.sources.lock().unwrap().insert(source);
    }

    #[cfg(feature = "storage")]
    pub(crate) fn record_sources<I>(&self, extra: I)
    where
        I: IntoIterator<Item = FlowSource>,
    {
        let _gate = self.flow_gate.lock().unwrap();
        let mut guard = self.sources.lock().unwrap();
        for src in extra {
            guard.insert(src);
        }
    }

    #[cfg(feature = "http")]
    pub(crate) fn check_http_response_flow(
        &self,
        route: &crate::policy::HttpRoutePolicy,
    ) -> Result<()> {
        if route.allow_sources.is_empty() {
            return Ok(());
        }
        let _gate = self.flow_gate.lock().unwrap();
        let sources = self.sources();
        for src in &sources {
            ensure!(
                route.allows_response_source(self.tenant, src),
                "http response denied by information flow policy"
            );
        }
        Ok(())
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub fn time_left(&self) -> Result<Duration> {
        ensure!(!self.revoked.load(Ordering::Acquire), "grant revoked");
        if let Some((ref session, verifier)) = self.session {
            verifier.verify(session)?;
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| anyhow::anyhow!("wall clock timeout"))
    }

    fn reserve_host_call(&self) -> Result<()> {
        self.reserve_calls_for_delegation(1)
    }

    pub(crate) fn reserve_calls_for_delegation(&self, count: u32) -> Result<()> {
        self.remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_sub(count)
            })
            .map_err(|_| anyhow::anyhow!("host call budget exhausted"))?;
        Ok(())
    }

    #[cfg(feature = "http")]
    pub(crate) fn authorize_http_step(&self) -> Result<()> {
        self.time_left()?;
        ensure!(self.policy.uses_http(), "http capability denied");
        self.reserve_host_call()?;
        Ok(())
    }

    pub fn read_order(&self, id: i32) -> Result<i64> {
        self.time_left()?;
        ensure!(self.policy.read_orders, "orders.read denied");
        self.reserve_host_call()?;
        // Conservatively taint before hitting the backing store so misses and observable errors
        // still mark the request as having accessed tenant order data.
        self.record_source(FlowSource::TenantData {
            tenant: self.tenant.to_owned(),
            resource: "orders".into(),
        });
        let value = match self.orders {
            Source::Demo(rows) => rows
                .iter()
                .find(|row| row.tenant == self.tenant && row.id == id)
                .map(|row| row.cents),
            Source::Store(store) => store.lookup(self.tenant, id)?,
        }
        .map_or(-1, i64::from);
        self.time_left()?;
        Ok(value)
    }

    #[cfg(feature = "secrets")]
    pub fn secret_mac(&self, operation: &str, message: &[u8]) -> Result<[u8; MAC_BYTES]> {
        self.time_left()?;
        ensure!(
            self.policy.allows_secret_op(operation),
            "secrets.mac denied"
        );
        ensure!(message.len() <= MAX_IO_BYTES, "secret message too large");
        let backend = self
            .secrets
            .ok_or_else(|| anyhow::anyhow!("secret backend unavailable"))?;
        self.reserve_host_call()?;
        self.record_source(FlowSource::SecretDerived {
            tenant: self.tenant.to_owned(),
            operation: operation.to_owned(),
        });
        let tag = backend.compute_mac(self.tenant, operation, message)?;
        self.time_left()?;
        Ok(tag)
    }

    #[cfg(feature = "network")]
    pub fn network_call(&self, op_name: &str, request: &[u8]) -> Result<Vec<u8>> {
        self.time_left()?;
        let op = self
            .policy
            .network_operation(op_name)
            .ok_or_else(|| anyhow::anyhow!("network operation denied"))?;
        ensure!(request.len() <= MAX_IO_BYTES, "network request too large");
        let backend = self
            .network
            .ok_or_else(|| anyhow::anyhow!("network backend unavailable"))?;

        // Serialize egress evaluation + transport invocation against concurrent taint-recording
        // operations on a shared Grant so no disallowed FlowSource can enter mid-flight (#14).
        let _gate = self.flow_gate.lock().unwrap();
        self.time_left()?;
        let sources = self.sources();
        for src in &sources {
            ensure!(
                op.allows_source(self.tenant, src),
                "network egress denied by information flow policy"
            );
        }

        // Reserve both network-specific and global host call budgets before I/O.
        self.network_remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|_| anyhow::anyhow!("network call budget exhausted"))?;
        self.reserve_host_call()?;

        let record = NetworkCallRecord {
            tenant: self.tenant.to_owned(),
            catalog_name: op.name.clone(),
            sink: op.sink_for_tenant(self.tenant),
            request: request.to_vec(),
            sources,
        };
        let response = backend.call(record)?;
        drop(_gate);
        ensure!(
            response.len() <= op.max_response_bytes,
            "network response exceeds max_response_bytes"
        );
        self.time_left()?;
        Ok(response)
    }

    #[cfg(feature = "storage")]
    pub fn storage_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.time_left()?;
        ensure!(self.policy.storage_read(), "storage.read denied");
        validate_key(key)?;
        let backend = self
            .storage
            .ok_or_else(|| anyhow::anyhow!("storage backend unavailable"))?;
        self.reserve_host_call()?;
        self.record_source(FlowSource::TenantData {
            tenant: self.tenant.to_owned(),
            resource: "storage".into(),
        });
        let obj = backend.get(self.tenant, key)?;
        if let Some(obj) = obj {
            ensure!(
                obj.bytes.len() <= self.policy.storage_max_object_bytes(),
                "stored object exceeds max_object_bytes"
            );
            // Inherit all provenance labels stored with this object atomically under flow_gate.
            self.record_sources(obj.sources);
            self.time_left()?;
            return Ok(Some(obj.bytes));
        }
        self.time_left()?;
        Ok(None)
    }

    #[cfg(feature = "storage")]
    pub fn storage_put(&self, key: &str, value: &[u8]) -> Result<u64> {
        self.time_left()?;
        ensure!(self.policy.storage_write(), "storage.write denied");
        ensure!(
            self.policy
                .storage_allows_write_subject(self.subject.as_ref()),
            "storage.write role denied"
        );
        validate_key(key)?;
        ensure!(
            value.len() <= self.policy.storage_max_object_bytes(),
            "storage object exceeds max_object_bytes"
        );
        let backend = self
            .storage
            .ok_or_else(|| anyhow::anyhow!("storage backend unavailable"))?;
        self.reserve_host_call()?;
        let sources = self.sources();
        let version = backend.put(
            self.tenant,
            key,
            value.to_vec(),
            sources,
            self.policy.storage_max_bytes(),
        )?;
        self.time_left()?;
        Ok(version)
    }

    #[cfg(feature = "storage")]
    pub fn storage_delete(&self, key: &str) -> Result<bool> {
        self.time_left()?;
        ensure!(self.policy.storage_delete(), "storage.delete denied");
        ensure!(
            self.policy
                .storage_allows_write_subject(self.subject.as_ref()),
            "storage.delete role denied"
        );
        validate_key(key)?;
        let backend = self
            .storage
            .ok_or_else(|| anyhow::anyhow!("storage backend unavailable"))?;
        self.reserve_host_call()?;
        let removed = backend.delete(self.tenant, key)?;
        self.time_left()?;
        Ok(removed)
    }

    pub fn identity_subject(&self) -> Result<Vec<u8>> {
        self.time_left()?;
        ensure!(
            self.policy.identity_read_subject(),
            "identity.subject denied"
        );
        self.reserve_host_call()?;
        let bytes = self
            .subject
            .as_ref()
            .map(|s| s.subject_id().as_bytes().to_vec())
            .unwrap_or_default();
        self.time_left()?;
        Ok(bytes)
    }

    pub fn identity_roles(&self) -> Result<Vec<u8>> {
        self.time_left()?;
        ensure!(self.policy.identity_read_roles(), "identity.roles denied");
        self.reserve_host_call()?;
        let bytes = self
            .subject
            .as_ref()
            .map(|s| s.roles_csv().into_bytes())
            .unwrap_or_default();
        self.time_left()?;
        Ok(bytes)
    }

    pub fn clock_now_ms(&self) -> Result<i64> {
        self.time_left()?;
        ensure!(self.policy.uses_clock(), "clock.read denied");
        self.reserve_host_call()?;
        let raw = match self.clock {
            Some(c) => c.now_ms()?,
            None => SystemClock.now_ms()?,
        };
        let coarsened = coarsen_ms(raw, self.policy.clock_resolution_ms())?;
        self.time_left()?;
        Ok(coarsened)
    }

    #[cfg(feature = "secrets")]
    pub fn secret_password_hash(&self, password: &[u8]) -> Result<String> {
        self.time_left()?;
        ensure!(
            self.policy.secrets_password_auth(),
            "secrets.password denied"
        );
        ensure!(password.len() <= MAX_IO_BYTES, "password too large");
        let backend = self
            .secrets
            .ok_or_else(|| anyhow::anyhow!("secret backend unavailable"))?;
        self.reserve_host_call()?;
        self.record_source(FlowSource::SecretDerived {
            tenant: self.tenant.to_owned(),
            operation: "password_auth".into(),
        });
        let hashed = backend.hash_password(self.tenant, password)?;
        self.time_left()?;
        Ok(hashed)
    }

    #[cfg(feature = "secrets")]
    pub fn secret_password_verify(&self, password: &[u8], stored_hash: &str) -> Result<bool> {
        self.time_left()?;
        ensure!(
            self.policy.secrets_password_auth(),
            "secrets.password denied"
        );
        ensure!(password.len() <= MAX_IO_BYTES, "password too large");
        ensure!(stored_hash.len() <= MAX_IO_BYTES, "stored hash too large");
        let backend = self
            .secrets
            .ok_or_else(|| anyhow::anyhow!("secret backend unavailable"))?;
        self.reserve_host_call()?;
        self.record_source(FlowSource::SecretDerived {
            tenant: self.tenant.to_owned(),
            operation: "password_auth".into(),
        });
        let ok = backend.verify_password(self.tenant, password, stored_hash)?;
        self.time_left()?;
        Ok(ok)
    }

    #[cfg(feature = "secrets")]
    pub fn secret_token_issue(
        &self,
        issuer_name: &str,
        subject: &str,
        roles_csv: &str,
    ) -> Result<String> {
        self.time_left()?;
        let issuer = self
            .policy
            .token_issuer(issuer_name)
            .ok_or_else(|| anyhow::anyhow!("secrets.token issuer denied"))?;
        let roles: Vec<String> = if roles_csv.trim().is_empty() {
            Vec::new()
        } else {
            roles_csv.split(',').map(|s| s.trim().to_owned()).collect()
        };
        for role in &roles {
            ensure!(issuer.allows_role(role), "secrets.token role denied");
        }
        let backend = self
            .secrets
            .ok_or_else(|| anyhow::anyhow!("secret backend unavailable"))?;
        let now_ms = match self.clock {
            Some(c) => c.now_ms()?,
            None => SystemClock.now_ms()?,
        };
        self.reserve_host_call()?;
        self.record_source(FlowSource::SecretDerived {
            tenant: self.tenant.to_owned(),
            operation: format!("token_issue:{issuer_name}"),
        });
        let token = backend.issue_token(
            self.tenant,
            issuer_name,
            subject,
            &roles,
            now_ms,
            issuer.ttl_seconds,
        )?;
        self.time_left()?;
        Ok(token)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    pub fn data_get(&self, collection: &str, id: &str) -> Result<Option<Vec<u8>>> {
        self.time_left()?;
        let col_policy = self
            .policy
            .data_collection(collection)
            .ok_or_else(|| anyhow::anyhow!("data collection denied"))?;
        ensure!(col_policy.allows(DataOp::Get), "data.get denied");
        ensure!(
            col_policy.allows_subject(self.subject.as_ref()),
            "data collection role denied"
        );
        validate_record_id(id)?;
        let backend = self
            .data
            .ok_or_else(|| anyhow::anyhow!("data backend unavailable"))?;
        self.reserve_host_call()?;
        self.record_source(FlowSource::TenantData {
            tenant: self.tenant.to_owned(),
            resource: format!("data:{collection}"),
        });
        let value = match backend.get(self.tenant, collection, id)? {
            Some(raw) => {
                let bytes = if col_policy.readable_fields.is_empty() {
                    raw
                } else {
                    crate::data::project_json_object_bytes(&raw, &col_policy.readable_fields)?
                };
                ensure!(
                    bytes.len() <= self.policy.data_max_record_bytes(),
                    "stored record exceeds max_record_bytes"
                );
                Some(bytes)
            }
            None => None,
        };
        self.time_left()?;
        Ok(value)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    pub fn data_insert(
        &self,
        collection: &str,
        id: &str,
        raw_doc: &[u8],
    ) -> Result<DataWriteOutcome> {
        self.time_left()?;
        let col_policy = self
            .policy
            .data_collection(collection)
            .ok_or_else(|| anyhow::anyhow!("data collection denied"))?;
        ensure!(col_policy.allows(DataOp::Insert), "data.insert denied");
        ensure!(
            col_policy.allows_subject(self.subject.as_ref()),
            "data collection role denied"
        );
        validate_record_id(id)?;
        let doc = parse_json_object(raw_doc, self.policy.data_max_record_bytes())?;
        let backend = self
            .data
            .ok_or_else(|| anyhow::anyhow!("data backend unavailable"))?;
        self.reserve_host_call()?;
        let owner = self.subject.as_ref().map(|s| s.subject_id());
        let outcome = backend.insert(self.tenant, col_policy, id, owner, doc)?;
        self.time_left()?;
        Ok(outcome)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    pub fn data_update(
        &self,
        collection: &str,
        id: &str,
        expected_version: u64,
        raw_doc: &[u8],
    ) -> Result<DataWriteOutcome> {
        self.time_left()?;
        let col_policy = self
            .policy
            .data_collection(collection)
            .ok_or_else(|| anyhow::anyhow!("data collection denied"))?;
        ensure!(col_policy.allows(DataOp::Update), "data.update denied");
        ensure!(
            col_policy.allows_subject(self.subject.as_ref()),
            "data collection role denied"
        );
        validate_record_id(id)?;
        let doc = parse_json_object(raw_doc, self.policy.data_max_record_bytes())?;
        let backend = self
            .data
            .ok_or_else(|| anyhow::anyhow!("data backend unavailable"))?;
        self.reserve_host_call()?;
        let caller_subject = self.subject.as_ref().map(|s| s.subject_id());
        let outcome = backend.update(
            self.tenant,
            col_policy,
            id,
            expected_version,
            caller_subject,
            doc,
        )?;
        self.time_left()?;
        Ok(outcome)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    pub fn data_delete(&self, collection: &str, id: &str) -> Result<DataDeleteOutcome> {
        self.time_left()?;
        let col_policy = self
            .policy
            .data_collection(collection)
            .ok_or_else(|| anyhow::anyhow!("data collection denied"))?;
        ensure!(col_policy.allows(DataOp::Delete), "data.delete denied");
        ensure!(
            col_policy.allows_subject(self.subject.as_ref()),
            "data collection role denied"
        );
        validate_record_id(id)?;
        let backend = self
            .data
            .ok_or_else(|| anyhow::anyhow!("data backend unavailable"))?;
        self.reserve_host_call()?;
        let caller_subject = self.subject.as_ref().map(|s| s.subject_id());
        let outcome = backend.delete(self.tenant, col_policy, id, caller_subject)?;
        self.time_left()?;
        Ok(outcome)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    pub fn data_query(
        &self,
        collection: &str,
        raw_filter: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<u8>> {
        self.time_left()?;
        let col_policy = self
            .policy
            .data_collection(collection)
            .ok_or_else(|| anyhow::anyhow!("data collection denied"))?;
        ensure!(col_policy.allows(DataOp::Query), "data.query denied");
        ensure!(
            col_policy.allows_subject(self.subject.as_ref()),
            "data collection role denied"
        );
        ensure!(
            (1..=self.policy.data_max_query_limit()).contains(&limit),
            "data.query limit out of range"
        );
        let filters = parse_filter(raw_filter, &col_policy.filter_fields)?;
        let backend = self
            .data
            .ok_or_else(|| anyhow::anyhow!("data backend unavailable"))?;
        self.reserve_host_call()?;
        self.record_source(FlowSource::TenantData {
            tenant: self.tenant.to_owned(),
            resource: format!("data:{collection}"),
        });
        let raw = backend.query(self.tenant, collection, &filters, limit, offset)?;
        let bytes = if col_policy.readable_fields.is_empty() {
            raw
        } else {
            crate::data::project_json_array_bytes(&raw, &col_policy.readable_fields)?
        };
        ensure!(
            bytes.len() <= self.policy.data_max_record_bytes(),
            "data.query response exceeds max_record_bytes"
        );
        self.time_left()?;
        Ok(bytes)
    }

    /// Host-controlled information-flow declassification (ADR 0012 / GAP-006).
    ///
    /// Reads `rule.from_collection[id]` strictly inside trusted host code, strips all fields not
    /// in `rule.allowed_fields`, upserts the sanitized projection into `rule.to_collection`, and
    /// appends `FlowSource::Declassified { tenant, rule }` without clearing any pre-existing taint.
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    pub fn data_declassify(&self, rule_name: &str, id: &str) -> Result<Option<Vec<u8>>> {
        self.time_left()?;
        let rule = self
            .policy
            .data_declassification(rule_name)
            .ok_or_else(|| anyhow::anyhow!("data declassification rule denied"))?;
        ensure!(
            rule.allows_subject(self.subject.as_ref()),
            "data declassification role denied"
        );
        let from_col = self
            .policy
            .data_collection(&rule.from_collection)
            .ok_or_else(|| anyhow::anyhow!("data source collection missing"))?;
        ensure!(
            from_col.allows_subject(self.subject.as_ref()),
            "data source collection role denied"
        );
        let to_col = self
            .policy
            .data_collection(&rule.to_collection)
            .ok_or_else(|| anyhow::anyhow!("data target collection missing"))?;
        validate_record_id(id)?;
        let backend = self
            .data
            .ok_or_else(|| anyhow::anyhow!("data backend unavailable"))?;
        self.reserve_host_call()?;

        let Some(raw_src) = backend.get(self.tenant, &rule.from_collection, id)? else {
            self.time_left()?;
            return Ok(None);
        };
        let mut src_val = parse_json_object(&raw_src, self.policy.data_max_record_bytes())?;
        if rule.allowed_fields.iter().any(|f| f == "published_at")
            && let Some(obj) = src_val.as_object_mut()
            && obj.get("published_at").is_none_or(|v| v.is_null())
        {
            let raw_now = match self.clock {
                Some(c) => c.now_ms()?,
                None => SystemClock.now_ms()?,
            };
            let res_ms = if self.policy.uses_clock() {
                self.policy.clock_resolution_ms()
            } else {
                1000
            };
            let now_ms = coarsen_ms(raw_now, res_ms)?;
            obj.insert(
                "published_at".to_owned(),
                serde_json::Value::String(crate::data::format_utc_iso8601_ms(now_ms)),
            );
        }

        let projected = crate::data::project_json_object(src_val, &rule.allowed_fields)?;
        let projected_bytes = serde_json::to_vec(&projected)?;
        ensure!(
            projected_bytes.len() <= self.policy.data_max_record_bytes(),
            "declassified record exceeds max_record_bytes"
        );

        let owner = self.subject.as_ref().map(|s| s.subject_id());
        let outcome = backend.update(self.tenant, to_col, id, 0, owner, projected.clone())?;
        match outcome {
            DataWriteOutcome::Applied(_) => {}
            DataWriteOutcome::NotFound => {
                let ins = backend.insert(self.tenant, to_col, id, owner, projected)?;
                ensure!(
                    matches!(ins, DataWriteOutcome::Applied(_)),
                    "declassified target insert failed"
                );
            }
            _ => anyhow::bail!("declassified target update conflict"),
        }

        // Record ONLY the declassified label; never clear previously accumulated taints.
        self.record_source(FlowSource::Declassified {
            tenant: self.tenant.to_owned(),
            rule: rule.name.clone(),
        });
        self.time_left()?;
        Ok(Some(projected_bytes))
    }

    /// Execute a bounded declarative multi-record atomic transaction (ADR 0014 / GAP-008).
    ///
    /// All collection permissions, `allowed_roles`, append-only constraints, record IDs, sizes,
    /// and `if_match` anti-oracle rules are validated BEFORE touching the backend (0 backend hits
    /// on any policy violation). Any runtime conflict rolls back the entire batch atomically.
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    pub fn data_tx(&self, ops_json: &[u8]) -> Result<crate::data::DataTxOutcome> {
        use crate::data::{RawDataTxOp, ValidatedTxOp};
        use crate::policy::DataOp;

        self.time_left()?;
        ensure!(self.policy.uses_data_tx(), "data.tx denied");
        ensure!(
            ops_json.len() <= self.policy.data_max_record_bytes(),
            "data.tx payload exceeds max_record_bytes"
        );
        let raw_ops: Vec<RawDataTxOp> = serde_json::from_slice(ops_json)?;
        ensure!(
            !raw_ops.is_empty() && raw_ops.len() <= self.policy.data_max_tx_ops(),
            "invalid data.tx operation count"
        );

        let max_rec = self.policy.data_max_record_bytes();
        let mut validated = Vec::with_capacity(raw_ops.len());
        for raw in raw_ops {
            match raw {
                RawDataTxOp::Insert {
                    collection,
                    id,
                    doc,
                } => {
                    let col_policy = self
                        .policy
                        .data_collection(&collection)
                        .ok_or_else(|| anyhow::anyhow!("data collection denied"))?;
                    ensure!(col_policy.allows(DataOp::Insert), "data.insert denied");
                    ensure!(
                        col_policy.allows_subject(self.subject.as_ref()),
                        "data collection role denied"
                    );
                    validate_record_id(&id)?;
                    ensure!(doc.is_object(), "record payload must be a JSON object");
                    let serialized = serde_json::to_vec(&doc)?;
                    ensure!(
                        serialized.len() <= max_rec,
                        "record exceeds max_record_bytes"
                    );
                    validated.push(ValidatedTxOp::Insert {
                        policy: col_policy,
                        id,
                        doc,
                    });
                }
                RawDataTxOp::Update {
                    collection,
                    id,
                    expected_version,
                    if_match,
                    doc,
                } => {
                    let col_policy = self
                        .policy
                        .data_collection(&collection)
                        .ok_or_else(|| anyhow::anyhow!("data collection denied"))?;
                    ensure!(col_policy.allows(DataOp::Update), "data.update denied");
                    ensure!(
                        col_policy.allows_subject(self.subject.as_ref()),
                        "data collection role denied"
                    );
                    validate_record_id(&id)?;
                    ensure!(doc.is_object(), "record payload must be a JSON object");
                    let serialized = serde_json::to_vec(&doc)?;
                    ensure!(
                        serialized.len() <= max_rec,
                        "record exceeds max_record_bytes"
                    );
                    let mut match_pairs = Vec::new();
                    if let Some(map) = if_match {
                        ensure!(map.len() <= 8, "too many if_match preconditions");
                        for (k, v) in map {
                            if !col_policy.readable_fields.is_empty() {
                                ensure!(
                                    col_policy.readable_fields.contains(&k),
                                    "if_match field not allowed by readable_fields"
                                );
                            }
                            match_pairs.push((k, v));
                        }
                    }
                    validated.push(ValidatedTxOp::Update {
                        policy: col_policy,
                        id,
                        expected_version,
                        if_match: match_pairs,
                        doc,
                    });
                }
                RawDataTxOp::Delete { collection, id } => {
                    let col_policy = self
                        .policy
                        .data_collection(&collection)
                        .ok_or_else(|| anyhow::anyhow!("data collection denied"))?;
                    ensure!(col_policy.allows(DataOp::Delete), "data.delete denied");
                    ensure!(
                        col_policy.allows_subject(self.subject.as_ref()),
                        "data collection role denied"
                    );
                    validate_record_id(&id)?;
                    validated.push(ValidatedTxOp::Delete {
                        policy: col_policy,
                        id,
                    });
                }
            }
        }

        let backend = self
            .data
            .ok_or_else(|| anyhow::anyhow!("data backend unavailable"))?;
        self.reserve_host_call()?;
        self.record_source(FlowSource::TenantData {
            tenant: self.tenant.to_owned(),
            resource: "data:tx".into(),
        });
        let caller = self.subject.as_ref().map(|s| s.subject_id());
        let outcome = backend.execute_tx(self.tenant, &validated, caller)?;
        self.time_left()?;
        Ok(outcome)
    }
}
