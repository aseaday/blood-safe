use crate::flow::{Recipient, Sink, Source as FlowSource};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::time::Duration;

/// Maximum single buffer length accepted across ABI v2 host calls (4 KiB).
pub const MAX_IO_BYTES: usize = 4096;
/// Maximum single object size permitted by Storage primitive (64 KiB, ADR 0013).
pub const MAX_STORAGE_OBJECT_BYTES: usize = 65536;
/// Maximum HTTP request/response payload accepted across ABI v3 gateway calls (64 KiB).
pub const MAX_HTTP_IO_BYTES: usize = 65536;
/// Maximum number of explicit HTTP routes permitted in one deployment manifest.
pub const MAX_HTTP_ROUTES: usize = 128;
/// Maximum JSON record / query response size for declarative Data primitive (64 KiB).
pub const MAX_DATA_RECORD_BYTES: usize = 65536;
/// Maximum query page size permitted by declarative Data primitive.
pub const MAX_DATA_QUERY_LIMIT: usize = 100;
/// Maximum number of declared collections in one deployment manifest.
pub const MAX_DATA_COLLECTIONS: usize = 64;
/// Maximum number of operations in one atomic `aegis_data_tx` batch (ADR 0014).
pub const MAX_DATA_TX_OPS: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    application: String,
    capabilities: Capabilities,
    #[serde(default)]
    kernel: Kernel,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kernel {
    #[serde(default)]
    allocation_stats: bool,
    #[serde(default)]
    tcp_loopback: bool,
    #[serde(default)]
    virtio_fs: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capabilities {
    database: Option<Database>,
    data: Option<RawData>,
    secrets: Option<RawSecrets>,
    network: Option<RawNetwork>,
    storage: Option<RawStorage>,
    http: Option<RawHttp>,
    identity: Option<RawIdentity>,
    clock: Option<RawClock>,
    pub(crate) compute: Budget,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum DataOp {
    Get,
    Insert,
    Update,
    Delete,
    Query,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDataCollection {
    name: String,
    operations: Vec<DataOp>,
    #[serde(default)]
    unique_fields: Vec<String>,
    #[serde(default)]
    filter_fields: Vec<String>,
    #[serde(default)]
    owner_scoped: bool,
    #[serde(default)]
    allowed_roles: Vec<String>,
    #[serde(default)]
    readable_fields: Vec<String>,
}

fn default_data_record_bytes() -> usize {
    16384
}

fn default_data_query_limit() -> usize {
    50
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDataDeclassification {
    name: String,
    from_collection: String,
    to_collection: String,
    allowed_fields: Vec<String>,
    #[serde(default)]
    required_roles: Vec<String>,
}

fn default_data_tx_ops() -> usize {
    16
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawData {
    isolation: Isolation,
    collections: Vec<RawDataCollection>,
    #[serde(default)]
    declassifications: Vec<RawDataDeclassification>,
    #[serde(default)]
    transactions: bool,
    #[serde(default = "default_data_tx_ops")]
    max_tx_ops: usize,
    #[serde(default = "default_data_record_bytes")]
    max_record_bytes: usize,
    #[serde(default = "default_data_query_limit")]
    max_query_limit: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataDeclassificationPolicy {
    pub name: String,
    pub from_collection: String,
    pub to_collection: String,
    pub allowed_fields: Vec<String>,
    pub required_roles: Vec<String>,
}

impl DataDeclassificationPolicy {
    pub fn allows_subject(&self, subject: Option<&crate::identity::SubjectContext>) -> bool {
        if self.required_roles.is_empty() {
            return true;
        }
        let Some(ctx) = subject else {
            return false;
        };
        ctx.roles()
            .iter()
            .any(|role| self.required_roles.iter().any(|req| req == role))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataCollectionPolicy {
    pub name: String,
    pub operations: BTreeSet<DataOp>,
    pub unique_fields: Vec<String>,
    pub filter_fields: Vec<String>,
    pub owner_scoped: bool,
    pub allowed_roles: Vec<String>,
    pub readable_fields: Vec<String>,
}

impl DataCollectionPolicy {
    pub fn allows(&self, op: DataOp) -> bool {
        self.operations.contains(&op)
    }

    /// Host-enforced collection RBAC check (ADR 0011).
    /// When `allowed_roles` is empty, any caller is permitted. Otherwise an authenticated
    /// subject possessing at least one declared role is required.
    pub fn allows_subject(&self, subject: Option<&crate::identity::SubjectContext>) -> bool {
        if self.allowed_roles.is_empty() {
            return true;
        }
        let Some(ctx) = subject else {
            return false;
        };
        ctx.roles()
            .iter()
            .any(|role| self.allowed_roles.iter().any(|allowed| allowed == role))
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DataPolicy {
    pub(crate) collections: Vec<DataCollectionPolicy>,
    pub(crate) declassifications: Vec<DataDeclassificationPolicy>,
    pub(crate) transactions: bool,
    pub(crate) max_tx_ops: usize,
    pub(crate) max_record_bytes: usize,
    pub(crate) max_query_limit: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Database {
    resources: Vec<Resource>,
    operations: Vec<Operation>,
    isolation: Isolation,
}

#[derive(Deserialize)]
enum Resource {
    #[serde(rename = "orders")]
    Orders,
}
#[derive(Deserialize)]
enum Operation {
    #[serde(rename = "read")]
    Read,
}
#[derive(Deserialize)]
enum Isolation {
    #[serde(rename = "tenant")]
    Tenant,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTokenIssuer {
    name: String,
    ttl_seconds: u64,
    allowed_roles: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenIssuerPolicy {
    pub name: String,
    pub ttl_seconds: u64,
    pub allowed_roles: Vec<String>,
}

impl TokenIssuerPolicy {
    pub fn allows_role(&self, role: &str) -> bool {
        self.allowed_roles.iter().any(|r| r == role)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecrets {
    #[serde(default)]
    operations: Vec<String>,
    #[serde(default)]
    password_auth: bool,
    #[serde(default)]
    token_issuers: Vec<RawTokenIssuer>,
    isolation: Isolation,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum IdentityField {
    Subject,
    Roles,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIdentity {
    read: Vec<IdentityField>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct IdentityPolicy {
    pub(crate) read_subject: bool,
    pub(crate) read_roles: bool,
}

fn default_clock_resolution_ms() -> u64 {
    1000
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClock {
    #[serde(default = "default_clock_resolution_ms")]
    resolution_ms: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ClockPolicy {
    pub(crate) enabled: bool,
    pub(crate) resolution_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FlowSourceSpec {
    Public,
    TenantOrders,
    TenantStorage,
    TenantData,
    SecretDerived,
    Declassified(String),
}

impl<'de> serde::Deserialize<'de> for FlowSourceSpec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct FlowSourceSpecVisitor;

        impl<'de> serde::de::Visitor<'de> for FlowSourceSpecVisitor {
            type Value = FlowSourceSpec;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(
                    "one of 'public', 'tenant_orders', 'tenant_storage', 'tenant_data', \
                     'secret_derived', 'declassified:<rule>', or { declassified: <rule> }",
                )
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match v {
                    "public" => Ok(FlowSourceSpec::Public),
                    "tenant_orders" => Ok(FlowSourceSpec::TenantOrders),
                    "tenant_storage" => Ok(FlowSourceSpec::TenantStorage),
                    "tenant_data" => Ok(FlowSourceSpec::TenantData),
                    "secret_derived" => Ok(FlowSourceSpec::SecretDerived),
                    other => {
                        if let Some(rule) = other.strip_prefix("declassified:")
                            && !rule.is_empty()
                        {
                            return Ok(FlowSourceSpec::Declassified(rule.to_owned()));
                        }
                        Err(E::unknown_variant(
                            other,
                            &[
                                "public",
                                "tenant_orders",
                                "tenant_storage",
                                "tenant_data",
                                "secret_derived",
                                "declassified:<rule>",
                            ],
                        ))
                    }
                }
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut rule: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key != "declassified" {
                        return Err(serde::de::Error::unknown_field(&key, &["declassified"]));
                    }
                    if rule.is_some() {
                        return Err(serde::de::Error::duplicate_field("declassified"));
                    }
                    rule = Some(map.next_value::<String>()?);
                }
                let rule = rule.ok_or_else(|| serde::de::Error::missing_field("declassified"))?;
                Ok(FlowSourceSpec::Declassified(rule))
            }
        }

        deserializer.deserialize_any(FlowSourceSpecVisitor)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecipientSpec {
    Tenant,
    Service { name: String },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkOperation {
    name: String,
    recipient: RecipientSpec,
    destination: String,
    operation: String,
    purpose: String,
    #[serde(default = "default_max_response_bytes")]
    max_response_bytes: usize,
    #[serde(default = "default_allow_sources")]
    allow_sources: Vec<FlowSourceSpec>,
}

fn default_max_response_bytes() -> usize {
    MAX_IO_BYTES
}

fn default_allow_sources() -> Vec<FlowSourceSpec> {
    vec![FlowSourceSpec::Public]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetwork {
    operations: Vec<RawNetworkOperation>,
    max_calls: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum StorageOp {
    Read,
    Write,
    Delete,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorage {
    operations: Vec<StorageOp>,
    isolation: Isolation,
    max_bytes: usize,
    #[serde(default)]
    max_object_bytes: Option<usize>,
    #[serde(default)]
    write_roles: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Patch => "PATCH",
        }
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "DELETE" => Some(Self::Delete),
            "PATCH" => Some(Self::Patch),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum HttpRouteAuth {
    #[default]
    Public,
    Optional,
    Required,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttpRoute {
    method: HttpMethod,
    path: String,
    #[serde(default)]
    auth: HttpRouteAuth,
    #[serde(default)]
    required_roles: Vec<String>,
    #[serde(default)]
    allow_sources: Vec<FlowSourceSpec>,
}

fn default_http_io_bytes() -> usize {
    16384
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttp {
    routes: Vec<RawHttpRoute>,
    #[serde(default = "default_http_io_bytes")]
    max_request_bytes: usize,
    #[serde(default = "default_http_io_bytes")]
    max_response_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpRoutePolicy {
    pub method: HttpMethod,
    pub path: String,
    pub auth: HttpRouteAuth,
    pub required_roles: Vec<String>,
    pub allow_sources: Vec<FlowSourceSpec>,
}

impl HttpRoutePolicy {
    pub fn matches(&self, method: HttpMethod, actual_path: &str) -> bool {
        if self.method != method {
            return false;
        }
        let pattern_segs: Vec<&str> = self.path.split('/').collect();
        let actual_segs: Vec<&str> = actual_path.split('/').collect();
        if pattern_segs.len() != actual_segs.len() {
            return false;
        }
        for (pat, act) in pattern_segs.iter().zip(actual_segs.iter()) {
            if pat.starts_with('{') && pat.ends_with('}') && pat.len() > 2 {
                if act.is_empty() {
                    return false;
                }
            } else if pat != act {
                return false;
            }
        }
        true
    }

    /// Number of non-parameter literal segments in the route pattern.
    /// Higher specificity routes (e.g. `/api/articles/feed`) always win over parameterized
    /// routes (e.g. `/api/articles/{slug}`), preventing order-dependent auth downgrade.
    pub fn literal_segments(&self) -> usize {
        self.path
            .split('/')
            .filter(|seg| !(seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2))
            .count()
    }

    /// Host-enforced HTTP route RBAC check (ADR 0011).
    pub fn allows_roles(&self, roles: &[String]) -> bool {
        if self.required_roles.is_empty() {
            return true;
        }
        roles
            .iter()
            .any(|role| self.required_roles.iter().any(|req| req == role))
    }

    /// Host-enforced M1 information-flow check for HTTP response delivery (#14).
    /// When `allow_sources` is non-empty, every accumulated provenance source on the request
    /// Grant must be explicitly permitted before the staged HTTP response may be delivered.
    pub fn allows_response_source(&self, tenant: &str, source: &FlowSource) -> bool {
        if self.allow_sources.is_empty() {
            return true;
        }
        allows_flow_sources(&self.allow_sources, tenant, source)
    }
}

pub(crate) fn allows_flow_sources(
    allow_sources: &[FlowSourceSpec],
    tenant: &str,
    source: &FlowSource,
) -> bool {
    match source {
        FlowSource::PublicInput => allow_sources.contains(&FlowSourceSpec::Public),
        FlowSource::TenantData {
            tenant: src_tenant,
            resource,
        } => {
            src_tenant == tenant
                && match resource.as_str() {
                    "orders" => allow_sources.contains(&FlowSourceSpec::TenantOrders),
                    "storage" => allow_sources.contains(&FlowSourceSpec::TenantStorage),
                    other if other.starts_with("data:") => {
                        allow_sources.contains(&FlowSourceSpec::TenantData)
                    }
                    _ => false,
                }
        }
        FlowSource::SecretDerived {
            tenant: src_tenant, ..
        } => src_tenant == tenant && allow_sources.contains(&FlowSourceSpec::SecretDerived),
        FlowSource::Declassified {
            tenant: src_tenant,
            rule,
        } => {
            src_tenant == tenant
                && allow_sources
                    .iter()
                    .any(|spec| matches!(spec, FlowSourceSpec::Declassified(r) if r == rule))
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct HttpPolicy {
    pub(crate) routes: Vec<HttpRoutePolicy>,
    pub(crate) max_request_bytes: usize,
    pub(crate) max_response_bytes: usize,
}

fn valid_http_route_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 256
        || !path.starts_with('/')
        || path.contains("..")
        || path
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || matches!(b, b'?' | b'#'))
    {
        return false;
    }
    if path == "/" {
        return true;
    }
    if path.ends_with('/') {
        return false;
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() {
            return false;
        }
        if seg.starts_with('{') || seg.ends_with('}') {
            if !(seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2) {
                return false;
            }
            let param = &seg[1..seg.len() - 1];
            if !valid_identifier(param) {
                return false;
            }
        } else if seg.bytes().any(|b| matches!(b, b'{' | b'}')) {
            return false;
        }
    }
    true
}

#[derive(Clone, Debug)]
pub struct NetworkOperationPolicy {
    pub name: String,
    pub recipient: RecipientSpec,
    pub destination: String,
    pub operation: String,
    pub purpose: String,
    pub max_response_bytes: usize,
    pub allow_sources: Vec<FlowSourceSpec>,
}

impl NetworkOperationPolicy {
    pub fn sink_for_tenant(&self, tenant: &str) -> Sink {
        let recipient = match &self.recipient {
            RecipientSpec::Tenant => Recipient::Tenant(tenant.to_owned()),
            RecipientSpec::Service { name } => Recipient::Service(name.clone()),
        };
        Sink {
            recipient,
            destination: self.destination.clone(),
            operation: self.operation.clone(),
            purpose: self.purpose.clone(),
        }
    }

    pub fn allows_source(&self, tenant: &str, source: &FlowSource) -> bool {
        allows_flow_sources(&self.allow_sources, tenant, source)
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SecretsPolicy {
    pub(crate) operations: BTreeSet<String>,
    pub(crate) password_auth: bool,
    pub(crate) token_issuers: Vec<TokenIssuerPolicy>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct NetworkPolicy {
    pub(crate) operations: Vec<NetworkOperationPolicy>,
    pub(crate) max_calls: u32,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct StoragePolicy {
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) delete: bool,
    pub(crate) max_bytes: usize,
    pub(crate) max_object_bytes: usize,
    pub(crate) write_roles: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Budget {
    pub(crate) memory_pages: usize,
    pub(crate) fuel: u64,
    pub(crate) host_calls: u32,
    #[serde(default = "default_timeout")]
    pub(crate) timeout_ms: u64,
    #[serde(default)]
    pub(crate) isolate: bool,
}

fn default_timeout() -> u64 {
    5000
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

pub struct Manifest {
    application: String,
    pub(crate) read_orders: bool,
    pub(crate) data: DataPolicy,
    pub(crate) secrets: SecretsPolicy,
    pub(crate) network: NetworkPolicy,
    pub(crate) storage: StoragePolicy,
    pub(crate) http: HttpPolicy,
    pub(crate) identity: IdentityPolicy,
    pub(crate) clock: ClockPolicy,
    kernel: Kernel,
    pub(crate) compute: Budget,
}

impl Manifest {
    pub fn application(&self) -> &str {
        &self.application
    }
    pub fn reads_orders(&self) -> bool {
        self.read_orders
    }
    pub fn uses_data(&self) -> bool {
        !self.data.collections.is_empty()
    }
    pub fn data_collection(&self, name: &str) -> Option<&DataCollectionPolicy> {
        self.data.collections.iter().find(|c| c.name == name)
    }
    pub fn data_allows_any(&self, op: DataOp) -> bool {
        self.data.collections.iter().any(|c| c.allows(op))
    }
    pub fn uses_data_declassify(&self) -> bool {
        !self.data.declassifications.is_empty()
    }
    pub fn data_declassification(&self, name: &str) -> Option<&DataDeclassificationPolicy> {
        self.data.declassifications.iter().find(|d| d.name == name)
    }
    pub fn uses_data_tx(&self) -> bool {
        self.data.transactions
    }
    pub fn data_max_tx_ops(&self) -> usize {
        self.data.max_tx_ops
    }
    pub fn data_max_record_bytes(&self) -> usize {
        self.data.max_record_bytes
    }
    pub fn data_max_query_limit(&self) -> usize {
        self.data.max_query_limit
    }
    pub fn uses_secret_mac(&self) -> bool {
        !self.secrets.operations.is_empty()
    }
    pub fn secrets_password_auth(&self) -> bool {
        self.secrets.password_auth
    }
    pub fn uses_token_issuers(&self) -> bool {
        !self.secrets.token_issuers.is_empty()
    }
    pub fn token_issuer(&self, name: &str) -> Option<&TokenIssuerPolicy> {
        self.secrets
            .token_issuers
            .iter()
            .find(|issuer| issuer.name == name)
    }
    pub fn uses_secrets(&self) -> bool {
        self.uses_secret_mac() || self.secrets_password_auth() || self.uses_token_issuers()
    }
    pub fn allows_secret_op(&self, op: &str) -> bool {
        self.secrets.operations.contains(op)
    }
    pub fn uses_network(&self) -> bool {
        !self.network.operations.is_empty()
    }
    pub fn network_operation(&self, name: &str) -> Option<&NetworkOperationPolicy> {
        self.network.operations.iter().find(|op| op.name == name)
    }
    pub fn network_max_calls(&self) -> u32 {
        self.network.max_calls
    }
    pub fn storage_read(&self) -> bool {
        self.storage.read
    }
    pub fn storage_write(&self) -> bool {
        self.storage.write
    }
    pub fn storage_delete(&self) -> bool {
        self.storage.delete
    }
    pub fn uses_storage(&self) -> bool {
        self.storage.read || self.storage.write || self.storage.delete
    }
    pub fn storage_max_bytes(&self) -> usize {
        self.storage.max_bytes
    }
    pub fn storage_max_object_bytes(&self) -> usize {
        self.storage.max_object_bytes
    }
    pub fn storage_write_roles(&self) -> &[String] {
        &self.storage.write_roles
    }
    pub fn storage_allows_write_subject(
        &self,
        subject: Option<&crate::identity::SubjectContext>,
    ) -> bool {
        if self.storage.write_roles.is_empty() {
            return true;
        }
        let Some(ctx) = subject else {
            return false;
        };
        ctx.roles().iter().any(|role| {
            self.storage
                .write_roles
                .iter()
                .any(|allowed| allowed == role)
        })
    }
    pub fn uses_http(&self) -> bool {
        !self.http.routes.is_empty()
    }
    pub fn http_routes(&self) -> &[HttpRoutePolicy] {
        &self.http.routes
    }
    pub fn http_route_policy(&self, method: HttpMethod, path: &str) -> Option<&HttpRoutePolicy> {
        let mut best: Option<(&HttpRoutePolicy, usize)> = None;
        for route in &self.http.routes {
            if route.matches(method, path) {
                let spec = route.literal_segments();
                if best.is_none_or(|(_, best_spec)| spec > best_spec) {
                    best = Some((route, spec));
                }
            }
        }
        best.map(|(route, _)| route)
    }
    pub fn http_allows(&self, method: HttpMethod, path: &str) -> bool {
        self.http_route_policy(method, path).is_some()
    }
    pub fn http_max_request_bytes(&self) -> usize {
        self.http.max_request_bytes
    }
    pub fn http_max_response_bytes(&self) -> usize {
        self.http.max_response_bytes
    }
    pub fn identity_read_subject(&self) -> bool {
        self.identity.read_subject
    }
    pub fn identity_read_roles(&self) -> bool {
        self.identity.read_roles
    }
    pub fn uses_identity(&self) -> bool {
        self.identity.read_subject || self.identity.read_roles
    }
    pub fn uses_clock(&self) -> bool {
        self.clock.enabled
    }
    pub fn clock_resolution_ms(&self) -> u64 {
        self.clock.resolution_ms
    }
    pub fn allocation_stats(&self) -> bool {
        self.kernel.allocation_stats
    }
    pub fn tcp_loopback(&self) -> bool {
        self.kernel.tcp_loopback
    }
    pub fn virtio_fs(&self) -> bool {
        self.kernel.virtio_fs
    }
    pub fn requires_worker(&self) -> bool {
        self.compute.isolate
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.compute.timeout_ms)
    }

    pub fn parse(yaml: &str) -> Result<Self> {
        let policy: RawManifest = serde_yaml_ng::from_str(yaml)?;
        ensure!(
            !policy.application.trim().is_empty(),
            "missing application name"
        );
        let budget = &policy.capabilities.compute;
        ensure!(
            (1..=2048).contains(&budget.memory_pages),
            "invalid memory_pages"
        );
        ensure!((1..=100_000_000).contains(&budget.fuel), "invalid fuel");
        ensure!(budget.host_calls <= 10000, "invalid host_calls");
        ensure!(
            (1..=60000).contains(&budget.timeout_ms),
            "invalid timeout_ms"
        );

        let read_orders = policy.capabilities.database.is_some_and(|db| {
            matches!(db.isolation, Isolation::Tenant)
                && db.resources.iter().any(|r| matches!(r, Resource::Orders))
                && db.operations.iter().any(|op| matches!(op, Operation::Read))
        });
        ensure!(
            !read_orders || cfg!(feature = "orders"),
            "orders component unavailable"
        );

        let mut data = DataPolicy::default();
        if let Some(raw) = policy.capabilities.data {
            ensure!(
                matches!(raw.isolation, Isolation::Tenant),
                "invalid data isolation"
            );
            ensure!(
                !raw.collections.is_empty() && raw.collections.len() <= MAX_DATA_COLLECTIONS,
                "invalid data collections"
            );
            ensure!(
                (1..=MAX_DATA_RECORD_BYTES).contains(&raw.max_record_bytes),
                "invalid data max_record_bytes"
            );
            ensure!(
                (1..=MAX_DATA_QUERY_LIMIT).contains(&raw.max_query_limit),
                "invalid data max_query_limit"
            );
            let mut seen_cols = BTreeSet::new();
            for col in raw.collections {
                ensure!(valid_identifier(&col.name), "invalid data collection name");
                ensure!(
                    seen_cols.insert(col.name.clone()),
                    "duplicate data collection name"
                );
                ensure!(
                    !col.operations.is_empty(),
                    "data collection must authorize at least one operation"
                );
                let operations: BTreeSet<DataOp> = col.operations.into_iter().collect();
                let mut unique_fields = Vec::with_capacity(col.unique_fields.len());
                for field in col.unique_fields {
                    ensure!(valid_identifier(&field), "invalid data unique field name");
                    if !unique_fields.contains(&field) {
                        unique_fields.push(field);
                    }
                }
                let mut filter_fields = Vec::with_capacity(col.filter_fields.len());
                for field in col.filter_fields {
                    ensure!(valid_identifier(&field), "invalid data filter field name");
                    if !filter_fields.contains(&field) {
                        filter_fields.push(field);
                    }
                }
                ensure!(
                    col.allowed_roles.len() <= 16,
                    "too many data collection allowed_roles"
                );
                let mut allowed_roles = Vec::with_capacity(col.allowed_roles.len());
                for role in col.allowed_roles {
                    ensure!(
                        crate::identity::valid_role_name(&role),
                        "invalid data collection role name"
                    );
                    if !allowed_roles.contains(&role) {
                        allowed_roles.push(role);
                    }
                }
                ensure!(
                    col.readable_fields.len() <= 64,
                    "too many data collection readable_fields"
                );
                let mut readable_fields = Vec::with_capacity(col.readable_fields.len());
                for field in col.readable_fields {
                    ensure!(valid_identifier(&field), "invalid data readable field name");
                    if !readable_fields.contains(&field) {
                        readable_fields.push(field);
                    }
                }
                if !readable_fields.is_empty() {
                    for ff in &filter_fields {
                        ensure!(
                            readable_fields.contains(ff),
                            "data filter_field must be included in readable_fields"
                        );
                    }
                }
                data.collections.push(DataCollectionPolicy {
                    name: col.name,
                    operations,
                    unique_fields,
                    filter_fields,
                    owner_scoped: col.owner_scoped,
                    allowed_roles,
                    readable_fields,
                });
            }
            ensure!(
                raw.declassifications.len() <= 32,
                "too many data declassifications"
            );
            let mut seen_declass = BTreeSet::new();
            for rule in raw.declassifications {
                ensure!(
                    valid_identifier(&rule.name),
                    "invalid data declassification name"
                );
                ensure!(
                    seen_declass.insert(rule.name.clone()),
                    "duplicate data declassification name"
                );
                ensure!(
                    rule.from_collection != rule.to_collection,
                    "data declassification from_collection and to_collection must differ"
                );
                ensure!(
                    data.collections
                        .iter()
                        .any(|c| c.name == rule.from_collection),
                    "data declassification from_collection not declared"
                );
                let to_col = data
                    .collections
                    .iter()
                    .find(|c| c.name == rule.to_collection)
                    .ok_or_else(|| {
                        anyhow::anyhow!("data declassification to_collection not declared")
                    })?;
                ensure!(
                    !rule.allowed_fields.is_empty() && rule.allowed_fields.len() <= 64,
                    "invalid data declassification allowed_fields"
                );
                let mut allowed_fields = Vec::with_capacity(rule.allowed_fields.len());
                for field in rule.allowed_fields {
                    ensure!(
                        valid_identifier(&field),
                        "invalid data declassification field name"
                    );
                    if !to_col.readable_fields.is_empty() {
                        ensure!(
                            to_col.readable_fields.contains(&field),
                            "data declassification allowed_field must be subset of to_collection readable_fields"
                        );
                    }
                    if !allowed_fields.contains(&field) {
                        allowed_fields.push(field);
                    }
                }
                ensure!(
                    rule.required_roles.len() <= 16,
                    "too many data declassification required_roles"
                );
                let mut required_roles = Vec::with_capacity(rule.required_roles.len());
                for role in rule.required_roles {
                    ensure!(
                        crate::identity::valid_role_name(&role),
                        "invalid data declassification role name"
                    );
                    if !required_roles.contains(&role) {
                        required_roles.push(role);
                    }
                }
                data.declassifications.push(DataDeclassificationPolicy {
                    name: rule.name,
                    from_collection: rule.from_collection,
                    to_collection: rule.to_collection,
                    allowed_fields,
                    required_roles,
                });
            }
            ensure!(
                (1..=MAX_DATA_TX_OPS).contains(&raw.max_tx_ops),
                "invalid data max_tx_ops"
            );
            data.transactions = raw.transactions;
            data.max_tx_ops = raw.max_tx_ops;
            data.max_record_bytes = raw.max_record_bytes;
            data.max_query_limit = raw.max_query_limit;
        }
        ensure!(
            data.collections.is_empty() || cfg!(all(feature = "data", not(target_os = "hermit"))),
            "data component unavailable"
        );

        let mut secrets = SecretsPolicy::default();
        if let Some(raw) = policy.capabilities.secrets {
            ensure!(
                matches!(raw.isolation, Isolation::Tenant),
                "invalid secrets isolation"
            );
            for op in raw.operations {
                ensure!(valid_identifier(&op), "invalid secret operation name");
                secrets.operations.insert(op);
            }
            secrets.password_auth = raw.password_auth;
            let mut seen_issuers = BTreeSet::new();
            for issuer in raw.token_issuers {
                ensure!(valid_identifier(&issuer.name), "invalid token issuer name");
                ensure!(
                    seen_issuers.insert(issuer.name.clone()),
                    "duplicate token issuer name"
                );
                ensure!(
                    (1..=30 * 86_400).contains(&issuer.ttl_seconds),
                    "invalid token issuer ttl_seconds"
                );
                ensure!(
                    !issuer.allowed_roles.is_empty() && issuer.allowed_roles.len() <= 32,
                    "invalid token issuer allowed_roles"
                );
                let mut roles = Vec::with_capacity(issuer.allowed_roles.len());
                for role in issuer.allowed_roles {
                    ensure!(valid_identifier(&role), "invalid token issuer role name");
                    if !roles.contains(&role) {
                        roles.push(role);
                    }
                }
                secrets.token_issuers.push(TokenIssuerPolicy {
                    name: issuer.name,
                    ttl_seconds: issuer.ttl_seconds,
                    allowed_roles: roles,
                });
            }
        }
        let secrets_enabled = !secrets.operations.is_empty()
            || secrets.password_auth
            || !secrets.token_issuers.is_empty();
        ensure!(
            !secrets_enabled || cfg!(feature = "secrets"),
            "secrets component unavailable"
        );

        let mut network = NetworkPolicy::default();
        if let Some(raw) = policy.capabilities.network {
            ensure!(raw.max_calls <= 1000, "invalid network max_calls");
            let mut seen = BTreeSet::new();
            for op in raw.operations {
                ensure!(valid_identifier(&op.name), "invalid network operation name");
                ensure!(
                    seen.insert(op.name.clone()),
                    "duplicate network operation name"
                );
                if let RecipientSpec::Service { ref name } = op.recipient {
                    ensure!(!name.trim().is_empty(), "missing service recipient name");
                }
                ensure!(
                    !op.destination.trim().is_empty(),
                    "missing network destination"
                );
                ensure!(!op.operation.trim().is_empty(), "missing network operation");
                ensure!(!op.purpose.trim().is_empty(), "missing network purpose");
                ensure!(
                    (1..=MAX_IO_BYTES).contains(&op.max_response_bytes),
                    "invalid network max_response_bytes"
                );
                for src in &op.allow_sources {
                    if let FlowSourceSpec::Declassified(rule) = src {
                        ensure!(
                            valid_identifier(rule),
                            "invalid declassified flow source rule name"
                        );
                        ensure!(
                            data.declassifications.iter().any(|d| d.name == *rule),
                            "undeclared data declassification rule in network allow_sources"
                        );
                    }
                }
                network.operations.push(NetworkOperationPolicy {
                    name: op.name,
                    recipient: op.recipient,
                    destination: op.destination,
                    operation: op.operation,
                    purpose: op.purpose,
                    max_response_bytes: op.max_response_bytes,
                    allow_sources: op.allow_sources,
                });
            }
            if !network.operations.is_empty() {
                network.max_calls = raw.max_calls;
            }
        }
        ensure!(
            network.operations.is_empty() || cfg!(feature = "network"),
            "network component unavailable"
        );

        let mut storage = StoragePolicy::default();
        if let Some(raw) = policy.capabilities.storage {
            ensure!(
                matches!(raw.isolation, Isolation::Tenant),
                "invalid storage isolation"
            );
            ensure!(
                (1..=16 * 1024 * 1024).contains(&raw.max_bytes),
                "invalid storage max_bytes"
            );
            let max_object_bytes = raw
                .max_object_bytes
                .unwrap_or_else(|| raw.max_bytes.min(MAX_IO_BYTES));
            ensure!(
                (1..=MAX_STORAGE_OBJECT_BYTES).contains(&max_object_bytes)
                    && max_object_bytes <= raw.max_bytes,
                "invalid storage max_object_bytes"
            );
            ensure!(raw.write_roles.len() <= 16, "too many storage write_roles");
            let mut write_roles = Vec::with_capacity(raw.write_roles.len());
            for role in raw.write_roles {
                ensure!(
                    crate::identity::valid_role_name(&role),
                    "invalid storage write role name"
                );
                if !write_roles.contains(&role) {
                    write_roles.push(role);
                }
            }
            let read = raw.operations.contains(&StorageOp::Read);
            let write = raw.operations.contains(&StorageOp::Write);
            let delete = raw.operations.contains(&StorageOp::Delete);
            if read || write || delete {
                storage = StoragePolicy {
                    read,
                    write,
                    delete,
                    max_bytes: raw.max_bytes,
                    max_object_bytes,
                    write_roles,
                };
            }
        }
        ensure!(
            !(storage.read || storage.write || storage.delete) || cfg!(feature = "storage"),
            "storage component unavailable"
        );

        let mut http = HttpPolicy::default();
        if let Some(raw) = policy.capabilities.http {
            ensure!(
                !raw.routes.is_empty() && raw.routes.len() <= MAX_HTTP_ROUTES,
                "invalid http routes"
            );
            ensure!(
                (1..=MAX_HTTP_IO_BYTES).contains(&raw.max_request_bytes),
                "invalid http max_request_bytes"
            );
            ensure!(
                (1..=MAX_HTTP_IO_BYTES).contains(&raw.max_response_bytes),
                "invalid http max_response_bytes"
            );
            let mut seen = BTreeSet::new();
            for route in raw.routes {
                ensure!(
                    valid_http_route_path(&route.path),
                    "invalid http route path"
                );
                ensure!(
                    seen.insert((route.method, route.path.clone())),
                    "duplicate http route"
                );
                ensure!(
                    route.required_roles.len() <= 16,
                    "too many http route required_roles"
                );
                if !route.required_roles.is_empty() {
                    ensure!(
                        route.auth == HttpRouteAuth::Required,
                        "http route required_roles requires auth: required"
                    );
                }
                let mut required_roles = Vec::with_capacity(route.required_roles.len());
                for role in route.required_roles {
                    ensure!(
                        crate::identity::valid_role_name(&role),
                        "invalid http route required role name"
                    );
                    if !required_roles.contains(&role) {
                        required_roles.push(role);
                    }
                }
                ensure!(
                    route.allow_sources.len() <= 16,
                    "too many http route allow_sources"
                );
                for src in &route.allow_sources {
                    if let FlowSourceSpec::Declassified(rule_name) = src {
                        ensure!(
                            data.declassifications.iter().any(|d| d.name == *rule_name),
                            "http route references undeclared declassification rule '{rule_name}'"
                        );
                    }
                }
                http.routes.push(HttpRoutePolicy {
                    method: route.method,
                    path: route.path,
                    auth: route.auth,
                    required_roles,
                    allow_sources: route.allow_sources,
                });
            }
            http.max_request_bytes = raw.max_request_bytes;
            http.max_response_bytes = raw.max_response_bytes;
        }
        ensure!(
            http.routes.is_empty() || cfg!(feature = "http"),
            "http component unavailable"
        );

        let mut identity = IdentityPolicy::default();
        if let Some(raw) = policy.capabilities.identity {
            let read_subject = raw.read.contains(&IdentityField::Subject);
            let read_roles = raw.read.contains(&IdentityField::Roles);
            identity = IdentityPolicy {
                read_subject,
                read_roles,
            };
        }

        let mut clock = ClockPolicy::default();
        if let Some(raw) = policy.capabilities.clock {
            ensure!(
                (100..=60_000).contains(&raw.resolution_ms),
                "invalid clock resolution_ms"
            );
            clock = ClockPolicy {
                enabled: true,
                resolution_ms: raw.resolution_ms,
            };
        }

        Ok(Self {
            application: policy.application,
            kernel: policy.kernel,
            read_orders,
            data,
            secrets,
            network,
            storage,
            http,
            identity,
            clock,
            compute: policy.capabilities.compute,
        })
    }
}
