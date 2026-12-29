#[cfg(not(target_os = "hermit"))]
pub mod audit;
#[cfg(not(target_os = "hermit"))]
pub mod isolation;
#[cfg(not(target_os = "hermit"))]
pub mod release;
#[cfg(not(target_os = "hermit"))]
pub mod worker;

pub mod abi;
pub mod clock;
#[cfg(all(feature = "data", not(target_os = "hermit")))]
pub mod data;
pub mod defense;
pub mod delegation;
pub mod flow;
mod grant;
pub mod hash;
#[cfg(feature = "http")]
pub mod http;
pub mod identity;
#[cfg(feature = "storage")]
pub mod migration;
pub mod model;
#[cfg(feature = "network")]
pub mod network;
#[cfg(all(
    feature = "orders",
    feature = "secrets",
    feature = "network",
    feature = "storage"
))]
pub mod parity;
mod policy;
mod runtime;
#[cfg(feature = "secrets")]
pub mod secret;
#[cfg(feature = "storage")]
pub mod storage;

#[cfg(all(feature = "data", not(target_os = "hermit")))]
pub use data::{
    DataBackend, DataDeleteOutcome, DataTxOutcome, DataWriteOutcome, MemoryDataBackend,
    SqliteDataBackend,
};
pub use grant::{Grant, Order, OrderStore};
#[cfg(feature = "http")]
pub use http::{
    HttpAuditRecord, HttpAuditSink, HttpRequest, HttpResponse, HttpRunStats, MemoryHttpAuditSink,
};
pub use policy::{
    DataCollectionPolicy, DataDeclassificationPolicy, DataOp, FlowSourceSpec, HttpMethod,
    HttpRouteAuth, HttpRoutePolicy, MAX_DATA_QUERY_LIMIT, MAX_DATA_RECORD_BYTES, MAX_DATA_TX_OPS,
    MAX_HTTP_IO_BYTES, MAX_IO_BYTES, MAX_STORAGE_OBJECT_BYTES, Manifest, NetworkOperationPolicy,
    RecipientSpec, TokenIssuerPolicy,
};
pub use runtime::RunMetrics;

use anyhow::{Result, ensure};
use runtime::{HostOps, execute, execute_with_metrics};
pub const MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;

/// Local execution diagnostics combining runtime fuel/memory usage with host call count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunStats {
    pub value: i64,
    pub fuel_consumed: u64,
    pub memory_bytes: usize,
    pub host_calls_used: u32,
}

#[allow(dead_code)]
struct GrantHost<'a>(&'a Grant<'a>);

impl HostOps for GrantHost<'_> {
    #[cfg(feature = "orders")]
    fn read_order(&mut self, id: i32) -> Result<i64> {
        self.0.read_order(id)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_get(&mut self, col: &str, id: &str) -> Result<Option<Vec<u8>>> {
        self.0.data_get(col, id)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_insert(&mut self, col: &str, id: &str, doc: &[u8]) -> Result<i32> {
        self.0.data_insert(col, id, doc)?.to_abi_code()
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_update(
        &mut self,
        col: &str,
        id: &str,
        expected_version: u64,
        doc: &[u8],
    ) -> Result<i32> {
        self.0
            .data_update(col, id, expected_version, doc)?
            .to_abi_code()
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_delete(&mut self, col: &str, id: &str) -> Result<i32> {
        Ok(self.0.data_delete(col, id)?.to_abi_code())
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_query(
        &mut self,
        col: &str,
        filter: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<u8>> {
        self.0.data_query(col, filter, limit, offset)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_declassify(&mut self, rule: &str, id: &str) -> Result<Option<Vec<u8>>> {
        self.0.data_declassify(rule, id)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_tx(&mut self, ops_json: &[u8]) -> Result<i32> {
        self.0.data_tx(ops_json)?.to_abi_code()
    }

    #[cfg(feature = "secrets")]
    fn secret_mac(&mut self, op: &str, msg: &[u8]) -> Result<[u8; secret::MAC_BYTES]> {
        self.0.secret_mac(op, msg)
    }

    #[cfg(feature = "secrets")]
    fn secret_password_hash(&mut self, password: &[u8]) -> Result<String> {
        self.0.secret_password_hash(password)
    }

    #[cfg(feature = "secrets")]
    fn secret_password_verify(&mut self, password: &[u8], stored_hash: &str) -> Result<bool> {
        self.0.secret_password_verify(password, stored_hash)
    }

    #[cfg(feature = "secrets")]
    fn secret_token_issue(
        &mut self,
        issuer: &str,
        subject: &str,
        roles_csv: &str,
    ) -> Result<String> {
        self.0.secret_token_issue(issuer, subject, roles_csv)
    }

    #[cfg(feature = "network")]
    fn network_call(&mut self, op: &str, req: &[u8]) -> Result<Vec<u8>> {
        self.0.network_call(op, req)
    }

    #[cfg(feature = "storage")]
    fn storage_get(&mut self, key: &str) -> Result<Option<Vec<u8>>> {
        self.0.storage_get(key)
    }

    #[cfg(feature = "storage")]
    fn storage_put(&mut self, key: &str, val: &[u8]) -> Result<u64> {
        self.0.storage_put(key, val)
    }

    #[cfg(feature = "storage")]
    fn storage_delete(&mut self, key: &str) -> Result<bool> {
        self.0.storage_delete(key)
    }

    fn identity_subject(&mut self) -> Result<Vec<u8>> {
        self.0.identity_subject()
    }

    fn identity_roles(&mut self) -> Result<Vec<u8>> {
        self.0.identity_roles()
    }

    fn clock_now_ms(&mut self) -> Result<i64> {
        self.0.clock_now_ms()
    }
}

#[cfg(feature = "http")]
struct HttpGrantHost<'a> {
    grant: &'a Grant<'a>,
    exchange: http::HttpExchange,
}

#[cfg(feature = "http")]
impl HostOps for HttpGrantHost<'_> {
    #[cfg(feature = "orders")]
    fn read_order(&mut self, id: i32) -> Result<i64> {
        self.grant.read_order(id)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_get(&mut self, col: &str, id: &str) -> Result<Option<Vec<u8>>> {
        self.grant.data_get(col, id)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_insert(&mut self, col: &str, id: &str, doc: &[u8]) -> Result<i32> {
        self.grant.data_insert(col, id, doc)?.to_abi_code()
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_update(
        &mut self,
        col: &str,
        id: &str,
        expected_version: u64,
        doc: &[u8],
    ) -> Result<i32> {
        self.grant
            .data_update(col, id, expected_version, doc)?
            .to_abi_code()
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_delete(&mut self, col: &str, id: &str) -> Result<i32> {
        Ok(self.grant.data_delete(col, id)?.to_abi_code())
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_query(
        &mut self,
        col: &str,
        filter: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<u8>> {
        self.grant.data_query(col, filter, limit, offset)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_declassify(&mut self, rule: &str, id: &str) -> Result<Option<Vec<u8>>> {
        self.grant.data_declassify(rule, id)
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_tx(&mut self, ops_json: &[u8]) -> Result<i32> {
        self.grant.data_tx(ops_json)?.to_abi_code()
    }

    #[cfg(feature = "secrets")]
    fn secret_mac(&mut self, op: &str, msg: &[u8]) -> Result<[u8; secret::MAC_BYTES]> {
        self.grant.secret_mac(op, msg)
    }

    #[cfg(feature = "secrets")]
    fn secret_password_hash(&mut self, password: &[u8]) -> Result<String> {
        self.grant.secret_password_hash(password)
    }

    #[cfg(feature = "secrets")]
    fn secret_password_verify(&mut self, password: &[u8], stored_hash: &str) -> Result<bool> {
        self.grant.secret_password_verify(password, stored_hash)
    }

    #[cfg(feature = "secrets")]
    fn secret_token_issue(
        &mut self,
        issuer: &str,
        subject: &str,
        roles_csv: &str,
    ) -> Result<String> {
        self.grant.secret_token_issue(issuer, subject, roles_csv)
    }

    #[cfg(feature = "network")]
    fn network_call(&mut self, op: &str, req: &[u8]) -> Result<Vec<u8>> {
        self.grant.network_call(op, req)
    }

    #[cfg(feature = "storage")]
    fn storage_get(&mut self, key: &str) -> Result<Option<Vec<u8>>> {
        self.grant.storage_get(key)
    }

    #[cfg(feature = "storage")]
    fn storage_put(&mut self, key: &str, val: &[u8]) -> Result<u64> {
        self.grant.storage_put(key, val)
    }

    #[cfg(feature = "storage")]
    fn storage_delete(&mut self, key: &str) -> Result<bool> {
        self.grant.storage_delete(key)
    }

    fn http_method(&mut self) -> Result<Vec<u8>> {
        self.grant.authorize_http_step()?;
        Ok(self.exchange.method_bytes().to_vec())
    }

    fn http_path(&mut self) -> Result<Vec<u8>> {
        self.grant.authorize_http_step()?;
        Ok(self.exchange.path_bytes().to_vec())
    }

    fn http_query(&mut self) -> Result<Vec<u8>> {
        self.grant.authorize_http_step()?;
        Ok(self.exchange.query_bytes().to_vec())
    }

    fn http_body(&mut self) -> Result<Vec<u8>> {
        self.grant.authorize_http_step()?;
        Ok(self.exchange.body_bytes().to_vec())
    }

    fn http_respond(&mut self, status: i32, body: Vec<u8>) -> Result<()> {
        self.grant.authorize_http_step()?;
        self.exchange.stage_response(status, body)
    }

    fn identity_subject(&mut self) -> Result<Vec<u8>> {
        self.grant.identity_subject()
    }

    fn identity_roles(&mut self) -> Result<Vec<u8>> {
        self.grant.identity_roles()
    }

    fn clock_now_ms(&mut self) -> Result<i64> {
        self.grant.clock_now_ms()
    }
}

impl Grant<'_> {
    pub fn run(&self, wasm: &[u8], id: i32) -> Result<i64> {
        Ok(self.run_with_stats(wasm, id)?.value)
    }

    /// Execute `wasm` under this grant and return both the business result and resource usage
    /// diagnostics (fuel consumed, linear memory size, and delta host calls).
    pub fn run_with_stats(&self, wasm: &[u8], id: i32) -> Result<RunStats> {
        ensure!(
            !self.policy.compute.isolate,
            "isolation requires a worker process"
        );
        self.time_left()?;
        let before_calls = self.host_calls_used();
        let metrics = execute_with_metrics(self.policy, wasm, id, GrantHost(self))?;
        self.time_left()?;
        Ok(RunStats {
            value: metrics.value,
            fuel_consumed: metrics.fuel_consumed,
            memory_bytes: metrics.memory_bytes,
            host_calls_used: self.host_calls_used().saturating_sub(before_calls),
        })
    }

    /// Execute an ABI v3 structured HTTP request against `wasm` under this grant.
    /// Rejects unauthorized routes or oversized bodies before instantiating the guest,
    /// and discards any staged response if execution fails, returns non-zero, or is revoked.
    #[cfg(feature = "http")]
    pub fn handle_http(&self, wasm: &[u8], req: HttpRequest) -> Result<HttpRunStats> {
        ensure!(
            !self.policy.compute.isolate,
            "isolation requires a worker process"
        );
        ensure!(self.policy.uses_http(), "http capability denied");
        let route = self
            .policy
            .http_route_policy(req.method, &req.path)
            .ok_or_else(|| anyhow::anyhow!("http route denied"))?;
        if route.auth == HttpRouteAuth::Required {
            let ctx = self
                .subject()
                .ok_or_else(|| anyhow::anyhow!("http route requires authenticated subject"))?;
            ensure!(route.allows_roles(ctx.roles()), "http route role denied");
        }
        ensure!(
            req.body.len() <= self.policy.http_max_request_bytes(),
            "http request body exceeds policy limit"
        );
        self.time_left()?;
        let before_calls = self.host_calls_used();
        let host = HttpGrantHost {
            grant: self,
            exchange: http::HttpExchange::new(req, self.policy.http_max_response_bytes()),
        };
        let (code, fuel_consumed, memory_bytes, host) =
            runtime::execute_http_with_metrics(self.policy, wasm, host)?;
        ensure!(code == 0, "guest http handler aborted with status {code}");
        self.time_left()?;
        self.check_http_response_flow(route)?;
        let response = host.exchange.take_response()?;
        Ok(HttpRunStats {
            response,
            fuel_consumed,
            memory_bytes,
            host_calls_used: self.host_calls_used().saturating_sub(before_calls),
        })
    }
}

pub fn run(policy: &Manifest, tenant: &str, orders: &[Order], wasm: &[u8], id: i32) -> Result<i64> {
    Grant::new(policy, tenant, orders)?.run(wasm, id)
}

#[allow(dead_code)]
fn _keep_execute_visible() {
    let _ = execute::<GrantHost<'_>>;
}
