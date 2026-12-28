use super::{MAX_MODULE_BYTES, Manifest};
#[cfg(any(
    feature = "secrets",
    feature = "network",
    feature = "storage",
    feature = "data"
))]
use crate::policy::MAX_IO_BYTES;
#[cfg(feature = "secrets")]
use crate::secret::MAC_BYTES;
use anyhow::{Result, ensure};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Trusted host operation dispatcher implemented by in-process `Grant` and the native IPC worker.
pub(crate) trait HostOps {
    #[cfg(feature = "orders")]
    fn read_order(&mut self, id: i32) -> Result<i64>;
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_get(&mut self, _col: &str, _id: &str) -> Result<Option<Vec<u8>>> {
        anyhow::bail!("data primitive unavailable")
    }
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_insert(&mut self, _col: &str, _id: &str, _doc: &[u8]) -> Result<i32> {
        anyhow::bail!("data primitive unavailable")
    }
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_update(
        &mut self,
        _col: &str,
        _id: &str,
        _expected_version: u64,
        _doc: &[u8],
    ) -> Result<i32> {
        anyhow::bail!("data primitive unavailable")
    }
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_delete(&mut self, _col: &str, _id: &str) -> Result<i32> {
        anyhow::bail!("data primitive unavailable")
    }
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_query(
        &mut self,
        _col: &str,
        _filter: &str,
        _limit: usize,
        _offset: usize,
    ) -> Result<Vec<u8>> {
        anyhow::bail!("data primitive unavailable")
    }
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_declassify(&mut self, _rule: &str, _id: &str) -> Result<Option<Vec<u8>>> {
        anyhow::bail!("data declassify unavailable")
    }
    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    fn data_tx(&mut self, _ops_json: &[u8]) -> Result<i32> {
        anyhow::bail!("data tx unavailable")
    }
    #[cfg(feature = "secrets")]
    fn secret_mac(&mut self, op: &str, msg: &[u8]) -> Result<[u8; MAC_BYTES]>;
    #[cfg(feature = "secrets")]
    fn secret_password_hash(&mut self, _password: &[u8]) -> Result<String> {
        anyhow::bail!("password auth unavailable")
    }
    #[cfg(feature = "secrets")]
    fn secret_password_verify(&mut self, _password: &[u8], _stored_hash: &str) -> Result<bool> {
        anyhow::bail!("password auth unavailable")
    }
    #[cfg(feature = "secrets")]
    fn secret_token_issue(
        &mut self,
        _issuer: &str,
        _subject: &str,
        _roles_csv: &str,
    ) -> Result<String> {
        anyhow::bail!("token issuer unavailable")
    }
    #[cfg(feature = "network")]
    fn network_call(&mut self, op: &str, req: &[u8]) -> Result<Vec<u8>>;
    #[cfg(feature = "storage")]
    fn storage_get(&mut self, key: &str) -> Result<Option<Vec<u8>>>;
    #[cfg(feature = "storage")]
    fn storage_put(&mut self, key: &str, val: &[u8]) -> Result<u64>;
    #[cfg(feature = "storage")]
    fn storage_delete(&mut self, key: &str) -> Result<bool>;
    #[cfg(feature = "http")]
    fn http_method(&mut self) -> Result<Vec<u8>> {
        anyhow::bail!("http gateway unavailable")
    }
    #[cfg(feature = "http")]
    fn http_path(&mut self) -> Result<Vec<u8>> {
        anyhow::bail!("http gateway unavailable")
    }
    #[cfg(feature = "http")]
    fn http_query(&mut self) -> Result<Vec<u8>> {
        anyhow::bail!("http gateway unavailable")
    }
    #[cfg(feature = "http")]
    fn http_body(&mut self) -> Result<Vec<u8>> {
        anyhow::bail!("http gateway unavailable")
    }
    #[cfg(feature = "http")]
    fn http_respond(&mut self, _status: i32, _body: Vec<u8>) -> Result<()> {
        anyhow::bail!("http gateway unavailable")
    }
    fn identity_subject(&mut self) -> Result<Vec<u8>> {
        anyhow::bail!("identity unavailable")
    }
    fn identity_roles(&mut self) -> Result<Vec<u8>> {
        anyhow::bail!("identity unavailable")
    }
    fn clock_now_ms(&mut self) -> Result<i64> {
        anyhow::bail!("clock unavailable")
    }
}

struct Session<H> {
    host: H,
    limits: StoreLimits,
}

#[cfg(any(
    feature = "secrets",
    feature = "network",
    feature = "storage",
    feature = "http",
    feature = "data"
))]
fn read_guest_bytes_bounded<H>(
    caller: &wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    len: i32,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, wasmi::Error> {
    if ptr < 0 || len < 0 {
        return Err(wasmi::Error::new("negative guest buffer pointer or length"));
    }
    let ptr = ptr as usize;
    let len = len as usize;
    if len > max_bytes {
        return Err(wasmi::Error::new("guest input buffer exceeds limit"));
    }
    let memory = caller
        .get_export(crate::abi::MEMORY)
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmi::Error::new("missing exported linear memory"))?;
    let data = memory.data(caller);
    let end = ptr
        .checked_add(len)
        .ok_or_else(|| wasmi::Error::new("guest buffer overflow"))?;
    if end > data.len() {
        return Err(wasmi::Error::new("guest buffer out of bounds"));
    }
    Ok(data[ptr..end].to_vec())
}

#[cfg(any(
    feature = "secrets",
    feature = "network",
    feature = "storage",
    feature = "data"
))]
fn read_guest_bytes<H>(
    caller: &wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    len: i32,
) -> std::result::Result<Vec<u8>, wasmi::Error> {
    read_guest_bytes_bounded(caller, ptr, len, MAX_IO_BYTES)
}

#[cfg(any(
    feature = "secrets",
    feature = "network",
    feature = "storage",
    feature = "data"
))]
fn read_guest_str<H>(
    caller: &wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    len: i32,
) -> std::result::Result<String, wasmi::Error> {
    let bytes = read_guest_bytes(caller, ptr, len)?;
    String::from_utf8(bytes).map_err(|_| wasmi::Error::new("invalid utf-8 guest string"))
}

fn write_guest_bytes_bounded<H>(
    caller: &mut wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    cap: i32,
    src: &[u8],
    max_bytes: usize,
) -> std::result::Result<i32, wasmi::Error> {
    if ptr < 0 || cap < 0 {
        return Err(wasmi::Error::new("negative output buffer pointer or cap"));
    }
    let ptr = ptr as usize;
    let cap = cap as usize;
    if cap > max_bytes {
        return Err(wasmi::Error::new("guest output cap exceeds limit"));
    }
    if src.len() > cap {
        return Err(wasmi::Error::new("guest output buffer too small"));
    }
    let memory = caller
        .get_export(crate::abi::MEMORY)
        .and_then(|e| e.into_memory())
        .ok_or_else(|| wasmi::Error::new("missing exported linear memory"))?;
    let data = memory.data_mut(caller);
    let end = ptr
        .checked_add(src.len())
        .ok_or_else(|| wasmi::Error::new("guest output overflow"))?;
    if end > data.len() {
        return Err(wasmi::Error::new("guest output out of bounds"));
    }
    data[ptr..end].copy_from_slice(src);
    i32::try_from(src.len()).map_err(|_| wasmi::Error::new("output length overflow"))
}

#[cfg(any(feature = "secrets", feature = "network", feature = "storage"))]
fn write_guest_bytes<H>(
    caller: &mut wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    cap: i32,
    src: &[u8],
) -> std::result::Result<i32, wasmi::Error> {
    write_guest_bytes_bounded(caller, ptr, cap, src, MAX_IO_BYTES)
}

/// Execution diagnostics observed by the trusted runtime (never influences authorization).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunMetrics {
    pub value: i64,
    pub fuel_consumed: u64,
    pub memory_bytes: usize,
}

fn instantiate<H: HostOps>(
    policy: &Manifest,
    wasm: &[u8],
    host: H,
) -> Result<(Store<Session<H>>, wasmi::Instance)> {
    ensure!(wasm.len() <= MAX_MODULE_BYTES, "module too large");
    ensure!(wasm.starts_with(b"\0asm"), "expected binary WebAssembly");
    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, wasm)?;
    crate::abi::check(policy, &module)?;
    let budget = &policy.compute;
    let limits = StoreLimitsBuilder::new()
        .memories(1)
        .memory_size(budget.memory_pages * 65536)
        .tables(1)
        .table_elements(4096)
        .trap_on_grow_failure(true)
        .build();
    let state = Session { host, limits };
    let mut store = Store::new(&engine, state);
    store.limiter(|state| &mut state.limits);
    store.set_fuel(budget.fuel)?;
    let mut linker = Linker::new(&engine);

    #[cfg(feature = "orders")]
    if policy.read_orders {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::ORDER_CENTS,
            |mut caller: wasmi::Caller<'_, Session<H>>, key: i32| {
                caller
                    .data_mut()
                    .host
                    .read_order(key)
                    .map_err(|e| wasmi::Error::new(e.to_string()))
            },
        )?;
    }

    #[cfg(all(feature = "data", not(target_os = "hermit")))]
    {
        use crate::policy::DataOp;
        let max_rec = policy.data_max_record_bytes();
        if policy.data_allows_any(DataOp::Get) {
            linker.func_wrap(
                crate::abi::HOST,
                crate::abi::DATA_GET,
                move |mut caller: wasmi::Caller<'_, Session<H>>,
                      col_ptr: i32,
                      col_len: i32,
                      id_ptr: i32,
                      id_len: i32,
                      out_ptr: i32,
                      out_cap: i32| {
                    let col = read_guest_str(&caller, col_ptr, col_len)?;
                    let id = read_guest_str(&caller, id_ptr, id_len)?;
                    match caller
                        .data_mut()
                        .host
                        .data_get(&col, &id)
                        .map_err(|e| wasmi::Error::new(e.to_string()))?
                    {
                        Some(bytes) => write_guest_bytes_bounded(
                            &mut caller,
                            out_ptr,
                            out_cap,
                            &bytes,
                            max_rec,
                        ),
                        None => Ok(-1),
                    }
                },
            )?;
        }
        if policy.data_allows_any(DataOp::Insert) {
            linker.func_wrap(
                crate::abi::HOST,
                crate::abi::DATA_INSERT,
                move |mut caller: wasmi::Caller<'_, Session<H>>,
                      col_ptr: i32,
                      col_len: i32,
                      id_ptr: i32,
                      id_len: i32,
                      doc_ptr: i32,
                      doc_len: i32| {
                    let col = read_guest_str(&caller, col_ptr, col_len)?;
                    let id = read_guest_str(&caller, id_ptr, id_len)?;
                    let doc = read_guest_bytes_bounded(&caller, doc_ptr, doc_len, max_rec)?;
                    caller
                        .data_mut()
                        .host
                        .data_insert(&col, &id, &doc)
                        .map_err(|e| wasmi::Error::new(e.to_string()))
                },
            )?;
        }
        if policy.data_allows_any(DataOp::Update) {
            linker.func_wrap(
                crate::abi::HOST,
                crate::abi::DATA_UPDATE,
                move |mut caller: wasmi::Caller<'_, Session<H>>,
                      col_ptr: i32,
                      col_len: i32,
                      id_ptr: i32,
                      id_len: i32,
                      expected_ver: i32,
                      doc_ptr: i32,
                      doc_len: i32| {
                    if expected_ver < 0 {
                        return Err(wasmi::Error::new("negative expected_version"));
                    }
                    let col = read_guest_str(&caller, col_ptr, col_len)?;
                    let id = read_guest_str(&caller, id_ptr, id_len)?;
                    let doc = read_guest_bytes_bounded(&caller, doc_ptr, doc_len, max_rec)?;
                    caller
                        .data_mut()
                        .host
                        .data_update(&col, &id, expected_ver as u64, &doc)
                        .map_err(|e| wasmi::Error::new(e.to_string()))
                },
            )?;
        }
        if policy.data_allows_any(DataOp::Delete) {
            linker.func_wrap(
                crate::abi::HOST,
                crate::abi::DATA_DELETE,
                |mut caller: wasmi::Caller<'_, Session<H>>,
                 col_ptr: i32,
                 col_len: i32,
                 id_ptr: i32,
                 id_len: i32| {
                    let col = read_guest_str(&caller, col_ptr, col_len)?;
                    let id = read_guest_str(&caller, id_ptr, id_len)?;
                    caller
                        .data_mut()
                        .host
                        .data_delete(&col, &id)
                        .map_err(|e| wasmi::Error::new(e.to_string()))
                },
            )?;
        }
        if policy.data_allows_any(DataOp::Query) {
            linker.func_wrap(
                crate::abi::HOST,
                crate::abi::DATA_QUERY,
                move |mut caller: wasmi::Caller<'_, Session<H>>,
                      col_ptr: i32,
                      col_len: i32,
                      filter_ptr: i32,
                      filter_len: i32,
                      limit: i32,
                      offset: i32,
                      out_ptr: i32,
                      out_cap: i32| {
                    if limit < 0 || offset < 0 {
                        return Err(wasmi::Error::new("negative query limit or offset"));
                    }
                    let col = read_guest_str(&caller, col_ptr, col_len)?;
                    let filter = read_guest_str(&caller, filter_ptr, filter_len)?;
                    let bytes = caller
                        .data_mut()
                        .host
                        .data_query(&col, &filter, limit as usize, offset as usize)
                        .map_err(|e| wasmi::Error::new(e.to_string()))?;
                    write_guest_bytes_bounded(&mut caller, out_ptr, out_cap, &bytes, max_rec)
                },
            )?;
        }
        if policy.uses_data_declassify() {
            linker.func_wrap(
                crate::abi::HOST,
                crate::abi::DATA_DECLASSIFY,
                move |mut caller: wasmi::Caller<'_, Session<H>>,
                      rule_ptr: i32,
                      rule_len: i32,
                      id_ptr: i32,
                      id_len: i32,
                      out_ptr: i32,
                      out_cap: i32| {
                    let rule = read_guest_str(&caller, rule_ptr, rule_len)?;
                    let id = read_guest_str(&caller, id_ptr, id_len)?;
                    let val = caller
                        .data_mut()
                        .host
                        .data_declassify(&rule, &id)
                        .map_err(|e| wasmi::Error::new(e.to_string()))?;
                    match val {
                        Some(bytes) => write_guest_bytes_bounded(
                            &mut caller,
                            out_ptr,
                            out_cap,
                            &bytes,
                            max_rec,
                        ),
                        None => Ok(0_i32),
                    }
                },
            )?;
        }
        if policy.uses_data_tx() {
            linker.func_wrap(
                crate::abi::HOST,
                crate::abi::DATA_TX,
                move |mut caller: wasmi::Caller<'_, Session<H>>, ops_ptr: i32, ops_len: i32| {
                    let ops_json = read_guest_bytes_bounded(&caller, ops_ptr, ops_len, max_rec)?;
                    caller
                        .data_mut()
                        .host
                        .data_tx(&ops_json)
                        .map_err(|e| wasmi::Error::new(e.to_string()))
                },
            )?;
        }
    }

    #[cfg(feature = "secrets")]
    if policy.uses_secret_mac() {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::SECRET_MAC,
            |mut caller: wasmi::Caller<'_, Session<H>>,
             op_ptr: i32,
             op_len: i32,
             msg_ptr: i32,
             msg_len: i32,
             out_ptr: i32,
             out_cap: i32| {
                let op = read_guest_str(&caller, op_ptr, op_len)?;
                let msg = read_guest_bytes(&caller, msg_ptr, msg_len)?;
                let tag = caller
                    .data_mut()
                    .host
                    .secret_mac(&op, &msg)
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes(&mut caller, out_ptr, out_cap, &tag)
            },
        )?;
    }

    #[cfg(feature = "secrets")]
    if policy.secrets_password_auth() {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::SECRET_PASSWORD_HASH,
            |mut caller: wasmi::Caller<'_, Session<H>>,
             pw_ptr: i32,
             pw_len: i32,
             out_ptr: i32,
             out_cap: i32| {
                let pw = read_guest_bytes(&caller, pw_ptr, pw_len)?;
                let hashed = caller
                    .data_mut()
                    .host
                    .secret_password_hash(&pw)
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes(&mut caller, out_ptr, out_cap, hashed.as_bytes())
            },
        )?;
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::SECRET_PASSWORD_VERIFY,
            |mut caller: wasmi::Caller<'_, Session<H>>,
             pw_ptr: i32,
             pw_len: i32,
             hash_ptr: i32,
             hash_len: i32| {
                let pw = read_guest_bytes(&caller, pw_ptr, pw_len)?;
                let stored_hash = read_guest_str(&caller, hash_ptr, hash_len)?;
                let matched = caller
                    .data_mut()
                    .host
                    .secret_password_verify(&pw, &stored_hash)
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                Ok(i32::from(matched))
            },
        )?;
    }

    #[cfg(feature = "secrets")]
    if policy.uses_token_issuers() {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::SECRET_TOKEN_ISSUE,
            |mut caller: wasmi::Caller<'_, Session<H>>,
             issuer_ptr: i32,
             issuer_len: i32,
             subj_ptr: i32,
             subj_len: i32,
             roles_ptr: i32,
             roles_len: i32,
             out_ptr: i32,
             out_cap: i32| {
                let issuer = read_guest_str(&caller, issuer_ptr, issuer_len)?;
                let subject = read_guest_str(&caller, subj_ptr, subj_len)?;
                let roles_csv = read_guest_str(&caller, roles_ptr, roles_len)?;
                let token = caller
                    .data_mut()
                    .host
                    .secret_token_issue(&issuer, &subject, &roles_csv)
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes(&mut caller, out_ptr, out_cap, token.as_bytes())
            },
        )?;
    }

    #[cfg(feature = "network")]
    if policy.uses_network() {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::NET_CALL,
            |mut caller: wasmi::Caller<'_, Session<H>>,
             op_ptr: i32,
             op_len: i32,
             req_ptr: i32,
             req_len: i32,
             out_ptr: i32,
             out_cap: i32| {
                let op = read_guest_str(&caller, op_ptr, op_len)?;
                let req = read_guest_bytes(&caller, req_ptr, req_len)?;
                let resp = caller
                    .data_mut()
                    .host
                    .network_call(&op, &req)
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes(&mut caller, out_ptr, out_cap, &resp)
            },
        )?;
    }

    #[cfg(feature = "storage")]
    if policy.storage_read() {
        let max_obj = policy.storage_max_object_bytes();
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::STORAGE_GET,
            move |mut caller: wasmi::Caller<'_, Session<H>>,
                  key_ptr: i32,
                  key_len: i32,
                  out_ptr: i32,
                  out_cap: i32| {
                let key = read_guest_str(&caller, key_ptr, key_len)?;
                match caller
                    .data_mut()
                    .host
                    .storage_get(&key)
                    .map_err(|e| wasmi::Error::new(e.to_string()))?
                {
                    Some(bytes) => {
                        write_guest_bytes_bounded(&mut caller, out_ptr, out_cap, &bytes, max_obj)
                    }
                    None => Ok(-1),
                }
            },
        )?;
    }

    #[cfg(feature = "storage")]
    if policy.storage_write() {
        let max_obj = policy.storage_max_object_bytes();
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::STORAGE_PUT,
            move |mut caller: wasmi::Caller<'_, Session<H>>,
                  key_ptr: i32,
                  key_len: i32,
                  val_ptr: i32,
                  val_len: i32| {
                let key = read_guest_str(&caller, key_ptr, key_len)?;
                let val = read_guest_bytes_bounded(&caller, val_ptr, val_len, max_obj)?;
                let version = caller
                    .data_mut()
                    .host
                    .storage_put(&key, &val)
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                i32::try_from(version).map_err(|_| wasmi::Error::new("storage version overflow"))
            },
        )?;
    }

    #[cfg(feature = "storage")]
    if policy.storage_delete() {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::STORAGE_DELETE,
            |mut caller: wasmi::Caller<'_, Session<H>>, key_ptr: i32, key_len: i32| {
                let key = read_guest_str(&caller, key_ptr, key_len)?;
                let removed = caller
                    .data_mut()
                    .host
                    .storage_delete(&key)
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                Ok(i32::from(removed))
            },
        )?;
    }

    #[cfg(feature = "http")]
    if policy.uses_http() {
        let max_req = policy.http_max_request_bytes();
        let max_resp = policy.http_max_response_bytes();
        let max_meta = crate::http::MAX_HTTP_QUERY_BYTES;

        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::HTTP_METHOD,
            move |mut caller: wasmi::Caller<'_, Session<H>>, out_ptr: i32, out_cap: i32| {
                let bytes = caller
                    .data_mut()
                    .host
                    .http_method()
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes_bounded(&mut caller, out_ptr, out_cap, &bytes, max_meta)
            },
        )?;

        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::HTTP_PATH,
            move |mut caller: wasmi::Caller<'_, Session<H>>, out_ptr: i32, out_cap: i32| {
                let bytes = caller
                    .data_mut()
                    .host
                    .http_path()
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes_bounded(&mut caller, out_ptr, out_cap, &bytes, max_meta)
            },
        )?;

        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::HTTP_QUERY,
            move |mut caller: wasmi::Caller<'_, Session<H>>, out_ptr: i32, out_cap: i32| {
                let bytes = caller
                    .data_mut()
                    .host
                    .http_query()
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes_bounded(&mut caller, out_ptr, out_cap, &bytes, max_meta)
            },
        )?;

        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::HTTP_BODY,
            move |mut caller: wasmi::Caller<'_, Session<H>>, out_ptr: i32, out_cap: i32| {
                let bytes = caller
                    .data_mut()
                    .host
                    .http_body()
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes_bounded(&mut caller, out_ptr, out_cap, &bytes, max_req)
            },
        )?;

        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::HTTP_RESPOND,
            move |mut caller: wasmi::Caller<'_, Session<H>>,
                  status: i32,
                  body_ptr: i32,
                  body_len: i32| {
                let body = read_guest_bytes_bounded(&caller, body_ptr, body_len, max_resp)?;
                caller
                    .data_mut()
                    .host
                    .http_respond(status, body)
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                Ok(0_i32)
            },
        )?;
    }

    if policy.identity_read_subject() {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::IDENTITY_SUBJECT,
            |mut caller: wasmi::Caller<'_, Session<H>>, out_ptr: i32, out_cap: i32| {
                let bytes = caller
                    .data_mut()
                    .host
                    .identity_subject()
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes_bounded(
                    &mut caller,
                    out_ptr,
                    out_cap,
                    &bytes,
                    crate::policy::MAX_IO_BYTES,
                )
            },
        )?;
    }

    if policy.identity_read_roles() {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::IDENTITY_ROLES,
            |mut caller: wasmi::Caller<'_, Session<H>>, out_ptr: i32, out_cap: i32| {
                let bytes = caller
                    .data_mut()
                    .host
                    .identity_roles()
                    .map_err(|e| wasmi::Error::new(e.to_string()))?;
                write_guest_bytes_bounded(
                    &mut caller,
                    out_ptr,
                    out_cap,
                    &bytes,
                    crate::policy::MAX_IO_BYTES,
                )
            },
        )?;
    }

    if policy.uses_clock() {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::CLOCK_NOW_MS,
            |mut caller: wasmi::Caller<'_, Session<H>>| {
                caller
                    .data_mut()
                    .host
                    .clock_now_ms()
                    .map_err(|e| wasmi::Error::new(e.to_string()))
            },
        )?;
    }

    let instance = linker.instantiate_and_start(&mut store, &module)?;
    if let Some(init) = instance.get_func(&store, "__wasm_call_ctors") {
        init.typed::<(), ()>(&store)?.call(&mut store, ())?;
    }
    Ok((store, instance))
}

/// Low-level adapter for a trusted broker that enforces the grant on every call.
pub(crate) fn execute<H: HostOps>(policy: &Manifest, wasm: &[u8], id: i32, host: H) -> Result<i64> {
    Ok(execute_with_metrics(policy, wasm, id, host)?.value)
}

pub(crate) fn execute_with_metrics<H: HostOps>(
    policy: &Manifest,
    wasm: &[u8],
    id: i32,
    host: H,
) -> Result<RunMetrics> {
    ensure!(
        !policy.uses_http(),
        "http gateway manifests require handle_http"
    );
    let (mut store, instance) = instantiate(policy, wasm, host)?;
    let query = instance.get_typed_func::<i32, i64>(&store, crate::abi::ENTRY)?;
    let value = query.call(&mut store, id)?;
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let fuel_consumed = policy.compute.fuel.saturating_sub(remaining_fuel);
    let memory_bytes = instance
        .get_memory(&store, crate::abi::MEMORY)
        .map_or(0, |m| m.data_size(&store));
    Ok(RunMetrics {
        value,
        fuel_consumed,
        memory_bytes,
    })
}

#[cfg(feature = "http")]
pub(crate) fn execute_http_with_metrics<H: HostOps>(
    policy: &Manifest,
    wasm: &[u8],
    host: H,
) -> Result<(i32, u64, usize, H)> {
    ensure!(policy.uses_http(), "manifest does not authorize http");
    let (mut store, instance) = instantiate(policy, wasm, host)?;
    let handle = instance.get_typed_func::<(), i32>(&store, crate::abi::HTTP_ENTRY)?;
    let code = handle.call(&mut store, ())?;
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let fuel_consumed = policy.compute.fuel.saturating_sub(remaining_fuel);
    let memory_bytes = instance
        .get_memory(&store, crate::abi::MEMORY)
        .map_or(0, |m| m.data_size(&store));
    let host = store.into_data().host;
    Ok((code, fuel_consumed, memory_bytes, host))
}
