use super::{MAX_MODULE_BYTES, Manifest};
#[cfg(any(feature = "secrets", feature = "network", feature = "storage"))]
use crate::policy::MAX_IO_BYTES;
#[cfg(feature = "secrets")]
use crate::secret::MAC_BYTES;
use anyhow::{Result, ensure};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Trusted host operation dispatcher implemented by in-process `Grant` and the native IPC worker.
pub(crate) trait HostOps {
    #[cfg(feature = "orders")]
    fn read_order(&mut self, id: i32) -> Result<i64>;
    #[cfg(feature = "secrets")]
    fn secret_mac(&mut self, op: &str, msg: &[u8]) -> Result<[u8; MAC_BYTES]>;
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
}

struct Session<H> {
    #[cfg(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage",
        feature = "http"
    ))]
    host: H,
    #[cfg(not(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage",
        feature = "http"
    )))]
    marker: std::marker::PhantomData<H>,
    limits: StoreLimits,
}

#[cfg(any(
    feature = "secrets",
    feature = "network",
    feature = "storage",
    feature = "http"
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

#[cfg(any(feature = "secrets", feature = "network", feature = "storage"))]
fn read_guest_bytes<H>(
    caller: &wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    len: i32,
) -> std::result::Result<Vec<u8>, wasmi::Error> {
    read_guest_bytes_bounded(caller, ptr, len, MAX_IO_BYTES)
}

#[cfg(any(feature = "secrets", feature = "network", feature = "storage"))]
fn read_guest_str<H>(
    caller: &wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    len: i32,
) -> std::result::Result<String, wasmi::Error> {
    let bytes = read_guest_bytes(caller, ptr, len)?;
    String::from_utf8(bytes).map_err(|_| wasmi::Error::new("invalid utf-8 guest string"))
}

#[cfg(any(
    feature = "secrets",
    feature = "network",
    feature = "storage",
    feature = "http"
))]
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
    #[cfg(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage",
        feature = "http"
    ))]
    let state = Session { host, limits };
    #[cfg(not(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage",
        feature = "http"
    )))]
    let state = {
        drop(host);
        Session::<H> {
            marker: std::marker::PhantomData,
            limits,
        }
    };
    let mut store = Store::new(&engine, state);
    store.limiter(|state| &mut state.limits);
    store.set_fuel(budget.fuel)?;
    #[cfg(not(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage",
        feature = "http"
    )))]
    let linker = Linker::new(&engine);
    #[cfg(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage",
        feature = "http"
    ))]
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

    #[cfg(feature = "secrets")]
    if policy.uses_secrets() {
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
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::STORAGE_GET,
            |mut caller: wasmi::Caller<'_, Session<H>>,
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
                    Some(bytes) => write_guest_bytes(&mut caller, out_ptr, out_cap, &bytes),
                    None => Ok(-1),
                }
            },
        )?;
    }

    #[cfg(feature = "storage")]
    if policy.storage_write() {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::STORAGE_PUT,
            |mut caller: wasmi::Caller<'_, Session<H>>,
             key_ptr: i32,
             key_len: i32,
             val_ptr: i32,
             val_len: i32| {
                let key = read_guest_str(&caller, key_ptr, key_len)?;
                let val = read_guest_bytes(&caller, val_ptr, val_len)?;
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
