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
}

struct Session<H> {
    #[cfg(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage"
    ))]
    host: H,
    #[cfg(not(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage"
    )))]
    marker: std::marker::PhantomData<H>,
    limits: StoreLimits,
}

#[cfg(any(feature = "secrets", feature = "network", feature = "storage"))]
fn read_guest_bytes<H>(
    caller: &wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    len: i32,
) -> std::result::Result<Vec<u8>, wasmi::Error> {
    if ptr < 0 || len < 0 {
        return Err(wasmi::Error::new("negative guest buffer pointer or length"));
    }
    let ptr = ptr as usize;
    let len = len as usize;
    if len > MAX_IO_BYTES {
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
fn read_guest_str<H>(
    caller: &wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    len: i32,
) -> std::result::Result<String, wasmi::Error> {
    let bytes = read_guest_bytes(caller, ptr, len)?;
    String::from_utf8(bytes).map_err(|_| wasmi::Error::new("invalid utf-8 guest string"))
}

#[cfg(any(feature = "secrets", feature = "network", feature = "storage"))]
fn write_guest_bytes<H>(
    caller: &mut wasmi::Caller<'_, Session<H>>,
    ptr: i32,
    cap: i32,
    src: &[u8],
) -> std::result::Result<i32, wasmi::Error> {
    if ptr < 0 || cap < 0 {
        return Err(wasmi::Error::new("negative output buffer pointer or cap"));
    }
    let ptr = ptr as usize;
    let cap = cap as usize;
    if cap > MAX_IO_BYTES {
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

/// Execution diagnostics observed by the trusted runtime (never influences authorization).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunMetrics {
    pub value: i64,
    pub fuel_consumed: u64,
    pub memory_bytes: usize,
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
        feature = "storage"
    ))]
    let state = Session { host, limits };
    #[cfg(not(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage"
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
        feature = "storage"
    )))]
    let linker = Linker::new(&engine);
    #[cfg(any(
        feature = "orders",
        feature = "secrets",
        feature = "network",
        feature = "storage"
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

    let instance = linker.instantiate_and_start(&mut store, &module)?;
    let query = instance.get_typed_func::<i32, i64>(&store, crate::abi::ENTRY)?;
    if let Some(init) = instance.get_func(&store, "__wasm_call_ctors") {
        init.typed::<(), ()>(&store)?.call(&mut store, ())?;
    }
    let value = query.call(&mut store, id)?;
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let fuel_consumed = budget.fuel.saturating_sub(remaining_fuel);
    let memory_bytes = instance
        .get_memory(&store, crate::abi::MEMORY)
        .map_or(0, |m| m.data_size(&store));
    Ok(RunMetrics {
        value,
        fuel_consumed,
        memory_bytes,
    })
}
