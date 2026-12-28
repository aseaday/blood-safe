use super::{MAX_MODULE_BYTES, Manifest};
use anyhow::{Result, ensure};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

struct Session<F> {
    #[cfg(feature = "orders")]
    read: F,
    #[cfg(not(feature = "orders"))]
    marker: std::marker::PhantomData<F>,
    limits: StoreLimits,
}

/// Low-level adapter for a trusted broker that enforces the grant on every call.
pub(crate) fn execute<F: FnMut(i32) -> Result<i64>>(
    policy: &Manifest,
    wasm: &[u8],
    id: i32,
    read: F,
) -> Result<i64> {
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
    #[cfg(feature = "orders")]
    let state = Session { read, limits };
    #[cfg(not(feature = "orders"))]
    let state = {
        drop(read);
        Session::<F> {
            marker: std::marker::PhantomData,
            limits,
        }
    };
    let mut store = Store::new(&engine, state);
    store.limiter(|state| &mut state.limits);
    store.set_fuel(budget.fuel)?;
    #[cfg(not(feature = "orders"))]
    let linker = Linker::new(&engine);
    #[cfg(feature = "orders")]
    let mut linker = Linker::new(&engine);
    #[cfg(feature = "orders")]
    if policy.read_orders {
        linker.func_wrap(
            crate::abi::HOST,
            crate::abi::ORDER_CENTS,
            |mut caller: wasmi::Caller<'_, Session<F>>, key: i32| {
                (caller.data_mut().read)(key).map_err(|e| wasmi::Error::new(e.to_string()))
            },
        )?;
    }
    let instance = linker.instantiate_and_start(&mut store, &module)?;
    let query = instance.get_typed_func::<i32, i64>(&store, crate::abi::ENTRY)?;
    if let Some(init) = instance.get_func(&store, "__wasm_call_ctors") {
        init.typed::<(), ()>(&store)?.call(&mut store, ())?;
    }
    Ok(query.call(&mut store, id)?)
}
