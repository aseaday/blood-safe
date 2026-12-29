<p align="center"><img src="docs/aegis.png" width="112" alt="Aegis"></p>
<h1 align="center">Aegis</h1>
<p align="center"><a href="README.md">简体中文</a> · English · <a href="docs/README.md">Documentation (中文)</a></p>

**Aegis is a security runtime for [Blood](https://github.com/anomalyco/blood) applications.** It controls what data a program can read, where it can send that data, and how much memory and processing time it can use.

A bakery and the flower shop next door use the same checkout software. The baker opens today’s sales report and finds that the total includes the flowers sold next door.

That can happen when a query leaves out the shop ID. With Aegis, the report asks for sales by date. Aegis identifies the shop from the signed-in account and returns only that shop’s records.

An AI assistant rewriting the report can still get the arithmetic wrong, but the report has no way to ask for the florist’s records. The same restriction applies if an attacker uses AI to find a flaw and takes over the reporting code.

## Incremental checks in Blood

Blood reuses earlier checks and skips tests unaffected by your edit. [The Blood team reports](https://github.com/anomalyco/blood#readme) that checking a one-line change to a compiler function in their 3.6-million-line codebase took about **0.2 seconds**. A full build also takes time to compile and link.

The Aegis [build script](scripts/blood-build.sh) generates Blood APIs from a YAML file and compiles your application into a WebAssembly (Wasm) module. The module runs in a sandbox. A Rust program outside the sandbox checks each request to read data, sign a message, or call an external service.

## Try it

In the example, the bakery (`alpha`) and the flower shop (`beta`) both have an order 42. Only the flower shop has an order 99. The [query function](examples/orders/lib.blood) takes just the order ID.

```blood
@export("query")
pub fn query(id: i32) -> i64 needs { Data } {
    if valid_id(id) { Data.cents(id) } else { -1 }
}
```

Here, `needs { Data }` declares that the function needs data access. The [deployment manifest](examples/orders.yaml) limits reads to the current shop’s orders and allows one host call per request.

### With Rust alone

On Linux or macOS, install [stable Rust](https://rustup.rs/) and run this from the repository root.

```sh
cargo test --locked --test runtime tenant_is_bound_by_host
```

[This test](tests/runtime.rs) uses a smaller dataset. It rewrites the module to always request order 2, which belongs to the flower shop. The flower shop gets 33 cents and the bakery gets `-1`. Look for `tenant_is_bound_by_host ... ok` to confirm both results.

### Build and run the Blood example

Put [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25) on your `PATH` or unpack it so the executable is at `target/toolchain/blood`. You also need a C compiler targeting wasm32. The first command installs Zig where the script can find it.

```sh
python3 -m pip install --target target/toolchain/cc ziglang==0.14.1
./scripts/smoke.sh
```

The [script](scripts/smoke.sh) runs two queries each for the bakery and the flower shop. Amounts are in cents. Audit logs go to standard error.

```text
alpha order 42 -> 1250
beta order 42 -> 9800
alpha order 99 -> -1
beta order 99 -> 700
```

Look at the last two lines. For the bakery, an order belonging to another shop looks just like a missing order.

### Try a different manifest

Check the same module against a [manifest that allows computation only](examples/compute.yaml).

```sh
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

**Expect this command to fail.** The module needs an order lookup API that the new manifest excludes. Aegis checks again at load time even if you skip this step.

## Sending data to another service

The bakery’s order 42 comes to 1,250 cents. [This test](tests/flow.rs) asks the module to read the amount and send it to an endpoint that accepts only public data.

The message contains just the number `1250`, without an order ID. Aegis knows the request has read order data and blocks the message. The test confirms that nothing reached the recipient.

## Formal verification

Aegis tracks lookups per request. If a module uses the only lookup allowed, replacing it during the same request doesn’t buy another lookup.

The repository includes [Verus proofs](verification/verus/grant_core.rs) for these properties of the core model.

- Replacing a module preserves the tenant, remaining allowance, deadline, and sensitivity labels.
- Splitting an allowance between a task and a subtask preserves the total.
- Revoked or expired grants block further reads and result delivery.
- A request marked as having read order data cannot send through the public channel.

[Differential tests](tests/formal_model.rs) compare the reference model with the implementation on the same sequence of operations. The proofs cover the modeled rules. They cannot catch an overly permissive policy, an incorrect total, or a compromised host.

## Project status

Aegis is a research prototype. Examples use test keys and a simulated network. The demo CLI lets you choose a shop. The [local service](scripts/service-smoke.sh) uses the operating system's user identity and writes audit records to SQLite. Review the [threat model](docs/02-threat-model.md) before integrating real keys or external services.

- To write an application, start with the [Blood SDK](docs/09-blood-sdk.md), [manifest guide](docs/05-manifest-spec.md), and [commerce example](examples/commerce/).
- For runtime internals, see the [architecture](docs/01-architecture.md), [security properties and evidence](docs/03-security-invariants.md), and [Hermit benchmarks](docs/14-benchmarks.md).
- To check the proofs, see the [verification script](scripts/verify-verus.sh). The Rust test suite runs separately from Verus.

## Contributing

For a security change, include one allowed case and one denied case. Check what the host actually read or sent. The full test suite requires local Unix sockets.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

End-to-end tests for RealWorld, Ghost, and ERP live in `blood-safe-conformance`. Place both repositories under the same parent directory and follow that repository's README.
