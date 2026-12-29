<p align="center"><img src="docs/aegis.png" width="112" alt="Aegis"></p>
<h1 align="center">Aegis</h1>
<p align="center"><a href="README.md">简体中文</a> · English · <a href="#quickstart">Quickstart</a> · <a href="docs/README.md">Docs (中文)</a> · <a href="docs/02-threat-model.md">Threat model (中文)</a></p>

**Aegis provides a safe subset of the [Blood](https://github.com/anomalyco/blood) programming language, an SDK, and a runtime.**

When a developer or an AI assistant rewrites an order lookup, what keeps one shop from seeing another’s orders? Aegis keeps that rule outside the application. Developers write business logic in Blood, the SDK generates bindings from a deployment manifest, and the runtime enforces access using the request identity.

## Quickstart

Follow one order lookup through all three layers. You can generate bindings and run the demo on Linux or macOS with [the latest stable Rust toolchain](https://rustup.rs/). Only the optional source build requires the Blood compiler.

```sh
git clone https://github.com/aseaday/blood-safe.git
cd blood-safe
cargo build --locked --bins --example compile_wat
```

### 1. Language subset · Write the lookup in Blood

The [orders example](examples/orders/lib.blood) separates local computation from data access. The helper `valid_id` checks for a positive order ID. The entry point `query` declares its data dependency with `needs { Data }`.

```blood
@export("query")
pub fn query(id: i32) -> i64 needs { Data } {
    if valid_id(id) { Data.cents(id) } else { -1 }
}

priv fn valid_id(id: i32) -> bool {
    id > 0
}
```

The only argument to `Data.cents` is the order ID. Adding more dependencies to `needs` cannot grant additional permissions at deployment.

### 2. SDK · Generate bindings from a manifest

The [orders manifest](examples/orders.yaml) allows read access to the current tenant’s orders and one host call per request. Generate the bindings to see what the application can call.

```sh
out=$(mktemp -d)
target/debug/aegis-sdk generate examples/orders.yaml "$out/orders"
cat "$out/orders/aegis.blood"
```

```blood
namespace orders

extern service Data {
    fn cents(id: i32) -> i64 = "aegis_order_cents";
}
```

The generated `aegis.blood` maps a Blood function to a host import. The accompanying `contract.json` records the entry point, signatures and required permission (`orders.read`) for build tools and AI coding assistants.

### 3. Runtime · Look up the same order for two tenants

To run without the Blood compiler, compile the [handwritten WebAssembly text module](examples/orders.wat) to Wasm. It calls the same import directly, skipping the Blood example’s ID check. The runtime still validates the imports and binds the tenant when the module reads an order.

```sh
target/debug/examples/compile_wat examples/orders.wat target/demo-orders.wasm
target/debug/aegis examples/orders.yaml target/demo-orders.wasm alpha 99
target/debug/aegis examples/orders.yaml target/demo-orders.wasm beta 99
```

Only `beta` has order 99. The first command prints `-1` (order not found), and the second prints `700` (amount in cents). Audit events go to stderr. The CLI takes a tenant argument for this demo. The [local service](scripts/service-smoke.sh) derives identity from the operating system user.

**Try a denied operation.** Check the same module against the [compute-only manifest](examples/compute.yaml).

```sh
target/debug/aegis-sdk check examples/compute.yaml target/demo-orders.wasm
```

Expect exit code `1` and error code `denied_import`. The manifest does not grant access to `env.aegis_order_cents`. The runtime also checks imports at load time, even if you skip the SDK check.

<details>
<summary>Build and run the example from Blood source</summary>

Add [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25) to `PATH` or install it at `target/toolchain/blood`. The command below installs Zig as a wasm32 C compiler. The script looks for `wasm-ld` automatically. Set `BLOOD_WASM_LD` to supply an absolute path.

```sh
python3 -m pip install --target target/toolchain/cc ziglang==0.14.1
./scripts/smoke.sh
```

```text
alpha order 42 -> 1250
beta order 42 -> 9800
alpha order 99 -> -1
beta order 99 -> 700
```

</details>

## From order lookups to CMS and ERP workflows

Applications can combine several capabilities. A CMS editor may be allowed to read drafts and publish articles. The host still checks which fields may appear in the published record.

| Scenario | Host behavior | Evidence |
| --- | --- | --- |
| HTTP requests | Check routes, request size and roles before running Wasm. | [Gateway](tests/http_gateway.rs) · [Roles and fields](tests/rbac_projection.rs) |
| CMS publishing | Copy only approved fields from a draft into the public record, keeping internal notes private. | [Release rules](docs/adr/0012-controlled-declassification-primitive.md) · [Tests](tests/declassification.rs) |
| ERP inventory | Update stock and append a ledger entry in one transaction. Roll back the batch if any step fails. | [Transaction design](docs/adr/0014-declarative-atomic-data-transactions.md) · [Concurrency tests](tests/data_transactions.rs) |
| Outbound data | After an order lookup, block delivery to a public-only destination even if the payload contains just the amount. | [Flow tests](tests/flow.rs) |
| Resource limits | Enforce budgets for Wasm fuel, linear memory and host calls. | [Runtime tests](tests/runtime.rs) |

The [ABI](src/abi.rs) defines 24 host imports for the native runtime. Each application can use only the subset its manifest permits and its build supports. To write an application, start with the [Blood SDK](docs/09-blood-sdk.md), [manifest reference](docs/05-manifest-spec.md) and [commerce example](examples/commerce/).

## Security scope

Today, Blood’s `needs` declarations, generated SDK bindings and permitted Wasm imports define the practical scope of the subset. The project has no standalone checker for every Blood language construct. The [build script](scripts/blood-build.sh) checks the compiled artifact, and the [runtime](src/runtime.rs) treats the entire module as untrusted.

**Aegis is a research prototype.** The examples use test keys and simulated networking. The table describes the native runtime. The Hermit builder currently rejects the [ABI v3 HTTP gateway](docs/adr/0008-abi-v3-http-gateway.md) and general-purpose data operations.

The [Verus model](verification/verus/grant_core.rs) proves selected properties, including budget conservation during delegation, access restrictions after revocation and label retention across module changes. [Differential tests](tests/formal_model.rs) compare a reference model with the implementation. The proofs do not cover the entire host, deployment configuration or business logic.

[Architecture](docs/01-architecture.md) · [Security invariants](docs/03-security-invariants.md) · [Verification script](scripts/verify-verus.sh) · [Benchmarks](docs/14-benchmarks.md)

## Contributing

For a security change, include one allowed case and one denied case. Check what the host actually read or sent. The full test suite requires local Unix sockets.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

End-to-end tests for RealWorld, Ghost, and ERP live in `blood-safe-conformance`. Place both repositories under the same parent directory and follow that repository's README.
