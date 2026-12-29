<p align="center"><img src="docs/aegis.png" width="120" alt="Aegis"></p>
<h1 align="center">Aegis</h1>
<p align="center"><strong>Business code supplies the order ID. The host decides whose orders it can read.</strong></p>
<p align="center"><a href="README.md">简体中文</a> · English · <a href="docs/README.md">Architecture (中文)</a> · <a href="docs/02-threat-model.md">Threat model (中文)</a></p>

Aegis is a WebAssembly (Wasm) runtime prototype written in Rust. It runs untrusted business modules in a shared service while the host controls tenant identity, data access, and resource limits.

Imagine two companies using your order service. Both have an order 42. Only Beta has an order 99. Here's what the [same query function](examples/orders/lib.blood) should return for each company.

| Order ID | Alpha (`alpha`) | Beta (`beta`) |
| --- | --- | --- |
| 42 | 1250 cents | 9800 cents |
| 99 | `-1` (no match) | 700 cents |

```blood
@export("query")
pub fn query(id: i32) -> i64 needs { Data } {
    if valid_id(id) { Data.cents(id) } else { -1 }
}
```

The key is that `Data.cents(id)` accepts only an order ID. Even if someone rewrites the function to always ask for order 99, Alpha still gets `-1`. In the local service, the host maps the caller's operating system user ID to a tenant and looks up the order using the tenant and order ID.

## Quick start

### 1. Check tenant isolation with Rust alone

On Linux or macOS, install [stable Rust](https://rustup.rs/) with edition 2024 support. Run this from the repository root. Cargo downloads dependencies on the first run.

```sh
cargo test --locked --test runtime tenant_is_bound_by_host
```

Look for `tenant_is_bound_by_host ... ok`. [The test](tests/runtime.rs) uses a smaller dataset and rewrites the module to always request order 2, which belongs to tenant b. It checks that b gets 33 cents and a gets `-1`. You can run it without Blood or a database.

### 2. Run the order example

Put the [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25) executable on your `PATH` or at `target/toolchain/blood`. You'll also need a C compiler targeting wasm32. The first command installs Zig where the build script can find it.

```sh
python3 -m pip install --target target/toolchain/cc ziglang==0.14.1
./scripts/smoke.sh
```

The [script](scripts/smoke.sh) builds the module and checks each result below. JSON audit records go to standard error.

```text
alpha order 42 -> 1250
beta order 42 -> 9800
alpha order 99 -> -1
beta order 99 -> 700
```

### 3. Change the policy and see a rejection

Check the same compiled module against the [compute-only manifest](examples/compute.yaml).

```sh
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

**Expect a nonzero exit code.** The module imports an order lookup function that this manifest doesn't allow. The SDK catches the mismatch before deployment. The runtime independently checks imports when it loads a module.

## How permissions work

The deployer supplies the [orders manifest](examples/orders.yaml). It grants read-only access to the current tenant's orders and allows one host call per request. If the module spends that call during startup, its query function can't read again.

```yaml
application: orders
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  compute:
    memory_pages: 128
    fuel: 100000
    host_calls: 1
    timeout_ms: 2000
```

`memory_pages` caps Wasm linear memory at 128 pages (8 MiB). The `fuel` budget bounds computation, including infinite loops. The native CLI also supervises the worker process's elapsed time.

The [commerce example](examples/commerce/) combines four kinds of operations. Each needs its own permission.

| Blood API | What the host controls |
| --- | --- |
| `Data.cents` | Looks up an order in the current tenant and returns cents |
| `Secret.mac` | Computes an HMAC and keeps the key outside the module |
| `Network.call` | Resolves a configured operation name and checks whether data may reach that destination |
| `Storage.put/get/delete` | Separates tenant objects, enforces quotas, and preserves sensitivity labels |

**Can a module with both read and network access send orders out?** Only if a separate rule permits that data flow. Even a lookup that finds nothing marks the request as sensitive. The [flow tests](tests/flow.rs) check that the simulated recipient receives zero messages when the rule is missing.

## Explore further

| Goal | Start here |
| --- | --- |
| Run the local service | After step 2, run `./scripts/service-smoke.sh` with the SQLite CLI, Unix sockets, and supported process isolation. The demo CLI simulates a tenant. The service uses OS identity and stores audit records in SQLite. |
| Write a module | Compare the [Blood SDK](docs/09-blood-sdk.md) with the [manifest specification](docs/05-manifest-spec.md). Build the multi-file example with `./scripts/blood-build.sh commerce`. |
| Explore standalone images | See the [Hermit builder](docs/11-builder.md), [benchmark methodology](docs/14-benchmarks.md), and [ARM64 image measurements](benchmarks/hermit-abi-v2-linux-x86_64.json). |
| Review security assumptions | Compare the [security invariants](docs/03-security-invariants.md) with the [Verus proofs](verification/verus/) and [verification script](scripts/verify-verus.sh). |

## Limitations

Aegis is a research prototype. Examples use synthetic keys and an in-memory network simulator. The database API demonstrates order reads only. Hermit images shut down after built-in checks. Real key management, external networking, and a persistent Hermit service require further integration and validation. Formal proofs cover selected rules. Side channels are outside the current guarantees.

## Contributing

The RealWorld, Ghost, and ERP apps, their dedicated gateways, and tests that depend on application manifests have moved to `blood-safe-conformance`. Place both repositories under the same parent directory and follow the README in that repository to run end-to-end tests.

Start with a test that reproduces the issue. For permission changes, cover both allowed and denied requests and check what the host actually read or sent. Run these checks from the repository root before submitting. The full suite needs local Unix sockets.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

[Developer guide](AGENTS.md) · [Architecture decisions](docs/adr/README.md) · [Runtime source](src/runtime.rs)
