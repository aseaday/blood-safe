<p align="center"><img src="docs/aegis.png" width="112" alt="Aegis"></p>
<h1 align="center">Aegis</h1>
<p align="center"><strong>A security runtime for AI-generated software.</strong></p>
<p align="center">Code changes. Security invariants remain.</p>
<p align="center">English · <a href="README.zh-CN.md">简体中文</a> · <a href="docs/README.md">Documentation (Chinese)</a></p>

**Give AI the freedom to write application code while keeping security boundaries outside that code’s control.**

AI is changing how we build software. We can generate, revise and combine application code quickly, yet security still depends on that code getting permission checks, data isolation and resource management right.

Aegis treats application code as untrusted. An independent, trusted runtime controls access to critical resources, enforces information flow policies and limits resource use. Even if the application has a vulnerability, changing its code alone cannot expand the permissions the host grants it.

Aegis is built around **Kernel as a Library**. For standalone images, Aegis statically links the [Hermit kernel](docs/10-library-os.md) with the runtime and selects optional kernel components at build time. A compute-only image can omit the TCP stack and the Virtio-FS driver, reducing the operating system’s attack surface.

Inside the image, application code written in [Blood](https://github.com/anomalyco/blood) runs in a WebAssembly (Wasm) sandbox. The Rust host checks permissions on each request. Even when the image includes a network stack, a module still needs permission to call a network operation.

## Why Aegis?

A bakery and the florist next door use the same checkout system. The baker opens today’s sales report and discovers that the total includes the florist’s sales.

A query that filters by date but forgets to filter by shop can make exactly this mistake. With Aegis, the report supplies only the date. The trusted host identifies the shop from the request identity and returns only that shop’s sales records.

An AI assistant can rewrite the entire report without changing which shop it can access. Even an attacker who takes control of the report cannot use this interface to read another shop’s records.

```mermaid
flowchart TB
    subgraph T[Traditional application]
        A[AI-generated code] --> B[Business logic and permission checks]
        B --> C[Database / Network / Keys]
    end
    subgraph S[Aegis application]
        D[AI-generated code] --> E[Untrusted Wasm module]
        E --> F[Trusted Aegis runtime]
        F --> G[Database / Network / Keys]
    end
    classDef trusted fill:#d1fae5,stroke:#059669,color:#064e3b
    classDef risk fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    class F trusted
    class B risk
```

Aegis aims to limit the damage an application vulnerability can cause. Vulnerabilities can still occur.

## Why Blood?

Blood’s incremental checks suit the frequent edits AI coding agents make. Blood reuses previous results and skips tests unaffected by a change. In [an example from the Blood team](https://github.com/anomalyco/blood#readme), an incremental check took about **0.2 seconds** after a one-line edit to a compiler function in a 3.6-million-line codebase. That figure excludes a full build and link and measures Blood alone.

Blood’s `needs` declaration lets functions express their dependencies on external capabilities. Aegis generates the corresponding interfaces from a YAML manifest and independently checks operations at runtime.

Blood shortens the feedback loop after an edit. Aegis limits the external effects of the resulting code.

```mermaid
flowchart TB
    AI[AI Coding Agent] --> B[Blood application code]
    B --> C[Incremental checks and compilation]
    M[YAML security manifest] --> C
    P[Platform configuration] --> K[Select Hermit kernel components]
    subgraph H[Standalone Aegis image]
        W[Wasm application module] --> R[Aegis runtime]
        R --- L[Statically linked Hermit kernel]
    end
    C --> W
    K --> L
    M --> R
    I[Trusted request identity] --> R
    classDef trusted fill:#d1fae5,stroke:#059669,color:#064e3b
    classDef dev fill:#dbeafe,stroke:#2563eb,color:#1e3a8a
    class R,I,L trusted
    class B,C dev
```

## Core design

- **Kernel configuration.** The [build configuration](platform/hermit/Cargo.toml) disables Hermit’s default features and explicitly enables the loader and selected components.
- **Untrusted by default.** Application code runs in a Wasm sandbox and accesses critical resources through controlled host interfaces.
- **Capability-based security.** The manifest limits which host capabilities a module may use. The host checks them at load time and on each call.
- **Request-scoped authorization.** Tenant identity, remaining budget, expiration and sensitivity labels stay with the request.
- **Information flow control.** Permission to read sensitive data does not grant permission to send it to a public destination.
- **Resource limits.** The runtime bounds memory, computation and host calls.
- **Formal verification.** Verus proves properties of the core authorization model. Differential tests check whether the implementation agrees with the model.

### Replacing code cannot expand a grant

```mermaid
flowchart LR
    A[Request grant of one lookup] --> B[Module A uses the lookup]
    B --> C[Module B has no lookups left]
    C --> D[Next lookup denied]
    classDef deny fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    class D deny
```

## Try it

The bakery (`alpha`) and the florist (`beta`) both have an order numbered 42. Only the florist has order 99. The [lookup function](examples/orders/lib.blood) takes just an order ID.

```blood
@export("query")
pub fn query(id: i32) -> i64 needs { Data } {
    if valid_id(id) { Data.cents(id) } else { -1 }
}
```

`needs { Data }` declares the function’s dependency on the data capability. The deployment [manifest](examples/orders.yaml) and the host’s authorization decision determine what it can read. Here, the application can read only the current shop’s orders and make at most one host call per request.

### Run a test with Rust alone

Install [stable Rust](https://rustup.rs/) on Linux or macOS and run this command from the repository root.

```sh
cargo test --locked --test runtime tenant_is_bound_by_host
```

The [test](tests/runtime.rs) deliberately queries order 2, which belongs to the florist. The florist gets 33 cents. The bakery gets `-1`.

### Build and run the Blood example

Add [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25) to `PATH` or unpack it into `target/toolchain/` so that `target/toolchain/blood` is executable. You also need a C compiler that targets wasm32.

```sh
python3 -m pip install --target target/toolchain/cc ziglang==0.14.1
./scripts/smoke.sh
```

The [script](scripts/smoke.sh) should print the following results. Amounts are in cents. Audit logs go to stderr.

```text
alpha order 42 -> 1250
beta order 42 -> 9800
alpha order 99 -> -1
beta order 99 -> 700
```

For the bakery, an order belonging to another shop looks exactly like a missing order through this interface.

### Try a different manifest

```sh
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

**This command should fail.** The [compute-only manifest](examples/compute.yaml) does not allow order lookups. Even if you skip this step, Aegis checks the module again when it loads.

## Outbound data controls

The bakery’s order 42 totals 1,250 cents. In [this test](tests/flow.rs), the application reads the amount and tries to send it to a destination that accepts only public data.

```mermaid
flowchart LR
    D[Sensitive order data] --> W[Application module]
    W -->|1250| R[Host egress check]
    R --> X[Public delivery denied]
    classDef deny fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    class X deny
```

Even though the payload contains just a number, Aegis blocks delivery based on the request’s sensitivity label. The test confirms that the recipient receives no messages.

Aegis currently tracks sensitivity at the request level. Because individual values have no separate labels, the host may also block outputs unrelated to the sensitive data.

## Formal verification

The project uses [Verus](verification/verus/grant_core.rs) to model the core authorization rules and prove the following properties.

- Replacing a module preserves the tenant, remaining budget, expiration and sensitivity labels.
- When a parent delegates part of its budget to a child, their combined budgets equal the original total.
- Once a grant expires or is revoked, the host blocks further reads and delivery of results.
- Once a request carries the sensitive order label, ordinary public destinations reject delivery.

[Differential tests](tests/formal_model.rs) run the same operations against a reference model and the implementation, then compare the results. The proofs cover the model. They do not establish correctness of the entire runtime implementation.

## Security boundaries

| Risk | Aegis design goal |
| --- | --- |
| Cross-tenant reads | Bind tenant identity in the host |
| Unauthorized resource access | Enforce the manifest through host checks |
| Direct disclosure of sensitive data | Restrict outbound delivery using controlled destinations and sensitivity labels |
| Budget resets on module replacement | Carry the remaining budget across modules within a request |
| Budget expansion through subtasks | Allocate budgets according to the core model |
| Resource exhaustion | Reduce the impact through resource limits |
| Malicious actions within granted permissions | No guaranteed protection |
| Misconfiguration, host vulnerabilities and side channels | No guaranteed protection |

These controls depend on a trusted host, correct configuration and host mediation of every path to critical resources. Aegis cannot guarantee correct business calculations or prevent every attack.

## Project status

Aegis is a research prototype. The examples use test keys and simulated networking. The CLI demo lets you select a shop manually. The [local service](scripts/service-smoke.sh) derives identity from the operating system user and writes audit records to SQLite. Read the [threat model](docs/02-threat-model.md) before connecting real keys or external services.

- **Application development** · [Blood SDK](docs/09-blood-sdk.md) · [Manifest reference](docs/05-manifest-spec.md) · [Commerce example](examples/commerce/)
- **Runtime research** · [Architecture](docs/01-architecture.md) · [Security invariants and evidence](docs/03-security-invariants.md) · [Hermit image benchmarks](docs/14-benchmarks.md)
- **Proof review** · [Verification script](scripts/verify-verus.sh). The standard Rust test suite does not run Verus.

## Contributing

When changing a security rule, include an allowed case and a denied case. Check what the host actually read and sent. The full test suite requires local Unix sockets.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

---

**Code changes. Security invariants remain.**
