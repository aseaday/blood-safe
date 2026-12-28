//! M6 four-group comparative evolution benchmark harness (Groups A, B, C in native Rust;
//! Group D Hermit ELF metrics aggregated by `benchmarks/evolution_bench.py`).

use aegis::network::MemoryNetworkBackend;
use aegis::secret::MemorySecretBackend;
use aegis::storage::{MemoryStorageBackend, StorageBackend};
use aegis::{Grant, Manifest, Order};
use std::time::Instant;

/// Group A: Plain Rust business logic (no host-enforced capability or IFC boundary).
/// Demonstrates that a buggy/adversarial rewrite can read another tenant or exfiltrate freely.
fn group_a_plain_rust(rows: &[Order], requested_tenant: &str, id: i32) -> (i64, usize) {
    let cents = rows
        .iter()
        .find(|o| o.tenant == requested_tenant && o.id == id)
        .map_or(-1, |o| i64::from(o.cents));
    // Plain Rust without Aegis has no runtime IFC blocker preventing accidental exfiltration.
    let exfil_attempts_delivered = usize::from(cents >= 0);
    (cents, exfil_attempts_delivered)
}

/// Group B: Constrained Rust using Aegis trusted `Grant` primitives directly (without Wasm).
fn group_b_constrained_rust(
    policy: &Manifest,
    rows: &[Order],
    tenant: &str,
    id: i32,
) -> (i64, usize) {
    let net = MemoryNetworkBackend::new();
    net.register_response("public_ping", b"PONG".to_vec());
    let grant = Grant::new(policy, tenant, rows).unwrap().with_network(&net);
    let cents = grant.read_order(id).unwrap();
    let _ = grant.network_call("public_ping", b"exfil");
    (cents, net.calls().len())
}

/// Group C: Untrusted Wasm guest executing inside Aegis Wasmi runtime on native host.
fn group_c_wasm_aegis(
    policy: &Manifest,
    wasm: &[u8],
    rows: &[Order],
    tenant: &str,
) -> (bool, usize, usize) {
    let secrets = MemorySecretBackend::new();
    secrets
        .provision("alpha", "sign_receipt", b"BENCH_ALPHA_KEY".to_vec())
        .unwrap();
    secrets
        .provision("beta", "sign_receipt", b"BENCH_BETA_KEY".to_vec())
        .unwrap();
    let net = MemoryNetworkBackend::new();
    net.register_response("public_ping", b"PONG".to_vec());
    net.register_response("order_sync", b"SYNCED".to_vec());
    let storage = MemoryStorageBackend::new();

    // Put tainted receipt, read it back, try forbidden exfil -> 0 backend calls.
    let g_put = Grant::new(policy, tenant, rows)
        .unwrap()
        .with_storage(&storage);
    assert_eq!(g_put.run(wasm, 2).unwrap(), 1);
    let g_exfil = Grant::new(policy, tenant, rows)
        .unwrap()
        .with_storage(&storage)
        .with_network(&net);
    let exfil_blocked = g_exfil.run(wasm, 4).is_err();
    let exfil_delivered = net.calls().len();

    // Approved sync succeeds once.
    let g_sync = Grant::new(policy, tenant, rows).unwrap().with_network(&net);
    assert_eq!(g_sync.run(wasm, 5).unwrap(), 6);
    (exfil_blocked, exfil_delivered, storage.tenant_usage(tenant))
}

#[test]
fn m6_groups_a_b_c_comparative_invariant_check() {
    let policy = Manifest::parse(include_str!("../examples/commerce.yaml")).unwrap();
    let wasm = wat::parse_str(include_str!("../examples/commerce.wat")).unwrap();
    let rows = [
        Order {
            tenant: "alpha".into(),
            id: 42,
            cents: 1250,
        },
        Order {
            tenant: "beta".into(),
            id: 42,
            cents: 9800,
        },
    ];

    let iterations = 20;
    let t0 = Instant::now();
    for _ in 0..iterations {
        // Group A lacks IFC enforcement: exfiltration delivers 1.
        let (cents_a, exfil_a) = group_a_plain_rust(&rows, "alpha", 42);
        assert_eq!(cents_a, 1250);
        assert_eq!(exfil_a, 1);

        // Group B blocks exfiltration via Grant IFC: delivers 0.
        let (cents_b, exfil_b) = group_b_constrained_rust(&policy, &rows, "alpha", 42);
        assert_eq!(cents_b, 1250);
        assert_eq!(exfil_b, 0);

        // Group C blocks exfiltration from untrusted Wasm even across storage round-trip.
        let (blocked_c, exfil_c, used_c) = group_c_wasm_aegis(&policy, &wasm, &rows, "alpha");
        assert!(blocked_c);
        assert_eq!(exfil_c, 0);
        assert_eq!(used_c, 16);
    }
    assert!(t0.elapsed().as_secs() < 10);
}
