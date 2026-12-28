#[cfg(feature = "orders")]
use aegis::{Grant, Order};
use aegis::{Manifest, run};
#[cfg(target_os = "hermit")]
use hermit as _;
fn main() {
    println!("AEGIS BOOT");
    let wasm = include_bytes!(env!("AEGIS_WASM"));
    let policy = Manifest::parse(include_str!(env!("AEGIS_MANIFEST"))).unwrap();
    assert_eq!(policy.tcp_loopback(), cfg!(feature = "tcp-loopback"));
    assert_eq!(policy.virtio_fs(), cfg!(feature = "virtio-fs"));
    assert_eq!(policy.reads_orders(), cfg!(feature = "orders"));
    assert_eq!(
        policy.allocation_stats(),
        cfg!(feature = "allocation-stats")
    );
    #[cfg(feature = "orders")]
    orders(policy, wasm);
    #[cfg(not(feature = "orders"))]
    for id in [0, 7, 30, 31] {
        let result = run(&policy, "compute", &[], wasm, id).unwrap();
        println!("AEGIS compute {id} {result}");
    }
    println!("AEGIS PASS");
}

#[cfg(feature = "orders")]
fn orders(policy: Manifest, wasm: &[u8]) {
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
        Order {
            tenant: "beta".into(),
            id: 99,
            cents: 700,
        },
    ];
    for (tenant, id, expected) in [
        ("alpha", 42, 1250),
        ("beta", 42, 9800),
        ("alpha", 99, -1),
        ("beta", 99, 700),
    ] {
        let result = run(&policy, tenant, &rows, wasm, id).unwrap();
        println!("AEGIS {tenant} {id} {result}");
        assert_eq!(result, expected);
    }
    // All checks use the very same Blood binary. Only trusted host state changes.
    let limited = Grant::new(&policy, "alpha", &rows).unwrap();
    assert_eq!(limited.run(wasm, 42).unwrap(), 1250);
    let exhausted = limited.run(wasm, 42).unwrap_err();
    assert!(exhausted.to_string().contains("host call budget"));
    println!("AEGIS DENY budget");

    let revoked = Grant::new(&policy, "alpha", &rows).unwrap();
    revoked.revoke();
    assert!(
        revoked
            .run(wasm, 42)
            .unwrap_err()
            .to_string()
            .contains("revoked")
    );
    println!("AEGIS DENY revoked");

    let compute = Manifest::parse(include_str!("../../../examples/compute.yaml")).unwrap();
    let denied = run(&compute, "alpha", &rows, wasm, 42).unwrap_err();
    assert!(denied.to_string().contains("aegis_order_cents"), "{denied}");
    println!("AEGIS DENY import");
}
