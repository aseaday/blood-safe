use aegis::{Manifest, Order, run};
const POLICY: &str = include_str!("../examples/orders.yaml");
const GUEST: &str = include_str!("../examples/orders.wat");

fn execute(policy: &str, guest: &str, tenant: &str, id: i32) -> anyhow::Result<i64> {
    let rows = [
        Order {
            tenant: "a".into(),
            id: 1,
            cents: 11,
        },
        Order {
            tenant: "b".into(),
            id: 1,
            cents: 22,
        },
        Order {
            tenant: "b".into(),
            id: 2,
            cents: 33,
        },
    ];
    run(
        &Manifest::parse(policy)?,
        tenant,
        &rows,
        &wat::parse_str(guest).unwrap(),
        id,
    )
}

#[test]
fn tenant_is_bound_by_host() {
    assert_eq!(execute(POLICY, GUEST, "a", 1).unwrap(), 11);
    assert_eq!(execute(POLICY, GUEST, "b", 1).unwrap(), 22);
    let rewritten = GUEST.replace("local.get 0", "i32.const 2");
    assert_eq!(execute(POLICY, &rewritten, "a", 1).unwrap(), -1);
    assert_eq!(execute(POLICY, &rewritten, "b", 1).unwrap(), 33);
    assert!(execute(POLICY, GUEST, "", 1).is_err());
}

#[test]
fn fail_closed() {
    for bad in ["tenant", "read", "orders", "host_calls"] {
        assert!(Manifest::parse(&POLICY.replace(bad, "unknown")).is_err());
    }
    for missing in ["[orders]", "[read]"] {
        assert!(execute(&POLICY.replace(missing, "[]"), GUEST, "a", 1).is_err());
    }
    let compute_only = format!(
        "application: demo\ncapabilities:\n  compute:{}",
        POLICY.split("compute:").nth(1).unwrap()
    );
    assert!(execute(&compute_only, GUEST, "a", 1).is_err());
    assert_eq!(
        execute(
            &compute_only,
            r#"(module (func (export "query") (param i32) (result i64) i64.const 7))"#,
            "a",
            1
        )
        .unwrap(),
        7
    );
    assert!(
        execute(
            POLICY,
            &GUEST.replace("env", "wasi_snapshot_preview1"),
            "a",
            1
        )
        .is_err()
    );
}

#[test]
fn start_and_query_share_budget() {
    let start = GUEST.replace(
        "(func (export",
        "(func $init (drop (call $read (i32.const 99)))) (start $init) (func (export",
    );
    assert!(
        execute(POLICY, &start, "a", 1)
            .unwrap_err()
            .to_string()
            .contains("host call budget")
    );
}

#[test]
fn fuel_stops_loop() {
    let err = execute(
        POLICY,
        r#"(module (func (export "query") (param i32) (result i64) (loop br 0) unreachable))"#,
        "a",
        1,
    )
    .unwrap_err();
    assert!(err.to_string().contains("fuel"), "{err}");
}

#[test]
fn memory_limits() {
    for memory in [
        "(memory 129)",
        "(memory 128) (func $init i32.const 1 memory.grow drop) (start $init)",
    ] {
        let guest = GUEST.replace("(func (export", &format!("{memory} (func (export"));
        assert!(execute(POLICY, &guest, "a", 1).is_err());
    }
}

#[test]
fn policy_rejects_out_of_range_budgets() {
    for (key, value) in [
        ("memory_pages: 128", "2049"),
        ("fuel: 100000", "0"),
        ("host_calls: 1", "10001"),
    ] {
        let field = key.split_once(':').unwrap().0;
        assert!(Manifest::parse(&POLICY.replace(key, &format!("{field}: {value}"))).is_err());
    }
}

#[test]
fn grant_cannot_be_reused_after_revocation() {
    let policy = Manifest::parse(POLICY).unwrap();
    let grant = aegis::Grant::new(&policy, "alpha", &[]).unwrap();
    grant.revoke();
    assert!(
        grant
            .read_order(1)
            .unwrap_err()
            .to_string()
            .contains("revoked")
    );
    assert!(grant.run(&wat::parse_str(GUEST).unwrap(), 1).is_err());
}

#[test]
fn concurrent_reads_share_one_allowance() {
    let policy = Manifest::parse(POLICY).unwrap();
    let grant = aegis::Grant::new(&policy, "alpha", &[]).unwrap();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| grant.read_order(1)))
            .collect();
        assert_eq!(
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(Result::is_ok)
                .count(),
            1
        );
    });
}

#[test]
fn isolated_manifest_cannot_run_in_process() {
    let policy = format!("{POLICY}    isolate: true\n");
    let err = execute(&policy, GUEST, "a", 1).unwrap_err();
    assert!(err.to_string().contains("requires a worker"));
}

#[test]
fn table_limits() {
    let at_limit = r#"(module
        (table 4096 funcref)
        (func (export "query") (param i32) (result i64) i64.const 7))"#;
    assert_eq!(execute(POLICY, at_limit, "a", 1).unwrap(), 7);

    let over_limit = r#"(module
        (table 4097 funcref)
        (func (export "query") (param i32) (result i64) i64.const 7))"#;
    assert!(execute(POLICY, over_limit, "a", 1).is_err());

    let two_tables = r#"(module
        (table 1 funcref)
        (table 1 funcref)
        (func (export "query") (param i32) (result i64) i64.const 7))"#;
    assert!(execute(POLICY, two_tables, "a", 1).is_err());
}
