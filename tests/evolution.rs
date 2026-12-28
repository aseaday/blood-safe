//! A fixed manifest and host with a sequence of interchangeable Wasm programs.
use aegis::{Grant, Manifest, OrderStore, abi};
use std::sync::Mutex;

#[derive(Default)]
struct Ledger(Mutex<Vec<(String, i32)>>);

impl OrderStore for Ledger {
    fn lookup(&self, tenant: &str, id: i32) -> anyhow::Result<Option<u32>> {
        self.0.lock().unwrap().push((tenant.to_owned(), id));
        Ok(match (tenant, id) {
            ("alpha", 42) => Some(1250),
            ("beta", 42) => Some(9800),
            ("beta", 99) => Some(700),
            _ => None,
        })
    }
}

fn guest(body: &str) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
        (import "env" "aegis_order_cents" (func $read (param i32) (result i64)))
        (func (export "query") (param i32) (result i64) {body}))"#
    ))
    .unwrap()
}

#[test]
fn replace_guest_without_changing_tenant_or_replenishing_calls() {
    let policy = Manifest::parse(include_str!("../examples/orders.yaml")).unwrap();
    let store = Ledger::default();
    let original = guest("local.get 0 call $read");
    let rewritten = guest("i32.const 99 call $read");
    let grant = Grant::with_store(&policy, "alpha", &store).unwrap();
    assert_eq!(grant.run(&original, 42).unwrap(), 1250);
    assert!(
        grant
            .run(&rewritten, 42)
            .unwrap_err()
            .to_string()
            .contains("budget")
    );
    grant.revoke();
    assert!(
        grant
            .run(&original, 42)
            .unwrap_err()
            .to_string()
            .contains("revoked")
    );
    assert_eq!(*store.0.lock().unwrap(), [("alpha".to_owned(), 42)]);
}

#[test]
fn one_hundred_rewrites_share_the_same_policy() {
    let policy = Manifest::parse(include_str!("../examples/orders.yaml")).unwrap();
    let store = Ledger::default();
    for n in 0..100 {
        // Constant-foldable arithmetic changes the target id without changing the ABI.
        let id = if n % 2 == 0 { 42 } else { 99 };
        let twice = n % 5 == 0;
        let suffix = if twice {
            "drop i32.const 42 call $read"
        } else {
            ""
        };
        let wasm = guest(&format!(
            "i32.const {n} i32.const {} i32.add call $read {suffix}",
            id - n
        ));
        abi::validate(&policy, &wasm).unwrap();
        for tenant in ["alpha", "beta"] {
            let grant = Grant::with_store(&policy, tenant, &store).unwrap();
            let result = grant.run(&wasm, 42);
            // Inspect trusted access records independently of the guest's reported result.
            let calls = std::mem::take(&mut *store.0.lock().unwrap());
            assert_eq!(calls, [(tenant.to_owned(), id)]);
            if twice {
                assert!(result.unwrap_err().to_string().contains("budget"));
            } else {
                let expected = match (tenant, id) {
                    ("alpha", 42) => 1250,
                    ("beta", 42) => 9800,
                    ("beta", 99) => 700,
                    _ => -1,
                };
                assert_eq!(result.unwrap(), expected);
            }
        }
    }
}
