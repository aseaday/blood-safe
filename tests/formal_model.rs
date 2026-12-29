//! Bounded exhaustive state-space verification of `GrantModel` and differential testing
//! against the real `Grant` + Wasmi runtime (see docs/12-formal-verification.md).

use aegis::model::GrantModel;
use aegis::{Grant, Manifest, OrderStore};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, Debug)]
enum Action {
    ReadHit,
    ReadMiss,
    ReadBackendError,
    ReplaceGuest(u32),
    AdvancePastDeadline,
    Revoke,
}

fn sample_db() -> BTreeMap<(String, i32), u32> {
    BTreeMap::from([
        (("alpha".to_owned(), 42), 1250),
        (("beta".to_owned(), 42), 9800),
    ])
}

fn explore(
    model: &GrantModel,
    db: &BTreeMap<(String, i32), u32>,
    depth: usize,
    visited: &mut usize,
) {
    *visited += 1;
    model.check_invariants().unwrap();
    if depth == 0 {
        return;
    }
    const ACTIONS: [Action; 6] = [
        Action::ReadHit,
        Action::ReadMiss,
        Action::ReadBackendError,
        Action::ReplaceGuest(1),
        Action::AdvancePastDeadline,
        Action::Revoke,
    ];
    for action in ACTIONS {
        let mut next = model.clone();
        match action {
            Action::ReadHit => {
                let _ = next.read_order(db, 42, false);
            }
            Action::ReadMiss => {
                let _ = next.read_order(db, 99, false);
            }
            Action::ReadBackendError => {
                let _ = next.read_order(db, 42, true);
            }
            Action::ReplaceGuest(id) => {
                next.replace_guest(id).unwrap();
            }
            Action::AdvancePastDeadline => {
                next.advance_clock(next.deadline_ms + 1).unwrap();
            }
            Action::Revoke => {
                next.revoke();
            }
        }
        next.check_invariants().unwrap();
        explore(&next, db, depth - 1, visited);
    }
}

#[test]
fn bounded_exhaustive_state_space_preserves_all_grant_invariants() {
    let db = sample_db();
    let mut visited = 0;
    for allowed in [false, true] {
        for initial in [0u32, 1, 2] {
            let root = GrantModel::issue("alpha", allowed, initial, 100).unwrap();
            explore(&root, &db, 4, &mut visited);
        }
    }
    // 2 * 3 * (1 + 6 + 36 + 216 + 1296) = 9330 reachable states verified.
    assert_eq!(visited, 9330);
}

struct DifferentialStore {
    fail_next: AtomicBool,
    accesses: Mutex<Vec<(String, i32)>>,
}

impl DifferentialStore {
    fn new() -> Self {
        Self {
            fail_next: AtomicBool::new(false),
            accesses: Mutex::new(Vec::new()),
        }
    }
}

impl OrderStore for DifferentialStore {
    fn lookup(&self, tenant: &str, id: i32) -> anyhow::Result<Option<u32>> {
        self.accesses.lock().unwrap().push((tenant.to_owned(), id));
        if self.fail_next.swap(false, Ordering::SeqCst) {
            anyhow::bail!("simulated store failure");
        }
        Ok(match (tenant, id) {
            ("alpha", 42) => Some(1250),
            ("beta", 42) => Some(9800),
            _ => None,
        })
    }
}

fn guest_for(id: i32) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
        (import "env" "aegis_order_cents" (func $read (param i32) (result i64)))
        (func (export "query") (param i32) (result i64)
            i32.const {id} call $read))"#
    ))
    .unwrap()
}

#[test]
fn differential_traces_match_real_grant_and_wasmi_execution() {
    let db = sample_db();
    let sequences: &[&[Action]] = &[
        &[Action::ReadHit, Action::ReadHit, Action::ReadMiss],
        &[
            Action::ReadMiss,
            Action::ReplaceGuest(2),
            Action::ReadHit,
            Action::ReadHit,
        ],
        &[Action::ReadBackendError, Action::ReadHit, Action::ReadHit],
        &[Action::ReadHit, Action::Revoke, Action::ReadHit],
        &[Action::Revoke, Action::ReadHit],
    ];

    for initial in [0u32, 1, 2] {
        let yaml = format!(
            r#"
application: orders
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: {initial}
    timeout_ms: 5000
"#
        );
        let policy = Manifest::parse(&yaml).unwrap();

        for seq in sequences {
            let store = DifferentialStore::new();
            let grant = Grant::with_store(&policy, "alpha", &store).unwrap();
            let mut model = GrantModel::issue("alpha", true, initial, 5000).unwrap();

            for &action in *seq {
                match action {
                    Action::ReadHit => {
                        let m_res = model.read_order(&db, 42, false);
                        let g_res = grant.run(&guest_for(42), 42);
                        assert_eq!(m_res.is_ok(), g_res.is_ok());
                        if let (Ok(mv), Ok(gv)) = (m_res, g_res) {
                            assert_eq!(mv, gv);
                        }
                    }
                    Action::ReadMiss => {
                        let m_res = model.read_order(&db, 99, false);
                        let g_res = grant.run(&guest_for(99), 99);
                        assert_eq!(m_res.is_ok(), g_res.is_ok());
                        if let (Ok(mv), Ok(gv)) = (m_res, g_res) {
                            assert_eq!(mv, gv);
                        }
                    }
                    Action::ReadBackendError => {
                        let m_res = model.read_order(&db, 42, true);
                        store.fail_next.store(true, Ordering::SeqCst);
                        let g_res = grant.run(&guest_for(42), 42);
                        // Clear flag if grant failed before hitting store (e.g., initial == 0).
                        store.fail_next.store(false, Ordering::SeqCst);
                        assert_eq!(m_res.is_ok(), g_res.is_ok());
                    }
                    Action::ReplaceGuest(id) => {
                        model.replace_guest(id).unwrap();
                    }
                    Action::Revoke => {
                        model.revoke();
                        grant.revoke();
                    }
                    Action::AdvancePastDeadline => {}
                }
                model.check_invariants().unwrap();
                assert_eq!(
                    store.accesses.lock().unwrap().len(),
                    model.backend_reads as usize,
                    "backend read count diverged for initial={initial}, seq={seq:?}"
                );
                assert_eq!(
                    grant.host_calls_used(),
                    initial - model.remaining,
                    "host call deduction diverged for initial={initial}, seq={seq:?}"
                );
            }
        }
    }
}

#[test]
fn differential_policy_allowance_and_deadline_expiration() {
    let db = sample_db();

    // Negative allowance: manifest without orders.read must reject read with 0 backend accesses.
    let no_orders_yaml = r#"
application: compute
capabilities:
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 3
    timeout_ms: 5000
"#;
    let no_orders_policy = Manifest::parse(no_orders_yaml).unwrap();
    let store = DifferentialStore::new();
    let grant = Grant::with_store(&no_orders_policy, "alpha", &store).unwrap();
    let mut model = GrantModel::issue("alpha", false, 3, 5000).unwrap();

    assert!(model.read_order(&db, 42, false).is_err());
    assert!(grant.run(&guest_for(42), 42).is_err());
    assert_eq!(model.backend_reads, 0);
    assert_eq!(store.accesses.lock().unwrap().len(), 0);
    assert_eq!(grant.host_calls_used(), 0);

    // Negative deadline: expired grant matches GrantModel::advance_clock past deadline_ms.
    let orders_yaml = r#"
application: orders
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 3
    timeout_ms: 5000
"#;
    let orders_policy = Manifest::parse(orders_yaml).unwrap();
    let expired_store = DifferentialStore::new();
    let expired_grant = Grant::with_store(&orders_policy, "alpha", &expired_store)
        .unwrap()
        .with_deadline(std::time::Instant::now() - std::time::Duration::from_millis(10));
    let mut expired_model = GrantModel::issue("alpha", true, 3, 5000).unwrap();
    expired_model.advance_clock(5001).unwrap();

    assert!(expired_model.read_order(&db, 42, false).is_err());
    assert!(expired_grant.run(&guest_for(42), 42).is_err());
    assert_eq!(expired_model.backend_reads, 0);
    assert_eq!(expired_store.accesses.lock().unwrap().len(), 0);
    assert_eq!(expired_grant.host_calls_used(), 0);
}

#[test]
fn differential_delegation_budget_conservation_and_revocation() {
    use aegis::delegation::{DelegatedGrant, DelegationScope};
    use std::time::Duration;

    // Pure model function corresponding to Verus `derive_child_budget`.
    fn model_derive_child_budget(parent_remaining: u32, reserved: u32) -> Option<(u32, u32)> {
        if reserved > parent_remaining {
            None
        } else {
            Some((parent_remaining - reserved, reserved))
        }
    }

    let yaml = r#"
application: orders
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 5
    timeout_ms: 5000
"#;
    let policy = Manifest::parse(yaml).unwrap();
    let store = DifferentialStore::new();
    let grant = Grant::with_store(&policy, "alpha", &store).unwrap();
    let scope = DelegationScope {
        orders_read: true,
        ..Default::default()
    };

    // Negative: requesting more calls than parent_remaining fails without mutating parent.
    assert_eq!(model_derive_child_budget(5, 6), None);
    assert!(DelegatedGrant::from_grant(&grant, scope.clone(), 6).is_err());
    assert_eq!(grant.host_calls_used(), 0);

    // Positive: carving 3 from 5 preserves conservation (parent_after=2, child=3).
    assert_eq!(model_derive_child_budget(5, 3), Some((2, 3)));
    let root = DelegatedGrant::from_grant(&grant, scope.clone(), 3).unwrap();
    assert_eq!(grant.host_calls_used(), 3);
    assert_eq!(root.remaining(), 3);

    // Positive nested derive: carving 2 from 3 leaves root=1, child=2.
    assert_eq!(model_derive_child_budget(3, 2), Some((1, 2)));
    let child = root
        .derive(scope.clone(), 2, Duration::from_secs(2))
        .unwrap();
    assert_eq!(root.remaining(), 1);
    assert_eq!(child.remaining(), 2);

    // Negative nested over-budget derive: carving 2 from 1 fails and leaves root=1.
    assert_eq!(model_derive_child_budget(1, 2), None);
    assert!(
        root.derive(scope.clone(), 2, Duration::from_secs(2))
            .is_err()
    );
    assert_eq!(root.remaining(), 1);

    // Negative scope escalation: child cannot acquire ungranted secret op.
    let escalated = DelegationScope {
        orders_read: true,
        secret_ops: std::collections::BTreeSet::from(["sign_receipt".into()]),
        ..Default::default()
    };
    assert!(root.derive(escalated, 1, Duration::from_secs(1)).is_err());

    // Positive child read deducts child budget and taints shared root sources.
    child.authorize_order_read().unwrap();
    assert_eq!(child.remaining(), 1);
    assert!(root.sources().contains(&aegis::flow::Source::TenantData {
        tenant: "alpha".into(),
        resource: "orders".into(),
    }));

    // Monotonic ancestor revocation cascades immediately to child.
    root.revoke();
    assert!(root.is_revoked());
    assert!(child.is_revoked());
    assert!(child.authorize_order_read().is_err());
}

#[test]
fn differential_public_egress_taint_revocation_and_replacement() {
    use aegis::flow::{
        FlowContext, FlowPolicy, FlowRule, MemoryTransport, Payload, Recipient, Sink, Source,
    };
    use std::collections::BTreeSet;

    // Pure model predicate matching Verus `GrantCore::check_public_egress`.
    fn model_check_public_egress(model: &GrantModel, outbound_authorized: bool) -> bool {
        !model.revoked
            && model.now_ms < model.deadline_ms
            && outbound_authorized
            && !model.tainted_orders
    }

    let db = sample_db();
    let yaml = r#"
application: orders
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 4
    timeout_ms: 5000
"#;
    let policy = Manifest::parse(yaml).unwrap();
    let sink = Sink {
        recipient: Recipient::Service("public-api".into()),
        destination: "https://public.internal/ping".into(),
        operation: "ping".into(),
        purpose: "health".into(),
    };
    let public_only_policy = |outbound_authorized: bool| FlowPolicy {
        policy_version: 1,
        outbound_authorized,
        rules: vec![FlowRule {
            sink: sink.clone(),
            allowed_sources: BTreeSet::from([Source::PublicInput]),
            require_trusted_payload: None,
            public_static_only: true,
        }],
        max_egress_calls: 4,
    };

    // 1. Positive: untainted + active + outbound_authorized => allowed.
    let store_ok = DifferentialStore::new();
    let grant_ok = Grant::with_store(&policy, "alpha", &store_ok).unwrap();
    let model_ok = GrantModel::issue("alpha", true, 4, 5000).unwrap();
    let fp_allow = public_only_policy(true);
    let ctx_ok = FlowContext::new(&grant_ok, &fp_allow);
    let transport_ok = MemoryTransport::new();
    assert_eq!(
        model_check_public_egress(&model_ok, true),
        ctx_ok
            .send(&sink, &Payload::PublicStatic("ok"), &transport_ok)
            .is_ok()
    );
    assert_eq!(transport_ok.deliveries().len(), 1);

    // 2. Negative: outbound_authorized = false => blocked.
    let fp_deny_outbound = public_only_policy(false);
    let ctx_no_out = FlowContext::new(&grant_ok, &fp_deny_outbound);
    let transport_no_out = MemoryTransport::new();
    assert_eq!(
        model_check_public_egress(&model_ok, false),
        ctx_no_out
            .send(&sink, &Payload::PublicStatic("no"), &transport_no_out)
            .is_ok()
    );
    assert!(transport_no_out.deliveries().is_empty());

    // 3. Negative: tainted by order read + guest replacement => stays blocked (Verus lemma).
    let store_tainted = DifferentialStore::new();
    let grant_tainted = Grant::with_store(&policy, "alpha", &store_tainted).unwrap();
    let mut model_tainted = GrantModel::issue("alpha", true, 4, 5000).unwrap();
    let ctx_tainted = FlowContext::new(&grant_tainted, &fp_allow);
    let transport_tainted = MemoryTransport::new();

    model_tainted.read_order(&db, 42, false).unwrap();
    assert_eq!(grant_tainted.run(&guest_for(42), 42).unwrap(), 1250);

    // Replace guest with pure module on same grant.
    let pure_guest =
        wat::parse_str(r#"(module (func (export "query") (param i32) (result i64) i64.const 1))"#)
            .unwrap();
    model_tainted.replace_guest(2).unwrap();
    assert_eq!(grant_tainted.run(&pure_guest, 1).unwrap(), 1);

    assert!(!model_check_public_egress(&model_tainted, true));
    assert!(
        ctx_tainted
            .send(&sink, &Payload::PublicStatic("blocked"), &transport_tainted)
            .is_err()
    );
    assert!(transport_tainted.deliveries().is_empty());

    // 4. Negative: revoked untainted grant => blocked.
    let store_rev = DifferentialStore::new();
    let grant_rev = Grant::with_store(&policy, "alpha", &store_rev).unwrap();
    let mut model_rev = GrantModel::issue("alpha", true, 4, 5000).unwrap();
    let ctx_rev = FlowContext::new(&grant_rev, &fp_allow);
    let transport_rev = MemoryTransport::new();
    model_rev.revoke();
    grant_rev.revoke();
    assert!(!model_check_public_egress(&model_rev, true));
    assert!(
        ctx_rev
            .send(&sink, &Payload::PublicStatic("revoked"), &transport_rev)
            .is_err()
    );
    assert!(transport_rev.deliveries().is_empty());
}
