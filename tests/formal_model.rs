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
