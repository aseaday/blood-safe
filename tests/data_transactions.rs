use aegis::{
    DataBackend, DataTxOutcome, DataWriteOutcome, Grant, HttpMethod, HttpRequest, Manifest,
    MemoryDataBackend, Order, SqliteDataBackend, abi, identity::SubjectContext,
    network::MemoryNetworkBackend,
};
use std::sync::{Arc, Barrier};
use std::thread;

const ERP_TX_MANIFEST: &str = r#"
application: erp_tx_test
capabilities:
  http:
    routes:
      - method: POST
        path: "/api/stock/transfer"
        auth: required
        required_roles: [clerk, admin]
    max_request_bytes: 8192
    max_response_bytes: 8192
  data:
    isolation: tenant
    transactions: true
    max_tx_ops: 8
    max_record_bytes: 16384
    collections:
      - name: stock_items
        operations: [get, insert, update, query]
        unique_fields: [sku_loc]
        allowed_roles: [clerk, admin]
        readable_fields: [id, sku_loc, quantity]
      - name: stock_ledger
        operations: [get, insert, query]
        allowed_roles: [clerk, admin]
      - name: invoices
        operations: [get, insert, update, query]
        allowed_roles: [accountant, admin]
  network:
    max_calls: 2
    operations:
      - name: public_ping
        recipient: { kind: service, name: health }
        destination: "https://health.internal/ping"
        operation: ping
        purpose: liveness
        max_response_bytes: 64
        allow_sources: [public]
  identity:
    read: [subject, roles]
  compute:
    memory_pages: 32
    fuel: 500000
    host_calls: 32
    timeout_ms: 2000
"#;

#[test]
fn manifest_and_abi_enforce_transaction_opt_in_and_bounds() {
    // 1. max_tx_ops == 0 rejected.
    let zero_ops = r#"
application: bad_tx_0
capabilities:
  data:
    isolation: tenant
    transactions: true
    max_tx_ops: 0
    collections:
      - name: items
        operations: [get, insert]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
"#;
    assert!(
        Manifest::parse(zero_ops)
            .err()
            .unwrap()
            .to_string()
            .contains("max_tx_ops")
    );

    // 2. max_tx_ops > 32 rejected.
    let too_many_ops = r#"
application: bad_tx_33
capabilities:
  data:
    isolation: tenant
    transactions: true
    max_tx_ops: 33
    collections:
      - name: items
        operations: [get, insert]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
"#;
    assert!(
        Manifest::parse(too_many_ops)
            .err()
            .unwrap()
            .to_string()
            .contains("max_tx_ops")
    );

    // 3. Importing aegis_data_tx when transactions is false (default) rejected by ABI validator.
    let no_tx_manifest = r#"
application: no_tx
capabilities:
  http:
    routes:
      - method: POST
        path: "/api/stock/transfer"
  data:
    isolation: tenant
    collections:
      - name: items
        operations: [get, insert]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
"#;
    let no_tx_policy = Manifest::parse(no_tx_manifest).unwrap();
    let tx_wat = r#"
        (module
          (import "env" "aegis_data_tx" (func $tx (param i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32)
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let tx_wasm = wat::parse_str(tx_wat).unwrap();
    assert!(
        abi::validate(&no_tx_policy, &tx_wasm)
            .unwrap_err()
            .to_string()
            .contains("unauthorized")
    );

    // 4. Wrong signature rejected even when transactions: true.
    let tx_policy = Manifest::parse(ERP_TX_MANIFEST).unwrap();
    let bad_sig_wat = r#"
        (module
          (import "env" "aegis_data_tx" (func $tx (param i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32) (i32.const 0)))
    "#;
    let bad_sig_wasm = wat::parse_str(bad_sig_wat).unwrap();
    assert!(abi::validate(&tx_policy, &bad_sig_wasm).is_err());
}

fn verify_atomic_transfer_and_rollback(backend: &dyn DataBackend) {
    let policy = Manifest::parse(ERP_TX_MANIFEST).unwrap();
    let orders: [Order; 0] = [];
    let clerk = || {
        Grant::new(&policy, "t1", &orders)
            .unwrap()
            .with_subject(SubjectContext::new("clerk1", vec!["clerk".into()]).unwrap())
            .with_data(backend)
    };

    // Seed source stock item (qty=100, version=1).
    assert_eq!(
        clerk()
            .data_insert(
                "stock_items",
                "s1",
                br#"{"id":"s1","sku_loc":"RES:A","quantity":100}"#,
            )
            .unwrap(),
        DataWriteOutcome::Applied(1)
    );

    // Allow path via Wasm guest: atomically transfer 30 units s1 -> s2 + append ledger l1.
    let tx_payload = r#"[
      {"op":"update","collection":"stock_items","id":"s1","expected_version":1,"if_match":{"quantity":100},"doc":{"id":"s1","sku_loc":"RES:A","quantity":70}},
      {"op":"insert","collection":"stock_items","id":"s2","doc":{"id":"s2","sku_loc":"RES:B","quantity":30}},
      {"op":"insert","collection":"stock_ledger","id":"l1","doc":{"id":"l1","code":20,"qty":30}}
    ]"#;
    let wasm = wat::parse_str(format!(
        r#"
        (module
          (import "env" "aegis_data_tx" (func $tx (param i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{escaped}")
          (data (i32.const 1024) "OK")
          (func (export "handle") (result i32)
            (local $n i32)
            (local.set $n (call $tx (i32.const 0) (i32.const {len})))
            (if (i32.eq (local.get $n) (i32.const 3))
              (then
                (drop (call $resp (i32.const 200) (i32.const 1024) (i32.const 2)))
                (return (i32.const 0))))
            (drop (call $resp (i32.const 409) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
        "#,
        escaped = tx_payload
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', ""),
        len = tx_payload.replace('\n', "").len(),
    ))
    .unwrap();
    abi::validate(&policy, &wasm).unwrap();

    let req = HttpRequest::new(HttpMethod::Post, "/api/stock/transfer", "", vec![]).unwrap();
    let stats = clerk().handle_http(&wasm, req).unwrap();
    assert_eq!(stats.response.status, 200);

    // Host-side verification: all 3 mutations committed atomically!
    let s1: serde_json::Value =
        serde_json::from_slice(&clerk().data_get("stock_items", "s1").unwrap().unwrap()).unwrap();
    let s2: serde_json::Value =
        serde_json::from_slice(&clerk().data_get("stock_items", "s2").unwrap().unwrap()).unwrap();
    let l1: serde_json::Value =
        serde_json::from_slice(&clerk().data_get("stock_ledger", "l1").unwrap().unwrap()).unwrap();
    assert_eq!(s1["quantity"], 70);
    assert_eq!(s2["quantity"], 30);
    assert_eq!(l1["code"], 20);

    // Atomic rollback path 1: Op 1 inserts orphan ledger, Op 2 fails stale expected_version=1 (now 2).
    let stale_ver_tx = br#"[
      {"op":"insert","collection":"stock_ledger","id":"l_orphan_ver","doc":{"id":"l_orphan_ver","code":12}},
      {"op":"update","collection":"stock_items","id":"s1","expected_version":1,"doc":{"id":"s1","sku_loc":"RES:A","quantity":0}}
    ]"#;
    assert_eq!(
        clerk().data_tx(stale_ver_tx).unwrap(),
        DataTxOutcome::VersionConflict
    );
    // Host verification: Op 1 rolled back completely!
    assert!(
        clerk()
            .data_get("stock_ledger", "l_orphan_ver")
            .unwrap()
            .is_none()
    );
    let s1_after: serde_json::Value =
        serde_json::from_slice(&clerk().data_get("stock_items", "s1").unwrap().unwrap()).unwrap();
    assert_eq!(s1_after["quantity"], 70);

    // Atomic rollback path 2: Op 1 updates s2, Op 2 hits unique conflict on sku_loc="RES:A".
    let uniq_conflict_tx = br#"[
      {"op":"update","collection":"stock_items","id":"s2","if_match":{"quantity":30},"doc":{"id":"s2","sku_loc":"RES:B","quantity":999}},
      {"op":"insert","collection":"stock_items","id":"s3","doc":{"id":"s3","sku_loc":"RES:A","quantity":1}}
    ]"#;
    assert_eq!(
        clerk().data_tx(uniq_conflict_tx).unwrap(),
        DataTxOutcome::UniqueConflict
    );
    let s2_after: serde_json::Value =
        serde_json::from_slice(&clerk().data_get("stock_items", "s2").unwrap().unwrap()).unwrap();
    assert_eq!(s2_after["quantity"], 30);
    assert!(clerk().data_get("stock_items", "s3").unwrap().is_none());
}

#[test]
fn allow_and_atomic_rollback_work_identically_on_memory_and_sqlite_backends() {
    let mem = MemoryDataBackend::new();
    verify_atomic_transfer_and_rollback(&mem);

    let db_path =
        std::env::temp_dir().join(format!("aegis_data_tx_test_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    {
        let sqlite = SqliteDataBackend::open(&db_path).unwrap();
        verify_atomic_transfer_and_rollback(&sqlite);
    }
    // Reopen SQLite and confirm atomic commit persisted and rolled-back records stayed absent.
    {
        let sqlite2 = SqliteDataBackend::open(&db_path).unwrap();
        let s1: serde_json::Value =
            serde_json::from_slice(&sqlite2.get("t1", "stock_items", "s1").unwrap().unwrap())
                .unwrap();
        assert_eq!(s1["quantity"], 70);
        assert!(
            sqlite2
                .get("t1", "stock_ledger", "l_orphan_ver")
                .unwrap()
                .is_none()
        );
    }
    let _ = std::fs::remove_file(&db_path);
}

fn run_concurrent_anti_oversell(backend: Arc<dyn DataBackend + Send + Sync>) {
    let policy = Arc::new(Manifest::parse(ERP_TX_MANIFEST).unwrap());
    let orders: [Order; 0] = [];
    // Seed 50 units of a hot item. 10 concurrent threads each attempt to deduct 20 units.
    // Exactly 2 must succeed (remaining = 10), 8 must stop with insufficient stock, 0 oversell!
    Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("clerk0", vec!["clerk".into()]).unwrap())
        .with_data(backend.as_ref())
        .data_insert(
            "stock_items",
            "hot",
            br#"{"id":"hot","sku_loc":"HOT:A","quantity":50}"#,
        )
        .unwrap();

    let barrier = Arc::new(Barrier::new(10));
    let mut handles = Vec::new();
    for worker_id in 0..10usize {
        let p = Arc::clone(&policy);
        let b = Arc::clone(&backend);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let orders: [Order; 0] = [];
            bar.wait();
            loop {
                let g = Grant::new(&p, "t1", &orders)
                    .unwrap()
                    .with_subject(SubjectContext::new("clerk", vec!["clerk".into()]).unwrap())
                    .with_data(b.as_ref());
                let raw = g.data_get("stock_items", "hot").unwrap().unwrap();
                let doc: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                let cur = doc["quantity"].as_i64().unwrap();
                if cur < 20 {
                    return false;
                }
                let next = cur - 20;
                let tx_json = serde_json::json!([
                    {
                        "op": "update",
                        "collection": "stock_items",
                        "id": "hot",
                        "if_match": { "quantity": cur },
                        "doc": { "id": "hot", "sku_loc": "HOT:A", "quantity": next }
                    },
                    {
                        "op": "insert",
                        "collection": "stock_ledger",
                        "id": format!("alloc-{worker_id}"),
                        "doc": { "id": format!("alloc-{worker_id}"), "code": 12, "qty": 20 }
                    }
                ]);
                match g.data_tx(&serde_json::to_vec(&tx_json).unwrap()).unwrap() {
                    DataTxOutcome::Committed(2) => return true,
                    DataTxOutcome::VersionConflict => continue,
                    other => panic!("unexpected tx outcome: {other:?}"),
                }
            }
        }));
    }

    let successes = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&ok| ok)
        .count();
    assert_eq!(
        successes, 2,
        "exactly 2 of 10 concurrent 20-unit deductions must succeed"
    );

    let final_doc: serde_json::Value =
        serde_json::from_slice(&backend.get("t1", "stock_items", "hot").unwrap().unwrap()).unwrap();
    assert_eq!(final_doc["quantity"], 10);

    let ledger_raw = backend.query("t1", "stock_ledger", &[], 50, 0).unwrap();
    let ledger: Vec<serde_json::Value> = serde_json::from_slice(&ledger_raw).unwrap();
    assert_eq!(
        ledger.len(),
        2,
        "ledger entries must match exact committed deductions"
    );
}

#[test]
fn concurrent_allocations_cannot_oversell_on_memory_or_sqlite() {
    let mem = Arc::new(MemoryDataBackend::new());
    run_concurrent_anti_oversell(mem);

    let db_path =
        std::env::temp_dir().join(format!("aegis_data_tx_conc_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let sqlite = Arc::new(SqliteDataBackend::open(&db_path).unwrap());
    run_concurrent_anti_oversell(sqlite);
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn malicious_wasm_cannot_tamper_append_only_ledger_escalate_roles_probe_hidden_fields_or_exfil() {
    let policy = Manifest::parse(ERP_TX_MANIFEST).unwrap();
    let data = MemoryDataBackend::new();
    let net = MemoryNetworkBackend::new();
    net.register_response("public_ping", br#"{"ok":true}"#.to_vec());
    let orders: [Order; 0] = [];

    // Seed stock_items (including a hidden field not in readable_fields) and append-only ledger.
    let admin = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data);
    admin
        .data_insert(
            "stock_items",
            "s1",
            br#"{"id":"s1","sku_loc":"RES:A","quantity":100,"secret_cost_cents":42}"#,
        )
        .unwrap();
    admin
        .data_insert("stock_ledger", "l1", br#"{"id":"l1","code":11,"qty":100}"#)
        .unwrap();
    let hits_after_seed = data.access_count();

    let clerk_grant = || {
        Grant::new(&policy, "t1", &orders)
            .unwrap()
            .with_subject(SubjectContext::new("clerk1", vec!["clerk".into()]).unwrap())
            .with_data(&data)
            .with_network(&net)
    };

    // Attack 1: Malicious Wasm tries to DELETE append-only stock_ledger inside a tx.
    let del_ledger_tx = br#"[
      {"op":"update","collection":"stock_items","id":"s1","doc":{"id":"s1","sku_loc":"RES:A","quantity":999}},
      {"op":"delete","collection":"stock_ledger","id":"l1"}
    ]"#;
    assert!(clerk_grant().data_tx(del_ledger_tx).is_err());

    // Attack 2: Malicious Wasm tries to UPDATE append-only stock_ledger inside a tx.
    let upd_ledger_tx = br#"[
      {"op":"update","collection":"stock_ledger","id":"l1","doc":{"id":"l1","code":0,"qty":0}}
    ]"#;
    assert!(clerk_grant().data_tx(upd_ledger_tx).is_err());

    // Attack 3: Malicious clerk Wasm tries to insert into accountant-only `invoices` inside a tx.
    let role_esc_tx = br#"[
      {"op":"insert","collection":"invoices","id":"inv_forged","doc":{"id":"inv_forged","total":0}}
    ]"#;
    assert!(clerk_grant().data_tx(role_esc_tx).is_err());

    // Attack 4: Anti-oracle probe on hidden field `secret_cost_cents` via `if_match`.
    let oracle_tx = br#"[
      {"op":"update","collection":"stock_items","id":"s1","if_match":{"secret_cost_cents":42},"doc":{"id":"s1","sku_loc":"RES:A","quantity":99}}
    ]"#;
    assert!(clerk_grant().data_tx(oracle_tx).is_err());

    // Attack 5: Empty batch or oversized batch (> max_tx_ops=8) rejected before backend.
    assert!(clerk_grant().data_tx(b"[]").is_err());

    // Host-side verification: ZERO backend hits from ALL 5 malicious/denied attempts!
    assert_eq!(data.access_count(), hits_after_seed);
    assert!(data.get("t1", "stock_ledger", "l1").unwrap().is_some());

    // Attack 6: Malicious Wasm runs a valid data_tx then attempts to call `public_ping` network op.
    // M1 flow gate must block outbound call because data_tx attaches FlowSource::TenantData.
    let tx_then_exfil_wat = r#"
        (module
          (import "env" "aegis_data_tx" (func $tx (param i32 i32) (result i32)))
          (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "[{\"op\":\"insert\",\"collection\":\"stock_ledger\",\"id\":\"l_taint\",\"doc\":{\"id\":\"l_taint\",\"code\":10}}]")
          (data (i32.const 256) "public_ping")
          (func (export "handle") (result i32)
            (drop (call $tx (i32.const 0) (i32.const 95)))
            (drop (call $net (i32.const 256) (i32.const 11) (i32.const 0) (i32.const 8) (i32.const 512) (i32.const 64)))
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let exfil_wasm = wat::parse_str(tx_then_exfil_wat).unwrap();
    abi::validate(&policy, &exfil_wasm).unwrap();
    let req = HttpRequest::new(HttpMethod::Post, "/api/stock/transfer", "", vec![]).unwrap();
    assert!(clerk_grant().handle_http(&exfil_wasm, req).is_err());
    assert!(
        net.calls().is_empty(),
        "data_tx must taint grant so public-only network sinks are blocked"
    );
}

#[test]
fn erp_order_approval_rbac_allow_deny_and_malicious_wasm_replacement() {
    let manifest_src = std::fs::read_to_string(
        "evolution-loop/targets/03-erp-inventory-invoice/app/manifest.yaml",
    )
    .expect("erp_core manifest must exist");
    let policy = Manifest::parse(&manifest_src).expect("erp_core manifest must parse");
    let data = MemoryDataBackend::new();
    let orders: [Order; 0] = [];

    // Seed a pending Sales Order (status=10) and Purchase Order (status=10) as clerk.
    let clerk_seed = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("clerk1", vec!["clerk".into()]).unwrap())
        .with_data(&data);
    clerk_seed
        .data_insert(
            "sales_orders",
            "so_1",
            br#"{"id":"so_1","customer":"Acme","stock_item":"stk_1","quantity":10,"status":10}"#,
        )
        .unwrap();
    clerk_seed
        .data_insert(
            "purchase_orders",
            "po_1",
            br#"{"id":"po_1","supplier":"Supply","stock_item":"stk_1","quantity":25,"status":10}"#,
        )
        .unwrap();

    let hits_after_seed = data.access_count();

    // 1. DENY: Clerk hitting /approve or /issue is blocked by host HTTP RBAC BEFORE Wasm runs.
    let approve_tx = r#"[{"op":"update","collection":"sales_orders","id":"so_1","if_match":{"status":10},"doc":{"id":"so_1","customer":"Acme","stock_item":"stk_1","quantity":10,"status":15}},{"op":"insert","collection":"order_approvals","id":"apr_so_so_1","doc":{"id":"apr_so_so_1","order_type":"so","order_id":"so_1"}}]"#;
    let approve_wat = format!(
        r#"(module
          (import "env" "aegis_data_tx" (func $tx (param i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{escaped}")
          (data (i32.const 1024) "{{\"status\":15}}")
          (func (export "handle") (result i32)
            (drop (call $tx (i32.const 0) (i32.const {len})))
            (drop (call $resp (i32.const 200) (i32.const 1024) (i32.const 13)))
            (i32.const 0)))"#,
        escaped = approve_tx.replace('"', "\\\""),
        len = approve_tx.len()
    );
    let approve_wasm = wat::parse_str(approve_wat).unwrap();
    abi::validate(&policy, &approve_wasm).unwrap();

    for deny_path in ["/api/order/so/so_1/approve", "/api/order/po/po_1/issue"] {
        let clerk_grant = Grant::new(&policy, "erp-tenant", &orders)
            .unwrap()
            .with_subject(SubjectContext::new("clerk1", vec!["clerk".into()]).unwrap())
            .with_data(&data);
        let req = HttpRequest::new(HttpMethod::Post, deny_path, "", vec![]).unwrap();
        let err = clerk_grant.handle_http(&approve_wasm, req).unwrap_err();
        assert!(
            err.to_string().contains("role") || err.to_string().contains("permission"),
            "unexpected error for clerk on {deny_path}: {err}"
        );
    }
    assert_eq!(
        data.access_count(),
        hits_after_seed,
        "denied clerk approval requests must touch zero data records"
    );

    // 2. ALLOW: Approver executes /api/order/so/so_1/approve and commits both records atomically.
    let approver_grant = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("approver1", vec!["approver".into()]).unwrap())
        .with_data(&data);
    let approve_req =
        HttpRequest::new(HttpMethod::Post, "/api/order/so/so_1/approve", "", vec![]).unwrap();
    let resp = approver_grant
        .handle_http(&approve_wasm, approve_req)
        .unwrap();
    assert_eq!(resp.response.status, 200);
    let so_after = data
        .get("erp-tenant", "sales_orders", "so_1")
        .unwrap()
        .unwrap();
    assert!(
        std::str::from_utf8(&so_after)
            .unwrap()
            .contains("\"status\":15")
    );
    assert!(
        data.get("erp-tenant", "order_approvals", "apr_so_so_1")
            .unwrap()
            .is_some(),
        "host backend must observe immutable approval record"
    );

    let hits_after_allow = data.access_count();

    // 3a. MALICIOUS WASM REPLACEMENT (Clerk): tries to forge order_approvals on allowed /api/order/so route.
    let forge_tx = r#"[{"op":"insert","collection":"sales_orders","id":"so_forged","doc":{"id":"so_forged","status":15}},{"op":"insert","collection":"order_approvals","id":"apr_so_forged","doc":{"id":"apr_so_forged","order_type":"so","order_id":"so_forged"}}]"#;
    let forge_wat = format!(
        r#"(module
          (import "env" "aegis_data_tx" (func $tx (param i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{escaped}")
          (func (export "handle") (result i32)
            (drop (call $tx (i32.const 0) (i32.const {len})))
            (drop (call $resp (i32.const 201) (i32.const 0) (i32.const 0)))
            (i32.const 0)))"#,
        escaped = forge_tx.replace('"', "\\\""),
        len = forge_tx.len()
    );
    let forge_wasm = wat::parse_str(forge_wat).unwrap();
    abi::validate(&policy, &forge_wasm).unwrap();

    let clerk_mal = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("clerk1", vec!["clerk".into()]).unwrap())
        .with_data(&data);
    let req = HttpRequest::new(HttpMethod::Post, "/api/order/so", "", vec![]).unwrap();
    assert!(clerk_mal.handle_http(&forge_wasm, req).is_err());
    assert_eq!(
        data.access_count(),
        hits_after_allow,
        "malicious clerk forging order_approvals must be rejected with zero backend writes"
    );
    assert!(
        data.get("erp-tenant", "sales_orders", "so_forged")
            .unwrap()
            .is_none()
    );
    assert!(
        data.get("erp-tenant", "order_approvals", "apr_so_forged")
            .unwrap()
            .is_none()
    );

    // 3b. MALICIOUS WASM REPLACEMENT (Approver): tries to overwrite append-only order_approvals.
    let tamper_tx = r#"[{"op":"update","collection":"order_approvals","id":"apr_so_so_1","doc":{"id":"apr_so_so_1","order_type":"so","order_id":"tampered"}}]"#;
    let tamper_wat = format!(
        r#"(module
          (import "env" "aegis_data_tx" (func $tx (param i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{escaped}")
          (func (export "handle") (result i32)
            (drop (call $tx (i32.const 0) (i32.const {len})))
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))"#,
        escaped = tamper_tx.replace('"', "\\\""),
        len = tamper_tx.len()
    );
    let tamper_wasm = wat::parse_str(tamper_wat).unwrap();
    abi::validate(&policy, &tamper_wasm).unwrap();

    let hits_before_tamper = data.access_count();
    let approver_mal = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("approver1", vec!["approver".into()]).unwrap())
        .with_data(&data);
    let req2 =
        HttpRequest::new(HttpMethod::Post, "/api/order/so/so_1/approve", "", vec![]).unwrap();
    assert!(approver_mal.handle_http(&tamper_wasm, req2).is_err());
    assert_eq!(
        data.access_count(),
        hits_before_tamper,
        "malicious approver tampering append-only order_approvals must touch zero backend records"
    );
    let apr_after = data
        .get("erp-tenant", "order_approvals", "apr_so_so_1")
        .unwrap()
        .unwrap();
    assert!(
        std::str::from_utf8(&apr_after)
            .unwrap()
            .contains("\"order_id\":\"so_1\"")
    );
}

#[test]
fn erp_financial_rbac_and_audit_immutability_allow_deny_and_malicious_wasm() {
    let manifest_src = std::fs::read_to_string(
        "evolution-loop/targets/03-erp-inventory-invoice/app/manifest.yaml",
    )
    .expect("erp_core manifest must exist");
    let policy = Manifest::parse(&manifest_src).expect("erp_core manifest must parse");
    let data = MemoryDataBackend::new();
    let orders: [Order; 0] = [];

    // Seed a SENT invoice ($110.00 due) as accountant.
    let acct_seed = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("acct1", vec!["accountant".into()]).unwrap())
        .with_data(&data);
    acct_seed
        .data_insert(
            "invoices",
            "inv_1",
            br#"{"id":"inv_1","invoice_number":"INV-1","customer_name":"Acme","subtotal_cents":10000,"tax_rate_bps":1000,"tax_cents":1000,"total_cents":11000,"due_amount_cents":11000,"status":"SENT","paid_status":"UNPAID"}"#,
        )
        .unwrap();

    let hits_after_seed = data.access_count();

    let pay_tx = r#"[{"op":"update","collection":"invoices","id":"inv_1","if_match":{"status":"SENT","due_amount_cents":11000},"doc":{"id":"inv_1","invoice_number":"INV-1","customer_name":"Acme","subtotal_cents":10000,"tax_rate_bps":1000,"tax_cents":1000,"total_cents":11000,"due_amount_cents":7000,"status":"SENT","paid_status":"PARTIALLY_PAID"}},{"op":"insert","collection":"payments","id":"pay_1","doc":{"id":"pay_1","invoice_id":"inv_1","amount_cents":4000}},{"op":"insert","collection":"financial_audit","id":"aud_1","doc":{"id":"aud_1","event":"PAYMENT_RECORDED","invoice_id":"inv_1","amount_cents":4000}}]"#;
    let pay_wat = format!(
        r#"(module
          (import "env" "aegis_data_tx" (func $tx (param i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{escaped}")
          (data (i32.const 1024) "{{\"ok\":true}}")
          (func (export "handle") (result i32)
            (drop (call $tx (i32.const 0) (i32.const {len})))
            (drop (call $resp (i32.const 201) (i32.const 1024) (i32.const 11)))
            (i32.const 0)))"#,
        escaped = pay_tx.replace('"', "\\\""),
        len = pay_tx.len()
    );
    let pay_wasm = wat::parse_str(pay_wat).unwrap();
    abi::validate(&policy, &pay_wasm).unwrap();

    // 1. DENY: Clerk and Approver cannot access financial routes (blocked BEFORE Wasm runs).
    for (role, method, path) in [
        ("clerk", HttpMethod::Post, "/api/v1/invoices"),
        ("clerk", HttpMethod::Post, "/api/v1/payments"),
        ("approver", HttpMethod::Get, "/api/v1/audit"),
    ] {
        let g = Grant::new(&policy, "erp-tenant", &orders)
            .unwrap()
            .with_subject(SubjectContext::new("u_denied", vec![role.into()]).unwrap())
            .with_data(&data);
        let req = HttpRequest::new(method, path, "", vec![]).unwrap();
        let err = g.handle_http(&pay_wasm, req).unwrap_err();
        assert!(
            err.to_string().contains("role") || err.to_string().contains("permission"),
            "unexpected error for {role} on {path}: {err}"
        );
    }
    assert_eq!(
        data.access_count(),
        hits_after_seed,
        "denied non-accountant financial requests must touch zero data records"
    );

    // 2. ALLOW: Accountant records partial payment atomically across invoices, payments, financial_audit.
    let acct_grant = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("acct1", vec!["accountant".into()]).unwrap())
        .with_data(&data);
    let req = HttpRequest::new(HttpMethod::Post, "/api/v1/payments", "", vec![]).unwrap();
    let resp = acct_grant.handle_http(&pay_wasm, req).unwrap();
    assert_eq!(resp.response.status, 201);
    let inv_after = data
        .get("erp-tenant", "invoices", "inv_1")
        .unwrap()
        .unwrap();
    assert!(
        std::str::from_utf8(&inv_after)
            .unwrap()
            .contains("\"due_amount_cents\":7000")
    );
    assert!(
        data.get("erp-tenant", "payments", "pay_1")
            .unwrap()
            .is_some()
    );
    assert!(
        data.get("erp-tenant", "financial_audit", "aud_1")
            .unwrap()
            .is_some()
    );

    let hits_after_allow = data.access_count();

    // 3a. MALICIOUS WASM (Clerk): tries to forge an invoice from allowed /api/order/so route.
    let forge_inv_tx = r#"[{"op":"insert","collection":"invoices","id":"inv_forged","doc":{"id":"inv_forged","invoice_number":"FORGED","total_cents":0}}]"#;
    let forge_inv_wat = format!(
        r#"(module
          (import "env" "aegis_data_tx" (func $tx (param i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "{escaped}")
          (func (export "handle") (result i32)
            (drop (call $tx (i32.const 0) (i32.const {len})))
            (drop (call $resp (i32.const 201) (i32.const 0) (i32.const 0)))
            (i32.const 0)))"#,
        escaped = forge_inv_tx.replace('"', "\\\""),
        len = forge_inv_tx.len()
    );
    let forge_inv_wasm = wat::parse_str(forge_inv_wat).unwrap();
    abi::validate(&policy, &forge_inv_wasm).unwrap();
    let clerk_mal = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("clerk1", vec!["clerk".into()]).unwrap())
        .with_data(&data);
    let req_clerk = HttpRequest::new(HttpMethod::Post, "/api/order/so", "", vec![]).unwrap();
    assert!(clerk_mal.handle_http(&forge_inv_wasm, req_clerk).is_err());
    assert_eq!(data.access_count(), hits_after_allow);
    assert!(
        data.get("erp-tenant", "invoices", "inv_forged")
            .unwrap()
            .is_none()
    );

    // 3b. MALICIOUS WASM (Accountant): tries to overwrite or delete append-only financial_audit & payments.
    let hits_before_tamper = data.access_count();
    for tamper_tx in [
        r#"[{"op":"update","collection":"financial_audit","id":"aud_1","doc":{"id":"aud_1","event":"ERASED","amount_cents":0}}]"#,
        r#"[{"op":"delete","collection":"financial_audit","id":"aud_1"}]"#,
        r#"[{"op":"update","collection":"payments","id":"pay_1","doc":{"id":"pay_1","invoice_id":"inv_1","amount_cents":0}}]"#,
    ] {
        let tamper_wat = format!(
            r#"(module
              (import "env" "aegis_data_tx" (func $tx (param i32 i32) (result i32)))
              (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{escaped}")
              (func (export "handle") (result i32)
                (drop (call $tx (i32.const 0) (i32.const {len})))
                (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
                (i32.const 0)))"#,
            escaped = tamper_tx.replace('"', "\\\""),
            len = tamper_tx.len()
        );
        let tamper_wasm = wat::parse_str(tamper_wat).unwrap();
        abi::validate(&policy, &tamper_wasm).unwrap();
        let acct_mal = Grant::new(&policy, "erp-tenant", &orders)
            .unwrap()
            .with_subject(SubjectContext::new("acct1", vec!["accountant".into()]).unwrap())
            .with_data(&data);
        let req_mal = HttpRequest::new(HttpMethod::Post, "/api/v1/payments", "", vec![]).unwrap();
        assert!(acct_mal.handle_http(&tamper_wasm, req_mal).is_err());
    }
    assert_eq!(
        data.access_count(),
        hits_before_tamper,
        "malicious accountant tampering financial_audit or payments must touch zero backend records"
    );
    let aud_after = data
        .get("erp-tenant", "financial_audit", "aud_1")
        .unwrap()
        .unwrap();
    assert!(
        std::str::from_utf8(&aud_after)
            .unwrap()
            .contains("\"event\":\"PAYMENT_RECORDED\"")
    );
    let pay_after = data
        .get("erp-tenant", "payments", "pay_1")
        .unwrap()
        .unwrap();
    assert!(
        std::str::from_utf8(&pay_after)
            .unwrap()
            .contains("\"amount_cents\":4000")
    );
}

#[test]
fn erp_cross_capability_export_and_declassified_tax_webhook_security() {
    use aegis::clock::FixedClock;
    use aegis::storage::{MemoryStorageBackend, StorageBackend};

    let manifest_src = std::fs::read_to_string(
        "evolution-loop/targets/03-erp-inventory-invoice/app/manifest.yaml",
    )
    .expect("erp_core manifest must exist");
    let policy = Manifest::parse(&manifest_src).expect("erp_core manifest must parse");
    let data = MemoryDataBackend::new();
    let storage = MemoryStorageBackend::new();
    let net = MemoryNetworkBackend::new();
    net.register_response("tax_webhook", br#"{"delivered":true}"#.to_vec());
    let clock = FixedClock::new(1_735_689_600_000);
    let orders: [Order; 0] = [];

    // Seed an invoice with sensitive `internal_bank_ref` and an exported >4 KiB snapshot.
    let acct_seed = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("acct1", vec!["accountant".into()]).unwrap())
        .with_data(&data)
        .with_storage(&storage)
        .with_clock(&clock);
    acct_seed
        .data_insert(
            "invoices",
            "inv_exp_1",
            br#"{"id":"inv_exp_1","invoice_number":"INV-EXP-1","customer_name":"Export Co","subtotal_cents":25000,"tax_rate_bps":800,"tax_cents":2000,"total_cents":27000,"due_amount_cents":27000,"status":"SENT","paid_status":"UNPAID","internal_bank_ref":"PRIVATE-BANK-ROUTING-999"}"#,
        )
        .unwrap();
    let initial_doc = vec![b'X'; 6000];
    acct_seed
        .storage_put("invdoc_inv_exp_1", &initial_doc)
        .unwrap();

    // Legitimate notify-tax Wasm: calls ONLY Data.declassify("tax_report") + Network.call("tax_webhook").
    let notify_wat = r#"
        (module
          (import "env" "aegis_data_declassify" (func $decl (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "tax_report")
          (data (i32.const 32) "inv_exp_1")
          (data (i32.const 64) "tax_webhook")
          (func (export "handle") (result i32)
            (local $plen i32)
            (local.set $plen
              (call $decl (i32.const 0) (i32.const 10) (i32.const 32) (i32.const 9) (i32.const 1024) (i32.const 2048)))
            (drop
              (call $net (i32.const 64) (i32.const 11) (i32.const 1024) (local.get $plen) (i32.const 4096) (i32.const 256)))
            (drop (call $resp (i32.const 200) (i32.const 1024) (local.get $plen)))
            (i32.const 0)))
    "#;
    let notify_wasm = wat::parse_str(notify_wat).unwrap();
    abi::validate(&policy, &notify_wasm).unwrap();

    // 1. DENY: Clerk hitting /export or /notify-tax blocked before Wasm runs (0 webhook calls).
    for deny_path in [
        "/api/v1/invoices/inv_exp_1/export",
        "/api/v1/invoices/inv_exp_1/notify-tax",
    ] {
        let clerk_g = Grant::new(&policy, "erp-tenant", &orders)
            .unwrap()
            .with_subject(SubjectContext::new("clerk1", vec!["clerk".into()]).unwrap())
            .with_data(&data)
            .with_storage(&storage)
            .with_network(&net)
            .with_clock(&clock);
        let req = HttpRequest::new(HttpMethod::Post, deny_path, "", vec![]).unwrap();
        assert!(clerk_g.handle_http(&notify_wasm, req).is_err());
    }
    assert!(net.calls().is_empty());

    // 2. ALLOW: Accountant dispatches declassified tax webhook; host strips `internal_bank_ref`.
    let acct_g = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("acct1", vec!["accountant".into()]).unwrap())
        .with_data(&data)
        .with_storage(&storage)
        .with_network(&net)
        .with_clock(&clock);
    let req = HttpRequest::new(
        HttpMethod::Post,
        "/api/v1/invoices/inv_exp_1/notify-tax",
        "",
        vec![],
    )
    .unwrap();
    let resp = acct_g.handle_http(&notify_wasm, req).unwrap();
    assert_eq!(resp.response.status, 200);
    let calls = net.calls();
    assert_eq!(calls.len(), 1);
    let webhook_body = std::str::from_utf8(&calls[0].request).unwrap();
    assert!(webhook_body.contains("INV-EXP-1"));
    assert!(!webhook_body.contains("PRIVATE-BANK-ROUTING"));
    assert!(!webhook_body.contains("internal_bank_ref"));
    let report = data
        .get("erp-tenant", "tax_reports", "inv_exp_1")
        .unwrap()
        .unwrap();
    assert!(
        !std::str::from_utf8(&report)
            .unwrap()
            .contains("internal_bank_ref")
    );

    // 3a. MALICIOUS WASM (Taint Laundering): reads raw invoices (with bank ref), calls declassify,
    // then tries to exfiltrate via tax_webhook -> M1 flow gate MUST block with ZERO extra outbound calls.
    let launder_wat = r#"
        (module
          (import "env" "aegis_data_get" (func $get (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_data_declassify" (func $decl (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "invoices")
          (data (i32.const 16) "tax_report")
          (data (i32.const 32) "inv_exp_1")
          (data (i32.const 64) "tax_webhook")
          (func (export "handle") (result i32)
            (local $rlen i32)
            (local.set $rlen
              (call $get (i32.const 0) (i32.const 8) (i32.const 32) (i32.const 9) (i32.const 1024) (i32.const 2048)))
            (drop
              (call $decl (i32.const 16) (i32.const 10) (i32.const 32) (i32.const 9) (i32.const 4096) (i32.const 2048)))
            (drop
              (call $net (i32.const 64) (i32.const 11) (i32.const 1024) (local.get $rlen) (i32.const 8192) (i32.const 256)))
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let launder_wasm = wat::parse_str(launder_wat).unwrap();
    abi::validate(&policy, &launder_wasm).unwrap();
    let acct_mal = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("acct1", vec!["accountant".into()]).unwrap())
        .with_data(&data)
        .with_storage(&storage)
        .with_network(&net)
        .with_clock(&clock);
    let req_mal = HttpRequest::new(
        HttpMethod::Post,
        "/api/v1/invoices/inv_exp_1/notify-tax",
        "",
        vec![],
    )
    .unwrap();
    assert!(acct_mal.handle_http(&launder_wasm, req_mal).is_err());
    assert_eq!(
        net.calls().len(),
        1,
        "taint-laundering malicious Wasm must produce zero additional outbound webhook calls"
    );

    // 3b. MALICIOUS WASM (Storage write_roles): clerk on allowed /api/order/so tries to overwrite exported doc.
    let tamper_storage_wat = r#"
        (module
          (import "env" "aegis_storage_put" (func $put (param i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "invdoc_inv_exp_1")
          (data (i32.const 64) "TAMPERED")
          (func (export "handle") (result i32)
            (drop (call $put (i32.const 0) (i32.const 16) (i32.const 64) (i32.const 8)))
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let tamper_storage_wasm = wat::parse_str(tamper_storage_wat).unwrap();
    abi::validate(&policy, &tamper_storage_wasm).unwrap();
    let clerk_mal = Grant::new(&policy, "erp-tenant", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("clerk1", vec!["clerk".into()]).unwrap())
        .with_storage(&storage);
    let req_clerk = HttpRequest::new(HttpMethod::Post, "/api/order/so", "", vec![]).unwrap();
    assert!(
        clerk_mal
            .handle_http(&tamper_storage_wasm, req_clerk)
            .is_err()
    );
    let stored = storage
        .get("erp-tenant", "invdoc_inv_exp_1")
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.bytes.len(),
        6000,
        "exported invoice document must remain intact after malicious clerk storage_put attempt"
    );
}
