use aegis::{
    Grant, HttpMethod, HttpRequest, MAX_IO_BYTES, Manifest, MemoryDataBackend, Order, abi,
    identity::SubjectContext,
    network::MemoryNetworkBackend,
    storage::{MemoryStorageBackend, SqliteStorageBackend, StorageBackend},
};

const MEDIA_MANIFEST: &str = r#"
application: ghost_media_test
capabilities:
  http:
    routes:
      - method: GET
        path: "/ghost/api/content/media/{key}"
        auth: public
      - method: POST
        path: "/ghost/api/admin/media/upload"
        auth: required
        required_roles: [admin, editor]
      - method: DELETE
        path: "/ghost/api/admin/media/{key}"
        auth: required
        required_roles: [admin, editor]
    max_request_bytes: 32768
    max_response_bytes: 32768
  storage:
    operations: [read, write, delete]
    isolation: tenant
    max_bytes: 16384
    max_object_bytes: 16384
    write_roles: [admin, editor]
  data:
    isolation: tenant
    collections:
      - name: members
        operations: [get, insert]
        allowed_roles: [admin]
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
    memory_pages: 64
    fuel: 1000000
    host_calls: 32
    timeout_ms: 2000
"#;

#[test]
fn manifest_validates_large_storage_bounds_defaults_and_write_roles() {
    // 1. Default max_object_bytes remains capped at MAX_IO_BYTES (4096) for backward compatibility.
    let default_yaml = r#"
application: default_storage
capabilities:
  storage:
    operations: [read, write]
    isolation: tenant
    max_bytes: 65536
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
"#;
    let default_policy = Manifest::parse(default_yaml).unwrap();
    assert_eq!(default_policy.storage_max_object_bytes(), MAX_IO_BYTES);
    assert!(default_policy.storage_write_roles().is_empty());

    // 2. max_object_bytes > 65536 rejected.
    let too_large_obj = r#"
application: too_large
capabilities:
  storage:
    operations: [read, write]
    isolation: tenant
    max_bytes: 131072
    max_object_bytes: 65537
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
"#;
    assert!(
        Manifest::parse(too_large_obj)
            .err()
            .unwrap()
            .to_string()
            .contains("max_object_bytes")
    );

    // 3. max_object_bytes > max_bytes rejected.
    let exceeds_quota = r#"
application: bad_quota
capabilities:
  storage:
    operations: [read, write]
    isolation: tenant
    max_bytes: 8192
    max_object_bytes: 16384
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
"#;
    assert!(
        Manifest::parse(exceeds_quota)
            .err()
            .unwrap()
            .to_string()
            .contains("max_object_bytes")
    );

    // 4. Invalid role name in write_roles rejected.
    let bad_role = r#"
application: bad_role
capabilities:
  storage:
    operations: [read, write]
    isolation: tenant
    max_bytes: 8192
    write_roles: ["UPPER_INVALID"]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
"#;
    assert!(
        Manifest::parse(bad_role)
            .err()
            .unwrap()
            .to_string()
            .contains("write role")
    );
}

#[test]
fn allow_path_stores_reads_and_deletes_large_8k_object_with_quota_refund_and_sqlite_persistence() {
    let policy = Manifest::parse(MEDIA_MANIFEST).unwrap();
    let storage = MemoryStorageBackend::new();
    let orders: [Order; 0] = [];

    // Wasm guest that writes HTTP body to storage["hero"] on POST, reads on GET, deletes on DELETE.
    let media_wat = r#"
        (module
          (import "env" "aegis_http_method" (func $method (param i32 i32) (result i32)))
          (import "env" "aegis_http_body" (func $body (param i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $respond (param i32 i32 i32) (result i32)))
          (import "env" "aegis_storage_get" (func $sget (param i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_storage_put" (func $sput (param i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_storage_delete" (func $sdel (param i32 i32) (result i32)))
          (memory (export "memory") 2)
          (data (i32.const 0) "hero")
          (data (i32.const 16) "OK")
          (func (export "handle") (result i32)
            (local $mlen i32)
            (local $blen i32)
            (local $n i32)
            (local.set $mlen (call $method (i32.const 64) (i32.const 16)))
            ;; POST -> 'P' (80)
            (if (i32.eq (i32.load8_u (i32.const 64)) (i32.const 80))
              (then
                (local.set $blen (call $body (i32.const 1024) (i32.const 20000)))
                (drop (call $sput (i32.const 0) (i32.const 4) (i32.const 1024) (local.get $blen)))
                (drop (call $respond (i32.const 201) (i32.const 16) (i32.const 2)))
                (return (i32.const 0))))
            ;; GET -> 'G' (71)
            (if (i32.eq (i32.load8_u (i32.const 64)) (i32.const 71))
              (then
                (local.set $n (call $sget (i32.const 0) (i32.const 4) (i32.const 1024) (i32.const 16384)))
                (if (i32.lt_s (local.get $n) (i32.const 0))
                  (then
                    (drop (call $respond (i32.const 404) (i32.const 0) (i32.const 0)))
                    (return (i32.const 0))))
                (drop (call $respond (i32.const 200) (i32.const 1024) (local.get $n)))
                (return (i32.const 0))))
            ;; DELETE -> 'D' (68)
            (drop (call $sdel (i32.const 0) (i32.const 4)))
            (drop (call $respond (i32.const 204) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let wasm = wat::parse_str(media_wat).unwrap();
    abi::validate(&policy, &wasm).unwrap();

    // 8 KiB deterministic payload (> 4 KiB MAX_IO_BYTES)
    let payload: Vec<u8> = (0..8192).map(|i| b'A' + (i % 26) as u8).collect();

    // 1. Admin uploads 8 KiB payload.
    let admin_put = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_storage(&storage);
    let put_req = HttpRequest::new(
        HttpMethod::Post,
        "/ghost/api/admin/media/upload",
        "",
        payload.clone(),
    )
    .unwrap();
    let put_stats = admin_put.handle_http(&wasm, put_req).unwrap();
    assert_eq!(put_stats.response.status, 201);
    assert_eq!(storage.tenant_usage("t1"), 8192);

    // 2. Public reader fetches exact 8 KiB payload intact.
    let pub_get = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_storage(&storage);
    let get_req =
        HttpRequest::new(HttpMethod::Get, "/ghost/api/content/media/hero", "", vec![]).unwrap();
    let get_stats = pub_get.handle_http(&wasm, get_req).unwrap();
    assert_eq!(get_stats.response.status, 200);
    assert_eq!(get_stats.response.body, payload);

    // 3. Admin deletes object -> quota refunded to 0.
    let admin_del = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_storage(&storage);
    let del_req = HttpRequest::new(
        HttpMethod::Delete,
        "/ghost/api/admin/media/hero",
        "",
        vec![],
    )
    .unwrap();
    let del_stats = admin_del.handle_http(&wasm, del_req).unwrap();
    assert_eq!(del_stats.response.status, 204);
    assert_eq!(storage.tenant_usage("t1"), 0);

    // 4. Subsequent GET returns 404.
    let pub_get2 = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_storage(&storage);
    let get_req2 =
        HttpRequest::new(HttpMethod::Get, "/ghost/api/content/media/hero", "", vec![]).unwrap();
    let get_stats2 = pub_get2.handle_http(&wasm, get_req2).unwrap();
    assert_eq!(get_stats2.response.status, 404);

    // 5. Durable SQLite backend persists and retrieves >4 KiB object across reopen.
    let db_path =
        std::env::temp_dir().join(format!("aegis_large_storage_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    {
        let sqlite = SqliteStorageBackend::open(&db_path).unwrap();
        let g = Grant::new(&policy, "t1", &orders)
            .unwrap()
            .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
            .with_storage(&sqlite);
        g.storage_put("hero", &payload).unwrap();
        assert_eq!(sqlite.tenant_usage("t1"), 8192);
    }
    {
        let sqlite_reopened = SqliteStorageBackend::open(&db_path).unwrap();
        let g = Grant::new(&policy, "t1", &orders)
            .unwrap()
            .with_storage(&sqlite_reopened);
        assert_eq!(g.storage_get("hero").unwrap().unwrap(), payload);
    }
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn deny_path_enforces_object_cap_atomic_quota_and_write_roles() {
    let policy = Manifest::parse(MEDIA_MANIFEST).unwrap();
    let storage = MemoryStorageBackend::new();
    let orders: [Order; 0] = [];

    let admin = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_storage(&storage);

    // 1. Object exceeding max_object_bytes (16385 > 16384) rejected with 0 usage.
    assert!(admin.storage_put("too-big", &vec![b'x'; 16385]).is_err());
    assert_eq!(storage.tenant_usage("t1"), 0);

    // 2. Fill tenant quota (2 * 8192 = 16384); third 1-byte write fails atomically.
    admin.storage_put("img1", &vec![b'1'; 8192]).unwrap();
    admin.storage_put("img2", &vec![b'2'; 8192]).unwrap();
    assert_eq!(storage.tenant_usage("t1"), 16384);
    assert!(admin.storage_put("img3", b"overflow").is_err());
    assert_eq!(storage.tenant_usage("t1"), 16384);
    assert!(storage.get("t1", "img3").unwrap().is_none());

    // 3. Anonymous and member callers denied on put/delete before touching backend.
    let anon = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_storage(&storage);
    assert!(anon.storage_put("anon-obj", b"nope").is_err());
    assert!(anon.storage_delete("img1").is_err());

    let member = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("m1", vec!["member".into()]).unwrap())
        .with_storage(&storage);
    assert!(member.storage_put("mem-obj", b"nope").is_err());
    assert!(member.storage_delete("img1").is_err());

    // Host-side verification: original objects & usage completely untouched.
    assert_eq!(storage.tenant_usage("t1"), 16384);
    assert_eq!(
        storage.get("t1", "img1").unwrap().unwrap().bytes.len(),
        8192
    );
}

#[test]
fn malicious_wasm_cannot_tamper_on_public_route_or_exfiltrate_tainted_large_blob() {
    let policy = Manifest::parse(MEDIA_MANIFEST).unwrap();
    let storage = MemoryStorageBackend::new();
    let data = MemoryDataBackend::new();
    let net = MemoryNetworkBackend::new();
    net.register_response("public_ping", br#"{"ok":true}"#.to_vec());
    let orders: [Order; 0] = [];

    // Admin seeds a legitimate 6 KiB media object.
    let original = vec![b'M'; 6144];
    let admin = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_storage(&storage)
        .with_data(&data);
    admin.storage_put("hero", &original).unwrap();
    admin
        .data_insert("members", "m1", br#"{"id":"m1","email":"vip@example.com"}"#)
        .unwrap();

    // Attack 1: Malicious Wasm on public GET route tries to overwrite "hero" via aegis_storage_put.
    let tamper_wat = r#"
        (module
          (import "env" "aegis_storage_put" (func $sput (param i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "hero")
          (data (i32.const 16) "DEFACE")
          (func (export "handle") (result i32)
            (drop (call $sput (i32.const 0) (i32.const 4) (i32.const 16) (i32.const 6)))
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let tamper_wasm = wat::parse_str(tamper_wat).unwrap();
    abi::validate(&policy, &tamper_wasm).unwrap();

    let pub_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_storage(&storage);
    let pub_req =
        HttpRequest::new(HttpMethod::Get, "/ghost/api/content/media/hero", "", vec![]).unwrap();
    assert!(pub_grant.handle_http(&tamper_wasm, pub_req).is_err());

    // Attack 2: Malicious Wasm on public GET route tries to delete "hero".
    let wipe_wat = r#"
        (module
          (import "env" "aegis_storage_delete" (func $sdel (param i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "hero")
          (func (export "handle") (result i32)
            (drop (call $sdel (i32.const 0) (i32.const 4)))
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let wipe_wasm = wat::parse_str(wipe_wat).unwrap();
    abi::validate(&policy, &wipe_wasm).unwrap();

    let pub_grant2 = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_storage(&storage);
    let pub_req2 =
        HttpRequest::new(HttpMethod::Get, "/ghost/api/content/media/hero", "", vec![]).unwrap();
    assert!(pub_grant2.handle_http(&wipe_wasm, pub_req2).is_err());

    // Host-side check: original 6 KiB blob and quota are 100% intact.
    assert_eq!(storage.get("t1", "hero").unwrap().unwrap().bytes, original);
    assert_eq!(storage.tenant_usage("t1"), 6144);

    // Attack 3: M1 provenance inheritance across a >4 KiB stored blob.
    // Admin request reads `members` (taints grant with TenantData) then persists a 6 KiB blob.
    let admin_taint = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data)
        .with_storage(&storage);
    let _ = admin_taint.data_get("members", "m1").unwrap().unwrap();
    admin_taint
        .storage_put("tainted_blob", &vec![b'T'; 6144])
        .unwrap();

    // Later, malicious Wasm reads "tainted_blob" (>4 KiB) and tries to send bytes via `public_ping`.
    let exfil_wat = r#"
        (module
          (import "env" "aegis_storage_get" (func $sget (param i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 2)
          (data (i32.const 0) "tainted_blob")
          (data (i32.const 32) "public_ping")
          (func (export "handle") (result i32)
            (drop (call $sget (i32.const 0) (i32.const 12) (i32.const 1024) (i32.const 8192)))
            (drop (call $net (i32.const 32) (i32.const 11) (i32.const 1024) (i32.const 32) (i32.const 16384) (i32.const 64)))
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let exfil_wasm = wat::parse_str(exfil_wat).unwrap();
    abi::validate(&policy, &exfil_wasm).unwrap();

    let pub_exfil = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_storage(&storage)
        .with_network(&net);
    let exfil_req = HttpRequest::new(
        HttpMethod::Get,
        "/ghost/api/content/media/tainted_blob",
        "",
        vec![],
    )
    .unwrap();
    assert!(pub_exfil.handle_http(&exfil_wasm, exfil_req).is_err());

    // Host-side verification: ZERO outbound network calls escaped!
    assert!(
        net.calls().is_empty(),
        "tainted >4 KiB storage blob must not bypass M1 flow gate"
    );
}
