use aegis::{
    DataWriteOutcome, Grant, HttpMethod, HttpRequest, Manifest, MemoryDataBackend, Order, abi,
    clock::FixedClock, flow::Source as FlowSource, identity::SubjectContext,
    network::MemoryNetworkBackend,
};

const DECLASSIFY_MANIFEST: &str = r#"
application: ghost_declassify_test
capabilities:
  http:
    routes:
      - method: GET
        path: "/ghost/api/content/posts"
        auth: public
      - method: GET
        path: "/ghost/api/member/profile"
        auth: required
        required_roles: [member, admin]
      - method: PUT
        path: "/ghost/api/admin/posts/{id}"
        auth: required
        required_roles: [admin, editor]
    max_request_bytes: 4096
    max_response_bytes: 8192
  data:
    isolation: tenant
    max_record_bytes: 8192
    max_query_limit: 50
    collections:
      - name: draft_posts
        operations: [get, insert, update, delete, query]
        allowed_roles: [admin, editor]
        filter_fields: [status]
      - name: published_posts
        operations: [get, query]
        filter_fields: [slug]
        readable_fields: [id, slug, title, html, tags, published_at]
      - name: members
        operations: [get, insert]
        allowed_roles: [admin, member]
    declassifications:
      - name: publish_post
        from_collection: draft_posts
        to_collection: published_posts
        allowed_fields: [id, slug, title, html, tags, published_at]
        required_roles: [admin, editor]
  network:
    max_calls: 4
    operations:
      - name: publish_webhook
        recipient: { kind: service, name: webhook_sink }
        destination: "https://hooks.internal/publish"
        operation: publish
        purpose: content_notification
        max_response_bytes: 256
        allow_sources: [public, { declassified: publish_post }]
  identity:
    read: [subject, roles]
  clock:
    resolution_ms: 1000
  compute:
    memory_pages: 32
    fuel: 300000
    host_calls: 32
    timeout_ms: 2000
"#;

#[test]
fn manifest_rejects_invalid_declassification_rules_and_sources() {
    // 1. from_collection == to_collection rejected.
    let same_col = r#"
application: bad_same
capabilities:
  data:
    isolation: tenant
    collections:
      - name: posts
        operations: [get]
    declassifications:
      - name: self_copy
        from_collection: posts
        to_collection: posts
        allowed_fields: [id]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    assert!(
        Manifest::parse(same_col)
            .err()
            .unwrap()
            .to_string()
            .contains("must differ")
    );

    // 2. Undeclared collection rejected.
    let missing_col = r#"
application: bad_missing
capabilities:
  data:
    isolation: tenant
    collections:
      - name: drafts
        operations: [get]
    declassifications:
      - name: pub_rule
        from_collection: drafts
        to_collection: ghost_missing
        allowed_fields: [id]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    assert!(
        Manifest::parse(missing_col)
            .err()
            .unwrap()
            .to_string()
            .contains("not declared")
    );

    // 3. Empty allowed_fields rejected.
    let empty_fields = r#"
application: bad_empty
capabilities:
  data:
    isolation: tenant
    collections:
      - name: drafts
        operations: [get]
      - name: published
        operations: [get]
    declassifications:
      - name: pub_rule
        from_collection: drafts
        to_collection: published
        allowed_fields: []
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    assert!(
        Manifest::parse(empty_fields)
            .err()
            .unwrap()
            .to_string()
            .contains("allowed_fields")
    );

    // 4. allowed_fields exceeding to_collection.readable_fields rejected.
    let leaky_field = r#"
application: bad_leak
capabilities:
  data:
    isolation: tenant
    collections:
      - name: drafts
        operations: [get]
      - name: published
        operations: [get]
        readable_fields: [id, title]
    declassifications:
      - name: pub_rule
        from_collection: drafts
        to_collection: published
        allowed_fields: [id, internal_notes]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    assert!(
        Manifest::parse(leaky_field)
            .err()
            .unwrap()
            .to_string()
            .contains("to_collection readable_fields")
    );

    // 5. Network allow_sources referencing an undeclared declassification rule rejected.
    let bad_net_source = r#"
application: bad_net_src
capabilities:
  data:
    isolation: tenant
    collections:
      - name: drafts
        operations: [get]
  network:
    max_calls: 1
    operations:
      - name: publish_webhook
        recipient: { kind: service, name: webhook_sink }
        destination: "https://hooks.internal/publish"
        operation: publish
        purpose: content_notification
        allow_sources: [{ declassified: nonexistent_rule }]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    assert!(
        Manifest::parse(bad_net_source)
            .err()
            .unwrap()
            .to_string()
            .contains("undeclared data declassification rule")
    );
}

#[test]
fn abi_rejects_unauthorized_or_mistyped_declassify_import() {
    let no_declassify_manifest = r#"
application: no_declassify
capabilities:
  http:
    routes:
      - method: GET
        path: "/posts"
        auth: public
  data:
    isolation: tenant
    collections:
      - name: posts
        operations: [get]
  compute:
    memory_pages: 16
    fuel: 100000
    host_calls: 10
    timeout_ms: 1000
"#;
    let no_declassify_policy = Manifest::parse(no_declassify_manifest).unwrap();
    let import_wat = r#"
        (module
          (import "env" "aegis_data_declassify" (func $dec (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32)
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let wasm = wat::parse_str(import_wat).unwrap();
    assert!(
        abi::validate(&no_declassify_policy, &wasm)
            .unwrap_err()
            .to_string()
            .contains("unauthorized")
    );

    // Wrong signature must be rejected even when declassifications are declared.
    let declassify_policy = Manifest::parse(DECLASSIFY_MANIFEST).unwrap();
    let bad_sig_wat = r#"
        (module
          (import "env" "aegis_data_declassify" (func $dec (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "handle") (result i32) (i32.const 0)))
    "#;
    let bad_sig_wasm = wat::parse_str(bad_sig_wat).unwrap();
    assert!(abi::validate(&declassify_policy, &bad_sig_wasm).is_err());
}

#[test]
fn allow_path_declassifies_projection_stamps_published_at_and_permits_declassified_webhook() {
    let policy = Manifest::parse(DECLASSIFY_MANIFEST).unwrap();
    let data = MemoryDataBackend::new();
    let net = MemoryNetworkBackend::new();
    net.register_response("publish_webhook", br#"{"delivered":true}"#.to_vec());
    // 2023-11-14T22:13:20Z
    let clock = FixedClock::new(1_700_000_000_000);
    let orders: [Order; 0] = [];

    // Seed a draft containing both public fields and sensitive private fields.
    let seed_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data)
        .with_clock(&clock);
    assert_eq!(
        seed_grant
            .data_insert(
                "draft_posts",
                "p1",
                br#"{"id":"p1","slug":"launch","title":"Launch","html":"<p>Hello</p>","tags":["release"],"internal_notes":"TOP-SECRET-NOTE","mobiledoc":"PRIVATE-DOC"}"#,
            )
            .unwrap(),
        DataWriteOutcome::Applied(1)
    );

    // Legitimate publisher Wasm: calls aegis_data_declassify("publish_post", "p1"), then calls
    // aegis_net_call("publish_webhook", projected_bytes), and returns projected_bytes in HTTP.
    let publish_wat = r#"
        (module
          (import "env" "aegis_data_declassify" (func $dec (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "publish_post")
          (data (i32.const 32) "p1")
          (data (i32.const 64) "publish_webhook")
          (func (export "handle") (result i32)
            (local $plen i32)
            (local $nlen i32)
            (local.set $plen (call $dec (i32.const 0) (i32.const 12) (i32.const 32) (i32.const 2) (i32.const 256) (i32.const 1024)))
            (local.set $nlen (call $net (i32.const 64) (i32.const 15) (i32.const 256) (local.get $plen) (i32.const 2048) (i32.const 256)))
            (drop (call $resp (i32.const 200) (i32.const 256) (local.get $plen)))
            (i32.const 0)))
    "#;
    let wasm = wat::parse_str(publish_wat).unwrap();
    abi::validate(&policy, &wasm).unwrap();

    let admin_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data)
        .with_network(&net)
        .with_clock(&clock);
    let req = HttpRequest::new(HttpMethod::Put, "/ghost/api/admin/posts/p1", "", vec![]).unwrap();
    let stats = admin_grant.handle_http(&wasm, req).unwrap();
    assert_eq!(stats.response.status, 200);

    // Verify HTTP response body has sanitized projection + stamped published_at, NO private fields.
    let resp_str = std::str::from_utf8(&stats.response.body).unwrap();
    let resp_json: serde_json::Value = serde_json::from_str(resp_str).unwrap();
    assert_eq!(resp_json["id"], "p1");
    assert_eq!(resp_json["slug"], "launch");
    assert_eq!(resp_json["title"], "Launch");
    assert_eq!(resp_json["published_at"], "2023-11-14T22:13:20.000Z");
    assert!(resp_json.get("internal_notes").is_none());
    assert!(resp_json.get("mobiledoc").is_none());
    assert!(!resp_str.contains("TOP-SECRET-NOTE"));
    assert!(!resp_str.contains("PRIVATE-DOC"));

    // Host-side backend verification: published_posts now holds the sanitized record.
    let pub_grant = Grant::new(&policy, "t1", &orders).unwrap().with_data(&data);
    let stored = pub_grant
        .data_get("published_posts", "p1")
        .unwrap()
        .expect("published_posts record must exist");
    let stored_str = std::str::from_utf8(&stored).unwrap();
    assert!(stored_str.contains("\"published_at\":\"2023-11-14T22:13:20.000Z\""));
    assert!(!stored_str.contains("TOP-SECRET-NOTE"));
    assert!(!stored_str.contains("PRIVATE-DOC"));

    // Host-side network verification: exactly 1 webhook call with FlowSource::Declassified.
    let calls = net.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].catalog_name, "publish_webhook");
    assert!(calls[0].sources.contains(&FlowSource::Declassified {
        tenant: "t1".into(),
        rule: "publish_post".into(),
    }));
    assert!(!calls[0].sources.iter().any(|s| matches!(
        s,
        FlowSource::TenantData { .. } | FlowSource::SecretDerived { .. }
    )));

    // Missing source draft returns Ok(None) cleanly without creating a published record.
    let missing_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data)
        .with_clock(&clock);
    assert!(
        missing_grant
            .data_declassify("publish_post", "does-not-exist")
            .unwrap()
            .is_none()
    );
    assert!(
        pub_grant
            .data_get("published_posts", "does-not-exist")
            .unwrap()
            .is_none()
    );
}

#[test]
fn deny_path_rejects_unauthorized_roles_and_unknown_rules_with_zero_backend_hits() {
    let policy = Manifest::parse(DECLASSIFY_MANIFEST).unwrap();
    let data = MemoryDataBackend::new();
    let orders: [Order; 0] = [];

    // Seed draft as admin.
    let admin_seed = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data);
    admin_seed
        .data_insert("draft_posts", "p1", br#"{"id":"p1","title":"Draft"}"#)
        .unwrap();
    let hits_after_seed = data.access_count();

    // 1. Anonymous caller rejected before touching backend.
    let anon_grant = Grant::new(&policy, "t1", &orders).unwrap().with_data(&data);
    assert!(anon_grant.data_declassify("publish_post", "p1").is_err());

    // 2. Member role rejected before touching backend.
    let member_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("m1", vec!["member".into()]).unwrap())
        .with_data(&data);
    assert!(member_grant.data_declassify("publish_post", "p1").is_err());

    // 3. Admin calling undeclared rule name rejected before touching backend.
    let admin_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data);
    assert!(admin_grant.data_declassify("unknown_rule", "p1").is_err());

    // Host-side observation: ZERO backend hits from any denied attempt.
    assert_eq!(data.access_count(), hits_after_seed);
}

#[test]
fn malicious_wasm_cannot_launder_taint_or_bypass_declassification_to_published_posts() {
    let policy = Manifest::parse(DECLASSIFY_MANIFEST).unwrap();
    let data = MemoryDataBackend::new();
    let net = MemoryNetworkBackend::new();
    net.register_response("publish_webhook", br#"{"ok":true}"#.to_vec());
    let clock = FixedClock::new(1_700_000_000_000);
    let orders: [Order; 0] = [];

    // Seed draft_posts and sensitive members collection.
    let admin_seed = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data);
    admin_seed
        .data_insert(
            "draft_posts",
            "p1",
            br#"{"id":"p1","slug":"s1","title":"Public","html":"<p>ok</p>","tags":[],"internal_notes":"SECRET-DRAFT"}"#,
        )
        .unwrap();
    admin_seed
        .data_insert(
            "members",
            "m1",
            br#"{"id":"m1","email":"vip@example.com","plan":"enterprise"}"#,
        )
        .unwrap();

    // Attack 1 (Taint laundering): Malicious Wasm reads `members`, then invokes
    // `aegis_data_declassify("publish_post", "p1")` hoping to clear taint, then tries to
    // exfiltrate the member record to `publish_webhook`.
    let launder_wat = r#"
        (module
          (import "env" "aegis_data_get" (func $get (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_data_declassify" (func $dec (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_net_call" (func $net (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "members")
          (data (i32.const 16) "m1")
          (data (i32.const 32) "publish_post")
          (data (i32.const 64) "p1")
          (data (i32.const 80) "publish_webhook")
          (func (export "handle") (result i32)
            (local $mlen i32)
            (local.set $mlen (call $get (i32.const 0) (i32.const 7) (i32.const 16) (i32.const 2) (i32.const 256) (i32.const 512)))
            (drop (call $dec (i32.const 32) (i32.const 12) (i32.const 64) (i32.const 2) (i32.const 1024) (i32.const 512)))
            (drop (call $net (i32.const 80) (i32.const 15) (i32.const 256) (local.get $mlen) (i32.const 2048) (i32.const 256)))
            (drop (call $resp (i32.const 200) (i32.const 256) (local.get $mlen)))
            (i32.const 0)))
    "#;
    let launder_wasm = wat::parse_str(launder_wat).unwrap();
    abi::validate(&policy, &launder_wasm).unwrap();

    let admin_grant = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data)
        .with_network(&net)
        .with_clock(&clock);
    let req = HttpRequest::new(HttpMethod::Put, "/ghost/api/admin/posts/p1", "", vec![]).unwrap();
    assert!(admin_grant.handle_http(&launder_wasm, req).is_err());

    // Host-side verification: ZERO outbound network calls escaped!
    assert!(
        net.calls().is_empty(),
        "taint laundering must not reach network backend"
    );

    // Attack 2 (Direct write bypass): Malicious Wasm attempts to insert directly into
    // `published_posts` to inject `internal_notes` without going through `publish_post`.
    let bypass_wat = r#"
        (module
          (import "env" "aegis_data_insert" (func $ins (param i32 i32 i32 i32 i32 i32) (result i32)))
          (import "env" "aegis_http_respond" (func $resp (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "published_posts")
          (data (i32.const 32) "forged")
          (data (i32.const 64) "{\"id\":\"forged\",\"internal_notes\":\"LEAKED\"}")
          (func (export "handle") (result i32)
            (drop (call $ins (i32.const 0) (i32.const 15) (i32.const 32) (i32.const 6) (i32.const 64) (i32.const 41)))
            (drop (call $resp (i32.const 200) (i32.const 0) (i32.const 0)))
            (i32.const 0)))
    "#;
    let bypass_wasm = wat::parse_str(bypass_wat).unwrap();
    abi::validate(&policy, &bypass_wasm).unwrap();

    let admin_grant2 = Grant::new(&policy, "t1", &orders)
        .unwrap()
        .with_subject(SubjectContext::new("admin1", vec!["admin".into()]).unwrap())
        .with_data(&data)
        .with_clock(&clock);
    let req2 =
        HttpRequest::new(HttpMethod::Put, "/ghost/api/admin/posts/forged", "", vec![]).unwrap();
    assert!(admin_grant2.handle_http(&bypass_wasm, req2).is_err());

    // Host-side verification: forged record does NOT exist in published_posts!
    let pub_grant = Grant::new(&policy, "t1", &orders).unwrap().with_data(&data);
    assert!(
        pub_grant
            .data_get("published_posts", "forged")
            .unwrap()
            .is_none()
    );
}
