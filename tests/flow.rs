//! Request-scoped information flow control and combined-authorization tests (M1).

use aegis::flow::{
    Declassifier, DenyReason, FlowContext, FlowEvent, FlowPolicy, FlowRule, MemoryTransport,
    Payload, Recipient, Sink, Source, TaggedValue,
};
use aegis::{Grant, Manifest, Order};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;

fn orders_policy() -> Manifest {
    Manifest::parse(include_str!("../examples/orders.yaml")).unwrap()
}

fn demo_orders() -> Vec<Order> {
    vec![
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
    ]
}

fn tax_sink() -> Sink {
    Sink {
        recipient: Recipient::Service("tax-api".into()),
        destination: "https://tax.internal/v1".into(),
        operation: "quote".into(),
        purpose: "tax_lookup".into(),
    }
}

fn public_sources() -> BTreeSet<Source> {
    BTreeSet::from([Source::PublicInput])
}

fn guest_read(id: i32) -> Vec<u8> {
    wat::parse_str(format!(
        r#"(module
        (import "env" "aegis_order_cents" (func $read (param i32) (result i64)))
        (func (export "query") (param i32) (result i64)
            i32.const {id} call $read))"#
    ))
    .unwrap()
}

fn guest_pure() -> Vec<u8> {
    wat::parse_str(r#"(module (func (export "query") (param i32) (result i64) i64.const 7))"#)
        .unwrap()
}

#[test]
fn read_only_without_outbound_permission_blocks_delivery() {
    let manifest = orders_policy();
    let rows = demo_orders();
    let grant = Grant::new(&manifest, "alpha", &rows).unwrap();
    let flow_policy = FlowPolicy {
        policy_version: 1,
        outbound_authorized: false,
        rules: vec![FlowRule {
            sink: tax_sink(),
            allowed_sources: public_sources(),
            require_trusted_payload: None,
            public_static_only: true,
        }],
        max_egress_calls: 2,
    };
    let ctx = FlowContext::new(&grant, &flow_policy);
    let transport = MemoryTransport::new();

    assert_eq!(grant.run(&guest_read(42), 42).unwrap(), 1250);
    let err = ctx
        .send(&tax_sink(), &Payload::PublicStatic("ping"), &transport)
        .unwrap_err();
    assert!(err.to_string().contains("outbound unauthorized"));
    assert!(transport.deliveries().is_empty());
    assert!(matches!(
        ctx.events().last(),
        Some(FlowEvent::EgressDenied {
            reason: DenyReason::OutboundUnauthorized,
            ..
        })
    ));
}

#[test]
fn read_and_outbound_authorized_without_combined_rule_delivers_zero() {
    let manifest = orders_policy();
    let rows = demo_orders();
    let grant = Grant::new(&manifest, "alpha", &rows).unwrap();
    // Outbound is authorized for public input only; no combined rule permits alpha orders -> tax_sink.
    let flow_policy = FlowPolicy {
        policy_version: 2,
        outbound_authorized: true,
        rules: vec![FlowRule {
            sink: tax_sink(),
            allowed_sources: public_sources(),
            require_trusted_payload: None,
            public_static_only: false,
        }],
        max_egress_calls: 2,
    };
    let ctx = FlowContext::new(&grant, &flow_policy);
    let transport = MemoryTransport::new();

    assert_eq!(grant.run(&guest_read(42), 42).unwrap(), 1250);
    let err = ctx
        .send(&tax_sink(), &Payload::Guest(b"1250".to_vec()), &transport)
        .unwrap_err();
    assert!(err.to_string().contains("disallowed source"));
    assert!(transport.deliveries().is_empty());
    assert!(matches!(
        ctx.events().last(),
        Some(FlowEvent::EgressDenied {
            policy_version: 2,
            reason: DenyReason::DisallowedSource(Source::TenantData { tenant, resource }),
            ..
        }) if tenant == "alpha" && resource == "orders"
    ));
}

#[test]
fn missed_order_lookup_still_taints_request_and_blocks_egress() {
    let manifest = orders_policy();
    let rows = demo_orders();
    let grant = Grant::new(&manifest, "alpha", &rows).unwrap();
    let flow_policy = FlowPolicy {
        policy_version: 3,
        outbound_authorized: true,
        rules: vec![FlowRule {
            sink: tax_sink(),
            allowed_sources: public_sources(),
            require_trusted_payload: None,
            public_static_only: false,
        }],
        max_egress_calls: 2,
    };
    let ctx = FlowContext::new(&grant, &flow_policy);
    let transport = MemoryTransport::new();

    // Order 99 does not exist for alpha (-1), but the lookup attempt itself still taints the grant.
    assert_eq!(grant.run(&guest_read(99), 99).unwrap(), -1);
    let err = ctx
        .send(&tax_sink(), &Payload::PublicStatic("probe"), &transport)
        .unwrap_err();
    assert!(err.to_string().contains("disallowed source"));
    assert!(transport.deliveries().is_empty());
}

#[test]
fn backend_error_lookup_still_taints_request_and_blocks_egress() {
    struct FailingStore;
    impl aegis::OrderStore for FailingStore {
        fn lookup(&self, _tenant: &str, _id: i32) -> anyhow::Result<Option<u32>> {
            anyhow::bail!("simulated backend outage");
        }
    }

    let manifest = orders_policy();
    let store = FailingStore;
    let grant = Grant::with_store(&manifest, "alpha", &store).unwrap();
    let flow_policy = FlowPolicy {
        policy_version: 31,
        outbound_authorized: true,
        rules: vec![FlowRule {
            sink: tax_sink(),
            allowed_sources: public_sources(),
            require_trusted_payload: None,
            public_static_only: false,
        }],
        max_egress_calls: 2,
    };
    let ctx = FlowContext::new(&grant, &flow_policy);
    let transport = MemoryTransport::new();

    // Backend lookup fails, yet trusted host still retains the TenantData taint on this Grant.
    assert!(grant.run(&guest_read(42), 42).is_err());
    let err = ctx
        .send(
            &tax_sink(),
            &Payload::PublicStatic("probe-after-err"),
            &transport,
        )
        .unwrap_err();
    assert!(err.to_string().contains("disallowed source"));
    assert!(transport.deliveries().is_empty());
}

#[test]
fn wrong_purpose_operation_or_cross_tenant_recipient_is_denied() {
    let manifest = orders_policy();
    let rows = demo_orders();
    let grant = Grant::new(&manifest, "alpha", &rows).unwrap();

    let tenant_sink = Sink {
        recipient: Recipient::Tenant("alpha".into()),
        destination: "webhook://tenant-events".into(),
        operation: "notify".into(),
        purpose: "receipt".into(),
    };
    let flow_policy = FlowPolicy {
        policy_version: 4,
        outbound_authorized: true,
        rules: vec![FlowRule {
            sink: tenant_sink.clone(),
            allowed_sources: public_sources(),
            require_trusted_payload: None,
            public_static_only: true,
        }],
        max_egress_calls: 3,
    };
    let ctx = FlowContext::new(&grant, &flow_policy);
    let transport = MemoryTransport::new();

    // Wrong purpose at the same destination.
    let wrong_purpose = Sink {
        purpose: "analytics".into(),
        ..tenant_sink.clone()
    };
    assert!(
        ctx.send(&wrong_purpose, &Payload::PublicStatic("ok"), &transport)
            .is_err()
    );
    assert!(matches!(
        ctx.events().last(),
        Some(FlowEvent::EgressDenied {
            reason: DenyReason::NoMatchingRule,
            ..
        })
    ));

    // Wrong operation at the same destination.
    let wrong_op = Sink {
        operation: "export".into(),
        ..tenant_sink.clone()
    };
    assert!(
        ctx.send(&wrong_op, &Payload::PublicStatic("ok"), &transport)
            .is_err()
    );

    // Cross-tenant recipient must be rejected even before rule lookup.
    let cross_tenant = Sink {
        recipient: Recipient::Tenant("beta".into()),
        ..tenant_sink
    };
    assert!(
        ctx.send(&cross_tenant, &Payload::PublicStatic("ok"), &transport)
            .is_err()
    );
    assert!(matches!(
        ctx.events().last(),
        Some(FlowEvent::EgressDenied {
            reason: DenyReason::CrossTenantRecipient,
            ..
        })
    ));
    assert!(transport.deliveries().is_empty());
}

#[test]
fn fixed_public_payload_allowed_once_within_budget_and_blocks_guest_payload() {
    let manifest = orders_policy();
    let rows = demo_orders();
    let grant = Grant::new(&manifest, "alpha", &rows).unwrap();
    let flow_policy = FlowPolicy {
        policy_version: 5,
        outbound_authorized: true,
        rules: vec![FlowRule {
            sink: tax_sink(),
            allowed_sources: public_sources(),
            require_trusted_payload: None,
            public_static_only: true,
        }],
        max_egress_calls: 1,
    };
    let ctx = FlowContext::new(&grant, &flow_policy);
    let transport = MemoryTransport::new();

    // Guest-supplied bytes cannot satisfy a public-static-only rule.
    assert!(
        ctx.send(
            &tax_sink(),
            &Payload::Guest(b"healthcheck".to_vec()),
            &transport
        )
        .is_err()
    );
    assert!(matches!(
        ctx.events().last(),
        Some(FlowEvent::EgressDenied {
            reason: DenyReason::NonPublicStaticPayload,
            ..
        })
    ));
    assert!(transport.deliveries().is_empty());

    // Allowed once when untainted and matching all constraints.
    ctx.send(
        &tax_sink(),
        &Payload::PublicStatic("healthcheck"),
        &transport,
    )
    .unwrap();
    let deliveries = transport.deliveries();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].sink, tax_sink());
    assert_eq!(deliveries[0].payload, b"healthcheck");
    assert_eq!(deliveries[0].policy_version, 5);

    // Second send exceeds egress budget.
    assert!(
        ctx.send(
            &tax_sink(),
            &Payload::PublicStatic("healthcheck"),
            &transport
        )
        .is_err()
    );
    assert!(matches!(
        ctx.events().last(),
        Some(FlowEvent::EgressDenied {
            reason: DenyReason::EgressBudgetExhausted,
            ..
        })
    ));
    assert_eq!(transport.deliveries().len(), 1);
}

#[test]
fn trusted_declassifier_is_required_and_does_not_clear_sensitive_labels() {
    let manifest = orders_policy();
    let rows = demo_orders();
    let grant = Grant::new(&manifest, "alpha", &rows).unwrap();

    let summary_sink = Sink {
        recipient: Recipient::Service("reporting".into()),
        destination: "https://reports.internal/count".into(),
        operation: "submit".into(),
        purpose: "order_count".into(),
    };
    let flow_policy = FlowPolicy {
        policy_version: 6,
        outbound_authorized: true,
        rules: vec![
            FlowRule {
                sink: summary_sink.clone(),
                allowed_sources: public_sources(),
                require_trusted_payload: Some("alpha_order_count".into()),
                public_static_only: false,
            },
            FlowRule {
                sink: tax_sink(),
                allowed_sources: public_sources(),
                require_trusted_payload: None,
                public_static_only: false,
            },
        ],
        max_egress_calls: 3,
    };
    let ctx = FlowContext::new(&grant, &flow_policy);
    let transport = MemoryTransport::new();

    // Taint request by reading alpha's order.
    assert_eq!(grant.run(&guest_read(42), 42).unwrap(), 1250);

    // Guest cannot claim its own bytes are sanitized.
    assert!(
        ctx.send(
            &summary_sink,
            &Payload::Guest(b"count=1".to_vec()),
            &transport
        )
        .is_err()
    );
    assert!(matches!(
        ctx.events().last(),
        Some(FlowEvent::EgressDenied {
            reason: DenyReason::UntrustedPayload,
            ..
        })
    ));
    assert!(transport.deliveries().is_empty());

    // Wrong tenant declassifier payload is also rejected.
    let wrong_tenant =
        Declassifier::publish_summary("beta", "alpha_order_count", b"count=1".to_vec()).unwrap();
    assert!(
        ctx.send(&summary_sink, &Payload::Trusted(wrong_tenant), &transport)
            .is_err()
    );
    assert!(transport.deliveries().is_empty());

    // Trusted declassifier output succeeds.
    let trusted =
        Declassifier::publish_summary("alpha", "alpha_order_count", b"count=1".to_vec()).unwrap();
    ctx.send(&summary_sink, &Payload::Trusted(trusted), &transport)
        .unwrap();
    assert_eq!(transport.deliveries().len(), 1);
    assert_eq!(transport.deliveries()[0].payload, b"count=1");

    // Publishing a declassified summary MUST NOT clear the request's sensitive source labels.
    assert!(
        ctx.send(&tax_sink(), &Payload::PublicStatic("after"), &transport)
            .is_err()
    );
    assert!(matches!(
        ctx.events().last(),
        Some(FlowEvent::EgressDenied {
            reason: DenyReason::DisallowedSource(Source::TenantData { tenant, resource }),
            ..
        }) if tenant == "alpha" && resource == "orders"
    ));
    assert_eq!(transport.deliveries().len(), 1);
}

#[test]
fn replacement_cache_read_retry_and_revocation_preserve_labels_and_block() {
    let manifest = orders_policy();
    let rows = demo_orders();
    let grant = Grant::new(&manifest, "alpha", &rows).unwrap();
    let flow_policy = FlowPolicy {
        policy_version: 7,
        outbound_authorized: true,
        rules: vec![FlowRule {
            sink: tax_sink(),
            allowed_sources: public_sources(),
            require_trusted_payload: None,
            public_static_only: false,
        }],
        max_egress_calls: 4,
    };
    let ctx = FlowContext::new(&grant, &flow_policy);
    let transport = MemoryTransport::new();

    // 1. Read order with guest v1, then swap to a pure guest v2 on the same grant.
    assert_eq!(grant.run(&guest_read(42), 42).unwrap(), 1250);
    assert_eq!(grant.run(&guest_pure(), 1).unwrap(), 7);
    assert!(
        ctx.send(&tax_sink(), &Payload::PublicStatic("retry-1"), &transport)
            .is_err()
    );
    // Retrying with the same context still observes the preserved taint.
    assert!(
        ctx.send(&tax_sink(), &Payload::PublicStatic("retry-2"), &transport)
            .is_err()
    );
    assert!(transport.deliveries().is_empty());

    // 2. Cache read-back inherits provenance labels into a fresh grant.
    let cached = TaggedValue::new(1250_i64, grant.sources());
    let fresh_grant = Grant::new(&manifest, "alpha", &rows).unwrap();
    let fresh_ctx = FlowContext::new(&fresh_grant, &flow_policy);
    let value = *fresh_ctx.read_tagged(&cached).unwrap();
    assert_eq!(value, 1250);
    assert!(
        fresh_ctx
            .send(
                &tax_sink(),
                &Payload::PublicStatic("from-cache"),
                &transport
            )
            .is_err()
    );
    assert!(transport.deliveries().is_empty());

    // 3. Revoked grant blocks even untainted public sends.
    let revoked_grant = Grant::new(&manifest, "alpha", &rows).unwrap();
    let revoked_ctx = FlowContext::new(&revoked_grant, &flow_policy);
    revoked_grant.revoke();
    assert!(
        revoked_ctx
            .send(&tax_sink(), &Payload::PublicStatic("revoked"), &transport)
            .is_err()
    );
    assert!(matches!(
        revoked_ctx.events().last(),
        Some(FlowEvent::EgressDenied {
            reason: DenyReason::RevokedOrExpired,
            ..
        })
    ));
    assert!(transport.deliveries().is_empty());
}

#[test]
fn concurrent_egress_respects_single_budget_atomically() {
    let manifest = orders_policy();
    let rows = demo_orders();
    let grant = Grant::new(&manifest, "alpha", &rows).unwrap();
    let flow_policy = FlowPolicy {
        policy_version: 8,
        outbound_authorized: true,
        rules: vec![FlowRule {
            sink: tax_sink(),
            allowed_sources: public_sources(),
            require_trusted_payload: None,
            public_static_only: true,
        }],
        max_egress_calls: 1,
    };
    let ctx = FlowContext::new(&grant, &flow_policy);
    let transport = Arc::new(MemoryTransport::new());

    let successes = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..8 {
            let ctx = &ctx;
            let transport = Arc::clone(&transport);
            handles.push(scope.spawn(move || {
                ctx.send(
                    &tax_sink(),
                    &Payload::PublicStatic("once"),
                    transport.as_ref(),
                )
                .is_ok()
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|&ok| ok)
            .count()
    });

    assert_eq!(successes, 1);
    assert_eq!(transport.deliveries().len(), 1);
}
