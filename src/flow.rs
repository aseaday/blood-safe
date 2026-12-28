//! Request-scoped conservative information flow control and in-memory egress enforcement.
//!
//! Labels and flow decisions are owned exclusively by trusted Rust host code. Untrusted Wasm
//! modules can never inspect, forge, clear, or downgrade labels.

use crate::Grant;
use anyhow::{Result, bail, ensure};
use std::collections::BTreeSet;
use std::sync::Mutex;

/// Classification of information sources accumulated within a request or persisted object.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize)]
pub enum Source {
    /// Non-sensitive input provided by the caller or static constants.
    PublicInput,
    /// Tenant-scoped sensitive data (e.g., orders, storage objects).
    TenantData { tenant: String, resource: String },
    /// Output derived from a restricted secret operation (never raw key material).
    SecretDerived { tenant: String, operation: String },
    /// Output produced by a trusted declassifier rule.
    Declassified { tenant: String, rule: String },
}

/// Trusted recipient identity for an egress operation.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Recipient {
    Tenant(String),
    Service(String),
}

/// Egress sink descriptor combining recipient, destination, operation, and declared purpose.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Sink {
    pub recipient: Recipient,
    pub destination: String,
    pub operation: String,
    pub purpose: String,
}

/// Explicitly approved source-to-sink combination rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FlowRule {
    pub sink: Sink,
    /// Upper bound of source labels allowed when sending to `sink`.
    /// When `require_trusted_payload` is `None`, every accumulated source in the request must
    /// belong to `allowed_sources`.
    pub allowed_sources: BTreeSet<Source>,
    /// When set, only a `TrustedPayload` produced by a trusted declassifier with this exact
    /// rule name (and matching tenant) may be sent, regardless of other tainted sources in the
    /// request, without clearing the request's accumulated labels.
    pub require_trusted_payload: Option<String>,
    /// When true, only `Payload::PublicStatic` is accepted.
    pub public_static_only: bool,
}

/// Deployment-level flow policy governing outbound authorization and source-to-sink rules.
#[derive(Clone, Debug)]
pub struct FlowPolicy {
    pub policy_version: u64,
    /// Independent outbound capability switch; having both read and outbound permissions does
    /// not authorize a combined flow unless a matching `FlowRule` is also present.
    pub outbound_authorized: bool,
    pub rules: Vec<FlowRule>,
    pub max_egress_calls: u32,
}

/// Payload produced exclusively by a trusted host declassifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedPayload {
    rule: String,
    tenant: String,
    bytes: Vec<u8>,
}

impl TrustedPayload {
    pub fn rule(&self) -> &str {
        &self.rule
    }

    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Payload submitted for an egress attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Payload {
    /// Fixed public literal approved by host/deployment.
    PublicStatic(&'static str),
    /// Untrusted payload supplied by a guest module.
    Guest(Vec<u8>),
    /// Sanitized/aggregated payload minted by a trusted host declassifier.
    Trusted(TrustedPayload),
}

impl Payload {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::PublicStatic(s) => s.as_bytes(),
            Self::Guest(b) => b.as_slice(),
            Self::Trusted(t) => t.bytes.as_slice(),
        }
    }
}

/// Trusted host-side declassifier that derives approved summaries directly from trusted state.
pub struct Declassifier;

impl Declassifier {
    /// Compute an approved summary payload directly on the trusted side.
    pub fn publish_summary(tenant: &str, rule: &str, summary: Vec<u8>) -> Result<TrustedPayload> {
        ensure!(!tenant.trim().is_empty(), "missing tenant");
        ensure!(!rule.trim().is_empty(), "missing declassifier rule");
        Ok(TrustedPayload {
            rule: rule.to_owned(),
            tenant: tenant.to_owned(),
            bytes: summary,
        })
    }
}

/// Cached or persisted object carrying trusted provenance labels that must be inherited on read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaggedValue<T> {
    value: T,
    sources: BTreeSet<Source>,
}

impl<T> TaggedValue<T> {
    pub fn new(value: T, sources: BTreeSet<Source>) -> Self {
        Self { value, sources }
    }

    pub fn sources(&self) -> &BTreeSet<Source> {
        &self.sources
    }

    pub fn into_inner_for_trusted(self) -> (T, BTreeSet<Source>) {
        (self.value, self.sources)
    }
}

/// Denial reasons recorded by the trusted flow evaluator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DenyReason {
    RevokedOrExpired,
    OutboundUnauthorized,
    CrossTenantRecipient,
    NoMatchingRule,
    UntrustedPayload,
    NonPublicStaticPayload,
    DisallowedSource(Source),
    EgressBudgetExhausted,
}

/// Trusted audit/observation event emitted by `FlowContext`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FlowEvent {
    SourceMarked {
        policy_version: u64,
        source: Source,
    },
    EgressAllowed {
        policy_version: u64,
        sink: Sink,
        sources: BTreeSet<Source>,
    },
    EgressDenied {
        policy_version: u64,
        sink: Sink,
        sources: BTreeSet<Source>,
        reason: DenyReason,
    },
}

/// Recorded delivery observed by an in-memory transport stand-in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Delivery {
    pub sink: Sink,
    pub payload: Vec<u8>,
    pub policy_version: u64,
    pub sources: BTreeSet<Source>,
}

/// Trusted egress backend interface. Only invoked after all flow and budget checks succeed.
pub trait EgressTransport: Sync {
    fn send(&self, delivery: Delivery) -> Result<()>;
}

/// In-memory transport stand-in for testing flow enforcement without real network I/O.
#[derive(Default)]
pub struct MemoryTransport {
    deliveries: Mutex<Vec<Delivery>>,
}

impl MemoryTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn deliveries(&self) -> Vec<Delivery> {
        self.deliveries.lock().unwrap().clone()
    }
}

impl EgressTransport for MemoryTransport {
    fn send(&self, delivery: Delivery) -> Result<()> {
        self.deliveries.lock().unwrap().push(delivery);
        Ok(())
    }
}

struct FlowState {
    remaining_egress: u32,
    events: Vec<FlowEvent>,
}

/// Request-scoped flow enforcer bound to an immutable trusted `Grant` and `FlowPolicy`.
///
/// All label updates, policy evaluations, and egress budget reservations are serialized under an
/// internal lock so concurrent paths cannot race past a pending taint or exhaust budget twice.
pub struct FlowContext<'a> {
    grant: &'a Grant<'a>,
    policy: &'a FlowPolicy,
    state: Mutex<FlowState>,
}

impl<'a> FlowContext<'a> {
    pub fn new(grant: &'a Grant<'a>, policy: &'a FlowPolicy) -> Self {
        Self {
            grant,
            policy,
            state: Mutex::new(FlowState {
                remaining_egress: policy.max_egress_calls,
                events: Vec::new(),
            }),
        }
    }

    /// Snapshot of currently accumulated trusted sources (including labels from the bound Grant).
    pub fn sources(&self) -> BTreeSet<Source> {
        self.grant.sources()
    }

    /// Snapshot of trusted flow events recorded in this context.
    pub fn events(&self) -> Vec<FlowEvent> {
        self.state.lock().unwrap().events.clone()
    }

    /// Conservatively taint the bound request before observable data is returned to a guest.
    pub fn mark_source(&self, source: Source) {
        let mut state = self.state.lock().unwrap();
        self.grant.record_source(source.clone());
        state.events.push(FlowEvent::SourceMarked {
            policy_version: self.policy.policy_version,
            source,
        });
    }

    /// Read a tagged cached/persisted object, inheriting all of its provenance labels before
    /// returning the value.
    pub fn read_tagged<'v, T>(&self, tagged: &'v TaggedValue<T>) -> Result<&'v T> {
        self.grant.time_left()?;
        let mut state = self.state.lock().unwrap();
        for source in tagged.sources() {
            self.grant.record_source(source.clone());
            state.events.push(FlowEvent::SourceMarked {
                policy_version: self.policy.policy_version,
                source: source.clone(),
            });
        }
        Ok(&tagged.value)
    }

    /// Evaluate combined authorization, reserve egress budget, and forward to `transport` only
    /// when every check succeeds.
    pub fn send(
        &self,
        sink: &Sink,
        payload: &Payload,
        transport: &dyn EgressTransport,
    ) -> Result<()> {
        let delivery = {
            let mut state = self.state.lock().unwrap();
            let sources = self.grant.sources();

            if self.grant.time_left().is_err() {
                state.events.push(FlowEvent::EgressDenied {
                    policy_version: self.policy.policy_version,
                    sink: sink.clone(),
                    sources,
                    reason: DenyReason::RevokedOrExpired,
                });
                bail!("egress denied: grant revoked or expired");
            }

            if !self.policy.outbound_authorized {
                state.events.push(FlowEvent::EgressDenied {
                    policy_version: self.policy.policy_version,
                    sink: sink.clone(),
                    sources,
                    reason: DenyReason::OutboundUnauthorized,
                });
                bail!("egress denied: outbound unauthorized");
            }

            if let Recipient::Tenant(ref target) = sink.recipient
                && target != self.grant.tenant()
            {
                state.events.push(FlowEvent::EgressDenied {
                    policy_version: self.policy.policy_version,
                    sink: sink.clone(),
                    sources,
                    reason: DenyReason::CrossTenantRecipient,
                });
                bail!("egress denied: cross-tenant recipient");
            }

            let Some(rule) = self.policy.rules.iter().find(|r| &r.sink == sink) else {
                state.events.push(FlowEvent::EgressDenied {
                    policy_version: self.policy.policy_version,
                    sink: sink.clone(),
                    sources,
                    reason: DenyReason::NoMatchingRule,
                });
                bail!("egress denied: no matching flow rule");
            };

            if let Some(ref required_rule) = rule.require_trusted_payload {
                match payload {
                    Payload::Trusted(trusted)
                        if trusted.rule == *required_rule
                            && trusted.tenant == self.grant.tenant() => {}
                    _ => {
                        state.events.push(FlowEvent::EgressDenied {
                            policy_version: self.policy.policy_version,
                            sink: sink.clone(),
                            sources,
                            reason: DenyReason::UntrustedPayload,
                        });
                        bail!("egress denied: trusted declassifier payload required");
                    }
                }
            } else {
                if rule.public_static_only && !matches!(payload, Payload::PublicStatic(_)) {
                    state.events.push(FlowEvent::EgressDenied {
                        policy_version: self.policy.policy_version,
                        sink: sink.clone(),
                        sources,
                        reason: DenyReason::NonPublicStaticPayload,
                    });
                    bail!("egress denied: fixed public payload required");
                }

                if let Some(disallowed) = sources.iter().find(|s| !rule.allowed_sources.contains(s))
                {
                    let disallowed = disallowed.clone();
                    state.events.push(FlowEvent::EgressDenied {
                        policy_version: self.policy.policy_version,
                        sink: sink.clone(),
                        sources,
                        reason: DenyReason::DisallowedSource(disallowed),
                    });
                    bail!("egress denied: disallowed source in request context");
                }
            }

            if state.remaining_egress == 0 {
                state.events.push(FlowEvent::EgressDenied {
                    policy_version: self.policy.policy_version,
                    sink: sink.clone(),
                    sources,
                    reason: DenyReason::EgressBudgetExhausted,
                });
                bail!("egress denied: budget exhausted");
            }

            // Reserve budget atomically before leaving the lock. Failures in transport do not
            // refund reserved budget.
            state.remaining_egress -= 1;

            let delivery = Delivery {
                sink: sink.clone(),
                payload: payload.as_bytes().to_vec(),
                policy_version: self.policy.policy_version,
                sources: sources.clone(),
            };
            state.events.push(FlowEvent::EgressAllowed {
                policy_version: self.policy.policy_version,
                sink: sink.clone(),
                sources,
            });
            delivery
        };

        // Re-check revocation/deadline right before forwarding to backend.
        self.grant.time_left()?;
        transport.send(delivery)
    }
}
