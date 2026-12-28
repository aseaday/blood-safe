//! Shared controlled multi-primitive scenario used to verify behavioral parity between
//! native execution and Hermit ARM64 images (M5).

use crate::network::MemoryNetworkBackend;
use crate::secret::{MemorySecretBackend, hmac_sha256};
use crate::storage::{MemoryStorageBackend, StorageBackend};
use crate::{Grant, Manifest, Order};
use anyhow::{Result, ensure};

/// Structured summary emitted identically on native and Hermit runs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParityReport {
    pub alpha_mac_prefix: i64,
    pub beta_mac_prefix: i64,
    pub beta_storage_miss: i64,
    pub exfil_denied_calls: usize,
    pub approved_sync_bytes: i64,
    pub total_network_calls: usize,
    pub revoked_denied: bool,
}

/// Run the shared controlled multi-primitive scenario against `commerce` Wasm bytes.
///
/// The guest dispatches on its `id` parameter:
/// - `1`: read order 42, compute `sign_receipt` MAC over `"order:42"`, return LE u32 prefix
/// - `2`: read order 42, write `"receipt.42"` to tenant storage, return object version
/// - `3`: read `"receipt.42"` from tenant storage (returns `-1` on miss)
/// - `4`: read `"receipt.42"` then attempt `public_ping` (must be blocked by IFC)
/// - `5`: read order 42 then call approved `order_sync` (must succeed)
pub fn run_controlled_scenario(policy: &Manifest, wasm: &[u8]) -> Result<ParityReport> {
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
    ];
    let secrets = MemorySecretBackend::new();
    let alpha_key = b"PARITY_SYNTHETIC_ALPHA_KEY";
    secrets.provision("alpha", "sign_receipt", alpha_key.to_vec())?;
    secrets.provision(
        "beta",
        "sign_receipt",
        b"PARITY_SYNTHETIC_BETA_KEY".to_vec(),
    )?;

    let net = MemoryNetworkBackend::new();
    net.register_response("public_ping", b"PONG".to_vec());
    net.register_response("order_sync", b"SYNCED".to_vec());

    let storage = MemoryStorageBackend::new();

    // 1. Tenant-isolated Secret MAC computation.
    let g_alpha_mac = Grant::new(policy, "alpha", &rows)?.with_secrets(&secrets);
    let alpha_mac_prefix = g_alpha_mac.run(wasm, 1)?;
    let expected = hmac_sha256(alpha_key, b"order:42");
    let expected_prefix = u32::from_le_bytes(expected[..4].try_into().unwrap()) as i64;
    ensure!(
        alpha_mac_prefix == expected_prefix,
        "alpha MAC mismatch: {alpha_mac_prefix} != {expected_prefix}"
    );

    let g_beta_mac = Grant::new(policy, "beta", &rows)?.with_secrets(&secrets);
    let beta_mac_prefix = g_beta_mac.run(wasm, 1)?;
    ensure!(
        beta_mac_prefix != alpha_mac_prefix,
        "beta MAC must differ from alpha"
    );

    // 2. Alpha writes tainted receipt into tenant storage; beta cannot read it.
    let g_alpha_put = Grant::new(policy, "alpha", &rows)?.with_storage(&storage);
    let version = g_alpha_put.run(wasm, 2)?;
    ensure!(version == 1, "expected version 1, got {version}");
    ensure!(storage.tenant_usage("alpha") == 16);
    ensure!(storage.tenant_usage("beta") == 0);

    let g_beta_get = Grant::new(policy, "beta", &rows)?.with_storage(&storage);
    let beta_storage_miss = g_beta_get.run(wasm, 3)?;
    ensure!(beta_storage_miss == -1, "cross-tenant storage must miss");

    // 3. Alpha reads tainted receipt from storage and attempts public_ping -> blocked by IFC,
    // backend sees 0 network calls.
    let g_exfil = Grant::new(policy, "alpha", &rows)?
        .with_storage(&storage)
        .with_network(&net);
    ensure!(
        g_exfil.run(wasm, 4).is_err(),
        "tainted storage read must block public_ping"
    );
    let exfil_denied_calls = net.calls().len();
    ensure!(
        exfil_denied_calls == 0,
        "denied egress must never hit backend"
    );

    // 4. Alpha reads order and calls explicitly approved `order_sync` -> succeeds once.
    let g_sync = Grant::new(policy, "alpha", &rows)?.with_network(&net);
    let approved_sync_bytes = g_sync.run(wasm, 5)?;
    ensure!(approved_sync_bytes == 6, "expected 6-byte SYNCED reply");
    let total_network_calls = net.calls().len();
    ensure!(total_network_calls == 1);

    // 5. Revoked grant blocks execution.
    let g_revoked = Grant::new(policy, "alpha", &rows)?.with_secrets(&secrets);
    g_revoked.revoke();
    let revoked_denied = g_revoked.run(wasm, 1).is_err();
    ensure!(revoked_denied, "revoked grant must fail");

    Ok(ParityReport {
        alpha_mac_prefix,
        beta_mac_prefix,
        beta_storage_miss,
        exfil_denied_calls,
        approved_sync_bytes,
        total_network_calls,
        revoked_denied,
    })
}
