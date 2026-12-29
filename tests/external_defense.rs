//! Adversarial tests for external-attack defense controls:
//! 1. Cross-request per-principal rate limiting & concurrency limits.
//! 2. External signed request authentication, timestamp skew window, and anti-replay nonces.
//! 3. Outbound SSRF / private-IP / cloud-metadata / IPv4-mapped-IPv6 / redirect guard.
//! 4. Release signature anti-forgery & live `aegis serve` on-disk Wasm tamper rejection.

use aegis::defense::{
    EgressGuard, RateLimitConfig, RateLimiter, RequestAuthenticator, SignedRequest,
    is_blocked_egress_ip,
};
use aegis::identity::SessionRegistry;
use aegis::release::{ReleaseRecord, verify_signed_bundle};
use aegis::{Grant, Manifest, Order};
use rusqlite::Connection;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn rate_limiter_blocks_flood_enforces_concurrency_and_recovers_after_window() {
    let limiter = RateLimiter::new(RateLimitConfig {
        max_requests_per_window: 2,
        window_ms: 1000,
        max_inflight_per_principal: 1,
        max_total_inflight: 2,
    })
    .unwrap();

    // First request succeeds and holds concurrency slot.
    let p1 = limiter.acquire("attacker", 100).unwrap();
    // Second concurrent request by same principal is blocked by concurrency cap.
    assert!(
        limiter
            .acquire("attacker", 101)
            .err()
            .unwrap()
            .to_string()
            .contains("principal concurrency")
    );
    // Another tenant can still run concurrently.
    let p_other = limiter.acquire("victim", 102).unwrap();
    // Global concurrency cap (2) blocks a third tenant while 2 are in flight.
    assert!(
        limiter
            .acquire("third", 103)
            .err()
            .unwrap()
            .to_string()
            .contains("global concurrency")
    );
    drop(p1);
    drop(p_other);

    // Second request within window succeeds, third is rate-limited.
    let p2 = limiter.acquire("attacker", 200).unwrap();
    drop(p2);
    assert!(
        limiter
            .acquire("attacker", 300)
            .err()
            .unwrap()
            .to_string()
            .contains("rate limit")
    );

    // After sliding window expires (100 + 1000 < 1105), request is admitted again.
    let p3 = limiter.acquire("attacker", 1105).unwrap();
    drop(p3);
}

#[test]
fn external_authenticator_verifies_signatures_blocks_replay_and_binds_session_epoch() {
    let registry = SessionRegistry::new();
    registry.bind("client-a", "alpha").unwrap();

    let auth = RequestAuthenticator::new(30_000, 64).unwrap();
    let key = b"super-strong-client-key-0123456789".to_vec();
    auth.register_client_key("client-a", key.clone()).unwrap();

    let req = SignedRequest::sign(&key, "client-a", 1_000_000, "nonce-001", b"42".to_vec());
    let session = auth.authenticate(&req, 1_000_500, &registry).unwrap();
    assert_eq!(session.tenant(), "alpha");

    // Verify session works with Grant.
    let policy = Manifest::parse(include_str!("../examples/orders.yaml")).unwrap();
    let wasm = wat::parse_str(include_str!("../examples/orders.wat")).unwrap();
    let orders = [Order {
        tenant: "alpha".into(),
        id: 42,
        cents: 1250,
    }];
    let grant = Grant::new(&policy, "alpha", &orders)
        .unwrap()
        .with_session(session, &registry)
        .unwrap();
    assert_eq!(grant.run(&wasm, 42).unwrap(), 1250);

    // 1. Replaying exact same signed request MUST fail.
    let replay = auth.authenticate(&req, 1_001_000, &registry).unwrap_err();
    assert!(replay.to_string().contains("replayed"));

    // 2. Tampering payload invalidates signature.
    let mut tampered =
        SignedRequest::sign(&key, "client-a", 1_000_000, "nonce-002", b"42".to_vec());
    tampered.payload = b"99".to_vec();
    assert!(
        auth.authenticate(&tampered, 1_000_500, &registry)
            .unwrap_err()
            .to_string()
            .contains("signature")
    );

    // 3. Stale timestamp outside skew window is rejected.
    let stale = SignedRequest::sign(&key, "client-a", 900_000, "nonce-003", b"42".to_vec());
    assert!(
        auth.authenticate(&stale, 1_000_000, &registry)
            .unwrap_err()
            .to_string()
            .contains("timestamp")
    );

    // 4. Revoked client key is rejected immediately.
    auth.revoke_client_key("client-a");
    let after_revoke =
        SignedRequest::sign(&key, "client-a", 1_000_000, "nonce-004", b"42".to_vec());
    assert!(
        auth.authenticate(&after_revoke, 1_000_100, &registry)
            .is_err()
    );
}

#[test]
fn egress_guard_blocks_ssrf_private_ips_metadata_mapped_v6_and_redirects() {
    let guard = EgressGuard::new(["api.partner.example".to_owned()], 0);
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    // Allowed HTTPS host with public IP passes at hop 0.
    assert_eq!(
        guard
            .validate_hop("https://api.partner.example/v1/quote", &[public_ip], 0)
            .unwrap(),
        "api.partner.example"
    );

    // Redirect hop 1 is rejected when max_redirects == 0.
    assert!(
        guard
            .validate_hop("https://api.partner.example/v2", &[public_ip], 1)
            .is_err()
    );

    // Non-HTTPS, userinfo smuggling, localhost, and unlisted host are blocked.
    for bad_url in [
        "http://api.partner.example/v1",
        "file:///etc/passwd",
        "https://evil@api.partner.example/v1",
        "https://localhost/admin",
        "https://evil.attacker.example/v1",
    ] {
        assert!(
            guard.validate_hop(bad_url, &[public_ip], 0).is_err(),
            "expected rejection for {bad_url}"
        );
    }

    // All private, loopback, CGNAT, cloud metadata, and IPv4-mapped IPv6 addresses are blocked.
    let blocked_ips = [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), // Cloud metadata endpoint
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),      // CGNAT
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
    ];
    for ip in blocked_ips {
        assert!(is_blocked_egress_ip(ip), "expected blocked IP {ip}");
        assert!(
            guard
                .validate_hop("https://api.partner.example/v1", &[public_ip, ip], 0)
                .is_err(),
            "expected mixed DNS result containing {ip} to fail closed"
        );
    }
}

#[test]
fn signed_release_rejects_simultaneous_artifact_and_record_forgery() {
    let dir = std::env::temp_dir().join(format!("aegis-signed-rel-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let signing_key = b"offline-release-signing-key-987654";
    let manifest = include_bytes!("../examples/orders.yaml");
    let wasm = wat::parse_str(include_str!("../examples/orders.wat")).unwrap();
    let elf = b"LEGITIMATE_ELF_BYTES";
    fs::write(dir.join("manifest.yaml"), manifest).unwrap();
    fs::write(dir.join("module.wasm"), &wasm).unwrap();
    fs::write(dir.join("aegis.elf"), elf).unwrap();

    let mut record = ReleaseRecord::compute(
        "orders",
        vec!["orders".into()],
        manifest,
        &wasm,
        b"lock",
        "78b970a",
        elf,
    );
    record.sign(signing_key).unwrap();
    fs::write(
        dir.join("release.json"),
        serde_json::to_vec_pretty(&record).unwrap(),
    )
    .unwrap();

    // Legitimate bundle passes signed verification.
    verify_signed_bundle(&dir, signing_key).unwrap();
    // Wrong key fails.
    assert!(verify_signed_bundle(&dir, b"wrong-signing-key-000000").is_err());

    // Attacker modifies BOTH aegis.elf and release.json's elf_sha256 without having signing_key.
    let forged_elf = b"BACKDOORED_ELF_BYTES";
    fs::write(dir.join("aegis.elf"), forged_elf).unwrap();
    record.elf_sha256 = aegis::hash::sha256_hex(forged_elf);
    record.image_bytes = forged_elf.len() as u64;
    fs::write(
        dir.join("release.json"),
        serde_json::to_vec_pretty(&record).unwrap(),
    )
    .unwrap();
    assert!(
        verify_signed_bundle(&dir, signing_key)
            .unwrap_err()
            .to_string()
            .contains("signature")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn service_rejects_wasm_module_swapped_on_disk_after_startup() {
    let dir = std::env::temp_dir().join(format!("aegis-pin-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let manifest_path = dir.join("orders.yaml");
    let wasm_path = dir.join("orders.wasm");
    let db_path = dir.join("orders.db");
    let sock_path = dir.join("api.sock");

    fs::write(
        &manifest_path,
        format!(
            "{}    isolate: true\n",
            include_str!("../examples/orders.yaml")
        ),
    )
    .unwrap();
    let legit_wasm = wat::parse_str(include_str!("../examples/orders.wat")).unwrap();
    fs::write(&wasm_path, &legit_wasm).unwrap();

    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(include_str!("../examples/schema.sql"))
        .unwrap();
    let uid = unsafe { libc::geteuid() };
    conn.execute("INSERT INTO principals VALUES(?1, 'alpha')", [uid])
        .unwrap();
    conn.execute("INSERT INTO orders VALUES('alpha', 42, 1250)", [])
        .unwrap();
    drop(conn);

    let bin = env!("CARGO_BIN_EXE_aegis");
    let mut server = Command::new(bin)
        .args(["serve"])
        .arg(&manifest_path)
        .arg(&wasm_path)
        .arg(&db_path)
        .arg(&sock_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for socket to appear.
    for _ in 0..200 {
        if sock_path.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(sock_path.exists(), "service socket did not appear");

    // 1. Legitimate query succeeds before tampering.
    let ok = Command::new(bin)
        .args(["query"])
        .arg(&sock_path)
        .arg("42")
        .output()
        .unwrap();
    assert!(ok.status.success());
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "1250");

    // 2. Attacker swaps the on-disk Wasm file with a different valid module returning 999999.
    let swapped = wat::parse_str(
        r#"(module (func (export "query") (param i32) (result i64) i64.const 999999))"#,
    )
    .unwrap();
    fs::write(&wasm_path, &swapped).unwrap();

    // 3. Subsequent request MUST fail because pinned SHA-256 no longer matches!
    let tampered = Command::new(bin)
        .args(["query"])
        .arg(&sock_path)
        .arg("42")
        .output()
        .unwrap();
    assert!(
        !tampered.status.success(),
        "swapped module must be rejected"
    );

    let _ = server.kill();
    let output = server.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("module digest mismatch"),
        "expected digest mismatch in server stderr, got: {stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}
