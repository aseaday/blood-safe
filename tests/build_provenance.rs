use aegis::release::{
    BuildIsolationRecord, BuildProvenance, DeploymentVerificationPolicy, ReleaseRecord,
    ReleaseStore, verify_provenance_for_deployment, verify_release_bundle_with_provenance,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "aegis-provenance-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct BundleFixture {
    dir: PathBuf,
    manifest: Vec<u8>,
    wasm: Vec<u8>,
    cargo_lock: Vec<u8>,
    signing_key: Vec<u8>,
    record: ReleaseRecord,
    provenance: BuildProvenance,
}

impl BundleFixture {
    fn create(label: &str) -> Self {
        let dir = temp_dir(label);
        let manifest =
            b"version: 1\napplication: orders\ncapabilities:\n  compute:\n    isolate: true\n"
                .to_vec();
        let wasm = wat::parse_str("(module (func (export \"run\") (result i64) i64.const 42))")
            .expect("valid wasm");
        let elf = b"\x7fELF-synthetic-hermit-image-bytes".to_vec();
        let cargo_lock = b"version = 4\n[[package]]\nname = \"aegis\"\n".to_vec();
        let signing_key = b"offline-release-signing-key-2026".to_vec();

        let mut record = ReleaseRecord::compute(
            "orders",
            vec!["orders".into()],
            &manifest,
            &wasm,
            &cargo_lock,
            "0123456789abcdef",
            &elf,
        );
        record.sign(&signing_key).unwrap();

        let mut provenance = BuildProvenance::compute(
            "orders",
            "abcdef0123456789abcdef0123456789abcdef01",
            false,
            &manifest,
            &wasm,
            &cargo_lock,
            "rustc 1.100.0",
            "cargo 1.100.0",
            "blood 0.4.0",
            BuildIsolationRecord {
                env_sanitized: true,
                credentials_stripped: true,
                writable_dir_isolated: true,
                network_restricted: true,
            },
        );
        provenance.sign(&signing_key).unwrap();

        fs::write(dir.join("manifest.yaml"), &manifest).unwrap();
        fs::write(dir.join("module.wasm"), &wasm).unwrap();
        fs::write(dir.join("aegis.elf"), &elf).unwrap();
        fs::write(
            dir.join("release.json"),
            serde_json::to_vec_pretty(&record).unwrap(),
        )
        .unwrap();
        fs::write(
            dir.join("provenance.json"),
            serde_json::to_vec_pretty(&provenance).unwrap(),
        )
        .unwrap();

        Self {
            dir,
            manifest,
            wasm,
            cargo_lock,
            signing_key,
            record,
            provenance,
        }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

#[test]
fn valid_release_with_signed_provenance_stages_and_activates() {
    let fixture = BundleFixture::create("valid");
    let deploy_root = temp_dir("deploy-valid");
    let policy = DeploymentVerificationPolicy::production();

    let (record, prov) =
        verify_release_bundle_with_provenance(fixture.path(), &fixture.signing_key, &policy)
            .expect("valid signed release + provenance must pass");
    assert_eq!(record.application, "orders");
    assert_eq!(prov.source_rev, fixture.provenance.source_rev);
    assert!(prov.isolation.is_production_isolated());

    let store = ReleaseStore::open(&deploy_root).unwrap();
    store
        .stage_verified_provenance("rel-2026-01", fixture.path(), &fixture.signing_key, &policy)
        .expect("staging verified bundle succeeds");
    store
        .activate_verified_provenance("rel-2026-01", &fixture.signing_key, &policy)
        .expect("activating verified bundle succeeds");
    assert_eq!(store.current().unwrap().as_deref(), Some("rel-2026-01"));

    let _ = fs::remove_dir_all(&fixture.dir);
    let _ = fs::remove_dir_all(&deploy_root);
}

#[test]
fn rejects_missing_provenance_invalid_signature_and_policy_violations() {
    let policy = DeploymentVerificationPolicy::production();

    // 1. Missing provenance.json fails closed.
    let missing = BundleFixture::create("missing-prov");
    fs::remove_file(missing.path().join("provenance.json")).unwrap();
    let err = verify_release_bundle_with_provenance(missing.path(), &missing.signing_key, &policy)
        .expect_err("missing provenance must be rejected");
    assert!(
        err.to_string().contains("missing build provenance"),
        "{err:#}"
    );

    // 2. Wrong signing key fails closed.
    let bad_sig = BundleFixture::create("bad-sig");
    let err = verify_release_bundle_with_provenance(
        bad_sig.path(),
        b"wrong-deployment-signing-key-9999",
        &policy,
    )
    .expect_err("wrong key must be rejected");
    assert!(
        err.to_string().contains("invalid release signature"),
        "{err:#}"
    );

    // 3. Valid release.json signature but tampered provenance.json signature fails closed.
    let mut tampered_prov = bad_sig.provenance.clone();
    tampered_prov.source_rev = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into();
    fs::write(
        bad_sig.path().join("provenance.json"),
        serde_json::to_vec_pretty(&tampered_prov).unwrap(),
    )
    .unwrap();
    let err = verify_release_bundle_with_provenance(bad_sig.path(), &bad_sig.signing_key, &policy)
        .expect_err("tampered provenance must fail signature check");
    assert!(
        err.to_string().contains("invalid provenance signature"),
        "{err:#}"
    );

    // 4. Unsigned provenance fails closed.
    let mut unsigned_prov = bad_sig.provenance.clone();
    unsigned_prov.signature_hex = None;
    let err = verify_provenance_for_deployment(
        &unsigned_prov,
        &bad_sig.manifest,
        &bad_sig.wasm,
        &bad_sig.signing_key,
        &policy,
    )
    .expect_err("unsigned provenance must fail");
    assert!(
        err.to_string().contains("missing provenance signature"),
        "{err:#}"
    );

    // 5. Dirty source or unisolated build rejected in production policy.
    let mut unisolated = BuildProvenance::compute(
        "orders",
        "abcdef0123456789abcdef0123456789abcdef01",
        false,
        &bad_sig.manifest,
        &bad_sig.wasm,
        &bad_sig.cargo_lock,
        "rustc 1.100.0",
        "cargo 1.100.0",
        "blood 0.4.0",
        BuildIsolationRecord {
            env_sanitized: true,
            credentials_stripped: true,
            writable_dir_isolated: true,
            network_restricted: false,
        },
    );
    unisolated.sign(&bad_sig.signing_key).unwrap();
    let err = verify_provenance_for_deployment(
        &unisolated,
        &bad_sig.manifest,
        &bad_sig.wasm,
        &bad_sig.signing_key,
        &policy,
    )
    .expect_err("unisolated build must be rejected by production policy");
    assert!(
        err.to_string().contains("isolated build provenance"),
        "{err:#}"
    );

    let mut dirty = BuildProvenance::compute(
        "orders",
        "abcdef0123456789abcdef0123456789abcdef01",
        true,
        &bad_sig.manifest,
        &bad_sig.wasm,
        &bad_sig.cargo_lock,
        "rustc 1.100.0",
        "cargo 1.100.0",
        "blood 0.4.0",
        BuildIsolationRecord {
            env_sanitized: true,
            credentials_stripped: true,
            writable_dir_isolated: true,
            network_restricted: true,
        },
    );
    dirty.sign(&bad_sig.signing_key).unwrap();
    let err = verify_provenance_for_deployment(
        &dirty,
        &bad_sig.manifest,
        &bad_sig.wasm,
        &bad_sig.signing_key,
        &policy,
    )
    .expect_err("dirty source must be rejected by production policy");
    assert!(
        err.to_string().contains("dirty or unknown source"),
        "{err:#}"
    );

    let _ = fs::remove_dir_all(&missing.dir);
    let _ = fs::remove_dir_all(&bad_sig.dir);
}

#[test]
fn rejects_manifest_mismatch_and_untrusted_wasm_replacement() {
    let policy = DeploymentVerificationPolicy::production();
    let fixture = BundleFixture::create("mismatch");

    // 1. Direct provenance check rejects mismatched manifest (e.g. privilege expansion).
    let expanded_manifest =
        b"version: 1\napplication: orders\ncapabilities:\n  compute:\n    isolate: false\n";
    let err = verify_provenance_for_deployment(
        &fixture.provenance,
        expanded_manifest,
        &fixture.wasm,
        &fixture.signing_key,
        &policy,
    )
    .expect_err("manifest mismatch must be rejected");
    assert!(
        err.to_string()
            .contains("provenance manifest_sha256 mismatch"),
        "{err:#}"
    );

    // 2. Direct provenance check rejects untrusted Wasm module swap.
    let malicious_wasm =
        wat::parse_str("(module (func (export \"run\") (result i64) i64.const 999))").unwrap();
    let err = verify_provenance_for_deployment(
        &fixture.provenance,
        &fixture.manifest,
        &malicious_wasm,
        &fixture.signing_key,
        &policy,
    )
    .expect_err("wasm swap must be rejected");
    assert!(
        err.to_string().contains("provenance wasm_sha256 mismatch"),
        "{err:#}"
    );

    // 3. Even if an attacker re-signs release.json with a different manifest, pairing it with
    //    the original signed provenance.json fails bundle verification.
    let mut swapped_record = ReleaseRecord::compute(
        "orders",
        vec!["orders".into()],
        expanded_manifest,
        &fixture.wasm,
        &fixture.cargo_lock,
        &fixture.record.hermit_kernel_rev,
        &fs::read(fixture.path().join("aegis.elf")).unwrap(),
    );
    swapped_record.sign(&fixture.signing_key).unwrap();
    fs::write(fixture.path().join("manifest.yaml"), expanded_manifest).unwrap();
    fs::write(
        fixture.path().join("release.json"),
        serde_json::to_vec_pretty(&swapped_record).unwrap(),
    )
    .unwrap();
    let err = verify_release_bundle_with_provenance(fixture.path(), &fixture.signing_key, &policy)
        .expect_err("bundle with mismatched manifest vs provenance must fail");
    assert!(
        err.to_string()
            .contains("provenance manifest_sha256 mismatch"),
        "{err:#}"
    );

    let _ = fs::remove_dir_all(&fixture.dir);
}

#[test]
fn blood_build_script_is_valid_posix_sh_and_enforces_env_isolation() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/blood-build.sh");
    let status = std::process::Command::new("sh")
        .arg("-n")
        .arg(&script)
        .status()
        .expect("invoke sh -n");
    assert!(status.success(), "scripts/blood-build.sh must pass sh -n");

    let content = fs::read_to_string(&script).unwrap();
    assert!(content.contains("umask 077"));
    assert!(content.contains("env -i"));
    assert!(content.contains("AEGIS_BUILD_ISOLATE_NET"));
    assert!(content.contains("cargo_lock_sha256"));
    assert!(content.contains("provenance.json"));
}
