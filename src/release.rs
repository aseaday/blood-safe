//! Verifiable immutable release records and atomic pointer switching / rollback
//! (see docs/11-builder.md).

use crate::hash::{ct_eq, hmac_sha256, sha256_hex};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Cryptographic attestation binding manifest, guest Wasm, lockfile, kernel rev, features, and ELF.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReleaseRecord {
    pub schema_version: u32,
    pub application: String,
    pub features: Vec<String>,
    pub manifest_sha256: String,
    pub wasm_sha256: String,
    pub cargo_lock_sha256: String,
    pub hermit_kernel_rev: String,
    pub elf_sha256: String,
    pub image_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

impl ReleaseRecord {
    pub fn compute(
        application: &str,
        features: Vec<String>,
        manifest_bytes: &[u8],
        wasm_bytes: &[u8],
        cargo_lock_bytes: &[u8],
        hermit_kernel_rev: &str,
        elf_bytes: &[u8],
    ) -> Self {
        Self {
            schema_version: 1,
            application: application.to_owned(),
            features,
            manifest_sha256: sha256_hex(manifest_bytes),
            wasm_sha256: sha256_hex(wasm_bytes),
            cargo_lock_sha256: sha256_hex(cargo_lock_bytes),
            hermit_kernel_rev: hermit_kernel_rev.to_owned(),
            elf_sha256: sha256_hex(elf_bytes),
            image_bytes: elf_bytes.len() as u64,
            signature_hex: None,
        }
    }

    fn canonical_signing_bytes(&self) -> Vec<u8> {
        format!(
            "aegis-release-v{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
            self.schema_version,
            self.application,
            self.features.join(","),
            self.manifest_sha256,
            self.wasm_sha256,
            self.cargo_lock_sha256,
            self.hermit_kernel_rev,
            self.elf_sha256,
            self.image_bytes
        )
        .into_bytes()
    }

    /// Sign this release record using an offline deployment signing key (HMAC-SHA256).
    pub fn sign(&mut self, signing_key: &[u8]) -> Result<()> {
        ensure!(signing_key.len() >= 16, "signing key too short");
        let mac = hmac_sha256(signing_key, &self.canonical_signing_bytes());
        let mut hex = String::with_capacity(64);
        for b in mac {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        self.signature_hex = Some(hex);
        Ok(())
    }

    /// Verify the release signature in constant time against `signing_key`.
    pub fn verify_signature(&self, signing_key: &[u8]) -> Result<()> {
        let Some(ref sig) = self.signature_hex else {
            anyhow::bail!("missing release signature");
        };
        let mac = hmac_sha256(signing_key, &self.canonical_signing_bytes());
        let mut expected = String::with_capacity(64);
        for b in mac {
            use std::fmt::Write as _;
            let _ = write!(&mut expected, "{b:02x}");
        }
        ensure!(
            ct_eq(sig.as_bytes(), expected.as_bytes()),
            "invalid release signature"
        );
        Ok(())
    }
}

/// Verify that a release bundle directory matches its recorded `release.json` digests.
pub fn verify_bundle(bundle_dir: &Path) -> Result<ReleaseRecord> {
    let raw = fs::read(bundle_dir.join("release.json")).context("reading release.json")?;
    let record: ReleaseRecord = serde_json::from_slice(&raw)?;
    ensure!(record.schema_version == 1, "unsupported release schema");

    let manifest = fs::read(bundle_dir.join("manifest.yaml")).context("reading manifest.yaml")?;
    let wasm = fs::read(bundle_dir.join("module.wasm")).context("reading module.wasm")?;
    let elf = fs::read(bundle_dir.join("aegis.elf")).context("reading aegis.elf")?;

    ensure!(
        sha256_hex(&manifest) == record.manifest_sha256,
        "manifest.yaml digest mismatch"
    );
    ensure!(
        sha256_hex(&wasm) == record.wasm_sha256,
        "module.wasm digest mismatch"
    );
    ensure!(
        sha256_hex(&elf) == record.elf_sha256,
        "aegis.elf digest mismatch"
    );
    ensure!(
        elf.len() as u64 == record.image_bytes,
        "aegis.elf size mismatch"
    );
    Ok(record)
}

/// Verify both bundle file digests and cryptographic release signature.
pub fn verify_signed_bundle(bundle_dir: &Path, signing_key: &[u8]) -> Result<ReleaseRecord> {
    let record = verify_bundle(bundle_dir)?;
    record.verify_signature(signing_key)?;
    Ok(record)
}

/// Immutable deployment pointer directory storing verified releases under `releases/<id>/`
/// and tracking the active release in `current` (updated atomically via rename).
pub struct ReleaseStore {
    root: PathBuf,
}

impl ReleaseStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("releases"))?;
        Ok(Self { root })
    }

    fn validate_id(id: &str) -> Result<()> {
        ensure!(
            !id.is_empty()
                && id.len() <= 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                && id != "."
                && id != ".."
                && !id.contains(".."),
            "invalid release id"
        );
        Ok(())
    }

    /// Copy a verified bundle into an immutable `releases/<id>/` slot (refuses overwriting an
    /// existing release ID).
    pub fn stage_immutable(&self, release_id: &str, bundle_dir: &Path) -> Result<ReleaseRecord> {
        Self::validate_id(release_id)?;
        let record = verify_bundle(bundle_dir)?;
        let dest = self.root.join("releases").join(release_id);
        ensure!(!dest.exists(), "release id already exists (immutable)");
        let tmp = self
            .root
            .join("releases")
            .join(format!(".tmp-{release_id}"));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp)?;
        for file in [
            "manifest.yaml",
            "module.wasm",
            "aegis.elf",
            "plan.json",
            "release.json",
            "provenance.json",
        ] {
            let src = bundle_dir.join(file);
            if src.exists() {
                fs::copy(&src, tmp.join(file))?;
            }
        }
        fs::rename(&tmp, &dest)?;
        Ok(record)
    }

    /// Stage a bundle into an immutable slot only after verifying both `release.json`
    /// and `provenance.json` signatures, digests, and deployment isolation policy.
    pub fn stage_verified_provenance(
        &self,
        release_id: &str,
        bundle_dir: &Path,
        signing_key: &[u8],
        policy: &DeploymentVerificationPolicy,
    ) -> Result<(ReleaseRecord, BuildProvenance)> {
        let verified = verify_release_bundle_with_provenance(bundle_dir, signing_key, policy)?;
        let _ = self.stage_immutable(release_id, bundle_dir)?;
        Ok(verified)
    }

    /// Atomically activate a previously staged and verified release (used for both rollout and
    /// rollback). Never restores revoked keys or grants, which remain governed by host backends.
    pub fn activate(&self, release_id: &str) -> Result<ReleaseRecord> {
        Self::validate_id(release_id)?;
        let target_dir = self.root.join("releases").join(release_id);
        let record = verify_bundle(&target_dir)?;
        let tmp_ptr = self.root.join(".current.tmp");
        fs::write(&tmp_ptr, format!("{release_id}\n"))?;
        fs::rename(&tmp_ptr, self.root.join("current"))?;
        Ok(record)
    }

    /// Atomically activate a staged release only after verifying both release and build
    /// provenance signatures, digests, and deployment policy.
    pub fn activate_verified_provenance(
        &self,
        release_id: &str,
        signing_key: &[u8],
        policy: &DeploymentVerificationPolicy,
    ) -> Result<(ReleaseRecord, BuildProvenance)> {
        Self::validate_id(release_id)?;
        let target_dir = self.root.join("releases").join(release_id);
        let verified = verify_release_bundle_with_provenance(&target_dir, signing_key, policy)?;
        let tmp_ptr = self.root.join(".current.tmp");
        fs::write(&tmp_ptr, format!("{release_id}\n"))?;
        fs::rename(&tmp_ptr, self.root.join("current"))?;
        Ok(verified)
    }

    /// Return the currently active release ID, if any.
    pub fn current(&self) -> Result<Option<String>> {
        let ptr = self.root.join("current");
        if !ptr.exists() {
            return Ok(None);
        }
        let id = fs::read_to_string(ptr)?.trim().to_owned();
        if id.is_empty() {
            return Ok(None);
        }
        Ok(Some(id))
    }
}

/// Isolation controls applied during the untrusted build of a guest module.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BuildIsolationRecord {
    pub env_sanitized: bool,
    pub credentials_stripped: bool,
    pub writable_dir_isolated: bool,
    pub network_restricted: bool,
}

impl BuildIsolationRecord {
    /// Returns true only when all production build isolation controls were enabled.
    pub fn is_production_isolated(&self) -> bool {
        self.env_sanitized
            && self.credentials_stripped
            && self.writable_dir_isolated
            && self.network_restricted
    }
}

/// Recorded toolchain and dependency lockfile versions used to produce an artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ToolchainRecord {
    pub rustc_version: String,
    pub cargo_version: String,
    pub blood_version: String,
    pub cargo_lock_sha256: String,
}

/// Verifiable build provenance binding source revision, manifest, Wasm module,
/// toolchain/dependency digests, and build-environment isolation guarantees.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BuildProvenance {
    pub schema_version: u32,
    pub application: String,
    pub source_rev: String,
    pub source_dirty: bool,
    pub manifest_sha256: String,
    pub wasm_sha256: String,
    pub toolchain: ToolchainRecord,
    pub isolation: BuildIsolationRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

impl BuildProvenance {
    #[allow(clippy::too_many_arguments)]
    pub fn compute(
        application: &str,
        source_rev: &str,
        source_dirty: bool,
        manifest_bytes: &[u8],
        wasm_bytes: &[u8],
        cargo_lock_bytes: &[u8],
        rustc_version: &str,
        cargo_version: &str,
        blood_version: &str,
        isolation: BuildIsolationRecord,
    ) -> Self {
        Self {
            schema_version: 1,
            application: application.to_owned(),
            source_rev: source_rev.to_owned(),
            source_dirty,
            manifest_sha256: sha256_hex(manifest_bytes),
            wasm_sha256: sha256_hex(wasm_bytes),
            toolchain: ToolchainRecord {
                rustc_version: rustc_version.to_owned(),
                cargo_version: cargo_version.to_owned(),
                blood_version: blood_version.to_owned(),
                cargo_lock_sha256: sha256_hex(cargo_lock_bytes),
            },
            isolation,
            signature_hex: None,
        }
    }

    fn canonical_signing_bytes(&self) -> Vec<u8> {
        format!(
            "aegis-provenance-v{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
            self.schema_version,
            self.application,
            self.source_rev,
            self.source_dirty,
            self.manifest_sha256,
            self.wasm_sha256,
            self.toolchain.rustc_version,
            self.toolchain.cargo_version,
            self.toolchain.blood_version,
            self.toolchain.cargo_lock_sha256,
            self.isolation.env_sanitized,
            self.isolation.credentials_stripped,
            self.isolation.writable_dir_isolated,
            self.isolation.network_restricted,
        )
        .into_bytes()
    }

    /// Sign this provenance attestation using an offline build/deployment signing key (HMAC-SHA256).
    pub fn sign(&mut self, signing_key: &[u8]) -> Result<()> {
        ensure!(signing_key.len() >= 16, "signing key too short");
        let mac = hmac_sha256(signing_key, &self.canonical_signing_bytes());
        let mut hex = String::with_capacity(64);
        for b in mac {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        self.signature_hex = Some(hex);
        Ok(())
    }

    /// Verify the provenance signature in constant time against `signing_key`.
    pub fn verify_signature(&self, signing_key: &[u8]) -> Result<()> {
        let Some(ref sig) = self.signature_hex else {
            anyhow::bail!("missing provenance signature");
        };
        let mac = hmac_sha256(signing_key, &self.canonical_signing_bytes());
        let mut expected = String::with_capacity(64);
        for b in mac {
            use std::fmt::Write as _;
            let _ = write!(&mut expected, "{b:02x}");
        }
        ensure!(
            ct_eq(sig.as_bytes(), expected.as_bytes()),
            "invalid provenance signature"
        );
        Ok(())
    }
}

/// Deployment-time provenance verification policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeploymentVerificationPolicy {
    pub require_clean_source: bool,
    pub require_isolated_build: bool,
    pub expected_source_rev: Option<String>,
    pub expected_cargo_lock_sha256: Option<String>,
}

impl DeploymentVerificationPolicy {
    pub fn production() -> Self {
        Self {
            require_clean_source: true,
            require_isolated_build: true,
            expected_source_rev: None,
            expected_cargo_lock_sha256: None,
        }
    }
}

/// Verify a signed [`BuildProvenance`] against exact manifest and Wasm bytes and policy.
pub fn verify_provenance_for_deployment(
    provenance: &BuildProvenance,
    manifest_bytes: &[u8],
    wasm_bytes: &[u8],
    signing_key: &[u8],
    policy: &DeploymentVerificationPolicy,
) -> Result<()> {
    ensure!(
        provenance.schema_version == 1,
        "unsupported provenance schema"
    );
    ensure!(
        !provenance.application.trim().is_empty(),
        "empty provenance application"
    );
    ensure!(
        !provenance.source_rev.trim().is_empty(),
        "missing provenance source_rev"
    );
    ensure!(
        !provenance.toolchain.rustc_version.trim().is_empty()
            && !provenance.toolchain.cargo_version.trim().is_empty()
            && !provenance.toolchain.blood_version.trim().is_empty()
            && provenance.toolchain.cargo_lock_sha256.len() == 64,
        "incomplete provenance toolchain metadata"
    );

    provenance.verify_signature(signing_key)?;

    if policy.require_clean_source {
        ensure!(
            !provenance.source_dirty && provenance.source_rev != "unknown",
            "production deployment rejects dirty or unknown source revision"
        );
    }
    if policy.require_isolated_build {
        ensure!(
            provenance.isolation.is_production_isolated(),
            "production deployment requires isolated build provenance"
        );
    }
    if let Some(ref expected_rev) = policy.expected_source_rev {
        ensure!(
            &provenance.source_rev == expected_rev,
            "provenance source_rev mismatch"
        );
    }
    if let Some(ref expected_lock) = policy.expected_cargo_lock_sha256 {
        ensure!(
            &provenance.toolchain.cargo_lock_sha256 == expected_lock,
            "provenance cargo_lock_sha256 mismatch"
        );
    }

    ensure!(
        sha256_hex(manifest_bytes) == provenance.manifest_sha256,
        "provenance manifest_sha256 mismatch"
    );
    ensure!(
        sha256_hex(wasm_bytes) == provenance.wasm_sha256,
        "provenance wasm_sha256 mismatch"
    );
    Ok(())
}

/// Verify a release bundle end-to-end: signed `release.json`, signed `provenance.json`,
/// file digests, cross-consistency between release and provenance, and deployment policy.
pub fn verify_release_bundle_with_provenance(
    bundle_dir: &Path,
    signing_key: &[u8],
    policy: &DeploymentVerificationPolicy,
) -> Result<(ReleaseRecord, BuildProvenance)> {
    let record = verify_signed_bundle(bundle_dir, signing_key)?;
    let prov_path = bundle_dir.join("provenance.json");
    ensure!(
        prov_path.exists(),
        "missing build provenance (provenance.json)"
    );
    let prov_raw = fs::read(&prov_path).context("reading provenance.json")?;
    let provenance: BuildProvenance =
        serde_json::from_slice(&prov_raw).context("parsing provenance.json")?;

    let manifest = fs::read(bundle_dir.join("manifest.yaml")).context("reading manifest.yaml")?;
    let wasm = fs::read(bundle_dir.join("module.wasm")).context("reading module.wasm")?;

    verify_provenance_for_deployment(&provenance, &manifest, &wasm, signing_key, policy)?;

    ensure!(
        provenance.application == record.application,
        "provenance application does not match release.json"
    );
    ensure!(
        provenance.manifest_sha256 == record.manifest_sha256,
        "provenance manifest_sha256 does not match release.json"
    );
    ensure!(
        provenance.wasm_sha256 == record.wasm_sha256,
        "provenance wasm_sha256 does not match release.json"
    );
    ensure!(
        provenance.toolchain.cargo_lock_sha256 == record.cargo_lock_sha256,
        "provenance cargo_lock_sha256 does not match release.json"
    );

    Ok((record, provenance))
}
