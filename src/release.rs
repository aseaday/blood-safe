//! Verifiable immutable release records and atomic pointer switching / rollback
//! (see docs/11-builder.md).

use crate::hash::sha256_hex;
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
        }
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
        ] {
            let src = bundle_dir.join(file);
            if src.exists() {
                fs::copy(&src, tmp.join(file))?;
            }
        }
        fs::rename(&tmp, &dest)?;
        Ok(record)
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
