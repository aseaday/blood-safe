//! Applied only inside a disposable worker, before decoding any Wasm, plus startup isolation
//! policy validation for production vs explicit development deployments (#18).

use crate::Manifest;
use anyhow::{Result, bail, ensure};

/// Deployment mode controlling whether OS process isolation is mandatory at startup (#18).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DeploymentMode {
    /// Production default: requires `compute.isolate: true` and a supported native worker sandbox.
    #[default]
    Production,
    /// Explicit local development opt-in allowing unisolated or in-process execution.
    Development,
}

/// Host entrypoint kind checked during startup isolation validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntrypointKind {
    NativeWorkerService,
    InProcessHttpGateway,
}

/// OS-level worker isolation capabilities on the current or simulated host platform.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlatformIsolationSupport {
    /// Linux worker: `RLIMIT_CORE=0`, `RLIMIT_AS=512MiB`, `PR_SET_NO_NEW_PRIVS=1`.
    LinuxRlimitNoNewPrivs,
    /// macOS worker: `RLIMIT_CORE=0`, `sandbox_init(kSBXProfilePureComputation)`.
    MacOsPureComputationSandbox,
    /// Platform lacking native worker isolation enforcement.
    Unsupported { target_os: String },
}

pub fn current_platform_support() -> PlatformIsolationSupport {
    #[cfg(target_os = "linux")]
    {
        PlatformIsolationSupport::LinuxRlimitNoNewPrivs
    }
    #[cfg(target_os = "macos")]
    {
        PlatformIsolationSupport::MacOsPureComputationSandbox
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        PlatformIsolationSupport::Unsupported {
            target_os: std::env::consts::OS.to_owned(),
        }
    }
}

/// Fail-closed startup validation enforcing production isolation defaults (#18).
pub fn validate_startup_isolation(
    mode: DeploymentMode,
    entrypoint: EntrypointKind,
    policy: &Manifest,
    platform: PlatformIsolationSupport,
) -> Result<()> {
    match entrypoint {
        EntrypointKind::InProcessHttpGateway => {
            if mode == DeploymentMode::Production {
                bail!(
                    "in-process HTTP gateway is incompatible with production process isolation \
                     (use DeploymentMode::Development or run behind an isolated VM/worker boundary)"
                );
            }
            ensure!(
                !policy.compute.isolate,
                "in-process HTTP gateway cannot enforce compute.isolate: true"
            );
            Ok(())
        }
        EntrypointKind::NativeWorkerService => {
            if mode == DeploymentMode::Production {
                ensure!(
                    policy.compute.isolate,
                    "production native service requires compute.isolate: true \
                     (pass --dev-no-isolate for explicit development mode)"
                );
            }
            if policy.compute.isolate
                && let PlatformIsolationSupport::Unsupported { target_os } = platform
            {
                bail!(
                    "unsupported worker platform '{target_os}': cannot enforce required process isolation"
                );
            }
            Ok(())
        }
    }
}

pub fn apply() -> Result<()> {
    apply_with_platform(platform)
}

/// Apply core-dump cap and invoke a platform isolation initializer (testable hook for init failure).
pub fn apply_with_platform<F>(platform_init: F) -> Result<()>
where
    F: FnOnce() -> Result<()>,
{
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid limit pointer, affecting only the calling worker.
    ensure!(
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) } == 0,
        "cannot disable core dumps"
    );
    platform_init()
}

#[cfg(target_os = "macos")]
fn platform() -> Result<()> {
    use std::ptr;
    #[link(name = "sandbox")]
    unsafe extern "C" {
        static kSBXProfilePureComputation: libc::c_char;
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            error: *mut *mut libc::c_char,
        ) -> libc::c_int;
        fn sandbox_free_error(error: *mut libc::c_char);
    }
    let mut error = ptr::null_mut();
    // SAFETY: the system provides a NUL-terminated named profile and owns error allocation.
    let code = unsafe { sandbox_init(&raw const kSBXProfilePureComputation, 1, &mut error) };
    if !error.is_null() {
        unsafe { sandbox_free_error(error) }
    }
    ensure!(code == 0, "cannot activate macOS computation sandbox");
    Ok(())
}

#[cfg(target_os = "linux")]
fn platform() -> Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 512 * 1024 * 1024,
        rlim_max: 512 * 1024 * 1024,
    };
    // SAFETY: both calls operate on this process only and use valid scalar arguments.
    ensure!(
        unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) } == 0,
        "cannot cap address space"
    );
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0,
        "cannot set no_new_privs"
    );
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn platform() -> Result<()> {
    anyhow::bail!("unsupported worker platform")
}
