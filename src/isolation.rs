//! Applied only inside a disposable worker, before decoding any Wasm.
use anyhow::{Result, ensure};

pub fn apply() -> Result<()> {
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid limit pointer, affecting only the calling worker.
    ensure!(
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) } == 0,
        "cannot disable core dumps"
    );
    platform()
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
