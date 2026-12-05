//! `has_io_uring` is emitted per crate, and a `check-cfg` entry only tells the
//! lint the cfg is expected — it never sets it. Without this file every
//! `#[cfg(has_io_uring)]` block in this crate is dead on every platform, and
//! `bench-server --print-backend` and its ready line report `mio` on an
//! io_uring build.
//!
//! Must stay in step with `ringline/build.rs`; the two decide the same thing
//! and disagreeing would put the bench on a different path than the runtime it
//! is benchmarking.

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let force_mio = std::env::var("CARGO_FEATURE_FORCE_MIO").is_ok();

    // `--cfg ringline_uring_backend` builds ringline's portable driver on
    // io_uring instead of its io_uring driver (`uring_engine_only`).
    let uring_backend = std::env::var_os("CARGO_CFG_RINGLINE_URING_BACKEND").is_some();
    if target_os == "linux" && !force_mio && kernel_version_sufficient() {
        if uring_backend {
            println!("cargo:rustc-cfg=uring_engine_only");
        } else {
            println!("cargo:rustc-cfg=has_io_uring");
        }
    }
}

/// Check that the running kernel is 6.8+, the floor of ringline's io_uring
/// backend (`ringline/build.rs`), which this crate's io_uring code runs on.
///
/// On a Linux build host this reads the host's kernel, which may differ from
/// the target's: a 6.1 host builds mio even for a 6.8 target. When the file
/// cannot be read (a non-Linux host, or `/proc` not mounted) the cfg is
/// emitted, and launch refuses a target kernel below the floor
/// (`check_kernel_floor` in `ringline/src/backend/uring/launch.rs`).
fn kernel_version_sufficient() -> bool {
    let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else {
        // Not on Linux (cross-compile from macOS) or /proc not mounted.
        // Optimistically enable — the io-uring crate itself will fail to
        // compile if the target truly cannot support it.
        return true;
    };
    let mut parts = release.trim().split('.');
    let major: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor: u32 = parts
        .next()
        .and_then(|s| {
            // Strip trailing non-digit suffix (e.g., "0-generic" → "0").
            let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse().ok()
        })
        .unwrap_or(0);
    (major, minor) >= (6, 8)
}
