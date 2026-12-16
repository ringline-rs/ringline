//! What io_uring charges against `RLIMIT_MEMLOCK`, so `launch` can check the
//! limit before any worker exists and an `ENOMEM` can name the cause.
//!
//! Registered (fixed) buffers are charged on every kernel. On a kernel that
//! charges rings, the SQ/CQ ring region, the SQE array and each provided buffer
//! ring are charged too, by their pages. Linux 6.14 to 7.2 charge rings, except
//! 7.2.y from 7.2.11 and 6.18.y from 6.18.58, which carry 7.3's b59cabf9b4ac
//! ("io_uring: do not charge the SQ/CQ rings to RLIMIT_MEMLOCK"). Kernels
//! before 6.14 and from 7.3 do not. A distribution kernel can carry that change
//! under any version, so [`kernel_charges_rings`] tests the running kernel.
//!
//! Where rings are charged, each ring's charge is added separately; rings do
//! not share one. The kernel adds every charge to what the same user has
//! charged in any process, and compares the total with the `RLIMIT_MEMLOCK`
//! soft limit of the process making the charge. A process with
//! `CAP_IPC_LOCK` in the initial user namespace is not charged; the
//! capability inside a container's own user namespace does not exempt it.
//!
//! A zero-copy send from memory that is not a registered buffer is charged
//! too, `len / page + 2` pages while the send is in flight
//! (`IORING_OP_SENDMSG_ZC` from Linux 6.15). The preflight cannot count that,
//! so the limit needs room above what it computes.

/// A kernel's major and minor version, from `uname -r`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct KernelVersion {
    pub(crate) major: u32,
    pub(crate) minor: u32,
}

impl KernelVersion {
    /// Parse the leading `major.minor` of a kernel release string such as
    /// `6.17.0-1022-azure`.
    pub(crate) fn parse(release: &str) -> Option<Self> {
        let mut parts = release.split(|c: char| !c.is_ascii_digit());
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        Some(Self { major, minor })
    }

    /// The running kernel's version, or `None` if `uname` fails or its
    /// release string does not parse.
    #[cfg(any(has_io_uring, uring_engine_only))]
    pub(crate) fn current() -> Option<Self> {
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        if unsafe { libc::uname(&mut uts) } != 0 {
            return None;
        }
        let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) };
        Self::parse(release.to_str().ok()?)
    }
}

impl std::fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// The oldest kernel the io_uring backend runs on. `build.rs` builds the
/// backend only at or above it, and launch refuses a running kernel below it.
#[cfg_attr(not(any(has_io_uring, uring_engine_only)), allow(dead_code))]
pub(crate) const IO_URING_FLOOR: KernelVersion = KernelVersion { major: 6, minor: 8 };

/// The first kernel that charges io_uring rings against `RLIMIT_MEMLOCK`.
pub(crate) const RINGS_CHARGED_SINCE: KernelVersion = KernelVersion {
    major: 6,
    minor: 14,
};

/// Whether `kernel` may charge rings and provided buffer rings against
/// `RLIMIT_MEMLOCK`, judged by its version alone: from 6.14, or when the
/// version is unknown. Kernels that carry b59cabf9b4ac do not charge them
/// whatever their version, so this is an upper bound, used until
/// [`kernel_charges_rings`] has tested the kernel and when it cannot.
pub(crate) fn charges_rings_by_version(kernel: Option<KernelVersion>) -> bool {
    kernel.is_none_or(|k| k >= RINGS_CHARGED_SINCE)
}

/// Whether the kernel charges rings and provided buffer rings against
/// `RLIMIT_MEMLOCK`, and how that was decided.
#[cfg(any(has_io_uring, uring_engine_only, test))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RingCharge {
    /// Whether rings are charged.
    pub(crate) charged: bool,
    /// Whether [`probe_ring_charge`] measured `charged` on the running
    /// kernel. `false` when it came from [`charges_rings_by_version`].
    pub(crate) measured: bool,
}

/// Whether the running kernel charges io_uring rings and provided buffer
/// rings against `RLIMIT_MEMLOCK`.
///
/// [`probe_ring_charge`] runs once per process and its result is cached.
/// When it cannot run, the result is [`charges_rings_by_version`], not
/// cached. A process holding `CAP_IPC_LOCK` is not charged on any kernel, so
/// the probe's result would not describe the kernel; for it this returns the
/// version rule and caches nothing.
#[cfg(any(has_io_uring, uring_engine_only))]
pub(crate) fn kernel_charges_rings() -> RingCharge {
    static MEASURED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let by_version = || RingCharge {
        charged: charges_rings_by_version(KernelVersion::current()),
        measured: false,
    };
    let measured = |charged| RingCharge {
        charged,
        measured: true,
    };
    if let Some(&charged) = MEASURED.get() {
        return measured(charged);
    }
    if has_cap_ipc_lock() {
        return by_version();
    }
    match probe_ring_charge() {
        Some(charged) => measured(*MEASURED.get_or_init(|| charged)),
        None => by_version(),
    }
}

/// Test whether the kernel charges rings: set up a one-entry ring in a child
/// process whose soft `RLIMIT_MEMLOCK` is 0. Any charge exceeds a zero limit,
/// so the setup fails with `ENOMEM` exactly when rings are charged.
/// `Some(true)` for `ENOMEM`, `Some(false)` when the ring sets up.
///
/// The child is a `clone(CLONE_VM | CLONE_VFORK)` without `CLONE_THREAD`: it
/// shares this process's memory, so nothing is copied, and has its own copy of
/// the resource limits, so its `setrlimit` leaves this process's limits
/// unchanged. This thread waits until the child exits. Signals that can be
/// blocked are blocked in the child, which calls only `setrlimit` and
/// `io_uring_setup`. A refused setup charges nothing, and a ring that sets up
/// is not charged, so the probe leaves no charge behind.
///
/// The child has no exit signal, and this thread reaps it with `__WALL`. With
/// `SIGCHLD` as its exit signal, a child that exits while this thread blocks
/// `SIGCHLD` has the signal queued for the process, which wakes another
/// thread from a blocking call. Some such calls then fail with `EINTR`, a
/// socket read with `SO_RCVTIMEO` among them (signal(7)).
///
/// `None` when the child cannot be created or reaped (another thread's
/// `waitpid` with `__WALL` or `__WCLONE` reaps it first), or when the setup
/// fails with another error (`kernel.io_uring_disabled`, a seccomp filter).
#[cfg(any(has_io_uring, uring_engine_only))]
pub(crate) fn probe_ring_charge() -> Option<bool> {
    const NOT_CHARGED: libc::c_int = 0;
    const CHARGED: libc::c_int = 1;
    const OTHER: libc::c_int = 2;
    const STACK: usize = 64 * 1024;

    extern "C" fn child(arg: *mut libc::c_void) -> libc::c_int {
        // SAFETY: `arg` is the parent's `rlimit`, alive while the parent
        // waits for this child (`CLONE_VFORK`).
        let zero = unsafe { &*(arg as *const libc::rlimit) };
        // `struct io_uring_params` is 120 bytes; all zero asks for no features.
        let mut params = [0u64; 15];
        unsafe {
            if libc::setrlimit(libc::RLIMIT_MEMLOCK, zero) != 0 {
                return OTHER;
            }
            let fd = libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr());
            if fd >= 0 {
                NOT_CHARGED
            } else if *libc::__errno_location() == libc::ENOMEM {
                CHARGED
            } else {
                OTHER
            }
        }
    }

    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0 {
        return None;
    }
    let mut zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: limit.rlim_max,
    };
    let mut stack = vec![0u128; STACK / 16];
    // The stack grows down on every architecture Rust targets for Linux.
    let top = stack.as_mut_ptr_range().end.cast::<libc::c_void>();

    // SAFETY: the child runs `child` on `stack` and then exits; this thread is
    // suspended until it has (`CLONE_VFORK`), with every signal blocked except
    // the two glibc keeps unblockable, so neither runs code the other could
    // observe half done.
    let pid = unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut old);
        let pid = libc::clone(
            child,
            top,
            libc::CLONE_VM | libc::CLONE_VFORK,
            (&raw mut zero).cast(),
        );
        libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
        pid
    };
    if pid < 0 {
        return None;
    }
    let mut status = 0;
    loop {
        if unsafe { libc::waitpid(pid, &mut status, libc::__WALL) } == pid {
            break;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return None;
        }
    }
    drop(stack);
    if !libc::WIFEXITED(status) {
        return None;
    }
    match libc::WEXITSTATUS(status) {
        CHARGED => Some(true),
        NOT_CHARGED => Some(false),
        _ => None,
    }
}

fn page_align(bytes: u64, page: u64) -> u64 {
    bytes.div_ceil(page) * page
}

/// The bytes the kernel charges for one ring set up the way
/// `backend::uring::engine::uring::UringEngine::setup` does it: 128-byte SQEs, 32-byte CQEs,
/// a CQ of `cq_entries`, and an SQ index array.
///
/// The kernel rounds both entry counts up to a power of two, then charges two
/// regions, each rounded up to whole pages:
///
/// - the ring region: the 64-byte ring header plus the CQEs,
///   doubled for 32-byte CQEs and aligned to a 64-byte cache line, followed by
///   a 4-byte index per SQ entry;
/// - the SQE array: 128 bytes per SQ entry.
pub(crate) fn ring_bytes(sq_entries: u32, cq_entries: u32, page: u64) -> u64 {
    let sq = u64::from(sq_entries.max(1).next_power_of_two());
    let cq = u64::from(cq_entries).max(sq).next_power_of_two();
    let rings = ((64 + cq * 16) * 2).next_multiple_of(64) + sq * 4;
    page_align(rings, page) + page_align(sq * 128, page)
}

/// The bytes the kernel charges for a provided buffer ring of `entries`
/// 16-byte entries. The buffers the entries point at are not charged.
pub(crate) fn provided_ring_bytes(entries: u16, page: u64) -> u64 {
    page_align(u64::from(entries) * 16, page)
}

/// Whether this process holds `CAP_IPC_LOCK` in the initial user namespace,
/// which exempts it from io_uring's memlock charge. `false` when either part
/// cannot be read.
#[cfg(any(has_io_uring, uring_engine_only))]
pub(crate) fn has_cap_ipc_lock() -> bool {
    let initial_ns =
        std::fs::read_to_string("/proc/self/uid_map").is_ok_and(|map| is_initial_uid_map(&map));
    initial_ns
        && std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| cap_eff_has_ipc_lock(&status))
            .unwrap_or(false)
}

/// Whether `/proc/self/uid_map` is the initial user namespace's identity
/// map. io_uring honours `CAP_IPC_LOCK` only there
/// (`ns_capable_noaudit(&init_user_ns, CAP_IPC_LOCK)`).
pub(crate) fn is_initial_uid_map(map: &str) -> bool {
    map.split_whitespace().eq(["0", "0", "4294967295"])
}

/// Read bit `CAP_IPC_LOCK` (14) of the `CapEff:` line of `/proc/self/status`.
pub(crate) fn cap_eff_has_ipc_lock(status: &str) -> Option<bool> {
    const CAP_IPC_LOCK: u32 = 14;
    let hex = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))?
        .trim();
    let caps = u64::from_str_radix(hex, 16).ok()?;
    Some(caps & (1 << CAP_IPC_LOCK) != 0)
}

/// A worker's connection table and ring queue sizes.
#[cfg(any(has_io_uring, uring_engine_only, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RingSizes {
    pub(crate) max_connections: u32,
    pub(crate) sq_entries: u32,
    pub(crate) cq_entries: u32,
}

/// The smallest CQ [`fit_ring_sizes`] tries.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) const FIT_MIN_CQ_ENTRIES: u32 = 1024;

/// Why [`fit_ring_sizes`] found no sizes that fit.
#[cfg(any(has_io_uring, uring_engine_only, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FitStop {
    /// The caller set `cq_entries`, which is not lowered.
    CqSet,
    /// The caller set `max_connections`, which needs a CQ of at least
    /// `needs_cq` entries in the defaults' proportion (at most the
    /// configured CQ), and no CQ that large fits.
    MaxConnections { max_connections: u32, needs_cq: u32 },
    /// The caller set `sq_entries`, and no CQ at least that large fits.
    SqEntries { sq_entries: u32 },
    /// Not even a CQ of [`FIT_MIN_CQ_ENTRIES`] fits.
    Floor,
}

/// The largest sizes, at most `current`, for which `fits` holds.
///
/// Only a CQ left at its default is lowered: it is halved from `current`
/// down to [`FIT_MIN_CQ_ENTRIES`]. An SQ left at its default goes with it as
/// `cq / 16`, and a `max_connections` left at its default as
/// `cq * 16000 / 65536`, the proportions of the defaults; the CQ is sized
/// for the connections' armed requests, so a smaller CQ takes fewer
/// connections. An SQ set by the caller that exceeds a candidate CQ, or a
/// `max_connections` set by the caller above a candidate's proportion, ends
/// the search. The error says which rule ended it.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn fit_ring_sizes(
    current: RingSizes,
    set: crate::config::SizesSet,
    fits: impl Fn(RingSizes) -> bool,
) -> Result<RingSizes, FitStop> {
    use crate::config::{DEFAULT_MAX_CONNECTIONS, MAX_CQ_ENTRIES};

    if fits(current) {
        return Ok(current);
    }
    if set.cq_entries {
        return Err(FitStop::CqSet);
    }
    let connections_for = |cq: u32| {
        (u64::from(cq) * u64::from(DEFAULT_MAX_CONNECTIONS) / u64::from(MAX_CQ_ENTRIES)) as u32
    };
    // A smaller CQ only tightens both rules below, so the first candidate
    // that breaks one ends the search.
    let mut cq = current.cq_entries / 2;
    while cq >= FIT_MIN_CQ_ENTRIES {
        let connections = connections_for(cq);
        let max_connections = if set.max_connections {
            if current.max_connections > connections {
                // The smallest CQ in the search whose proportion covers the
                // connections: the configured CQ itself when none below it
                // does.
                let needs_cq = (u64::from(current.max_connections) * u64::from(MAX_CQ_ENTRIES))
                    .div_ceil(u64::from(DEFAULT_MAX_CONNECTIONS))
                    .next_power_of_two()
                    .min(u64::from(current.cq_entries)) as u32;
                return Err(FitStop::MaxConnections {
                    max_connections: current.max_connections,
                    needs_cq,
                });
            }
            current.max_connections
        } else {
            current.max_connections.min(connections)
        };
        let sq_entries = if set.sq_entries {
            current.sq_entries
        } else {
            current.sq_entries.min(cq / 16)
        };
        if sq_entries > cq {
            return Err(FitStop::SqEntries { sq_entries });
        }
        let candidate = RingSizes {
            max_connections,
            sq_entries,
            cq_entries: cq,
        };
        if fits(candidate) {
            return Ok(candidate);
        }
        cq /= 2;
    }
    Err(FitStop::Floor)
}

/// The bytes `workers` workers charge to `RLIMIT_MEMLOCK` when they start:
/// each worker's registered regions, plus its ring and one provided buffer
/// ring per UDP socket when the kernel charges those (`charges_rings`).
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn memlock_required(
    config: &crate::config::Config,
    workers: usize,
    charges_rings: bool,
    page: u64,
) -> u64 {
    memlock_required_for(
        config,
        config.sq_entries,
        config.cq_entries,
        workers,
        charges_rings,
        page,
    )
}

/// [`memlock_required`] with the rings sized `sq_entries` and `cq_entries`.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn memlock_required_for(
    config: &crate::config::Config,
    sq_entries: u32,
    cq_entries: u32,
    workers: usize,
    charges_rings: bool,
    page: u64,
) -> u64 {
    // The kernel pins every page the region touches. This assumes base pages:
    // a region backed by huge pages is charged in whole huge pages.
    let regions: u64 = config
        .registered_regions
        .iter()
        .map(|r| {
            let start = r.ptr() as u64;
            ((start + r.len() as u64).div_ceil(page) - start / page) * page
        })
        .sum();
    // The send pool, when each worker registers it for TLS zero-copy runs
    // (`ConfigBuilder::tls_send_zc_registered`): its whole mapping, which
    // starts on a page (or a 2 MiB huge page) and is rounded up to one.
    let regions = regions
        + if config.registers_send_pool() {
            config.send_pool_mapping_bytes(page)
        } else {
            0
        };
    let rings = if charges_rings {
        let mut bytes = ring_bytes(sq_entries, cq_entries, page);
        bytes += config.udp_bind.len() as u64
            * provided_ring_bytes(config.udp_recv_buffer.ring_size, page);
        bytes
    } else {
        0
    };
    (regions + rings) * workers as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: u64 = 4096;

    #[test]
    fn kernel_version_parses_distro_releases() {
        let v = |major, minor| Some(KernelVersion { major, minor });
        assert_eq!(KernelVersion::parse("6.17.0-1022-azure"), v(6, 17));
        assert_eq!(KernelVersion::parse("6.12.72-linuxkit"), v(6, 12));
        assert_eq!(KernelVersion::parse("6.1.0"), v(6, 1));
        assert_eq!(KernelVersion::parse("5.15.0-generic"), v(5, 15));
        assert_eq!(KernelVersion::parse("6"), None);
        assert_eq!(KernelVersion::parse("linux"), None);
    }

    #[test]
    fn the_version_rule_assumes_a_charge_from_6_14() {
        let k = |major, minor| Some(KernelVersion { major, minor });
        assert!(!charges_rings_by_version(k(6, 12)));
        assert!(!charges_rings_by_version(k(6, 13)));
        assert!(charges_rings_by_version(k(6, 14)));
        assert!(charges_rings_by_version(k(6, 17)));
        assert!(charges_rings_by_version(k(7, 0)));
        assert!(charges_rings_by_version(None));
    }

    /// The probe gives a result on any kernel the tests run on, agrees with
    /// the version rule where that rule is certain (no charge before 6.14),
    /// and does not leave this process's soft limit at the child's zero.
    /// `memlock_rings` checks its result against what the kernel charges.
    #[cfg(any(has_io_uring, uring_engine_only))]
    #[test]
    fn the_ring_charge_probe_gives_a_result_and_keeps_the_limit() {
        let soft = || {
            let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut r) }, 0);
            r.rlim_cur
        };
        assert_ne!(soft(), 0, "the test needs a nonzero memlock limit");
        let charged = probe_ring_charge().expect("the probe runs");
        assert_ne!(soft(), 0, "the child's zero limit reached this process");
        if KernelVersion::current().is_some_and(|k| k < RINGS_CHARGED_SINCE) {
            assert!(!charged, "a kernel before 6.14 does not charge rings");
        }
    }

    #[cfg(any(has_io_uring, uring_engine_only))]
    const PROBE_SIGNAL_CHILD: &str = "memlock::tests::the_ring_charge_probe_sends_no_signal_child";

    /// The probe's child sends no signal when it exits. A `SIGCHLD` it sent
    /// while the probe blocks signals would be queued for the process and
    /// could interrupt another thread's blocking call. The check installs a
    /// `SIGCHLD` handler, so it runs in a process of its own.
    #[cfg(any(has_io_uring, uring_engine_only))]
    #[test]
    fn the_ring_charge_probe_sends_no_signal() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", PROBE_SIGNAL_CHILD])
            .env("RINGLINE_PROBE_SIGNAL_CHILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains("1 passed"),
            "{PROBE_SIGNAL_CHILD} did not run: {stdout}"
        );
    }

    #[cfg(any(has_io_uring, uring_engine_only))]
    #[test]
    #[ignore = "spawned by the_ring_charge_probe_sends_no_signal"]
    fn the_ring_charge_probe_sends_no_signal_child() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static SIGCHLDS: AtomicUsize = AtomicUsize::new(0);
        extern "C" fn count(_: libc::c_int) {
            SIGCHLDS.fetch_add(1, Ordering::Relaxed);
        }

        if std::env::var("RINGLINE_PROBE_SIGNAL_CHILD").as_deref() != Ok("1") {
            return;
        }
        // With a handler installed, a `SIGCHLD` the child sends is delivered
        // to some thread of this process and runs the handler at least once.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = count as *const () as usize;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            assert_eq!(libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut()), 0);
        }
        for _ in 0..8 {
            probe_ring_charge().expect("the probe runs");
        }
        // A signal taken by another thread runs its handler there.
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(
            SIGCHLDS.load(Ordering::Relaxed),
            0,
            "the probe sent SIGCHLD"
        );
    }

    /// Worked out by hand from the ring layout. The
    /// `memlock_rings` integration test checks the same numbers against a
    /// running kernel that charges rings.
    #[test]
    fn ring_bytes_matches_the_kernel_layout() {
        // sq 64, cq 256: (64 + 256*16)*2 = 8320, +64*4 = 8576 -> 3 pages;
        // SQEs 64*128 = 8192 -> 2 pages.
        assert_eq!(ring_bytes(64, 256, PAGE), 5 * PAGE);
        // sq 256, cq 1024: (64 + 16384)*2 = 32896, +1024 = 33920 -> 9 pages;
        // SQEs 32768 -> 8 pages.
        assert_eq!(ring_bytes(256, 1024, PAGE), 17 * PAGE);
        // sq 1, cq 4: 260 bytes -> 1 page; one 128-byte SQE -> 1 page.
        assert_eq!(ring_bytes(1, 4, PAGE), 2 * PAGE);
        // The defaults, sq 4096 and cq 65536: (64 + 65536*16)*2 = 2097280,
        // +4096*4 = 2113664 -> 517 pages; SQEs 524288 -> 128 pages.
        assert_eq!(ring_bytes(4096, 65536, PAGE), 645 * PAGE);
        // The kernel rounds sq up to a power of two: 100 is charged as 128.
        assert_eq!(ring_bytes(100, 512, PAGE), ring_bytes(128, 512, PAGE));
    }

    #[test]
    fn provided_ring_bytes_is_sixteen_bytes_an_entry_in_whole_pages() {
        assert_eq!(provided_ring_bytes(16, PAGE), PAGE);
        assert_eq!(provided_ring_bytes(256, PAGE), PAGE);
        assert_eq!(provided_ring_bytes(512, PAGE), 2 * PAGE);
    }

    #[test]
    fn only_the_identity_uid_map_is_the_initial_namespace() {
        assert!(is_initial_uid_map("         0          0 4294967295\n"));
        // Root inside `unshare -Ur`, rootless podman, docker --userns-remap.
        assert!(!is_initial_uid_map("         0       1000          1\n"));
        assert!(!is_initial_uid_map("0 100000 65536\n"));
        assert!(!is_initial_uid_map(""));
    }

    #[test]
    fn cap_ipc_lock_is_bit_14_of_cap_eff() {
        let status = |eff: &str| format!("Name:\tx\nCapPrm:\t0\nCapEff:\t{eff}\nCapBnd:\t0\n");
        assert_eq!(
            cap_eff_has_ipc_lock(&status("000001ffffffffff")),
            Some(true)
        );
        assert_eq!(
            cap_eff_has_ipc_lock(&status("0000000000004000")),
            Some(true)
        );
        assert_eq!(
            cap_eff_has_ipc_lock(&status("0000000000003fff")),
            Some(false)
        );
        assert_eq!(
            cap_eff_has_ipc_lock(&status("0000000000000000")),
            Some(false)
        );
        assert_eq!(cap_eff_has_ipc_lock("Name:\tx\n"), None);
    }

    /// `fits` for `workers` workers' rings under `limit` bytes, at 4 KiB pages.
    fn under(limit: u64, workers: u64) -> impl Fn(RingSizes) -> bool {
        move |s: RingSizes| ring_bytes(s.sq_entries, s.cq_entries, PAGE) * workers <= limit
    }

    fn defaults() -> RingSizes {
        RingSizes {
            max_connections: 16000,
            sq_entries: 4096,
            cq_entries: 65536,
        }
    }

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn sizes_that_fit_are_kept() {
        let set = crate::config::SizesSet::default();
        assert_eq!(fit_ring_sizes(defaults(), set, |_| true), Ok(defaults()));
    }

    #[test]
    fn default_sizes_are_halved_in_proportion_until_they_fit() {
        let set = crate::config::SizesSet::default();
        // 8 MiB over 8 workers: 16384 CQ entries is the largest that fits.
        assert_eq!(
            fit_ring_sizes(defaults(), set, under(8 * MIB, 8)),
            Ok(RingSizes {
                max_connections: 4000,
                sq_entries: 1024,
                cq_entries: 16384,
            })
        );
        // 8 MiB over 4 workers: 32768.
        assert_eq!(
            fit_ring_sizes(defaults(), set, under(8 * MIB, 4)),
            Ok(RingSizes {
                max_connections: 8000,
                sq_entries: 2048,
                cq_entries: 32768,
            })
        );
    }

    #[test]
    fn the_smallest_cq_tried_is_1024() {
        let set = crate::config::SizesSet::default();
        let at_floor = ring_bytes(64, 1024, PAGE);
        assert_eq!(
            fit_ring_sizes(defaults(), set, under(at_floor, 1)),
            Ok(RingSizes {
                max_connections: 250,
                sq_entries: 64,
                cq_entries: 1024,
            })
        );
        assert_eq!(
            fit_ring_sizes(defaults(), set, under(at_floor - 1, 1)),
            Err(FitStop::Floor)
        );
    }

    #[test]
    fn a_cq_the_caller_set_is_not_lowered() {
        let set = crate::config::SizesSet {
            cq_entries: true,
            ..Default::default()
        };
        assert_eq!(
            fit_ring_sizes(defaults(), set, under(8 * MIB, 8)),
            Err(FitStop::CqSet)
        );
    }

    #[test]
    fn a_max_connections_the_caller_set_is_kept_or_ends_the_fit() {
        // 1000 connections need a CQ of at least 4096 in the defaults'
        // proportion; 8 MiB over 8 workers fits 16384, so it is kept.
        let set = crate::config::SizesSet {
            max_connections: true,
            ..Default::default()
        };
        let current = RingSizes {
            max_connections: 1000,
            ..defaults()
        };
        assert_eq!(
            fit_ring_sizes(current, set, under(8 * MIB, 8)),
            Ok(RingSizes {
                max_connections: 1000,
                sq_entries: 1024,
                cq_entries: 16384,
            })
        );
        // 16000 connections need the full 65536, which does not fit.
        assert_eq!(
            fit_ring_sizes(defaults(), set, under(8 * MIB, 8)),
            Err(FitStop::MaxConnections {
                max_connections: 16000,
                needs_cq: 65536
            })
        );
        // 16384 also needs 65536: its proportion would be 131072, so the
        // configured CQ is reported.
        let at_16384 = RingSizes {
            max_connections: 16384,
            ..defaults()
        };
        assert_eq!(
            fit_ring_sizes(at_16384, set, under(8 * MIB, 8)),
            Err(FitStop::MaxConnections {
                max_connections: 16384,
                needs_cq: 65536
            })
        );
    }

    #[test]
    fn an_sq_the_caller_set_is_kept_or_ends_the_fit() {
        let set = crate::config::SizesSet {
            sq_entries: true,
            ..Default::default()
        };
        // The SQ stays at 4096; with it, 8 MiB over 8 workers fits a CQ of
        // 8192.
        let fitted = fit_ring_sizes(defaults(), set, under(8 * MIB, 8)).unwrap();
        assert_eq!((fitted.sq_entries, fitted.cq_entries), (4096, 8192));
        // A CQ of 4096 is the smallest an SQ of 4096 allows: one byte short of
        // it, the next candidate (2048) is below the SQ.
        let at_4096 = ring_bytes(4096, 4096, PAGE);
        assert_eq!(
            fit_ring_sizes(defaults(), set, under(at_4096, 1)).map(|s| s.cq_entries),
            Ok(4096)
        );
        assert_eq!(
            fit_ring_sizes(defaults(), set, under(at_4096 - 1, 1)),
            Err(FitStop::SqEntries { sq_entries: 4096 })
        );
    }
}

#[cfg(test)]
mod memlock_required_tests {
    use super::memlock_required;
    use crate::buffer::fixed::MemoryRegion;
    use crate::config::ConfigBuilder;

    const PAGE: u64 = 4096;

    fn builder() -> ConfigBuilder {
        // The charges below are worked out for a CQ of 4 × the SQ.
        ConfigBuilder::new().sq_entries(64).cq_entries(256)
    }

    #[test]
    fn rings_count_per_worker_only_when_the_kernel_charges_them() {
        let config = builder().build().unwrap();
        // The ring is 5 pages.
        assert_eq!(memlock_required(&config, 1, true, PAGE), 5 * PAGE);
        assert_eq!(memlock_required(&config, 4, true, PAGE), 20 * PAGE);
        assert_eq!(memlock_required(&config, 4, false, PAGE), 0);
    }

    #[test]
    fn the_udp_provided_ring_counts_only_with_a_udp_bind() {
        let without = builder().udp_recv_buffer(512, 2048).build().unwrap();
        assert_eq!(memlock_required(&without, 1, true, PAGE), 5 * PAGE);
        let mut with = without.clone();
        with.udp_bind.push("127.0.0.1:0".parse().unwrap());
        with.udp_connect_peers.push(None);
        // + 512 entries * 16 bytes = 2 pages.
        assert_eq!(memlock_required(&with, 1, true, PAGE), 7 * PAGE);
        // Each socket has its own ring.
        with.udp_bind.push("127.0.0.1:0".parse().unwrap());
        with.udp_connect_peers.push(None);
        assert_eq!(memlock_required(&with, 1, true, PAGE), 9 * PAGE);
    }

    /// A region at `addr`, for counting only: `memlock_required` reads its
    /// address and length and never touches the memory.
    fn region(addr: u64, len: u64) -> MemoryRegion {
        // SAFETY: the region is never registered or dereferenced.
        unsafe { MemoryRegion::new(addr as *mut u8, len as usize) }
    }

    #[test]
    fn a_region_costs_the_pages_it_touches() {
        let aligned = builder().registered_regions(vec![region(16 * PAGE, 3 * PAGE)]);
        assert_eq!(
            memlock_required(&aligned.build().unwrap(), 1, false, PAGE),
            3 * PAGE
        );
        let offset = builder().registered_regions(vec![region(16 * PAGE + 16, 3 * PAGE)]);
        assert_eq!(
            memlock_required(&offset.build().unwrap(), 1, false, PAGE),
            4 * PAGE
        );
    }

    #[test]
    fn every_worker_registers_every_region() {
        let config = builder()
            .registered_regions(vec![region(16 * PAGE, 3 * PAGE)])
            .build()
            .unwrap();
        assert_eq!(memlock_required(&config, 3, false, PAGE), 9 * PAGE);
        assert_eq!(memlock_required(&config, 3, true, PAGE), 3 * (3 + 5) * PAGE);
    }

    /// With `tls_send_zc_registered` and a threshold, every worker on the
    /// io_uring driver registers its send pool, rounded up to pages; without
    /// the threshold it registers nothing (RINGLINE-64).
    #[test]
    fn a_registered_send_pool_counts_per_worker_on_io_uring() {
        let pool = |b: ConfigBuilder| b.send_pool(3, 5000).tls_send_zc_registered(true);
        // Built without TLS, as the slot is below a TLS record; the TLS
        // config goes in after validation.
        let tls = |mut c: crate::config::Config| {
            c.tls_client = Some(
                ringline_tls_config::TlsClientConfig::builder()
                    .build()
                    .unwrap(),
            );
            c
        };
        let off = tls(pool(builder()).build().unwrap());
        assert_eq!(memlock_required(&off, 2, false, PAGE), 0);
        let on = tls(pool(builder()).tls_send_zc_threshold(1).build().unwrap());
        // 15000 bytes is 4 pages.
        let expect = if cfg!(any(has_io_uring, uring_engine_only)) {
            2 * 4 * PAGE
        } else {
            0
        };
        assert_eq!(memlock_required(&on, 2, false, PAGE), expect);
        // On huge pages the mapping is rounded up to 2 MiB.
        let huge = tls(pool(builder())
            .tls_send_zc_threshold(1)
            .tls_send_zc_pool_huge_pages(true)
            .build()
            .unwrap());
        let expect = if cfg!(any(has_io_uring, uring_engine_only)) {
            2 * (2 << 20)
        } else {
            0
        };
        assert_eq!(memlock_required(&huge, 2, false, PAGE), expect);
        // No slot past the regions: not registered, not counted.
        let full = tls(pool(builder())
            .tls_send_zc_threshold(1)
            .max_registered_regions(crate::config::MAX_REGISTERED_BUFFERS)
            .build()
            .unwrap());
        assert_eq!(memlock_required(&full, 2, false, PAGE), 0);
    }
}
