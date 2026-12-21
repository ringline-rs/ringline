use std::io;

use thiserror::Error;

/// Errors returned by the ringline driver.
///
/// # Recovery Guidance
///
/// | Error | Cause | Recovery |
/// |-------|-------|----------|
/// | `Io` | System call failure | Check `io::ErrorKind`; transient network errors may be retryable |
/// | `RingSetup` | io_uring refused or unsupported | Read the message: it names the sysctl/seccomp/kernel cause (`ENOMEM` is usually `RLIMIT_MEMLOCK` on a kernel that charges rings to it); or build with the `force-mio` feature |
/// | `BufferRegistration` | io_uring refused to register memory | `ENOMEM`: `RLIMIT_MEMLOCK` (raise with `ulimit -l` / `LimitMEMLOCK=`, or grant `CAP_IPC_LOCK`) or a failed page migration; `EFAULT`: a buffer over 1 GiB or of length 0, an unpinnable mapping, or a failed page migration. The message says which apply |
/// | `ConnectionLimitReached` | All connection slots in use | Increase via `ConfigBuilder::max_connections(...)` or close idle connections |
/// | `InvalidConnection` | Stale handle, connection closed | Re-establish connection; do not reuse the `Connection` |
/// | `SendPoolExhausted` | All send buffer slots in use | Await pending sends to complete before sending more |
/// | `InvalidRegion` | Region ID not registered | Check `MemoryRegion` registration; ensure region outlives usage |
/// | `PointerOutOfRegion` | The bytes `SendGuard::as_bytes` returns are outside the region `SendGuard::region` names | Return a slice inside the region, or `RegionId::UNREGISTERED` |
/// | `ResourceLimit` | `RLIMIT_NOFILE` or `RLIMIT_MEMLOCK` too low for the config | The message names the limit and the `ulimit` to run; checked before any worker starts |
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// I/O error from a system call.
    ///
    /// Check the underlying [`io::ErrorKind`] for transient vs permanent failures.
    /// Network-related errors (e.g., `ConnectionReset`, `BrokenPipe`) typically
    /// indicate the peer closed the connection.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// io_uring ring setup failed, or the configuration cannot be applied.
    ///
    /// When `io_uring_setup(2)` itself is refused the message names the
    /// errno and the likely cause:
    /// - `EPERM`: the `kernel.io_uring_disabled` sysctl (Linux 6.6+; `2`
    ///   refuses everyone including root, `1` refuses callers outside
    ///   `kernel.io_uring_group` without `CAP_SYS_ADMIN`), or a seccomp
    ///   profile (Docker/containerd default, gVisor, systemd
    ///   `SystemCallFilter=`). The message says which, based on the sysctl.
    /// - `ENOSYS`: kernel built without io_uring.
    /// - `EINVAL`: kernel rejecting a required setup flag
    ///   (`DEFER_TASKRUN` and `SendMsgZc` are 6.1 features), or, with
    ///   [`ConfigBuilder::sqpoll_cpu`](crate::ConfigBuilder::sqpoll_cpu) or
    ///   [`sqpoll_cpus`](crate::ConfigBuilder::sqpoll_cpus), a worker's SQPOLL
    ///   CPU the kernel refuses: at or beyond its CPU count, offline, and on
    ///   recent kernels a CPU outside the process's cpuset (versions in
    ///   `docs/worker-startup-errors-design.md`). After an `EINVAL` on a ring
    ///   with an SQ CPU, ringline sets the ring up once more without the CPU;
    ///   the message names the CPU and the worker when that succeeds.
    ///
    /// An `ENOMEM` is returned only after the setup has failed five times:
    /// ringline retries it after 10, 20, 40 and 80 ms, which adds at most
    /// 150 ms per ring, and the message gives the number of attempts. No
    /// other errno is retried this way. On Linux 7.0 and 7.1, with the page
    /// cache holding most of memory, a setup at the default
    /// [`cq_entries`](crate::ConfigBuilder::cq_entries) was measured to fail
    /// now and then and to succeed when made again 10 ms later.
    ///
    /// Also returned before any ring is set up when the running kernel is
    /// below Linux 6.8, the io_uring backend's floor; the message names both
    /// versions.
    ///
    /// The backend is chosen at build time by `build.rs` (Linux 6.8+ host
    /// gets io_uring); the only opt-out is the `force-mio` cargo feature,
    /// e.g. `cargo build --features ringline/force-mio` from a dependent
    /// crate. There is no runtime fallback.
    #[error("ring setup: {0}")]
    RingSetup(String),

    /// io_uring refused to register memory: fixed buffers
    /// ([`ConfigBuilder::registered_regions`](crate::ConfigBuilder::registered_regions))
    /// or a provided buffer ring.
    ///
    /// The message names the errno and the causes. `ENOMEM` on fixed buffers
    /// is usually the `RLIMIT_MEMLOCK` limit, or a page the kernel could not
    /// migrate before pinning it long-term. io_uring pins registered
    /// buffers and charges them to the caller's memlock limit unless the
    /// process holds `CAP_IPC_LOCK`, and distros default the limit to 8 MiB
    /// or 64 MiB. Raise it with `ulimit -l` (or `LimitMEMLOCK=` in a systemd
    /// unit) or grant the capability. Regions in the startup config are
    /// checked against the limit before any worker starts and reported as
    /// [`Error::ResourceLimit`]; regions added later through
    /// [`Runtime::register_region`](crate::Runtime::register_region)
    /// report the same guidance as an `io::Error`. `EFAULT` means a buffer is
    /// larger than 1 GiB or empty, its range is not mapped memory that can be
    /// pinned for writing, or a page migration failed.
    #[error("buffer registration: {0}")]
    BufferRegistration(String),

    /// Connection limit reached.
    ///
    /// The worker has no free slots for new connections. Either:
    /// - Increase via `ConfigBuilder::max_connections(...)` (default: 16000)
    /// - Close idle connections to free slots
    /// - Add more worker threads to distribute load
    #[error("connection limit reached")]
    ConnectionLimitReached,

    /// Invalid or stale connection.
    ///
    /// This occurs when:
    /// - The connection was closed and the slot was reused
    /// - The connection was used after the peer disconnected
    ///
    /// Do not retry on this connection; establish a new connection.
    #[error("invalid connection")]
    InvalidConnection,

    /// Send pool exhausted.
    ///
    /// All send buffer slots are in flight. This is a backpressure signal:
    /// - Await pending `send()` futures before sending more
    /// - Increase via `ConfigBuilder::send_pool(count, slot_size)` (default count: 1024)
    #[error("send pool exhausted")]
    SendPoolExhausted,

    /// Invalid memory region ID.
    ///
    /// The `RegionId` passed to `SendGuard` does not correspond to a
    /// registered `MemoryRegion`. Ensure:
    /// - The region was registered via [`ConfigBuilder::registered_regions`](crate::ConfigBuilder::registered_regions)
    ///   or [`Runtime::register_region`](crate::Runtime::register_region)
    /// - The region is still valid (not dropped)
    #[error("invalid memory region ID")]
    InvalidRegion,

    /// Bytes not within the registered memory region they name.
    ///
    /// The bytes a send guard or a disk operation's buffer names must lie
    /// inside the registered region it names, since an operation that uses
    /// the region's registered buffer reads or writes through it.
    ///
    /// Debug by printing the slice's address and the region bounds.
    #[error("pointer not within registered region")]
    PointerOutOfRegion,

    /// A process resource limit is too low for this configuration.
    ///
    /// Checked in `launch` before any worker thread exists, and the soft
    /// limit is raised automatically when the hard limit allows; this error
    /// means the hard limit itself is too low and names the `ulimit` to run.
    /// - `RLIMIT_NOFILE`: connections need file descriptors (or fixed-file
    ///   table entries on io_uring); the default 1024 is too low for
    ///   high-concurrency workloads. `ulimit -n 65536` or higher.
    /// - `RLIMIT_MEMLOCK` (io_uring): fixed buffers from
    ///   [`ConfigBuilder::registered_regions`](crate::ConfigBuilder::registered_regions)
    ///   are pinned against it, and on a kernel that charges rings
    ///   (Linux 6.14 to 7.2, except 7.2.y from 7.2.11 and 6.18.y from
    ///   6.18.58) each worker's ring. A
    ///   `cq_entries` left at its default is first lowered to fit (see
    ///   [`ConfigBuilder::cq_entries`](crate::ConfigBuilder::cq_entries)), so
    ///   this is returned when the rings do not fit even then, when
    ///   `cq_entries` was set on the builder, or when an `sq_entries` or
    ///   `max_connections` set there needs a larger CQ than fits.
    ///   `ulimit -l <KiB>`, or `CAP_IPC_LOCK`.
    #[error("{0}")]
    ResourceLimit(String),

    /// A task panicked under
    /// [`TaskPanicPolicy::Shutdown`](crate::TaskPanicPolicy::Shutdown), which
    /// shut the runtime down. Returned by each worker on which a task panicked
    /// before it stopped, carrying that worker's first panic.
    /// [`JoinError::into_panic`](crate::JoinError::into_panic) gives a `String`
    /// payload, the panic message (or a placeholder if the panic payload was
    /// not a string), to re-raise with `std::panic::resume_unwind`.
    #[error("{0}")]
    TaskPanicked(crate::JoinError),
}

/// What the host reported when ring setup or a provided buffer ring
/// registration failed: the io_uring policy sysctls, and what decides whether
/// the kernel charged the memory to `RLIMIT_MEMLOCK`.
///
/// A sysctl is `None` when it could not be read — either the kernel predates it
/// (`kernel.io_uring_disabled` arrived in 6.6) or `/proc/sys` is not mounted.
/// Every field is read once, only on the failure path. `read` fills
/// `rings_charged` with [`crate::memlock::kernel_charges_rings`], which creates
/// the child process of [`crate::memlock::probe_ring_charge`] when no earlier
/// call has cached a result.
#[cfg(any(has_io_uring, uring_engine_only, test))]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RingSetupProbe {
    /// `kernel.io_uring_disabled`: 0 = allowed, 1 = restricted to
    /// `kernel.io_uring_group` members and `CAP_SYS_ADMIN`, 2 = refused for
    /// everyone including root.
    pub(crate) io_uring_disabled: Option<u32>,
    /// `kernel.io_uring_group`: the gid exempted when `io_uring_disabled`
    /// is 1, or `-1` when no group is configured.
    pub(crate) io_uring_group: Option<i64>,
    /// The running kernel, named in the hint.
    pub(crate) kernel: Option<crate::memlock::KernelVersion>,
    /// Whether the kernel charges rings and provided buffer rings to
    /// `RLIMIT_MEMLOCK` ([`crate::memlock::kernel_charges_rings`]).
    pub(crate) rings_charged: crate::memlock::RingCharge,
    /// The `RLIMIT_MEMLOCK` soft limit in bytes, the one the kernel checks.
    pub(crate) memlock_soft: Option<u64>,
    /// Whether the process holds `CAP_IPC_LOCK` in the initial user
    /// namespace, which exempts it from the memlock charge.
    pub(crate) cap_ipc_lock: bool,
}

#[cfg(any(has_io_uring, uring_engine_only))]
impl RingSetupProbe {
    /// Read the policy sysctls from `/proc/sys`. Every failure collapses to
    /// `None`; this runs only after `io_uring_setup(2)` has already failed,
    /// so nothing here may fail loudly.
    pub(crate) fn read() -> Self {
        fn read_sysctl<T: std::str::FromStr>(path: &str) -> Option<T> {
            std::fs::read_to_string(path).ok()?.trim().parse().ok()
        }
        Self {
            io_uring_disabled: read_sysctl("/proc/sys/kernel/io_uring_disabled"),
            io_uring_group: read_sysctl("/proc/sys/kernel/io_uring_group"),
            kernel: crate::memlock::KernelVersion::current(),
            rings_charged: crate::memlock::kernel_charges_rings(),
            memlock_soft: MemlockLimit::read().ok().map(|l| l.soft),
            cap_ipc_lock: crate::memlock::has_cap_ipc_lock(),
        }
    }
}

#[cfg(any(has_io_uring, uring_engine_only, test))]
const MIO_HINT: &str = "or build with the `force-mio` cargo feature \
    (`--features ringline/force-mio`) to use the mio backend instead";

/// Name an errno the way strace and the man pages do, so the message can
/// be searched for. `None` for non-OS errors.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn errno_name(err: &io::Error) -> Option<&'static str> {
    Some(match err.raw_os_error()? {
        libc::EPERM => "EPERM",
        libc::ENOSYS => "ENOSYS",
        libc::EINVAL => "EINVAL",
        libc::ENOMEM => "ENOMEM",
        libc::EMFILE => "EMFILE",
        libc::ENFILE => "ENFILE",
        libc::EAGAIN => "EAGAIN",
        libc::EFAULT => "EFAULT",
        _ => return None,
    })
}

/// Turn a raw `io_uring_setup(2)` failure into a message that names the
/// cause and the fix.
///
/// `EPERM` is the case that matters: on modern kernels it is almost always
/// either the `kernel.io_uring_disabled` sysctl or a seccomp profile
/// (Docker/containerd default since 2023, gVisor, systemd
/// `SystemCallFilter=`), and the sysctl value distinguishes the two. The
/// bare OS error ("Operation not permitted") says none of that, and `sudo`
/// does not help when the sysctl is 2.
///
/// `attempts` is how many times the setup was made; the message gives it when
/// it is more than one.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn describe_ring_setup_failure(
    err: &io::Error,
    attempts: u32,
    probe: &RingSetupProbe,
) -> String {
    let mut msg = String::from("io_uring_setup(2): ");
    msg.push_str(&err.to_string());
    if let Some(name) = errno_name(err) {
        msg.push_str(" (");
        msg.push_str(name);
        msg.push(')');
    }
    if attempts > 1 {
        msg.push_str(&format!(" after {attempts} attempts"));
    }
    msg.push_str(". ");

    match err.raw_os_error() {
        Some(libc::EPERM) => match probe.io_uring_disabled {
            Some(2) => {
                msg.push_str(
                    "kernel.io_uring_disabled is 2, which refuses io_uring for every \
                     process including root. Set `sysctl kernel.io_uring_disabled=0` \
                     (or =1 and add this user to the kernel.io_uring_group gid), ",
                );
            }
            Some(1) => {
                msg.push_str(
                    "kernel.io_uring_disabled is 1, which refuses io_uring to callers \
                     that lack CAP_SYS_ADMIN and are not in kernel.io_uring_group ",
                );
                match probe.io_uring_group {
                    Some(gid) if gid >= 0 => {
                        msg.push_str(&format!("(gid {gid}). Add this user to that group, "));
                    }
                    _ => msg.push_str("(no group is configured). Set `sysctl kernel.io_uring_group=<gid>` and add this user to it, "),
                }
                msg.push_str("set `sysctl kernel.io_uring_disabled=0`, ");
            }
            other => {
                match other {
                    Some(v) => msg.push_str(&format!(
                        "kernel.io_uring_disabled is {v}, so the sysctl is not the cause; "
                    )),
                    None => msg.push_str("kernel.io_uring_disabled could not be read; "),
                }
                msg.push_str(
                    "io_uring_setup is most likely denied by a seccomp profile (the \
                     Docker/containerd default profile, gVisor, or a systemd \
                     SystemCallFilter=). Allow io_uring_setup, io_uring_enter and \
                     io_uring_register in that profile, ",
                );
            }
        },
        Some(libc::ENOSYS) => {
            msg.push_str("this kernel was built without io_uring. Use a kernel with CONFIG_IO_URING (6.8+), ");
        }
        Some(libc::EINVAL) => match probe.kernel {
            // Launch refuses a kernel below the floor before any ring is set
            // up, so a known version here is at or above it.
            Some(kernel) if kernel >= crate::memlock::IO_URING_FLOOR => msg.push_str(&format!(
                "Linux {kernel} rejected a setup flag ringline requires; every \
                 kernel from 6.1 accepts them, so this kernel's io_uring is \
                 patched or restricted. Use a kernel that accepts them, "
            )),
            _ => msg.push_str(
                "the kernel rejected a setup flag ringline requires \
                 (IORING_SETUP_DEFER_TASKRUN; the io_uring backend needs \
                 Linux 6.8+). Upgrade the kernel, ",
            ),
        },
        Some(libc::ENOMEM) => match memlock_cause(probe, "each ring") {
            Some(cause) => {
                msg.push_str(&cause);
                msg.push_str(", ");
            }
            // Before 6.10 the rings are one physically contiguous block, which
            // can fail on fragmented memory. On 7.0 and 7.1 a setup at CQ 65536
            // also fails now and then while the page cache holds most of
            // memory, with 0.3-1.6 GiB free and no limit reached; none of
            // 25,600 at CQ 32768 and below failed on either (#1091).
            None if probe.kernel.is_none_or(|k| (k.major, k.minor) < (6, 10)) => msg.push_str(
                "Fix the underlying error (before Linux 6.10 the completion queue \
                     is one physically contiguous block; a smaller \
                     ConfigBuilder::cq_entries needs a smaller one), ",
            ),
            None => msg.push_str(
                "Fix the underlying error (a smaller ConfigBuilder::cq_entries needs \
                 less memory), ",
            ),
        },
        _ => {
            msg.push_str("Fix the underlying error, ");
        }
    }
    msg.push_str(MIO_HINT);
    msg.push('.');
    msg
}

/// When the kernel charges `what` to `RLIMIT_MEMLOCK` and the limit is finite,
/// the sentence that names the limit as the likely cause of an `ENOMEM` and
/// says how to raise it. `None` when the charge does not apply: a kernel
/// that does not charge rings, a process with `CAP_IPC_LOCK`, or no limit.
#[cfg(any(has_io_uring, uring_engine_only, test))]
fn memlock_cause(probe: &RingSetupProbe, what: &str) -> Option<String> {
    if probe.cap_ipc_lock
        || probe.memlock_soft == Some(libc::RLIM_INFINITY)
        || !probe.rings_charged.charged
    {
        return None;
    }
    let soft = match probe.memlock_soft {
        Some(soft) => format!("This process's soft limit is {} KiB", kib_ceil(soft)),
        None => "This process's soft limit could not be read".to_string(),
    };
    let kernel = match probe.kernel {
        Some(k) if probe.rings_charged.measured => format!("Linux {k} charges"),
        _ => "this kernel may charge".to_string(),
    };
    Some(format!(
        "{kernel} {what} to RLIMIT_MEMLOCK. The charge is added to what \
         every process of this user has already charged. {soft}. Raise it with \
         `ulimit -l` (or `LimitMEMLOCK=` in the systemd unit), or grant the \
         process CAP_IPC_LOCK",
    ))
}

#[cfg(any(has_io_uring, uring_engine_only, test))]
impl Error {
    /// Wrap an `io_uring_setup(2)` failure as [`Error::RingSetup`] with the
    /// cause and fix spelled out. Probes the policy sysctls on the failure
    /// path only.
    #[cfg(any(has_io_uring, uring_engine_only))]
    pub(crate) fn ring_setup(err: io::Error, attempts: u32) -> Self {
        Self::ring_setup_with_probe(err, attempts, &RingSetupProbe::read())
    }

    pub(crate) fn ring_setup_with_probe(
        err: io::Error,
        attempts: u32,
        probe: &RingSetupProbe,
    ) -> Self {
        Error::RingSetup(describe_ring_setup_failure(&err, attempts, probe))
    }
}

/// What ringline can read about the machine's CPUs, to say why the kernel
/// refused an SQPOLL thread's CPU. `None` in a field means it could not be
/// read.
#[cfg(any(has_io_uring, uring_engine_only, test))]
#[derive(Debug, Clone, Default)]
pub(crate) struct SqCpuProbe {
    /// `sysconf(_SC_NPROCESSORS_CONF)`.
    pub(crate) configured: Option<usize>,
    /// `/sys/devices/system/cpu/online`, e.g. `0-3,6`.
    pub(crate) online: Option<String>,
}

#[cfg(any(has_io_uring, uring_engine_only))]
impl SqCpuProbe {
    pub(crate) fn read() -> Self {
        let configured = match unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) } {
            n if n > 0 => Some(n as usize),
            _ => None,
        };
        let online = std::fs::read_to_string("/sys/devices/system/cpu/online").ok();
        Self { configured, online }
    }
}

/// Whether a kernel CPU list (`0-3,6`) holds `cpu`; `None` if it does not
/// parse.
#[cfg(any(has_io_uring, uring_engine_only, test))]
fn cpu_list_contains(list: &str, cpu: u32) -> Option<bool> {
    let mut found = false;
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        let (lo, hi) = match part.split_once('-') {
            Some((lo, hi)) => (lo.parse::<u32>().ok()?, hi.parse::<u32>().ok()?),
            None => {
                let c = part.parse::<u32>().ok()?;
                (c, c)
            }
        };
        found |= (lo..=hi).contains(&cpu);
    }
    Some(found)
}

/// Why the kernel refused `cpu` for an SQ thread, once an unpinned retry has
/// shown the CPU was the cause. The kernel refuses a CPU the machine does
/// not have or one that is offline, and on recent kernels one outside the
/// caller's cpuset. This function tests the first against
/// `sysconf(_SC_NPROCESSORS_CONF)` and the second against
/// `/sys/devices/system/cpu/online`; the versions, and where they come from,
/// are in `docs/worker-startup-errors-design.md`. The cpuset is not read
/// here; it is the reason given when the other two do not apply.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn sq_cpu_reason(cpu: u32, probe: &SqCpuProbe) -> String {
    if let Some(n) = probe.configured
        && cpu as usize >= n
    {
        return format!("it is beyond the machine's {n} CPUs (0 to {})", n - 1);
    }
    if let Some(online) = probe.online.as_deref()
        && cpu_list_contains(online, cpu) == Some(false)
    {
        return format!("it is offline (online: {})", online.trim());
    }
    "the kernel refused it; it is online, so it is most likely outside this \
     process's cpuset, which Linux 6.12, and the stable series from 6.11.2, \
     6.6.54 and 6.1.113, refuse"
        .to_owned()
}

/// Where worker `worker`'s SQPOLL CPU came from, for an error message.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn sq_cpu_source(spec: Option<&crate::config::SqpollCpus>, worker: usize) -> String {
    match spec {
        Some(crate::config::SqpollCpus::Base(base)) => {
            format!("ConfigBuilder::sqpoll_cpu {base} + worker {worker}")
        }
        Some(crate::config::SqpollCpus::List(_)) => {
            format!("ConfigBuilder::sqpoll_cpus[{worker}]")
        }
        None => "no SQPOLL CPU configured".to_owned(),
    }
}

/// The message for an `EINVAL` from `io_uring_setup(2)` on worker `worker`'s
/// ring, whose SQPOLL thread is pinned to `cpu`, when the kernel refused that
/// CPU and `problem` says why.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn describe_sq_cpu_refused(
    err: &io::Error,
    cpu: u32,
    worker: usize,
    source: &str,
    problem: &str,
) -> String {
    format!(
        "io_uring_setup(2): {err} (EINVAL) for worker {worker}'s SQPOLL thread on CPU {cpu} \
         ({source}): {problem}. The ring sets up without that CPU, so choose SQPOLL \
         CPUs that are online and in this process's cpuset"
    )
}

/// The note added to the generic message for an `EINVAL` on worker
/// `worker`'s ring, whose SQPOLL thread was pinned to `cpu`, when setting the
/// ring up without that CPU failed with `retry_err` (not `EINVAL`), so it is
/// unknown whether the kernel refused the CPU. It names the errno without
/// parentheses, so the message is not read as an `ENOMEM` from setup.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn describe_sq_cpu_unresolved(
    cpu: u32,
    worker: usize,
    source: &str,
    retry_err: &io::Error,
) -> String {
    let errno = errno_name(retry_err).map_or_else(String::new, |n| format!("{n}: "));
    format!(
        "Worker {worker}'s SQPOLL CPU {cpu} ({source}) may be the cause: setting the \
         ring up without it failed with {errno}{retry_err}"
    )
}

/// The process's `RLIMIT_MEMLOCK`, in bytes. io_uring charges registered
/// (fixed) buffers against it unless the process holds `CAP_IPC_LOCK`, and
/// distros default it to 8 MiB or 64 MiB, so a large `registered_regions`
/// config is the usual way to hit it.
#[cfg(any(has_io_uring, uring_engine_only, test))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct MemlockLimit {
    pub(crate) soft: u64,
    pub(crate) hard: u64,
}

#[cfg(any(has_io_uring, uring_engine_only))]
impl MemlockLimit {
    pub(crate) fn read() -> io::Result<Self> {
        let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            soft: rlim.rlim_cur,
            hard: rlim.rlim_max,
        })
    }
}

/// What to do about `RLIMIT_MEMLOCK` before registering `required` bytes.
#[cfg(any(has_io_uring, uring_engine_only, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemlockPlan {
    Sufficient,
    /// The soft limit is short and the hard limit covers the need: raise the
    /// soft limit to this, the hard limit. The kernel compares the limit with
    /// everything the user has charged, which `required` does not include.
    RaiseSoftTo(u64),
    HardTooLow,
}

#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn memlock_plan(required: u64, limit: &MemlockLimit) -> MemlockPlan {
    if required == 0 || limit.soft >= required {
        MemlockPlan::Sufficient
    } else if limit.hard == libc::RLIM_INFINITY || limit.hard >= required {
        MemlockPlan::RaiseSoftTo(limit.hard)
    } else {
        MemlockPlan::HardTooLow
    }
}

#[cfg(any(has_io_uring, uring_engine_only, test))]
fn kib_ceil(bytes: u64) -> u64 {
    bytes.div_ceil(1024)
}

#[cfg(any(has_io_uring, uring_engine_only, test))]
fn rlim_kib(v: u64) -> String {
    if v == libc::RLIM_INFINITY {
        "unlimited".to_string()
    } else {
        format!("{} KiB", kib_ceil(v))
    }
}

/// The shortfall message shared by the launch-time preflight and a failed
/// registration. `what` names the memory being pinned ("2 registered regions").
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn describe_memlock_shortfall(
    required: u64,
    limit: &MemlockLimit,
    what: &str,
) -> String {
    format!(
        "RLIMIT_MEMLOCK too low: {what} need {} KiB of pinned memory but the \
         hard limit is {} (soft {}). Raise it with `ulimit -l {}` or higher before \
         starting (or `LimitMEMLOCK=` in the systemd unit), or grant the \
         process CAP_IPC_LOCK, which exempts it from the limit. The kernel \
         adds this to everything else the same user has charged, in this \
         process and in others.",
        kib_ceil(required),
        rlim_kib(limit.hard),
        rlim_kib(limit.soft),
        kib_ceil(required),
    )
}

/// What a failed buffer registration pinned: one buffer added to a ring that
/// may already hold others, or every region registered on a new ring at
/// setup.
#[cfg(any(has_io_uring, uring_engine_only, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pinned {
    Buffer,
    RingRegions,
}

/// The `ENOMEM` hint for memory that fits under the soft limit by itself. The
/// kernel compares the limit with this memory plus everything the user has
/// already charged, so if the limit is the cause, the shortfall is in what was
/// charged before.
#[cfg(any(has_io_uring, uring_engine_only, test))]
fn describe_memlock_already_charged(bytes: u64, limit: &MemlockLimit, pinned: Pinned) -> String {
    let kib = kib_ceil(bytes);
    let (subject, earlier) = match pinned {
        Pinned::Buffer => (
            format!("This buffer, {kib} KiB, is"),
            "buffers registered earlier on this ring and on the process's other rings",
        ),
        Pinned::RingRegions => (
            format!("The regions registered on this ring, {kib} KiB in all, are"),
            "regions registered on the process's other rings, which for a worker's ring at \
             setup include the same regions on the other workers' rings",
        ),
    };
    format!(
        "{subject} within the RLIMIT_MEMLOCK soft limit of {} (hard {}), so if the \
         limit is the cause, memory the same user had already charged used the rest \
         of it. That memory includes {earlier} (io_uring charges \
         each ring for the memory registered on it, so a region registered on every \
         worker counts once per worker), the rings themselves on kernels that charge \
         them, and memory pinned by the user's other processes. Raise the limit to \
         cover all of it (`ulimit -l`, or `LimitMEMLOCK=` in the systemd unit), or \
         grant the process CAP_IPC_LOCK, which exempts it from the limit.",
        rlim_kib(limit.soft),
        rlim_kib(limit.hard),
    )
}

/// What a `Runtime::register_region` that failed with `ENOMEM` adds to the
/// workers' error: the regions already registered, which io_uring charged
/// once for each of the `rings`, and the total the rings need with this one.
/// `held` and `adding` are page-rounded lengths. `None` when the soft limit is
/// unlimited, so it is not the cause.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn describe_region_charge(
    held: u64,
    regions: usize,
    rings: usize,
    adding: u64,
    limit: &MemlockLimit,
) -> Option<String> {
    if limit.soft == libc::RLIM_INFINITY {
        return None;
    }
    let rings_u64 = rings as u64;
    Some(format!(
        "RLIMIT_MEMLOCK accounting for this register_region: before it, {regions} \
         registered region(s) of {} KiB in all were on each of {rings} worker ring(s), \
         so they were charged {} KiB; with this region of {} KiB the rings need {} KiB \
         (soft limit {}). These figures count each region in base pages. The kernel \
         charges a region on huge pages in whole huge pages, and also charges the rings' \
         own memory (on kernels that charge rings), the send pool each worker registers \
         when tls_send_zc_registered is on, and memory the same user has pinned in other \
         processes. While the fixed-buffer send probe runs it also holds its \
         buffers and, on those kernels, its ring, which is released shortly after the \
         probe ends; if the kernel did not finish with one of its sends, it holds all of \
         this for the life of the process.",
        kib_ceil(held),
        kib_ceil(held.saturating_mul(rings_u64)),
        kib_ceil(adding),
        kib_ceil(held.saturating_add(adding).saturating_mul(rings_u64)),
        rlim_kib(limit.soft),
    ))
}

/// The page-migration cause of a failed buffer registration, shared by the
/// `EFAULT` and `ENOMEM` hints. The kernel pins registered buffers long-term
/// (`FOLL_LONGTERM`): it pins the range, then unpins and migrates every page
/// that cannot stay pinned where it is, and pins again. When a migration
/// fails, the pin returns `ENOMEM`, or a short count that io_uring reports
/// as `EFAULT`.
#[cfg(any(has_io_uring, uring_engine_only, test))]
const LONGTERM_PIN_MIGRATION_HINT: &str = "The kernel fails a registration \
    with this error when it cannot migrate a page it must move before pinning \
    it long-term: pages in ZONE_MOVABLE, or in MIGRATE_CMA or MIGRATE_ISOLATE \
    pageblocks. A kernel booted with kexec handover (KHO) active (`kho=on`, \
    or built with KEXEC_HANDOVER_ENABLE_DEFAULT) has MIGRATE_CMA pageblocks \
    even when /proc/meminfo shows CmaTotal 0; the CMA column of \
    /proc/pagetypeinfo (readable by root) shows them. \
    The failure can be transient: `pgmigrate_fail` in /proc/vmstat rises \
    when it happens, and registering the same memory again can succeed.";

/// Turn a failed `io_uring_register` of `bytes` of user memory into a message
/// that names the cause. `ENOMEM` comes from the `RLIMIT_MEMLOCK` charge (the
/// kernel returns it rather than `EPERM`), from a long-term pin that could
/// not migrate a page, or from a kernel allocation refused by the cgroup
/// memory limit; an unlimited soft limit rules out the first. `EFAULT` comes
/// from a buffer larger than 1 GiB or of length 0, from a range that is
/// unmapped or cannot be pinned for writing, or from that same failed
/// migration.
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) fn describe_buffer_registration_failure(
    err: &io::Error,
    bytes: u64,
    limit: Option<&MemlockLimit>,
    pinned: Pinned,
) -> String {
    let mut msg = format!("io_uring_register(2) of {} KiB: {err}", kib_ceil(bytes));
    if let Some(name) = errno_name(err) {
        msg.push_str(&format!(" ({name})"));
    }
    msg.push_str(". ");
    match err.raw_os_error() {
        Some(libc::ENOMEM) => {
            match limit {
                Some(limit) if limit.soft == libc::RLIM_INFINITY => {
                    msg.push_str("RLIMIT_MEMLOCK is unlimited, so it is not the cause. ")
                }
                Some(limit) if bytes <= limit.soft => {
                    msg.push_str(&describe_memlock_already_charged(bytes, limit, pinned));
                    msg.push(' ');
                }
                Some(limit) => {
                    msg.push_str(&describe_memlock_shortfall(
                        bytes,
                        limit,
                        "the buffers being registered",
                    ));
                    msg.push(' ');
                }
                None => msg.push_str(
                    "The kernel refused to pin this much memory. The usual \
                     cause is the RLIMIT_MEMLOCK limit: raise it with \
                     `ulimit -l` (or `LimitMEMLOCK=` in the systemd unit), or \
                     grant the process CAP_IPC_LOCK. ",
                ),
            }
            msg.push_str(LONGTERM_PIN_MIGRATION_HINT);
        }
        Some(libc::EFAULT) => {
            msg.push_str(
                "io_uring refuses a single buffer larger than 1 GiB, or of \
                 length 0, before pinning anything; split a larger region into \
                 buffers of at most 1 GiB. Otherwise the kernel did not pin \
                 every page. The region might be unmapped (the pointer or \
                 length passed to MemoryRegion::new is wrong, or the memory \
                 was freed), read-only, a device (VM_IO or VM_PFNMAP) mapping, \
                 or a shared mapping of a file on a filesystem that writes \
                 back dirty pages, none of which can be pinned for writing \
                 (tmpfs, hugetlbfs and memfd_create mappings can be); \
                 /proc/<pid>/maps shows the mapping. ",
            );
            msg.push_str(LONGTERM_PIN_MIGRATION_HINT);
        }
        _ => {}
    }
    msg
}

/// What to check when registering a provided buffer ring fails with `ENOMEM`.
///
/// On a kernel that charges rings (`RingSetupProbe::rings_charged`) the ring is
/// charged to `RLIMIT_MEMLOCK`, so the limit is the usual cause and the hint
/// names it. On other kernels (see [`crate::memlock`]) it is not charged:
/// `memlock_rings` registers one under a one-page limit on those kernels (#426,
/// #940). There the hint says `ulimit -l` will not help and points at the
/// cgroup memory limit and the map-count ceiling instead.
#[cfg(any(has_io_uring, uring_engine_only, test))]
#[cfg_attr(not(any(has_io_uring, uring_engine_only)), allow(dead_code))]
pub(crate) fn provided_ring_enomem_hint(probe: &RingSetupProbe) -> String {
    const OTHER_CAUSES: &str = "the cgroup memory limit (`memory.max` and \
        `memory.events` under /sys/fs/cgroup), which is the usual cause in a \
        container and which `free` cannot show, and `vm.max_map_count`";
    match memlock_cause(probe, "provided buffer rings") {
        Some(cause) => format!(
            "ENOMEM here is usually RLIMIT_MEMLOCK: {cause}. If the limit has \
             room, check {OTHER_CAUSES}"
        ),
        None => {
            let why = if probe.cap_ipc_lock {
                "this process holds CAP_IPC_LOCK in the initial user namespace, \
                 which exempts it"
            } else if probe.memlock_soft == Some(libc::RLIM_INFINITY) {
                "the limit is unlimited"
            } else {
                "this kernel does not charge provided buffer rings to it"
            };
            format!(
                "ENOMEM here is not caused by RLIMIT_MEMLOCK -- {why} -- so raising \
                 `ulimit -l` will not help. Check {OTHER_CAUSES}"
            )
        }
    }
}

#[cfg(any(has_io_uring, uring_engine_only, test))]
impl Error {
    /// Wrap a failed buffer registration as [`Error::BufferRegistration`].
    pub(crate) fn buffer_registration(
        err: io::Error,
        bytes: u64,
        limit: Option<&MemlockLimit>,
        pinned: Pinned,
    ) -> Self {
        Error::BufferRegistration(describe_buffer_registration_failure(
            &err, bytes, limit, pinned,
        ))
    }
}

/// Errors returned by UDP send operations.
///
/// UDP sends can fail due to resource exhaustion even though UDP is
/// connectionless. The ringline runtime maintains per-worker send pools
/// to bound memory usage.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum UdpSendError {
    /// UDP send pool exhausted.
    ///
    /// No free send slot or copy-pool slot available. This is transient:
    /// await pending UDP receives/sends to complete, then retry.
    #[error("UDP send pool exhausted")]
    PoolExhausted,

    /// UDP submission queue full.
    ///
    /// The io_uring submission queue is full. This is rare and indicates
    /// the application is submitting faster than the kernel can process.
    /// Await pending operations before submitting more.
    #[error("UDP submission queue full")]
    SubmissionQueueFull,

    /// UDP I/O error.
    #[error("UDP I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Error returned by [`try_sleep`](crate::try_sleep) and
/// [`try_timeout`](crate::try_timeout) when the timer slot pool is full.
///
/// Each worker pre-allocates 65536 timer slots, one per pending timer, so
/// that no allocation happens during async execution. When exhausted, use
/// the infallible variants [`sleep()`] and [`timeout()`] which will panic
/// instead (preferred in most cases).
///
/// [`sleep()`]: crate::sleep
/// [`timeout()`]: crate::timeout
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("timer slot pool exhausted")]
pub struct TimerExhausted;

/// Error returned by a [`forward_to_conn`](crate::RecvHalf::forward_to_conn)
/// that failed, with the number of bytes it forwarded before the failure.
///
/// The failure is the error that ended the source (the one
/// `with_data_result` would return: a reset, a failed send on the source,
/// or a close the runtime made), the sink's send error, or a refusal at the
/// call (`EBUSY`, `EPIPE`,
/// `EPROTOTYPE`, with nothing forwarded). A source that ends with a FIN or
/// a TLS close_notify is not an error: the forward resolves `Ok` with the
/// count.
///
/// `From<ForwardError> for io::Error` returns [`error`](Self::error)
/// unchanged, so `?` works in a function that returns `io::Result` and
/// `raw_os_error` still reports the errno; the count is dropped.
#[derive(Debug)]
pub struct ForwardError {
    forwarded: usize,
    error: io::Error,
}

impl ForwardError {
    pub(crate) fn new(forwarded: usize, error: io::Error) -> Self {
        Self { forwarded, error }
    }

    /// Bytes the forward handed to the sink before it failed: bytes whose
    /// send on the sink completed, on both backends. Bytes queued on the
    /// sink whose send had not completed when the forward failed are not
    /// counted.
    pub fn forwarded(&self) -> usize {
        self.forwarded
    }

    /// The error that ended the source, the sink's send error, or the
    /// refusal.
    pub fn error(&self) -> &io::Error {
        &self.error
    }
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "forward failed after {} bytes: {}",
            self.forwarded, self.error
        )
    }
}

impl std::error::Error for ForwardError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

impl From<ForwardError> for io::Error {
    fn from(e: ForwardError) -> Self {
        e.error
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eperm() -> io::Error {
        io::Error::from_raw_os_error(libc::EPERM)
    }

    fn probe(disabled: Option<u32>, group: Option<i64>) -> RingSetupProbe {
        RingSetupProbe {
            io_uring_disabled: disabled,
            io_uring_group: group,
            ..Default::default()
        }
    }

    fn enomem() -> io::Error {
        io::Error::from_raw_os_error(libc::ENOMEM)
    }

    /// A probe of a kernel that charges rings from 6.14, as 7.0 and 7.1 do.
    fn memlock_probe(kernel: (u32, u32), soft: u64, cap_ipc_lock: bool) -> RingSetupProbe {
        let kernel = crate::memlock::KernelVersion {
            major: kernel.0,
            minor: kernel.1,
        };
        RingSetupProbe {
            kernel: Some(kernel),
            rings_charged: crate::memlock::RingCharge {
                charged: crate::memlock::charges_rings_by_version(Some(kernel)),
                measured: true,
            },
            memlock_soft: Some(soft),
            cap_ipc_lock,
            ..Default::default()
        }
    }

    #[test]
    fn setup_enomem_on_6_14_plus_names_memlock_and_the_shared_charge() {
        let text =
            describe_ring_setup_failure(&enomem(), 1, &memlock_probe((6, 17), 8 << 20, false));
        assert!(
            text.contains("Linux 6.17 charges each ring to RLIMIT_MEMLOCK"),
            "{text}"
        );
        assert!(text.contains("every process of this user"), "{text}");
        assert!(text.contains("8192 KiB"), "{text}");
        assert!(text.contains("ulimit -l"), "{text}");
        assert!(text.contains("CAP_IPC_LOCK"), "{text}");
    }

    /// Before 6.10 the rings are one contiguous block, so the hint says so.
    /// From 6.10 it says only that a smaller CQ needs less memory.
    #[test]
    fn setup_enomem_names_contiguous_memory_only_before_6_10() {
        let old = describe_ring_setup_failure(&enomem(), 1, &memlock_probe((6, 9), 8 << 20, false));
        assert!(old.contains("physically contiguous"), "{old}");
        assert!(old.contains("cq_entries"), "{old}");
        let new =
            describe_ring_setup_failure(&enomem(), 1, &memlock_probe((6, 12), 8 << 20, false));
        assert!(!new.contains("contiguous"), "{new}");
        assert!(new.contains("cq_entries"), "{new}");
    }

    #[test]
    fn setup_enomem_does_not_blame_memlock_where_it_is_not_charged() {
        for probe in [
            memlock_probe((6, 13), 8 << 20, false),
            memlock_probe((6, 17), 8 << 20, true),
            memlock_probe((6, 17), libc::RLIM_INFINITY, false),
            RingSetupProbe {
                rings_charged: crate::memlock::RingCharge {
                    charged: false,
                    measured: true,
                },
                ..memlock_probe((7, 3), 8 << 20, false)
            },
        ] {
            let text = describe_ring_setup_failure(&enomem(), 1, &probe);
            assert!(!text.contains("RLIMIT_MEMLOCK"), "{probe:?}: {text}");
            assert!(text.contains("Fix the underlying error"), "{text}");
        }
    }

    #[test]
    fn ring_setup_error_lands_in_ring_setup_variant_not_io() {
        let err = Error::ring_setup_with_probe(eperm(), 1, &probe(None, None));
        assert!(matches!(err, Error::RingSetup(_)), "got {err:?}");
        let text = err.to_string();
        assert!(
            text.starts_with("ring setup: io_uring_setup(2): "),
            "{text}"
        );
        assert!(text.contains("EPERM"), "{text}");
    }

    fn sq_probe(configured: usize, online: &str) -> SqCpuProbe {
        SqCpuProbe {
            configured: Some(configured),
            online: Some(online.to_owned()),
        }
    }

    #[test]
    fn sq_cpu_refusal_names_the_worker_the_cpu_and_the_knob() {
        let err = io::Error::from_raw_os_error(libc::EINVAL);
        let source = sq_cpu_source(Some(&crate::config::SqpollCpus::Base(6)), 3);
        let text = describe_sq_cpu_refused(&err, 9, 3, &source, "it is offline");
        assert!(text.contains("worker 3's SQPOLL thread on CPU 9"), "{text}");
        assert!(text.contains("sqpoll_cpu 6 + worker 3"), "{text}");
        assert!(text.contains("it is offline"), "{text}");
        let source = sq_cpu_source(Some(&crate::config::SqpollCpus::List(vec![1, 9])), 1);
        assert_eq!(source, "ConfigBuilder::sqpoll_cpus[1]");
    }

    #[test]
    fn a_refused_cpu_past_the_configured_count_says_so() {
        let why = sq_cpu_reason(4, &sq_probe(4, "0-3"));
        assert!(why.contains("beyond the machine's 4 CPUs"), "{why}");
    }

    #[test]
    fn an_unresolved_sq_cpu_note_names_the_retry_errno_without_parentheses() {
        let note =
            describe_sq_cpu_unresolved(7, 2, "src", &io::Error::from_raw_os_error(libc::ENOMEM));
        assert!(
            note.contains("Worker 2's SQPOLL CPU 7 (src) may be the cause"),
            "{note}"
        );
        assert!(note.contains("failed with ENOMEM: "), "{note}");
        assert!(!note.contains(" (ENOMEM)"), "{note}");
    }

    #[test]
    fn a_refused_offline_cpu_says_so() {
        let why = sq_cpu_reason(2, &sq_probe(8, "0-1,3-7\n"));
        assert!(why.contains("offline (online: 0-1,3-7)"), "{why}");
    }

    #[test]
    fn a_refused_cpu_that_is_present_and_online_points_at_the_cpuset() {
        for (cpu, online) in [(5, "0-1,3-7\n"), (6, "0,6"), (1, "garbage")] {
            let why = sq_cpu_reason(cpu, &sq_probe(8, online));
            assert!(why.contains("cpuset"), "{cpu} {online}: {why}");
        }
        let why = sq_cpu_reason(2, &SqCpuProbe::default());
        assert!(why.contains("cpuset"), "{why}");
    }

    #[test]
    fn eperm_with_sysctl_2_names_the_sysctl_and_the_fix() {
        let text = describe_ring_setup_failure(&eperm(), 1, &probe(Some(2), Some(-1)));
        assert!(text.contains("kernel.io_uring_disabled is 2"), "{text}");
        assert!(text.contains("including root"), "{text}");
        assert!(text.contains("sysctl kernel.io_uring_disabled=0"), "{text}");
        assert!(text.contains("force-mio"), "{text}");
        assert!(!text.contains("seccomp"), "{text}");
    }

    #[test]
    fn eperm_with_sysctl_1_points_at_group_and_cap_sys_admin() {
        let text = describe_ring_setup_failure(&eperm(), 1, &probe(Some(1), Some(1234)));
        assert!(text.contains("kernel.io_uring_disabled is 1"), "{text}");
        assert!(text.contains("kernel.io_uring_group (gid 1234)"), "{text}");
        assert!(text.contains("CAP_SYS_ADMIN"), "{text}");
        assert!(text.contains("force-mio"), "{text}");
        assert!(!text.contains("seccomp"), "{text}");
    }

    #[test]
    fn eperm_with_sysctl_1_and_no_group_says_so() {
        let text = describe_ring_setup_failure(&eperm(), 1, &probe(Some(1), Some(-1)));
        assert!(text.contains("no group is configured"), "{text}");
    }

    #[test]
    fn eperm_with_sysctl_0_blames_seccomp() {
        let text = describe_ring_setup_failure(&eperm(), 1, &probe(Some(0), Some(-1)));
        assert!(text.contains("kernel.io_uring_disabled is 0"), "{text}");
        assert!(text.contains("seccomp"), "{text}");
        assert!(text.contains("force-mio"), "{text}");
    }

    #[test]
    fn eperm_without_sysctl_blames_seccomp() {
        let text = describe_ring_setup_failure(&eperm(), 1, &probe(None, None));
        assert!(
            text.contains("kernel.io_uring_disabled could not be read"),
            "{text}"
        );
        assert!(text.contains("seccomp"), "{text}");
        assert!(text.contains("force-mio"), "{text}");
    }

    #[test]
    fn enosys_says_kernel_lacks_io_uring() {
        let err = io::Error::from_raw_os_error(libc::ENOSYS);
        let text = describe_ring_setup_failure(&err, 1, &probe(None, None));
        assert!(text.contains("ENOSYS"), "{text}");
        assert!(text.contains("without io_uring"), "{text}");
        assert!(text.contains("force-mio"), "{text}");
    }

    /// Launch refuses a kernel below the floor first, so an `EINVAL` from a
    /// known kernel at or above it is not a version problem.
    #[test]
    fn einval_at_or_above_the_floor_does_not_say_upgrade() {
        let err = io::Error::from_raw_os_error(libc::EINVAL);
        let text = describe_ring_setup_failure(&err, 1, &memlock_probe((6, 12), 8 << 20, false));
        assert!(text.contains("Linux 6.12"), "{text}");
        assert!(!text.contains("Upgrade the kernel"), "{text}");
        assert!(text.contains("force-mio"), "{text}");
    }

    #[test]
    fn einval_points_at_kernel_version() {
        let err = io::Error::from_raw_os_error(libc::EINVAL);
        let text = describe_ring_setup_failure(&err, 1, &probe(None, None));
        assert!(text.contains("EINVAL"), "{text}");
        assert!(text.contains("6.8"), "{text}");
        assert!(text.contains("force-mio"), "{text}");
    }

    #[test]
    fn other_errors_keep_the_os_message_and_mio_hint() {
        let err = io::Error::from_raw_os_error(libc::ENOMEM);
        let text = describe_ring_setup_failure(&err, 1, &probe(None, None));
        assert!(text.starts_with("io_uring_setup(2): "), "{text}");
        assert!(text.contains("ENOMEM"), "{text}");
        assert!(text.contains("force-mio"), "{text}");
        assert!(!text.contains("seccomp"), "{text}");
    }

    /// The attempts follow the errno name, so the start of the message is the
    /// same as for a single attempt.
    #[test]
    fn a_retried_setup_names_its_attempts() {
        let probe = memlock_probe((7, 1), libc::RLIM_INFINITY, false);
        let once = describe_ring_setup_failure(&enomem(), 1, &probe);
        assert!(!once.contains("attempts"), "{once}");
        let text = describe_ring_setup_failure(&enomem(), 5, &probe);
        assert_eq!(
            text,
            once.replacen("(ENOMEM). ", "(ENOMEM) after 5 attempts. ", 1)
        );
        assert_ne!(text, once);
    }

    #[test]
    fn non_os_error_has_no_errno_name() {
        let err = io::Error::other("boom");
        let text = describe_ring_setup_failure(&err, 1, &probe(None, None));
        assert!(text.starts_with("io_uring_setup(2): boom"), "{text}");
        assert!(!text.contains("()"), "{text}");
    }

    const MIB: u64 = 1024 * 1024;

    fn limit(soft: u64, hard: u64) -> MemlockLimit {
        MemlockLimit { soft, hard }
    }

    #[test]
    fn memlock_plan_nothing_required_is_sufficient() {
        assert!(matches!(
            memlock_plan(0, &limit(0, 0)),
            MemlockPlan::Sufficient
        ));
    }

    #[test]
    fn memlock_plan_soft_covers_it() {
        assert!(matches!(
            memlock_plan(8 * MIB, &limit(8 * MIB, 8 * MIB)),
            MemlockPlan::Sufficient
        ));
    }

    #[test]
    fn memlock_plan_raises_soft_when_hard_allows() {
        assert!(matches!(
            memlock_plan(32 * MIB, &limit(8 * MIB, 64 * MIB)),
            MemlockPlan::RaiseSoftTo(v) if v == 64 * MIB
        ));
    }

    #[test]
    fn memlock_plan_raises_soft_under_infinite_hard() {
        assert!(matches!(
            memlock_plan(32 * MIB, &limit(8 * MIB, libc::RLIM_INFINITY)),
            MemlockPlan::RaiseSoftTo(v) if v == libc::RLIM_INFINITY
        ));
    }

    #[test]
    fn memlock_plan_hard_too_low() {
        assert!(matches!(
            memlock_plan(65 * MIB, &limit(8 * MIB, 64 * MIB)),
            MemlockPlan::HardTooLow
        ));
    }

    #[test]
    fn memlock_shortfall_names_limit_fix_and_exemption() {
        let text = describe_memlock_shortfall(
            5 * MIB + 1,
            &limit(8 * MIB, 8 * MIB),
            "2 registered regions",
        );
        assert!(text.contains("RLIMIT_MEMLOCK too low"), "{text}");
        assert!(text.contains("2 registered regions"), "{text}");
        // 5 MiB + 1 byte rounds up to 5121 KiB for `ulimit -l`.
        assert!(text.contains("ulimit -l 5121"), "{text}");
        assert!(text.contains("hard limit is 8192 KiB"), "{text}");
        assert!(text.contains("CAP_IPC_LOCK"), "{text}");
    }

    #[test]
    fn memlock_shortfall_prints_infinite_hard_as_unlimited() {
        let text =
            describe_memlock_shortfall(MIB, &limit(0, libc::RLIM_INFINITY), "1 registered region");
        assert!(text.contains("hard limit is unlimited"), "{text}");
    }

    #[test]
    fn enomem_on_buffer_registration_blames_memlock() {
        let err = io::Error::from_raw_os_error(libc::ENOMEM);
        let e = Error::buffer_registration(
            err,
            4 * MIB,
            Some(&limit(64 * 1024, 64 * 1024)),
            Pinned::Buffer,
        );
        assert!(matches!(e, Error::BufferRegistration(_)), "got {e:?}");
        let text = e.to_string();
        assert!(text.starts_with("buffer registration: "), "{text}");
        assert!(text.contains("ENOMEM"), "{text}");
        assert!(text.contains("RLIMIT_MEMLOCK"), "{text}");
        assert!(text.contains("4096 KiB"), "{text}");
        assert!(text.contains("ulimit -l"), "{text}");
        assert!(text.contains("CAP_IPC_LOCK"), "{text}");
    }

    #[test]
    fn enomem_without_a_readable_limit_still_blames_memlock() {
        let err = io::Error::from_raw_os_error(libc::ENOMEM);
        let text = describe_buffer_registration_failure(&err, 4 * MIB, None, Pinned::Buffer);
        assert!(text.contains("RLIMIT_MEMLOCK"), "{text}");
        assert!(text.contains("ulimit -l"), "{text}");
        assert!(text.contains("pgmigrate_fail"), "{text}");
    }

    #[test]
    fn efault_on_buffer_registration_names_the_pointer_and_pin_migration() {
        let err = io::Error::from_raw_os_error(libc::EFAULT);
        let text = describe_buffer_registration_failure(&err, 4096, None, Pinned::Buffer);
        assert!(text.contains("EFAULT"), "{text}");
        assert!(text.contains("larger than 1 GiB"), "{text}");
        let unmapped = text.find("might be unmapped").expect(&text);
        let migration = text.find("pgmigrate_fail").expect(&text);
        assert!(unmapped < migration, "{text}");
        assert!(!text.contains("RLIMIT_MEMLOCK"), "{text}");
    }

    #[test]
    fn enomem_under_an_unlimited_soft_limit_does_not_blame_memlock() {
        let err = io::Error::from_raw_os_error(libc::ENOMEM);
        let unlimited = limit(libc::RLIM_INFINITY, libc::RLIM_INFINITY);
        let text =
            describe_buffer_registration_failure(&err, 4 * MIB, Some(&unlimited), Pinned::Buffer);
        assert!(
            text.contains("RLIMIT_MEMLOCK is unlimited, so it is not the cause"),
            "{text}"
        );
        assert!(!text.contains("ulimit -l"), "{text}");
        assert!(text.contains("pgmigrate_fail"), "{text}");
    }

    #[test]
    fn enomem_under_a_finite_soft_and_unlimited_hard_limit_names_memlock() {
        let err = io::Error::from_raw_os_error(libc::ENOMEM);
        let soft_only = limit(64 * 1024, libc::RLIM_INFINITY);
        let text =
            describe_buffer_registration_failure(&err, 4 * MIB, Some(&soft_only), Pinned::Buffer);
        assert!(text.contains("RLIMIT_MEMLOCK too low"), "{text}");
        assert!(!text.contains("is not the cause"), "{text}");
    }

    #[test]
    fn enomem_under_a_finite_limit_names_memlock_then_migration() {
        let err = io::Error::from_raw_os_error(libc::ENOMEM);
        let text = describe_buffer_registration_failure(
            &err,
            4 * MIB,
            Some(&limit(MIB, MIB)),
            Pinned::Buffer,
        );
        let memlock = text.find("RLIMIT_MEMLOCK too low").expect(&text);
        let migration = text.find("pgmigrate_fail").expect(&text);
        assert!(memlock < migration, "{text}");
        assert!(text.contains("in others. The kernel"), "{text}");
        assert!(text.contains("CmaTotal 0"), "{text}");
    }

    #[test]
    fn enomem_for_a_buffer_within_the_limit_names_what_was_charged_before() {
        // A 1 GiB chunk under a 31 GiB limit: the chunk is not the shortfall,
        // so the hint must not tell the reader to raise the limit to 1 GiB.
        let err = io::Error::from_raw_os_error(libc::ENOMEM);
        let text = describe_buffer_registration_failure(
            &err,
            1024 * MIB,
            Some(&limit(31 * 1024 * MIB, 31 * 1024 * MIB)),
            Pinned::Buffer,
        );
        assert!(!text.contains("RLIMIT_MEMLOCK too low"), "{text}");
        assert!(!text.contains("ulimit -l 1048576"), "{text}");
        assert!(
            text.contains(
                "This buffer, 1048576 KiB, is within the RLIMIT_MEMLOCK soft limit of 32505856 KiB"
            ),
            "{text}"
        );
        assert!(text.contains("counts once per worker"), "{text}");
        let memlock = text.find("CAP_IPC_LOCK").expect(&text);
        let migration = text.find("pgmigrate_fail").expect(&text);
        assert!(memlock < migration, "{text}");
    }

    #[test]
    fn region_charge_multiplies_the_held_regions_by_the_rings() {
        let text = describe_region_charge(
            31 * 1024 * MIB,
            31,
            8,
            1024 * MIB,
            &limit(31 * 1024 * MIB, 31 * 1024 * MIB),
        )
        .expect("a finite limit gets the context");
        assert!(
            text.contains("31 registered region(s) of 32505856 KiB"),
            "{text}"
        );
        assert!(text.contains("each of 8 worker ring(s)"), "{text}");
        assert!(text.contains("charged 260046848 KiB"), "{text}");
        assert!(text.contains("the rings need 268435456 KiB"), "{text}");
        assert!(text.contains("soft limit 32505856 KiB"), "{text}");
        assert!(
            text.contains("While the fixed-buffer send probe runs it also holds its buffers"),
            "{text}"
        );
        assert!(
            text.contains("the send pool each worker registers when tls_send_zc_registered is on"),
            "{text}"
        );
    }

    #[test]
    fn enomem_at_setup_names_the_ring_regions_not_one_buffer() {
        let err = io::Error::from_raw_os_error(libc::ENOMEM);
        let text = describe_buffer_registration_failure(
            &err,
            1024 * MIB,
            Some(&limit(4 * 1024 * MIB, 4 * 1024 * MIB)),
            Pinned::RingRegions,
        );
        assert!(
            text.contains("The regions registered on this ring, 1048576 KiB in all, are within"),
            "{text}"
        );
        assert!(!text.contains("This buffer"), "{text}");
        assert!(!text.contains("earlier on this ring"), "{text}");
        assert!(
            text.contains(
                "regions registered on the process's other rings, which for a worker's ring at \
                 setup include the same regions on the other workers' rings"
            ),
            "{text}"
        );
    }

    #[test]
    fn region_charge_is_silent_under_an_unlimited_soft_limit() {
        let unlimited = limit(libc::RLIM_INFINITY, libc::RLIM_INFINITY);
        assert!(describe_region_charge(MIB, 1, 8, MIB, &unlimited).is_none());
    }

    #[test]
    fn other_buffer_registration_errors_keep_the_os_message() {
        let err = io::Error::from_raw_os_error(libc::EINVAL);
        let text = describe_buffer_registration_failure(&err, 4096, None, Pinned::Buffer);
        assert!(text.contains("EINVAL"), "{text}");
        assert!(!text.contains("RLIMIT_MEMLOCK"), "{text}");
    }
}

#[cfg(test)]
mod provided_ring_hint_tests {
    use super::{RingSetupProbe, provided_ring_enomem_hint};
    use crate::memlock::KernelVersion;

    fn probe(minor: u32, soft: u64, cap_ipc_lock: bool) -> RingSetupProbe {
        RingSetupProbe {
            kernel: Some(KernelVersion { major: 6, minor }),
            rings_charged: crate::memlock::RingCharge {
                charged: minor >= 14,
                measured: true,
            },
            memlock_soft: Some(soft),
            cap_ipc_lock,
            ..Default::default()
        }
    }

    /// Where provided buffer rings are not charged to `RLIMIT_MEMLOCK` (see
    /// `crate::memlock`; #426, #940; `memlock_rings` checks this under a
    /// one-page limit), the hint must not send the reader to `ulimit -l`.
    #[test]
    fn an_uncharged_ring_does_not_send_the_reader_to_ulimit_l() {
        let fixed = RingSetupProbe {
            rings_charged: crate::memlock::RingCharge {
                charged: false,
                measured: true,
            },
            ..probe(18, 8 << 20, false)
        };
        for p in [probe(12, 8 << 20, false), probe(17, 8 << 20, true), fixed] {
            let h = provided_ring_enomem_hint(&p);
            assert!(h.contains("not caused by RLIMIT_MEMLOCK"), "{p:?}: {h}");
            let i = h.find("ulimit -l").expect("names ulimit -l as a dead end");
            let around = &h[i.saturating_sub(40)..h.len().min(i + 40)];
            assert!(around.contains("will not help"), "{around}");
        }
    }

    /// Where the ring is charged to `RLIMIT_MEMLOCK`, the hint names the
    /// limit first.
    #[test]
    fn a_charged_ring_names_memlock_first() {
        let h = provided_ring_enomem_hint(&probe(17, 8 << 20, false));
        assert!(
            h.starts_with("ENOMEM here is usually RLIMIT_MEMLOCK"),
            "{h}"
        );
        assert!(h.contains("ulimit -l"), "{h}");
        assert!(h.contains("every process of this user"), "{h}");
    }

    /// The causes neither `free` nor `ulimit -a` can show, named either way.
    #[test]
    fn names_the_other_causes() {
        for p in [probe(12, 8 << 20, false), probe(17, 8 << 20, false)] {
            let h = provided_ring_enomem_hint(&p);
            assert!(h.contains("cgroup"), "{h}");
            assert!(h.contains("memory.events"), "{h}");
            assert!(h.contains("vm.max_map_count"), "{h}");
        }
    }
}
