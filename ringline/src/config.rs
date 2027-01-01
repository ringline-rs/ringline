use std::net::SocketAddr;

#[cfg(any(feature = "unstable-accept", test))]
pub use crate::accept::AcceptMode;
#[cfg(not(any(feature = "unstable-accept", test)))]
use crate::accept::AcceptMode;
use crate::buffer::fixed::MemoryRegion;

pub use ringline_tls_config::{TlsClientConfig, TlsConfig};

/// A failure for a test to inject into a running worker's event loop.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestFault {
    /// Panic in the event loop.
    pub(crate) panic: std::sync::atomic::AtomicBool,
    /// Return an error from the event loop.
    pub(crate) error: std::sync::atomic::AtomicBool,
    /// Return an error from this worker's event loop, plus one. Zero is off.
    #[cfg(has_io_uring)]
    pub(crate) error_on_worker: std::sync::atomic::AtomicU32,
    /// Panic before dispatching the Nth accept completion, counting from 1.
    /// Zero is off.
    #[cfg(has_io_uring)]
    pub(crate) panic_on_accept: std::sync::atomic::AtomicU32,
    /// Panic in the drain that follows.
    #[cfg(has_io_uring)]
    pub(crate) panic_in_drain: std::sync::atomic::AtomicBool,
    /// Submit no cancels for disk commands at worker exit, standing in for
    /// an operation a cancel cannot end.
    #[cfg(has_io_uring)]
    pub(crate) keep_disk_commands_at_exit: std::sync::atomic::AtomicBool,
    /// Hold every disk-I/O pool request a thread starts until cleared, after
    /// it is marked running, standing in for a slow `pread`.
    #[cfg(not(has_io_uring))]
    pub(crate) hold_disk_io: std::sync::atomic::AtomicBool,
    /// Set by a disk-I/O pool thread once it holds a request.
    #[cfg(not(has_io_uring))]
    pub(crate) disk_io_held: std::sync::atomic::AtomicBool,
    /// Requests a disk-I/O pool thread answered without running, after the
    /// worker exited.
    #[cfg(not(has_io_uring))]
    pub(crate) disk_io_skipped: std::sync::atomic::AtomicU32,
}

#[cfg(test)]
impl TestFault {
    /// Fail as asked, once. Called by the event loops.
    pub(crate) fn check(&self) -> Result<(), crate::error::Error> {
        use std::sync::atomic::Ordering;
        if self.panic.swap(false, Ordering::AcqRel) {
            panic!("injected event loop panic");
        }
        if self.error.swap(false, Ordering::AcqRel) {
            return Err(crate::error::Error::Io(std::io::Error::other(
                "injected event loop error",
            )));
        }
        Ok(())
    }

    /// Fail as asked before dispatching a completion.
    #[cfg(has_io_uring)]
    pub(crate) fn check_cqe(&self, user_data: u64) {
        use std::sync::atomic::Ordering;
        let left = self.panic_on_accept.load(Ordering::Acquire);
        if left > 0
            && crate::completion::UserData(user_data).tag()
                == Some(crate::completion::OpTag::AcceptMulti)
        {
            self.panic_on_accept.store(left - 1, Ordering::Release);
            if left == 1 {
                panic!("injected panic in a completion handler");
            }
        }
    }
}

/// The largest `sq_entries` Linux accepts (`IORING_MAX_ENTRIES`).
const MAX_SQ_ENTRIES: u32 = 32768;

/// The most slots a sparse fixed-buffer table can have. The kernel refuses a
/// larger table with `EINVAL`; the io_uring test
/// `sparse_buffer_table_limit_is_16384` in `backend/uring/engine/uring.rs`
/// registers 16384 and 16385 slots to confirm it (passes on Linux 6.12 and
/// 7.3.4).
pub(crate) const MAX_REGISTERED_BUFFERS: u16 = 16384;

/// The largest `cq_entries` Linux accepts (`IORING_MAX_CQ_ENTRIES`), and the
/// default.
pub(crate) const MAX_CQ_ENTRIES: u32 = 65536;

/// The default `sq_entries`.
pub(crate) const DEFAULT_SQ_ENTRIES: u32 = 4096;

/// The default `max_connections`.
pub(crate) const DEFAULT_MAX_CONNECTIONS: u32 = 16000;

/// Which of the sizes launch may lower to fit `RLIMIT_MEMLOCK` the caller
/// set on the builder (see `crate::memlock::fit_ring_sizes`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SizesSet {
    pub(crate) max_connections: bool,
    pub(crate) sq_entries: bool,
    pub(crate) cq_entries: bool,
}

/// Configuration for the io_uring driver.
#[derive(Clone)]
pub struct Config {
    /// Number of SQ entries.
    pub(crate) sq_entries: u32,
    /// Number of CQ entries.
    pub(crate) cq_entries: u32,
    /// Which of `max_connections`, `sq_entries` and `cq_entries` the caller
    /// set, so launch lowers only the others to fit `RLIMIT_MEMLOCK`.
    pub(crate) sizes_set: SizesSet,
    /// Enable SQPOLL mode (kernel-side submission polling).
    pub(crate) sqpoll: bool,
    /// SQPOLL idle timeout in milliseconds.
    pub(crate) sqpoll_idle_ms: u32,
    /// Where the workers' SQPOLL threads are pinned, from `sqpoll_cpu` or
    /// `sqpoll_cpus`. Only meaningful when sqpoll=true.
    pub(crate) sqpoll_cpu: Option<SqpollCpus>,
    /// The CPU this worker's SQPOLL thread is pinned to: set per worker at
    /// launch from `sq_thread_cpus`, and read by ring setup.
    pub(crate) sq_thread_cpu: Option<u32>,
    /// Upper bound on each worker's bounded io-wq pool; 0 (the default)
    /// leaves the kernel's limit.
    pub(crate) iowq_max_workers: u32,
    /// Test-only: what goes ahead of a connection's `Close`, in place of the
    /// running kernel's choice, so either kernel's close path can be tested
    /// on one host.
    #[cfg(all(test, any(has_io_uring, uring_engine_only)))]
    pub(crate) close_lead_override: Option<crate::backend::uring::ring::CloseLead>,
    /// Recv buffer configuration for UDP multishot recvmsg.
    ///
    /// Each buffer must fit an `io_uring_recvmsg_out`
    /// header (16 bytes) + `sockaddr_storage` (128 bytes) + the datagram
    /// payload. Default: 128 buffers × 2048 bytes per socket (room for a
    /// standard-MTU datagram plus the multishot metadata); bump `buffer_size`
    /// if you expect jumbo datagrams.
    pub(crate) udp_recv_buffer: RecvBufferConfig,
    /// User-registered memory regions (e.g., mmap'd storage arenas).
    ///
    /// Regions listed here occupy slots `0..registered_regions.len()` at
    /// startup. The remaining slots up to [`ConfigBuilder::max_registered_regions`] are
    /// available for dynamic registration via
    /// [`Runtime::register_region`](crate::Runtime::register_region).
    pub(crate) registered_regions: Vec<MemoryRegion>,
    /// Maximum number of fixed-buffer slots to reserve in the io_uring
    /// registered-buffer table. Must be `>= registered_regions.len()`.
    ///
    /// Slots beyond the initial regions are empty until filled by
    /// [`Runtime::register_region`](crate::Runtime::register_region).
    /// Cannot be grown after launch — io_uring's registered-buffer table is
    /// fixed-size; expand by re-launching with a larger value.
    ///
    /// Default: 64.
    pub(crate) max_registered_regions: u16,
    /// Worker/thread configuration.
    pub(crate) worker: WorkerConfig,
    /// Listen backlog. The kernel caps it at `net.core.somaxconn`
    /// (`kern.ipc.somaxconn` on macOS).
    pub(crate) backlog: i32,
    /// Maximum number of direct file descriptors (connections).
    pub(crate) max_connections: u32,
    /// Initial capacity for per-connection recv accumulators.
    pub(crate) recv_accumulator_capacity: usize,
    /// Upper bound on a single per-connection recv accumulator. If the
    /// application's parser keeps returning `NeedMore` while the peer
    /// streams data, the accumulator grows indefinitely; setting this
    /// closes the connection once the cap is exceeded, protecting the
    /// worker from OOM.
    ///
    /// **Default: 1 GiB.** Bounded by default so an unterminated input
    /// fails (connection closed) rather than consumes the worker's memory;
    /// `usize::MAX` disables the cap for workloads that genuinely need
    /// unbounded messages. The default is deliberately above Redis's own
    /// `proto-max-bulk-len` default (512 MiB) because the protocol client
    /// crates parse whole replies from the accumulator; servers facing
    /// untrusted peers should set something much smaller (4–16× the typical
    /// request size). Setting it too low will close legitimate
    /// slow-consumer workloads (where kernel recv CQEs batch faster than
    /// the handler runs).
    pub(crate) recv_accumulator_max: usize,
    /// Size of a direct connection's own receive buffer. See
    /// `ConfigBuilder::recv_direct_region`.
    pub(crate) recv_direct_region: usize,
    /// Arm a parked reader's direct receive after the worker's next wait. See
    /// `ConfigBuilder::defer_recv_arm`.
    pub(crate) defer_recv_arm: bool,
    /// Most bytes of free buffers a worker keeps for direct connections to
    /// borrow. See `ConfigBuilder::recv_direct_pool_max`.
    pub(crate) recv_direct_pool_max: usize,
    /// How much a connection may have queued before a forward stops reading
    /// from it. See `ConfigBuilder::forward_hold_cap`.
    pub(crate) forward_hold_cap: usize,
    /// How many send slab entries a connection may hold before its zero-copy
    /// batches are refused, once the slab is over half used. See
    /// `ConfigBuilder::zero_copy_hold_cap`.
    pub(crate) zero_copy_hold_cap: usize,
    /// Whether a connection whose zero-copy send the kernel copied falls back
    /// to copy sends. See `ConfigBuilder::zero_copy_copied_fallback`.
    pub(crate) zero_copy_copied_fallback: bool,
    /// Fault the send copy pool's pages in at worker startup instead of on
    /// first use. See `ConfigBuilder::prefault_buffers`.
    pub(crate) prefault_buffers: bool,
    /// Bound on the per-worker accept channel. If a worker can't drain its
    /// queue fast enough, the acceptor skips past it, and if every worker is
    /// full it stops accepting until one has room. Default: 1024.
    pub(crate) accept_queue_capacity: usize,
    /// Number of connections assigned to each worker before moving to the
    /// next one. `1` (the default) gives classic round-robin. Higher values
    /// pack connections onto fewer workers at low connection counts, keeping
    /// each active worker's CQE density high enough for io_uring batching to
    /// pay off. Has no effect once total connections exceed
    /// `conn_chunk_size * num_workers` — at that point every worker is
    /// active and each gets the same number of connections as round-robin.
    ///
    /// Rule of thumb: set to the minimum connections-per-worker at which
    /// your workload sees good batching (typically 16–64). Default: 1.
    pub(crate) conn_chunk_size: usize,
    /// Number of copy-send pool slots. Each in-flight `send()` or copy part of a
    /// `send_parts()` call holds one slot until the kernel completes the send.
    /// Size this to cover your peak in-flight send count — exhaustion returns an
    /// error to the handler. Memory cost: `send_copy_count * send_copy_slot_size`.
    pub(crate) send_copy_count: u16,
    /// Size of each copy-send pool slot in bytes. On io_uring, a `send()`
    /// wider than one slot takes one slot per chunk. On an io_uring plaintext
    /// connection the
    /// combined copy parts of one `send_parts()` call must fit in one slot.
    ///
    /// The default is 16448, not 16384, so that one whole worst-case TLS
    /// record (16413 bytes: 5-byte header + 2^14 plaintext + 8-byte explicit
    /// nonce + 16-byte tag) fits in one slot, rounded up to a 64-byte
    /// boundary. On the unbuffered TLS engine (the default) `Config::validate`
    /// rejects a smaller slot when TLS is configured; see
    /// `ConfigBuilder::send_pool`. Costs 64 bytes per slot, 0.4% of the pool.
    pub(crate) send_copy_slot_size: u32,
    /// Minimum total send size (bytes) for the zero-copy guard send path.
    ///
    /// Guard sends (`send_parts()` with `.guard()` parts) whose total length is
    /// **less than** this threshold are gathered into a `SendCopyPool` slot and
    /// submitted as a plain copy `Send` instead of `SendMsgZc`. For small sends
    /// the ZC bookkeeping (in-flight slab entry plus a second completion for the
    /// kernel's ZC notification) costs more than the memcpy it avoids.
    ///
    /// `0` disables the fallback (guard sends always use zero-copy).
    /// Sends at or above the threshold, or that don't fit a send pool slot,
    /// use the zero-copy path as before. Default: `4096`.
    pub(crate) send_zc_threshold: u32,
    /// The smallest coalesced run of TLS ciphertext slots sent as
    /// `SENDMSG_ZC`; 0 sends every run with a copying `sendmsg`. See
    /// [`ConfigBuilder::tls_send_zc_threshold`].
    pub(crate) tls_send_zc_threshold: u32,
    /// Whether the send pool is registered as a fixed buffer so that TLS
    /// zero-copy runs name it. See
    /// [`ConfigBuilder::tls_send_zc_registered`].
    pub(crate) tls_send_zc_registered: bool,
    /// Whether the registered send pool is mapped on 2 MiB huge pages. See
    /// [`ConfigBuilder::tls_send_zc_pool_huge_pages`].
    pub(crate) tls_send_zc_pool_huge_pages: bool,
    /// Whether a guard-only send from one registered region names that
    /// region's buffer. See [`ConfigBuilder::fixed_buffer_sends`].
    pub(crate) fixed_buffer_sends: bool,
    /// Number of `InFlightSendSlab` entries. A zero-copy send (`send_parts`
    /// with a guard, when the batch totals at least `send_zc_threshold`)
    /// holds one until the
    /// kernel's notification arrives. A run of two or more consecutive copy
    /// sends queued on one connection, such as the slots of a `send` wider
    /// than one slot or a TLS send's ciphertext, is sent as one `sendmsg`
    /// and holds one until that CQE; with the slab full those slots go out
    /// one per CQE instead. Guard sends fail with `Other("send slab
    /// exhausted")` while it is full, and a connection's zero-copy sends are
    /// refused at `zero_copy_hold_cap` while it is over half used. Default:
    /// 512.
    pub(crate) send_slab_slots: u16,
    /// The order in which each worker's admission FIFO admits bounded sends;
    /// see [`ConfigBuilder::send_admission_order`]. Default: `Budget` with
    /// 32 slots.
    pub(crate) send_admission_order: crate::SendAdmissionOrder,
    /// Deadline-based flush interval in microseconds during CQE processing.
    /// When non-SQPOLL, if this many microseconds elapse since the last submit
    /// while processing a CQE batch, pending SQEs are flushed mid-iteration.
    /// 0 = disabled. Ignored when SQPOLL is active (kernel handles it).
    pub(crate) flush_interval_us: u64,
    /// Maximum time in microseconds that `submit_and_wait` will block before
    /// returning to call `on_tick`. Prevents the event loop from stalling when
    /// there are no pending completions (e.g., client-only mode between phases).
    /// 0 = no timeout (block indefinitely until a CQE arrives).
    /// Default: 1000 (1ms).
    pub(crate) tick_timeout_us: u64,
    /// Optional TLS configuration. When set, all accepted connections use TLS.
    pub(crate) tls: Option<TlsConfig>,
    /// Per-listener TLS, indexed by `ListenerId`. Populated by `launch()` from
    /// the `bind*()` calls; an entry of `None` falls back to `tls` above.
    /// Empty in client-only mode.
    pub(crate) listener_tls: Vec<Option<TlsConfig>>,
    /// Optional TLS client configuration for outbound `connect(addr).tls(..)` calls.
    pub(crate) tls_client: Option<TlsClientConfig>,
    /// How long a TLS handshake may take, inbound or outbound, before the
    /// connection is closed. See [`ConfigBuilder::tls_handshake_timeout`].
    pub(crate) tls_handshake_timeout: std::time::Duration,
    /// Enable TCP_NODELAY on all TCP connections (accepted and outbound).
    pub(crate) tcp_nodelay: bool,
    /// `TCP_USER_TIMEOUT` for accepted TCP connections, or `None` to leave the
    /// kernel's default. See [`ConfigBuilder::tcp_user_timeout`].
    pub(crate) tcp_user_timeout: Option<std::time::Duration>,
    /// Where connections are accepted. Always `Pool` without the
    /// `unstable-accept` feature.
    pub(crate) accept_mode: AcceptMode,
    /// What a worker does when a task panics.
    pub(crate) task_panic_policy: crate::TaskPanicPolicy,
    /// Merged accept mode: every merged listener's `SO_REUSEPORT` sockets, as
    /// `(listener index, sockets)`; the worker at index `i` accepts on socket
    /// `i`. Bound but **not** listening when the worker starts — `launch()`
    /// calls `listen(2)` only once every worker has reported ready, so
    /// "listening" and "ready to serve" are the same instant. Empty in pool
    /// mode and in client-only mode.
    pub(crate) merged_listeners: Vec<(
        u32,
        std::sync::Arc<crate::listener_sockets::ListenerSockets>,
    )>,
    /// Set by `launch()` after it has called `listen(2)` on every merged
    /// socket. Until then a worker must not arm an accept: accept on a
    /// bound-but-unlistening socket fails with `EINVAL`.
    pub(crate) merged_accept_live: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Every worker's wake handle. Set by `launch()`; the worker's `Config`
    /// keeps every wake handle alive until the worker exits, and the mio backend
    /// passes it to the per-worker disk-I/O pool, whose threads can outlive
    /// the worker.
    pub(crate) wake_keep_alive: Option<crate::wakeup::WakeKeepAlive>,
    /// The runtime's shutdown, so a task panic under
    /// `TaskPanicPolicy::Shutdown` can trigger it. Set by `launch()`.
    pub(crate) runtime_shutdown: Option<std::sync::Arc<crate::worker::RuntimeShutdown>>,
    /// Makes a running worker fail, see [`TestFault`].
    #[cfg(test)]
    pub(crate) test_fault: Option<std::sync::Arc<TestFault>>,
    /// This worker's index, so it can find its own slot in `worker_loads` and
    /// avoid handing a connection back to itself.
    pub(crate) worker_index: usize,
    /// The runtime's accept counts and `stop_accepting` flag. Set by
    /// `launch()`; `None` in event loops built by unit tests.
    pub(crate) accept_state: Option<std::sync::Arc<crate::acceptor::AcceptState>>,
    /// Live connection count per worker, published by each worker and read by
    /// all of them when placing a newly accepted connection. Merged accept
    /// mode only — pool mode places explicitly in the acceptor thread.
    pub(crate) worker_loads: Option<std::sync::Arc<Vec<std::sync::atomic::AtomicU32>>>,
    /// Which workers are in the accept rotation. Placement must not hand a
    /// connection to a worker that has been steered out: taking it out of the
    /// rotation drops its load, which would otherwise make it the most
    /// attractive handoff target — the two mechanisms would fight.
    pub(crate) worker_accepting: Option<std::sync::Arc<Vec<std::sync::atomic::AtomicBool>>>,
    /// Every worker's accept channel and wake handle, so a worker that accepts
    /// while over its share can hand the connection to a less-loaded peer. Empty
    /// in pool mode, where the acceptor thread owns these.
    pub(crate) peer_accept: Vec<(
        crate::handoff::Sender<crate::acceptor::AcceptedConn>,
        crate::wakeup::WakeFd,
    )>,
    /// Log per-worker event-loop diagnostics at shutdown, at `info`: the
    /// iteration mix (`[ringline diag]`) and wait/work stall buckets
    /// (`[ringline stall]`). The stall buckets cost ~4 clock reads per
    /// iteration while enabled. Both backends. Default: false.
    pub(crate) loop_diag: bool,
    /// Maximum number of standalone async tasks (not bound to connections)
    /// per worker. Used with [`spawn()`](crate::spawn).
    /// Default: 256.
    pub(crate) standalone_task_capacity: u32,
    /// UDP bind addresses. Each worker creates its own socket with SO_REUSEPORT.
    /// Empty = no UDP sockets.
    pub(crate) udp_bind: Vec<SocketAddr>,
    /// Optional peer to `connect(2)` each UDP socket to, parallel to
    /// `udp_bind`. `None` leaves the socket unconnected (the usual UDP
    /// server case); `Some(peer)` calls `connect()` so the kernel filters
    /// incoming datagrams to that peer, and on io_uring a send to the peer
    /// without GSO segmentation uses the lighter `SendUdp` opcode instead of
    /// `SendMsgUdp`. Receives use `RecvMsgUdp` on every socket, so that GRO
    /// segments, truncation and empty datagrams are seen.
    /// Must have the same length as `udp_bind` (enforced at validation).
    pub(crate) udp_connect_peers: Vec<Option<SocketAddr>>,
    /// Sockets `launch` bound for zero-port UDP binds, parallel to
    /// `udp_bind` once `launch` has run (empty before). The first worker to
    /// set up a bind's socket takes the reserved socket as its own, and the
    /// other workers bind its port.
    pub(crate) udp_reserved: std::sync::Arc<[std::sync::Mutex<Option<std::os::fd::OwnedFd>>]>,
    /// Number of concurrent in-flight UDP sends per socket. Each slot owns a
    /// pre-allocated `sockaddr_storage` + `iovec` + `msghdr` triple used to
    /// submit a `sendmsg` SQE; the slot is returned to the freelist on CQE.
    /// Exhaustion returns [`crate::error::UdpSendError::PoolExhausted`].
    /// Default: 64.
    pub(crate) udp_send_slots: u16,
    /// Maximum number of datagrams buffered per UDP socket awaiting a
    /// consumer. The runtime fills this queue from `recvmsg` completions;
    /// the application's `on_udp_bind` future drains it via
    /// [`UdpSocket::recv_from`](crate::UdpSocket::recv_from). When the queue is
    /// full, additional datagrams are dropped and
    /// `udp::DATAGRAMS_DROPPED` is incremented — this guards against
    /// unbounded memory growth when the handler future stalls, panics,
    /// or returns early. On io_uring the capacity is clamped to the ring
    /// size. A socket at that depth stops reading, and later datagrams wait
    /// in the kernel receive buffer.
    ///
    /// Default: 1024.
    pub(crate) udp_recv_queue_capacity: usize,
    /// Enable UDP Generic Receive Offload (GRO) on bound UDP sockets.
    ///
    /// When set, the runtime calls `setsockopt(SOL_UDP, UDP_GRO)` so the
    /// kernel coalesces consecutive same-flow datagrams into one `recvmsg`
    /// delivery, carrying the per-segment size in a control message. The
    /// runtime splits the coalesced payload back into individual datagrams
    /// transparently: `recv_from` and `with_datagram` return one datagram per
    /// call, and [`UdpSocket::recv_batch`](crate::UdpSocket::recv_batch) /
    /// [`recv_batch_timed`](crate::UdpSocket::recv_batch_timed) callbacks
    /// fire once per datagram, each counting against `max`. This cuts
    /// per-datagram syscall / wake overhead dramatically for high-pps flows
    /// (e.g. QUIC at large payloads).
    ///
    /// A coalesced datagram can be up to ~64 KiB, and on io_uring the
    /// recvmsg header + sockaddr + control + payload share one provided
    /// buffer, so enabling GRO requires `udp_recv_buffer.buffer_size` to be
    /// large enough to hold a full coalesced datagram (validated at startup);
    /// otherwise the kernel truncates and the datagram is dropped. It applies
    /// to `connect(2)`-ed UDP sockets too. Linux-only — a no-op on other
    /// platforms. Default: false.
    pub(crate) udp_gro: bool,
    /// Optional NVMe passthrough configuration. When set, enables NVMe device
    /// management and `IORING_OP_URING_CMD` submission for direct NVMe I/O.
    pub(crate) nvme: Option<crate::nvme::NvmeConfig>,
    /// Optional direct I/O configuration. When set, enables
    /// [`crate::direct_io`]: files opened with `O_DIRECT`, in a file table and
    /// command slab of their own.
    pub(crate) direct_io: Option<crate::direct_io::DirectIoConfig>,
    /// Optional filesystem I/O configuration. When set, enables async
    /// file open/read/write/stat/rename/unlink/mkdir via io_uring.
    pub(crate) fs: Option<crate::fs::FsConfig>,
    /// Number of dedicated DNS resolver threads. The resolver pool runs
    /// `getaddrinfo` on background threads, keeping blocking DNS isolated
    /// from the io_uring event loop.
    ///
    /// 0 = disabled (no resolver pool; [`resolve()`](crate::resolve) will
    /// return an error). Default: 2.
    pub(crate) resolver_threads: usize,
    /// Number of dedicated process spawner threads. The spawner pool runs
    /// `posix_spawnp` + `pidfd_open` on background threads, keeping blocking
    /// process creation isolated from the io_uring event loop.
    ///
    /// 0 = disabled (no spawner pool; [`Command::spawn()`](crate::process::Command::spawn)
    /// will return an error). Default: 1.
    pub(crate) spawner_threads: usize,
    /// Number of dedicated blocking threads. The blocking pool runs
    /// user-provided closures on background threads, `SCHED_BATCH` on Linux,
    /// keeping CPU-bound or blocking work off the io_uring event loop.
    ///
    /// 0 = disabled (no blocking pool; [`spawn_blocking()`](crate::spawn_blocking)
    /// will return an error). Default: 4.
    pub(crate) blocking_threads: usize,
    /// Number of disk I/O threads per worker (mio backend only). Each worker's
    /// pool runs the blocking file syscalls (open, pread, pwrite, fsync, stat,
    /// lstat, rename, unlink, mkdir) off the event loop. In a
    /// `ringline_uring_backend` build all fs and direct I/O operations run on
    /// the ring instead and no disk-I/O pool is started.
    ///
    /// 0 = no pool. On the mio backend (outside `ringline_uring_backend`)
    /// `validate` refuses 0 while `fs` (on by default) or `direct_io` is set.
    /// On io_uring and `ringline_uring_backend` the pool is not used.
    /// Default: 2.
    pub(crate) disk_io_threads: usize,
}

/// Largest value [`ConfigBuilder::tcp_user_timeout`] accepts: the kernel
/// takes the option as an `int` of milliseconds and refuses a negative one.
const MAX_TCP_USER_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(i32::MAX as u64);

/// Default for [`ConfigBuilder::tls_handshake_timeout`].
const DEFAULT_TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Largest value [`ConfigBuilder::tls_handshake_timeout`] accepts.
const MAX_TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Where the workers' SQPOLL threads go: set by
/// [`ConfigBuilder::sqpoll_cpu`] or [`ConfigBuilder::sqpoll_cpus`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SqpollCpus {
    /// Worker `i` on logical CPU `base + i`.
    Base(u32),
    /// Worker `i` on logical CPU `list[i]`; one entry per worker.
    List(Vec<u32>),
}

/// The CPU each of `workers` workers' SQPOLL thread is pinned to, or the
/// launch error for a `sqpoll_cpus` list whose length is not `workers`, or a
/// `sqpoll_cpu` base whose last CPU does not fit in a `u32`.
pub(crate) fn sq_thread_cpus(
    spec: Option<&SqpollCpus>,
    workers: usize,
) -> Result<Vec<Option<u32>>, crate::error::Error> {
    match spec {
        None => Ok(vec![None; workers]),
        Some(SqpollCpus::Base(base)) => (0..workers)
            .map(|i| {
                u32::try_from(i)
                    .ok()
                    .and_then(|i| base.checked_add(i))
                    .map(Some)
                    .ok_or_else(|| {
                        crate::error::Error::RingSetup(format!(
                            "sqpoll_cpu {base} + worker {i} is beyond the u32 CPU ids io_uring takes"
                        ))
                    })
            })
            .collect(),
        Some(SqpollCpus::List(list)) if list.len() == workers => {
            Ok(list.iter().copied().map(Some).collect())
        }
        Some(SqpollCpus::List(list)) => Err(crate::error::Error::RingSetup(format!(
            "sqpoll_cpus has {} entries and the runtime has {workers} workers; \
             give one CPU per worker (entries may repeat)",
            list.len()
        ))),
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            sq_entries: DEFAULT_SQ_ENTRIES,
            cq_entries: MAX_CQ_ENTRIES,
            sizes_set: SizesSet::default(),
            sqpoll: false,
            sqpoll_idle_ms: 1000,
            sqpoll_cpu: None,
            sq_thread_cpu: None,
            iowq_max_workers: 0,
            #[cfg(all(test, any(has_io_uring, uring_engine_only)))]
            close_lead_override: None,
            udp_recv_buffer: RecvBufferConfig {
                ring_size: 128,
                buffer_size: 2048,
                bgid: 1,
            },
            registered_regions: Vec::new(),
            max_registered_regions: 64,
            worker: WorkerConfig::default(),
            backlog: 65535,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            recv_accumulator_capacity: 4096,
            recv_accumulator_max: 1024 * 1024 * 1024,
            recv_direct_region: 32 * 1024,
            defer_recv_arm: false,
            recv_direct_pool_max: 16 << 20,
            forward_hold_cap: 64,
            zero_copy_hold_cap: 16,
            zero_copy_copied_fallback: true,
            // Off by default while the trade is being measured: prefaulting
            // converts a latent memory cost into an immediate one, which is
            // the intent but is also a behaviour change for anything that
            // over-provisions today and never touches what it asked for.
            prefault_buffers: false,
            accept_queue_capacity: 1024,
            conn_chunk_size: 1,
            send_copy_count: 1024,
            send_copy_slot_size: 16448,
            send_zc_threshold: 4096,
            tls_send_zc_threshold: 0,
            tls_send_zc_registered: false,
            tls_send_zc_pool_huge_pages: false,
            fixed_buffer_sends: true,
            send_slab_slots: 512,
            send_admission_order: crate::SendAdmissionOrder::default(),
            flush_interval_us: 100,
            tick_timeout_us: 10_000,
            tls: None,
            listener_tls: Vec::new(),
            tls_client: None,
            tls_handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            tcp_nodelay: true,
            tcp_user_timeout: None,
            accept_mode: AcceptMode::Pool,
            task_panic_policy: crate::TaskPanicPolicy::Contain,
            merged_listeners: Vec::new(),
            merged_accept_live: None,
            wake_keep_alive: None,
            runtime_shutdown: None,
            #[cfg(test)]
            test_fault: None,
            worker_index: 0,
            accept_state: None,
            worker_loads: None,
            worker_accepting: None,
            peer_accept: Vec::new(),
            loop_diag: false,
            standalone_task_capacity: 256,
            udp_bind: Vec::new(),
            udp_connect_peers: Vec::new(),
            udp_reserved: std::sync::Arc::from(Vec::new()),
            udp_send_slots: 64,
            udp_recv_queue_capacity: 1024,
            udp_gro: false,
            nvme: None,
            direct_io: None,
            fs: Some(crate::fs::FsConfig::default()),
            resolver_threads: 2,
            spawner_threads: 1,
            blocking_threads: 4,
            disk_io_threads: 2,
        }
    }
}

impl Config {
    /// The fixed-file-table slots the backend needs beyond the connection
    /// slots: one per `udp_bind` socket, per NVMe device (on io_uring and
    /// `ringline_uring_backend`), per fs file and per direct I/O file. Zero
    /// for a wholly absent subsystem. Both the io_uring driver (which
    /// registers one fixed file table per worker sized `max_connections +
    /// extra`) and the RLIMIT_NOFILE check use this, so the two cannot drift.
    ///
    /// On mio (without `ringline_uring_backend`) and Ringkern the NVMe config
    /// is accepted but every NVMe call fails with `Unsupported`, so no slots
    /// are reserved or held.
    #[cfg_attr(target_os = "hermit", allow(dead_code))]
    pub(crate) fn extra_fixed_file_slots(&self) -> u32 {
        let udp = self.udp_bind.len() as u32;
        let fs = self.fs.as_ref().map(|f| f.max_files as u32).unwrap_or(0);
        let direct_io = self
            .direct_io
            .as_ref()
            .map(|d| d.max_files as u32)
            .unwrap_or(0);
        #[cfg(any(has_io_uring, uring_engine_only))]
        let nvme = self
            .nvme
            .as_ref()
            .map(|n| n.max_devices as u32)
            .unwrap_or(0);
        #[cfg(not(any(has_io_uring, uring_engine_only)))]
        let nvme = 0u32;
        udp + nvme + fs + direct_io
    }

    /// Take the socket `launch` reserved for UDP bind `index`, if there is
    /// one and no worker has taken it yet.
    pub(crate) fn take_udp_reserved(&self, index: usize) -> Option<std::os::fd::OwnedFd> {
        self.udp_reserved
            .get(index)?
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// The zero-copy guard send threshold in bytes. See
    /// [`ConfigBuilder::send_zc_threshold`].
    pub fn send_zc_threshold(&self) -> u32 {
        self.send_zc_threshold
    }

    /// The smallest run of TLS ciphertext sent zero-copy, in bytes; 0 when
    /// off. See [`ConfigBuilder::tls_send_zc_threshold`].
    pub fn tls_send_zc_threshold(&self) -> u32 {
        self.tls_send_zc_threshold
    }

    /// Whether TLS zero-copy runs may be sent from the send pool registered
    /// as a fixed buffer. See [`ConfigBuilder::tls_send_zc_registered`].
    pub fn tls_send_zc_registered(&self) -> bool {
        self.tls_send_zc_registered
    }

    /// Whether each worker registers its send pool as a fixed buffer: on the
    /// io_uring driver or in a `--cfg ringline_uring_backend` build, with
    /// [`tls_send_zc_registered`](Self::tls_send_zc_registered),
    /// a non-zero `tls_send_zc_threshold`, `fixed_buffer_sends` on, and TLS
    /// configured (`tls`, `tls_client`, or a listener bound with
    /// `RinglineBuilder::bind_tls`, which launch copies into `listener_tls`
    /// before it calls this); a plaintext runtime registers no pool.
    /// `max_registered_regions` must be below 16384, the most slots a
    /// fixed-buffer table has, which leaves the slot past them for the pool.
    /// Launch clears `tls_send_zc_registered` when the probe did not pass a
    /// fixed `SENDMSG_ZC` for the pool's kind of memory, so this is then
    /// false too.
    #[cfg_attr(not(any(has_io_uring, uring_engine_only, test)), allow(dead_code))]
    pub(crate) fn registers_send_pool(&self) -> bool {
        cfg!(any(has_io_uring, uring_engine_only))
            && self.tls_send_zc_registered
            && self.tls_send_zc_threshold != 0
            && self.fixed_buffer_sends
            && (self.tls.is_some()
                || self.tls_client.is_some()
                || self.listener_tls.iter().any(Option::is_some))
            && self.max_registered_regions < MAX_REGISTERED_BUFFERS
    }

    /// Whether the registered send pool is mapped on huge pages. See
    /// [`ConfigBuilder::tls_send_zc_pool_huge_pages`].
    pub fn tls_send_zc_pool_huge_pages(&self) -> bool {
        self.tls_send_zc_pool_huge_pages
    }

    /// The bytes the registered send pool's mapping covers, which is what
    /// the registration pins: `count * slot_size` rounded up to the base
    /// page, or to 2 MiB on huge pages.
    #[cfg_attr(not(any(has_io_uring, uring_engine_only, test)), allow(dead_code))]
    pub(crate) fn send_pool_mapping_bytes(&self, page: u64) -> u64 {
        let bytes = self.send_copy_count as u64 * self.send_copy_slot_size as u64;
        let unit = if self.tls_send_zc_pool_huge_pages {
            crate::buffer::pool_memory::HUGE_PAGE as u64
        } else {
            page
        };
        bytes.div_ceil(unit) * unit
    }

    /// Whether guard-only sends from one registered region may use the
    /// region's buffer. See [`ConfigBuilder::fixed_buffer_sends`].
    pub fn fixed_buffer_sends(&self) -> bool {
        self.fixed_buffer_sends
    }

    /// A TLS connection encrypts into the same `SendCopyPool` slots that plain
    /// sends copy into, so `send_copy_slot_size` is also the destination for
    /// TLS records.
    ///
    /// The unbuffered record layer writes whole records into a slot and cannot
    /// split one across two. Below one whole worst-case record (`F + 29`,
    /// where `F` is the plaintext per record from the TLS config's
    /// `max_fragment_size`) a bounded send has no admission bound and is
    /// refused, on both backends, and on io_uring a plain send is refused with
    /// `InvalidInput` for the same reason. So the
    /// slot must hold one whole record for every TLS config this runtime
    /// uses: the server config, the client config and each `bind_tls`
    /// listener's. `MIN_ENCRYPT_DST` is a floor for configs whose fragment
    /// size makes `F + 29` smaller than it. See
    /// `docs/tls-premutation-bound-design.md`.
    #[cfg(not(feature = "tls-buffered"))]
    fn validate_tls_slot_size(&self) -> Result<(), crate::error::Error> {
        let fragment_sizes = self
            .tls
            .iter()
            .chain(self.listener_tls.iter().flatten())
            .map(|t| t.max_fragment_size())
            .chain(self.tls_client.iter().map(|c| c.max_fragment_size()));
        let Some(record) = fragment_sizes
            .map(|f| crate::tls::plaintext_per_record(f) + crate::tls::MAX_RECORD_OVERHEAD)
            .max()
        else {
            return Ok(());
        };
        let min = record.max(crate::tls::unbuffered::MIN_ENCRYPT_DST);
        if (self.send_copy_slot_size as usize) < min {
            return Err(crate::error::Error::RingSetup(format!(
                "send_copy_slot_size is {} but the unbuffered TLS record layer needs a slot of \
                 at least {min} bytes to hold one whole TLS record for the configured \
                 max_fragment_size; raise send_copy_slot_size (ConfigBuilder::send_pool), \
                 lower max_fragment_size (TlsConfigBuilder::max_fragment_size, \
                 TlsClientConfigBuilder::max_fragment_size), or build with the \
                 tls-buffered feature",
                self.send_copy_slot_size,
            )));
        }
        Ok(())
    }

    /// The buffered record layer packs ciphertext across slots through
    /// `PoolWriter`, so no slot size is too small for it to make progress.
    #[cfg(feature = "tls-buffered")]
    fn validate_tls_slot_size(&self) -> Result<(), crate::error::Error> {
        Ok(())
    }

    /// Validate configuration values. Returns an error if any value is out of range.
    pub fn validate(&self) -> Result<(), crate::error::Error> {
        if self.recv_accumulator_max == 0 {
            return Err(crate::error::Error::RingSetup(
                "recv_accumulator_max must be > 0 (use usize::MAX to disable the cap)".into(),
            ));
        }
        if self.recv_direct_region == 0 {
            return Err(crate::error::Error::RingSetup(
                "recv_direct_region must be > 0".into(),
            ));
        }
        if self.max_connections == 0 || self.max_connections >= (1 << 24) {
            return Err(crate::error::Error::RingSetup(
                "max_connections must be > 0 and < 2^24".into(),
            ));
        }
        // A zero-capacity `handoff` channel has no buffer, so a send completes
        // only when a receiver takes it. Workers poll with try_recv and are
        // woken after a send completes, so an idle worker would not take a
        // held connection.
        if self.accept_queue_capacity == 0 {
            return Err(crate::error::Error::RingSetup(
                "accept_queue_capacity must be > 0".into(),
            ));
        }
        if self.send_slab_slots == 0 {
            return Err(crate::error::Error::RingSetup(
                "send_slab_slots must be > 0".into(),
            ));
        }
        if self.send_copy_slot_size == 0 {
            return Err(crate::error::Error::RingSetup(
                "send_copy_slot_size must be > 0".into(),
            ));
        }
        if self.send_copy_count == 0 {
            return Err(crate::error::Error::RingSetup(
                "send_copy_count must be > 0".into(),
            ));
        }
        if let crate::SendAdmissionOrder::Budget { slots: 0 } = self.send_admission_order {
            return Err(crate::error::Error::RingSetup(
                "SendAdmissionOrder::Budget needs slots > 0".into(),
            ));
        }
        self.validate_tls_slot_size()?;
        if self.tls_handshake_timeout.is_zero()
            || self.tls_handshake_timeout > MAX_TLS_HANDSHAKE_TIMEOUT
        {
            return Err(crate::error::Error::RingSetup(
                "tls_handshake_timeout must be > 0 and at most 60 s".into(),
            ));
        }
        if let Some(t) = self.tcp_user_timeout
            && (t < std::time::Duration::from_millis(1) || t > MAX_TCP_USER_TIMEOUT)
        {
            return Err(crate::error::Error::RingSetup(
                "tcp_user_timeout must be at least 1 ms and at most i32::MAX ms".into(),
            ));
        }
        // A cap of 0 would stop a forward's source before it queues its first
        // send, so the forward never makes progress.
        if self.forward_hold_cap == 0 {
            return Err(crate::error::Error::RingSetup(
                "forward_hold_cap must be >= 1".into(),
            ));
        }
        // A cap of 0 would refuse every zero-copy batch once the slab is over
        // half used, including a connection's first.
        if self.zero_copy_hold_cap == 0 {
            return Err(crate::error::Error::RingSetup(
                "zero_copy_hold_cap must be >= 1".into(),
            ));
        }
        // A close pushes its lead (a shutdown or a cancel) and the Close as
        // one linked pair (#581, #586), and `abort` pushes a disconnect ahead
        // of them as one chain of three, which the engine refuses on an SQ
        // smaller than the chain.
        if self.sq_entries < 4 || !self.sq_entries.is_power_of_two() {
            return Err(crate::error::Error::RingSetup(
                "sq_entries must be at least 4 and a power of two".into(),
            ));
        }
        // Linux refuses larger queues, and a CQ smaller than the SQ, with
        // EINVAL, which the setup error would blame on the kernel version.
        if self.sq_entries > MAX_SQ_ENTRIES {
            return Err(crate::error::Error::RingSetup(format!(
                "sq_entries must be at most {MAX_SQ_ENTRIES}, the largest submission \
                 queue Linux allows"
            )));
        }
        if !self.cq_entries.is_power_of_two()
            || self.cq_entries < self.sq_entries
            || self.cq_entries > MAX_CQ_ENTRIES
        {
            return Err(crate::error::Error::RingSetup(format!(
                "cq_entries must be a power of two, at least sq_entries ({}) and at \
                 most {MAX_CQ_ENTRIES}, the largest completion queue Linux allows",
                self.sq_entries
            )));
        }
        // The kernel rejects a limit above INT_MAX.
        if self.iowq_max_workers > i32::MAX as u32 {
            return Err(crate::error::Error::RingSetup(
                "iowq_max_workers must be at most i32::MAX".into(),
            ));
        }
        if self.standalone_task_capacity >= (1 << 31) {
            return Err(crate::error::Error::RingSetup(
                "standalone_task_capacity must be < 2^31".into(),
            ));
        }
        if self.max_registered_regions > MAX_REGISTERED_BUFFERS {
            return Err(crate::error::Error::RingSetup(format!(
                "max_registered_regions ({}) exceeds the kernel's limit of {} registered-buffer slots",
                self.max_registered_regions, MAX_REGISTERED_BUFFERS,
            )));
        }
        if self.registered_regions.len() > self.max_registered_regions as usize {
            return Err(crate::error::Error::RingSetup(format!(
                "registered_regions ({}) exceed max_registered_regions ({})",
                self.registered_regions.len(),
                self.max_registered_regions,
            )));
        }
        if !self.udp_bind.is_empty() && self.udp_send_slots == 0 {
            return Err(crate::error::Error::RingSetup(
                "udp_send_slots must be > 0 when udp_bind is non-empty".into(),
            ));
        }
        if !self.udp_connect_peers.is_empty() && self.udp_connect_peers.len() != self.udp_bind.len()
        {
            return Err(crate::error::Error::RingSetup(
                "udp_connect_peers length must match udp_bind length".into(),
            ));
        }
        if !self.udp_bind.is_empty() && self.udp_recv_queue_capacity == 0 {
            return Err(crate::error::Error::RingSetup(
                "udp_recv_queue_capacity must be > 0 when udp_bind is non-empty".into(),
            ));
        }
        if !self.udp_bind.is_empty() {
            if !self.udp_recv_buffer.ring_size.is_power_of_two() {
                return Err(crate::error::Error::RingSetup(
                    "udp_recv_buffer.ring_size must be a power of two".into(),
                ));
            }
            // Each socket has its own buffer group, numbered up from `bgid`.
            if self.udp_recv_buffer.bgid as usize + self.udp_bind.len() - 1 > u16::MAX as usize {
                return Err(crate::error::Error::RingSetup(
                    "udp_recv_buffer.bgid plus the number of UDP sockets must fit in u16".into(),
                ));
            }
            // Ceiling is 256 KiB so UDP GRO (which coalesces up to ~64 KiB of
            // payload plus the recvmsg header / sockaddr / control region into
            // one provided buffer) can be sized to fit. Non-GRO callers
            // typically stay near a single MTU.
            if self.udp_recv_buffer.buffer_size == 0 || self.udp_recv_buffer.buffer_size > (1 << 18)
            {
                return Err(crate::error::Error::RingSetup(
                    "udp_recv_buffer.buffer_size must be > 0 and <= 262144".into(),
                ));
            }
            // Each datagram occupies one buffer that also holds the
            // io_uring_recvmsg_out header (16 bytes) + sockaddr_storage
            // (128 bytes). Below that floor the kernel can't fit even a
            // zero-byte datagram plus the metadata.
            if self.udp_recv_buffer.buffer_size < 160 {
                return Err(crate::error::Error::RingSetup(
                    "udp_recv_buffer.buffer_size must be >= 160 to hold recvmsg header + sockaddr"
                        .into(),
                ));
            }
            // GRO coalesces up to ~64 KiB into a single delivery; the buffer
            // must hold that plus the recvmsg header (16) + sockaddr (128) +
            // control region, or the kernel truncates and the datagram is
            // dropped silently. Require headroom past 64 KiB.
            if self.udp_gro && self.udp_recv_buffer.buffer_size < (1 << 16) + 512 {
                return Err(crate::error::Error::RingSetup(
                    "udp_recv_buffer.buffer_size must be >= 66048 when udp_gro is enabled \
                     (a coalesced GRO datagram is up to ~64 KiB plus recvmsg metadata)"
                        .into(),
                ));
            }
        }
        // On mio (outside `ringline_uring_backend`) fs and direct I/O
        // operations run on the disk-I/O pool, the opens included, so
        // `disk_io_threads > 0` is required. Under `ringline_uring_backend`
        // all fs and direct I/O operations run on the ring and no pool is
        // started.
        if !cfg!(any(has_io_uring, uring_engine_only)) && self.disk_io_threads == 0 {
            if self.fs.is_some() {
                return Err(crate::error::Error::RingSetup(
                    "disk_io_threads is 0 with fs enabled; the mio backend runs file \
                     operations on that pool: set disk_io_threads or call no_fs()"
                        .into(),
                ));
            }
            if self.direct_io.is_some() {
                return Err(crate::error::Error::RingSetup(
                    "disk_io_threads is 0 with direct_io enabled; the mio backend runs \
                     direct I/O on that pool: set disk_io_threads or leave direct_io unset"
                        .into(),
                ));
            }
        }
        Ok(())
    }
}

/// Configuration for a provided buffer ring (UDP recv).
#[derive(Clone)]
pub(crate) struct RecvBufferConfig {
    /// Number of buffers in the ring (must be power of 2).
    pub ring_size: u16,
    /// Size of each buffer in bytes.
    pub buffer_size: u32,
    /// Buffer group ID of the first socket's provided buffer ring. Later
    /// sockets number up from it.
    pub bgid: u16,
}

/// Configuration for the thread-per-core worker model.
#[derive(Clone)]
pub(crate) struct WorkerConfig {
    /// Number of worker threads.
    ///
    /// `0` (the default) auto-detects and uses the number of **physical CPU
    /// cores** the process may run on (see
    /// [`physical_core_count`](crate::physical_core_count)) — not logical CPUs. On SMT/hyperthreaded hardware this is half
    /// the value returned by `nproc` or `available_parallelism()`. Ringline's
    /// io_uring event loops are CPU-bound; two hyperthreads on the same
    /// physical core share execution units and caches, so spawning one worker
    /// per logical CPU induces contention without additional throughput.
    ///
    /// Set explicitly to override (e.g. `threads = 1` for a single-threaded
    /// server, or a larger value when you have many connections and the
    /// per-worker CPU budget is low).
    pub threads: usize,
    /// Whether to pin each worker to a CPU core.
    pub pin_to_core: bool,
    /// Starting CPU core index for pinning.
    pub core_offset: usize,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            threads: 0,
            pin_to_core: true,
            core_offset: 0,
        }
    }
}

/// Builder for [`Config`] with discoverable methods and `build()` validation.
///
/// # Example
///
/// ```rust
/// use ringline::ConfigBuilder;
///
/// let config = ConfigBuilder::default()
///     .workers(4)
///     .max_connections(8000)
///     .sq_entries(512)
///     .tcp_nodelay(true)
///     .send_pool(512, 8192)
///     .build()
///     .expect("invalid config");
/// ```
#[derive(Default)]
pub struct ConfigBuilder {
    config: Config,
}

impl ConfigBuilder {
    /// Create a new builder with default config values.
    pub fn new() -> Self {
        Self::default()
    }

    // ── Worker settings ──────────────────────────────────────────────

    /// Set the number of worker threads. 0, the default, starts one per
    /// physical core the process may run on
    /// ([`physical_core_count`](crate::physical_core_count)).
    pub fn workers(mut self, n: usize) -> Self {
        self.config.worker.threads = n;
        self
    }

    /// Pin worker `i` to the CPU that [`core_offset`](Self::core_offset)
    /// `+ i` selects from the CPUs in the process's affinity mask. Default
    /// on. Off, workers keep the launching thread's mask.
    ///
    /// On x86_64 Hermit with the `ringkern` feature, each worker calls
    /// Ringkern's `sys_sched_setaffinity`, which moves the thread to that
    /// core rather than setting a mask; a core the guest does not have is a
    /// startup error. The worker's disk-I/O threads start after the move,
    /// and the kernel places them. Off, workers stay where the kernel placed
    /// them. Without the feature, and on other Hermit targets, this setting
    /// does nothing.
    pub fn pin_to_core(mut self, enable: bool) -> Self {
        self.config.worker.pin_to_core = enable;
        self
    }

    /// Set the starting CPU core index for pinning.
    ///
    /// Indexes count only the CPUs in the process's affinity mask (the main
    /// thread's, which `taskset`, a cpuset cgroup and `isolcpus` restrict):
    /// under `taskset -c 8-15` on a machine without SMT, `core_offset(0)`
    /// pins worker 0 to CPU 8. When `core_offset + worker_threads` fits
    /// within the physical cores the process may run on, this indexes those
    /// *physical* cores and each worker is pinned to a distinct core's first
    /// allowed SMT sibling (so hyperthread-adjacent CPU enumerations don't
    /// stack two workers on one core). Otherwise it indexes the allowed
    /// logical CPUs, which keeps deliberate hyperthread layouts expressible,
    /// and [`launch`](crate::RinglineBuilder::launch) fails with
    /// `InvalidInput` when `core_offset + worker_threads` exceeds them. When
    /// the mask cannot be read, every online CPU counts, and a range past the
    /// physical cores indexes logical CPU ids from 0 without that check.
    ///
    /// On x86_64 Hermit with the `ringkern` feature the index is the guest's
    /// core number, and the worker's move fails at startup when the guest
    /// has no such core.
    pub fn core_offset(mut self, offset: usize) -> Self {
        self.config.worker.core_offset = offset;
        self
    }

    // ── Connection settings ──────────────────────────────────────────

    /// Set the maximum number of direct file descriptors (connections) per
    /// worker. Default: 16000.
    ///
    /// Left at the default, launch on io_uring may lower it, with
    /// [`cq_entries`](Self::cq_entries), when `RLIMIT_MEMLOCK` is too low for
    /// the default rings. A value set here is kept.
    pub fn max_connections(mut self, n: u32) -> Self {
        self.config.max_connections = n;
        self.config.sizes_set.max_connections = true;
        self
    }

    /// Set the TCP listen backlog. Default: 65535.
    ///
    /// The kernel uses the smaller of this value and `net.core.somaxconn`
    /// (`kern.ipc.somaxconn` on macOS). A TCP connection the backlog has no room
    /// for is retried by the peer's TCP, which adds a second or more to its
    /// connect. On a Unix listener a non-blocking connect fails with `EAGAIN`
    /// instead.
    ///
    /// A connection in the listen queue has completed its connect, and gets no
    /// reply until a worker takes it. The runtime does not time it out.
    pub fn backlog(mut self, n: i32) -> Self {
        self.config.backlog = n;
        self
    }

    /// Set the number of connections assigned to each worker before moving to
    /// the next one. `1` (the default) gives classic round-robin.
    pub fn conn_chunk_size(mut self, n: usize) -> Self {
        self.config.conn_chunk_size = n;
        self
    }

    /// Set the bound on the per-worker accept channel. Default: 1024.
    ///
    /// When every worker's channel is full, the acceptor stops accepting until
    /// one has room, and connections wait in the listen queue
    /// ([`backlog`](Self::backlog)).
    pub fn accept_queue_capacity(mut self, n: usize) -> Self {
        self.config.accept_queue_capacity = n;
        self
    }

    /// Choose where connections are accepted. Default [`AcceptMode::Pool`].
    ///
    /// [`AcceptMode::Merged`] is io_uring only; on the mio backend it is
    /// accepted and ignored, since the portable driver has no merged accept.
    ///
    /// Requires the `unstable-accept` feature. Outside semver.
    #[cfg(any(feature = "unstable-accept", test))]
    pub fn accept_mode(mut self, mode: AcceptMode) -> Self {
        self.config.accept_mode = mode;
        self
    }

    /// Choose what happens when a task panics. Default
    /// [`TaskPanicPolicy::Contain`](crate::TaskPanicPolicy::Contain): the panic
    /// is caught, the task is dropped and the worker keeps running.
    ///
    /// This covers connection tasks, standalone tasks, the `on_start` and
    /// `on_udp_bind` futures and the calls that build them, building the
    /// `on_accept` future, `on_tick`, `on_notify`, and
    /// [`spawn_blocking`](crate::spawn_blocking) closures. It does not cover
    /// `create_for_worker` or a future's `Drop` during the shutdown drain. A
    /// [`JoinHandle`](crate::JoinHandle) or
    /// [`BlockingJoinHandle`](crate::BlockingJoinHandle) awaiting a task that
    /// panicked resolves to a [`JoinError`](crate::JoinError) under either
    /// policy.
    pub fn task_panic_policy(mut self, policy: crate::TaskPanicPolicy) -> Self {
        self.config.task_panic_policy = policy;
        self
    }

    /// Enable or disable TCP_NODELAY on all TCP connections, accepted and
    /// outbound. On by default.
    pub fn tcp_nodelay(mut self, enable: bool) -> Self {
        self.config.tcp_nodelay = enable;
        self
    }

    /// Set `TCP_USER_TIMEOUT` on accepted TCP connections: the longest time,
    /// rounded down to whole milliseconds, that data the connection has sent
    /// may stay unacknowledged, or that the peer may advertise a zero
    /// receive window while data waits to be sent, before the kernel drops
    /// the connection with `ETIMEDOUT`. Off by default, which leaves the
    /// kernel's own bound: retransmissions are given up after about 15
    /// minutes (`tcp_retries2`), and a peer that keeps answering zero-window
    /// probes is never dropped. Must be at least 1 ms and at most
    /// `i32::MAX` ms.
    ///
    /// The option exists for a peer that stops reading. Such a peer keeps its
    /// connection slot, the queued sends, and the memory any
    /// [`SendGuard`](crate::SendGuard) of those sends pins, for as long as it
    /// stays connected, and [`Connection::close`](crate::Connection::close)
    /// waits for those sends without a bound. With the option, the
    /// connection ends once the timeout passes: the task's reads and sends
    /// fail or finish, its queued sends are dropped, and their guards are
    /// released. Measured on Linux 7.2 over loopback, a 1 s timeout ended a
    /// connection whose peer did not read 1.3 to 1.5 s after the send that
    /// filled its receive window, on both backends
    /// (`tests/tcp_user_timeout.rs`).
    ///
    /// **The cost:** the kernel does not know why the peer is not taking
    /// data, so the option also drops a peer that reads, but slowly, or that
    /// pauses for longer than the timeout while data is waiting for it. A
    /// connection whose peer's receive window stays closed for the whole
    /// timeout is dropped, however much the peer has read before. With a
    /// 2 s timeout, readers at 80 KB/s (with a 4 MiB receive buffer), at
    /// 10 KB/s and at 1 KB/s were all dropped. Pick a timeout longer than
    /// any pause a legitimate peer makes, and keep it well above the
    /// round-trip time, since a lost segment that is not acknowledged
    /// within the timeout ends the connection too. An idle connection, with
    /// nothing waiting to be sent, is not affected.
    ///
    /// The option is set on each TCP listening socket the runtime creates,
    /// before `listen(2)`, and a socket accepted from it takes it from the
    /// listener with no system call per connection: through the acceptor
    /// thread and through merged accept mode, on both backends. A socket
    /// from [`RinglineBuilder::bind_fd`](crate::RinglineBuilder::bind_fd)
    /// is not changed; the acceptor sets the option on each connection
    /// accepted from it instead. Unix-domain listeners and outbound
    /// connections are not affected. Linux-only — a no-op on other
    /// platforms, which have no such option.
    pub fn tcp_user_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.config.tcp_user_timeout = Some(timeout);
        self
    }

    // ── Diagnostics ──────────────────────────────────────────────────

    /// Log per-worker event-loop diagnostics at shutdown, at `info` through
    /// the `log` crate; nothing appears unless the application installs a
    /// logger.
    ///
    /// Each worker logs a `[ringline diag]` line (iteration mix: dead
    /// iterations, CQEs and tasks per iteration) and a `[ringline stall]` line
    /// (wait/work stall buckets). Recording the stall buckets costs ~4 clock
    /// reads per iteration, so this is off by default. On mio the
    /// `[ringline diag]` line reports `completions_avg` and `tasks_avg` in
    /// place of
    /// io_uring's `cqes_1st_avg`, `cqes_2nd_avg`, `tasks_1st_avg` and
    /// `tasks_fp_avg`. `tasks_avg` counts the tasks ready at the iteration's
    /// main task pass; tasks polled again after a settled send or a close are
    /// not counted. The `[ringline stall]` line has the same fields; on
    /// mio its wait is the backend's wait call, which on `MioBackend` includes
    /// the receive and send system calls it makes for ready descriptors,
    /// where io_uring's is the `io_uring_enter` call.
    pub fn loop_diag(mut self, enable: bool) -> Self {
        self.config.loop_diag = enable;
        self
    }

    // ── io_uring settings ────────────────────────────────────────────

    /// Set the number of SQ entries. Must be a power of 2, at least 4 and at
    /// most 32768, the largest submission queue Linux allows, and at most
    /// [`cq_entries`](Self::cq_entries). Default: 4096.
    ///
    /// An operation submitted when the SQ is full submits the queue inline
    /// first, so a larger SQ means fewer of those submits.
    ///
    /// Left at the default, launch may lower it, with
    /// [`cq_entries`](Self::cq_entries), when `RLIMIT_MEMLOCK` is too low for
    /// the default rings. A value set here is kept.
    pub fn sq_entries(mut self, n: u32) -> Self {
        self.config.sq_entries = n;
        self.config.sizes_set.sq_entries = true;
        self
    }

    /// Set the number of CQ entries (used by the io_uring driver, and by the
    /// portable driver in a `ringline_uring_backend` build). Must be a power
    /// of 2, at least [`sq_entries`](Self::sq_entries) and at most 65536, the
    /// largest completion queue Linux allows. Default: 65536.
    ///
    /// Completions that do not fit in the CQ wait in a kernel overflow list,
    /// which the kernel allocates as they arrive. When that allocation fails,
    /// the completion is dropped and the operation it belonged to never
    /// completes; the `ring` metrics count both (`cq_overflow`,
    /// `cqe_dropped`). A large CQ keeps completions out of that list.
    ///
    /// Each CQ entry is 32 bytes, so the default CQ is 2 MiB per worker. Linux
    /// 6.14 to 7.2, except 7.2.y from 7.2.11 and 6.18.y from 6.18.58, charge
    /// each ring to `RLIMIT_MEMLOCK`, summed over every process of the user.
    /// Launch tests the running kernel when the charge decides whether the
    /// rings fit. Launch raises the soft limit when the hard limit allows. When
    /// the hard limit is too low for the workers' rings and this is left at the
    /// default, launch halves it until the rings fit, down to 1024 entries, and
    /// lowers the [`sq_entries`](Self::sq_entries) and
    /// [`max_connections`](Self::max_connections) left at their defaults in
    /// proportion: a CQ of `c` gives an SQ of `c / 16` and `c * 16000 / 65536`
    /// connections. An `sq_entries` or `max_connections` set on the builder
    /// that a smaller CQ cannot hold in that proportion stops the fit. A fitted
    /// launch logs one line at `warn` naming the sizes, and
    /// [`Runtime::cq_entries`](crate::Runtime::cq_entries) and the related
    /// accessors report them. When nothing fits, launch fails with
    /// [`Error::ResourceLimit`](crate::Error::ResourceLimit). To have launch
    /// fail instead of running at smaller sizes, set `cq_entries` here. When
    /// launch fails, raise the limit, run with `CAP_IPC_LOCK`, or set a smaller
    /// `cq_entries`.
    ///
    /// Before Linux 6.10 the kernel allocates the CQ and its ring header as
    /// one physically contiguous block, 4 MiB at the default, which can fail
    /// with `ENOMEM` on a host whose memory is fragmented; 32768 entries fit
    /// in 2 MiB.
    ///
    /// On Linux 7.0 and 7.1, setting up a ring at 65536 entries was also
    /// measured to fail with `ENOMEM` now and then while the page cache held
    /// most of memory, under no memory limit; none failed at 32768 or below.
    /// Launch retries a ring setup that fails with `ENOMEM` up to four times,
    /// after 10, 20, 40 and 80 ms (at most 150 ms per ring), and then fails
    /// with [`Error::RingSetup`](crate::Error::RingSetup). If launch still
    /// fails this way, set 32768 or less here.
    pub fn cq_entries(mut self, n: u32) -> Self {
        self.config.cq_entries = n;
        self.config.sizes_set.cq_entries = true;
        self
    }

    /// Enable SQPOLL mode (kernel-side submission polling).
    pub fn sqpoll(mut self, enable: bool) -> Self {
        self.config.sqpoll = enable;
        self
    }

    /// Set SQPOLL idle timeout in milliseconds (default: 1000).
    pub fn sqpoll_idle_ms(mut self, ms: u32) -> Self {
        self.config.sqpoll_idle_ms = ms;
        self
    }

    /// Pin worker `i`'s SQPOLL kernel thread to logical CPU `cpu + i`. Only
    /// used with [`sqpoll`](Self::sqpoll).
    ///
    /// Every worker has its own ring and so its own SQ thread. The CPUs are
    /// logical CPU ids, as `sched_setaffinity(2)` numbers them, with no
    /// mapping to physical cores. With one worker the SQ thread is on `cpu`
    /// itself. [`sqpoll_cpus`](Self::sqpoll_cpus) places each worker's SQ
    /// thread from a list instead; of the two, the last one called applies.
    ///
    /// The kernel refuses, with `EINVAL`, a CPU at or beyond its CPU count or
    /// offline, and on recent kernels a CPU outside the process's cpuset
    /// (versions in `docs/worker-startup-errors-design.md`).
    /// [`launch`](crate::RinglineBuilder::launch) then fails with
    /// [`Error::RingSetup`](crate::Error::RingSetup) naming the worker and
    /// the CPU. `build()` does not check the CPU, since the worker count can
    /// be left to launch.
    pub fn sqpoll_cpu(mut self, cpu: u32) -> Self {
        self.config.sqpoll_cpu = Some(SqpollCpus::Base(cpu));
        self
    }

    /// Pin worker `i`'s SQPOLL kernel thread to logical CPU `cpus[i]`. Only
    /// used with [`sqpoll`](Self::sqpoll).
    ///
    /// The list needs one entry per worker: with `sqpoll(true)`,
    /// [`launch`](crate::RinglineBuilder::launch) fails with
    /// [`Error::RingSetup`](crate::Error::RingSetup) when its length differs
    /// from the worker count. With [`workers`](Self::workers) left at 0, launch
    /// starts [`physical_core_count()`](crate::physical_core_count) workers,
    /// so size the list from that. Entries may repeat, so several SQ
    /// threads can share one housekeeping CPU. Of this and
    /// [`sqpoll_cpu`](Self::sqpoll_cpu), the last one called applies. The
    /// kernel checks each CPU as `sqpoll_cpu` describes.
    pub fn sqpoll_cpus(mut self, cpus: &[u32]) -> Self {
        self.config.sqpoll_cpu = Some(SqpollCpus::List(cpus.to_vec()));
        self
    }

    /// Cap the threads in each worker's bounded io-wq pool. Default 0, which
    /// leaves the kernel's limit, `min(sq_entries, 4 × online CPUs)`. A cap
    /// only lowers that limit: where the kernel's limit is already lower, it
    /// is left as it is.
    ///
    /// The bounded pool runs the worker's file and path operations that the
    /// kernel does not complete inline (`fs::fsync`, `fs::stat` and others),
    /// and, before Linux 6.13, the `shutdown` sent ahead of each connection
    /// close. Past the cap, work waits for a free thread, so a lower cap
    /// delays those closes further. With 32 write-and-`fsync` loops on one
    /// worker, measured on Linux 6.12 on a 16-vCPU host, where the kernel
    /// limit is 64, a cap of 16 raised the median wait for a closed
    /// connection's EOF from 0.21 ms to 11.6 ms. On every kernel,
    /// [`shutdown_write`](crate::SendHalf::shutdown_write) sends a `shutdown`
    /// that runs on this pool, and a close issued before it finishes waits
    /// for it. See the
    /// [`fs` module docs](crate::fs#blocking-file-io-and-connection-closes-io_uring).
    /// Applies to the io_uring driver, and to the portable driver in a
    /// `--cfg ringline_uring_backend` build, whose ring is set up the same
    /// way. That build calls `shutdown(2)` on the worker thread, on a descriptor
    /// installed for the call, so there the cap bounds the file and path
    /// operations, and a `shutdown` only when that descriptor could not be
    /// installed. A build in which the
    /// portable driver runs on mio itself ignores it.
    pub fn iowq_max_workers(mut self, n: u32) -> Self {
        self.config.iowq_max_workers = n;
        self
    }

    // ── Buffer settings ──────────────────────────────────────────────

    /// Set the capacity a connection's recv accumulator is allocated with when
    /// its first data arrives. A connection slot holds no accumulator
    /// allocation until then, and none again after the connection closes.
    /// A plaintext connection is allocated its buffer when its first read
    /// arms a receive, at the size
    /// [`recv_direct_region`](Self::recv_direct_region) gives; that method
    /// says when this capacity is used instead. Defaults to 4 KiB.
    pub fn recv_accumulator_capacity(mut self, n: usize) -> Self {
        self.config.recv_accumulator_capacity = n;
        self
    }

    /// Set the upper bound on a single per-connection recv accumulator.
    /// The connection is closed if the cap is exceeded, and a reader parked
    /// on `with_data_result` then gets `io::ErrorKind::QuotaExceeded`, on
    /// plaintext and TLS connections alike. Defaults to 1 GiB;
    /// `usize::MAX` disables the cap. Must be at least 1.
    ///
    /// The cap also bounds what a parser's
    /// [`ParseResult::NeedAtLeast`](crate::ParseResult::NeedAtLeast)
    /// requests; the buffer allocated for it is rounded up to an allocation
    /// size and can be larger than the cap. With the cap disabled the request
    /// is not bounded: a value above `isize::MAX` panics, which on mio ends
    /// the worker, and a value the allocator cannot satisfy aborts the
    /// process.
    ///
    /// Servers accepting data from untrusted peers should set this to
    /// 4–16× the typical request size. The parser must be able to see a
    /// complete message within the cap: protocol clients that parse whole
    /// replies from the accumulator (e.g. `ringline-redis`) need it larger
    /// than the largest reply they expect.
    pub fn recv_accumulator_max(mut self, n: usize) -> Self {
        self.config.recv_accumulator_max = n;
        self
    }

    /// Set the size of the buffer that a plaintext connection (accepted, or
    /// from [`connect`](crate::connect) or
    /// [`connect_unix`](crate::connect_unix)) receives into when it has
    /// nothing buffered. From its first receive, an idle
    /// connection of that kind holds a buffer of this size, or of
    /// [`recv_accumulator_capacity`](Self::recv_accumulator_capacity) if
    /// that is larger and at most twice this. A message that does not fit borrows a larger
    /// buffer from the worker (see
    /// [`recv_direct_pool_max`](Self::recv_direct_pool_max)), and the bytes
    /// already received for it, at most this many, are copied into it. On
    /// both backends a TLS connection receives up to this many bytes of
    /// ciphertext at a time. Defaults to 32 KiB; must be at least 1.
    pub fn recv_direct_region(mut self, n: usize) -> Self {
        self.config.recv_direct_region = n;
        self
    }

    /// Arm a parked reader's receive on a plaintext connection after the
    /// worker's next wait returns, instead of in the same submission as the
    /// sends the task queued before parking.
    ///
    /// A receive submitted before the peer's next bytes arrive finds the
    /// socket empty, and the kernel arms a poll and completes the receive
    /// later from task work. Submitted after the wait, the receive more often
    /// finds the bytes already queued and completes inline. On a two-machine
    /// echo benchmark (512 connections, 256-byte messages, 8 workers), server
    /// CPU per operation fell from 21.11 to 19.10 µs in closed loop. At 200k
    /// and 400k operations per second offered it did not fall, and syscalls
    /// per operation at 200k rose from 0.81-0.85 to 0.96-0.99.
    ///
    /// Deferring is skipped when the wait would block: if no completion is
    /// ready and the kernel holds no task work, the worker arms the deferred
    /// receives first and the blocking wait submits them. To tell, the ring
    /// is set up with `IORING_SETUP_TASKRUN_FLAG`. Under
    /// [`sqpoll`](Self::sqpoll), which cannot use that flag, the worker
    /// always defers and does not block while a deferred receive is waiting.
    ///
    /// Defaults to `false`. The io_uring driver honours it, and so does the
    /// portable driver in a build with `--cfg ringline_uring_backend`, which
    /// runs it on io_uring. A build in which the portable driver runs on mio
    /// itself ignores it.
    pub fn defer_recv_arm(mut self, on: bool) -> Self {
        self.config.defer_recv_arm = on;
        self
    }

    /// Set the most bytes of free buffers each worker keeps for direct
    /// connections to borrow. A direct connection receiving a message larger
    /// than [`recv_direct_region`](Self::recv_direct_region) borrows a buffer
    /// of at least 64 KiB, the smallest free one that fits, and gives it back
    /// when nothing is buffered and no value read from it is alive. When a
    /// buffer given back does not fit under this many bytes, the largest
    /// free buffers larger than it are freed to make room; if that is not
    /// enough, it is freed instead. A buffer larger than this is never kept,
    /// so a workload with values of 100 MiB reuses their buffers only with
    /// this above 100 MiB. Defaults to 16 MiB.
    pub fn recv_direct_pool_max(mut self, bytes: usize) -> Self {
        self.config.recv_direct_pool_max = bytes;
        self
    }

    /// Fault the send copy pool's pages in at worker startup rather than on
    /// first use.
    ///
    /// The pool is allocated zeroed, which means mapped but untouched: every
    /// page is the shared zero page until something writes to it, so the
    /// first send through a slot takes a minor fault. Enabling this walks the
    /// allocation once at startup, on the worker thread that owns it, so the
    /// pages stay local to that worker's NUMA node.
    ///
    /// With it, the pool's pages are resident from startup, so the pool adds
    /// nothing to RSS under load, and a pool the machine cannot back runs out
    /// of memory while the worker starts rather than during a traffic burst
    /// (as an OOM kill, not an error from `launch()`). Without it, the part of the pool no
    /// send touches stays virtual. A `send_pool(1024, 16448)` pool is about
    /// 16 MiB per worker. Startup grows by roughly one pass over the
    /// allocation.
    ///
    /// On Linux, a pool that is not prefaulted is advised `MADV_NOHUGEPAGE`,
    /// so under transparent huge pages `always` a send makes its pages
    /// resident rather than a 2 MiB huge page around them. A prefaulted pool
    /// is resident in full either way and keeps huge pages where the kernel
    /// gives them.
    ///
    /// **Default: false** while the trade is being measured (#416).
    pub fn prefault_buffers(mut self, enabled: bool) -> Self {
        self.config.prefault_buffers = enabled;
        self
    }

    /// Set how much a connection may have outstanding before a forward stops
    /// reading.
    ///
    /// On mio it is the sends queued on the sink of a
    /// [`forward_to_conn`](crate::RecvHalf::forward_to_conn). On io_uring, and
    /// on mio in a `--cfg ringline_uring_backend` build, it is the send slab
    /// entries held by a connection that sends its own receive buffers with
    /// [`forward_recv_buf`](crate::SendHalf::forward_recv_buf), and that cap
    /// applies once the slab is over half used. The source's TCP
    /// receive window then closes, and it reads again once that no longer
    /// holds. Must be `>= 1`.
    ///
    /// The cap is per connection and applies only over half used, so one stuck
    /// peer can take half the slab and each later one `cap` entries:
    /// `1 + (send_slab_slots / 2) / cap` stuck peers on one worker fill it (5
    /// with the defaults). Peers that each hold fewer than `cap` entries are
    /// never held, however many there are. Guarded sends on that worker then
    /// fail with `send slab exhausted`, and further peers are not held, because
    /// they hold no entries.
    ///
    /// Default: 64.
    pub fn forward_hold_cap(mut self, cap: usize) -> Self {
        self.config.forward_hold_cap = cap;
        self
    }

    /// Set how many send slab entries a connection may hold before its
    /// zero-copy sends are refused, once the slab is over half used.
    ///
    /// On io_uring a zero-copy send ([`send_parts`](crate::SendHalf::send_parts)
    /// with a guard, at or above `send_zc_threshold`) holds a slab entry until
    /// the kernel's notification arrives, which is after the peer has
    /// acknowledged the bytes; its [`SendCompletion`](crate::SendCompletion)
    /// settles earlier. A guarded send on a Unix-domain connection holds an
    /// entry until its send completes. A peer that stops reading keeps every
    /// entry its connection holds. Once more than half the slab is in use, a
    /// guarded send on a connection that holds `cap` entries is refused:
    /// [`submit_batch_admitted`](crate::AsyncSendBuilder::submit_batch_admitted)
    /// returns its parts with `WouldBlock`, as for a full slab, and the caller
    /// can send their bytes with a copy send. `submit_batch` and `build`
    /// return `Other` and drop the guards. The check counts the
    /// connection's own entries, so one connection alone is refused once it
    /// holds more than half the slab. Entries of every kind count, including
    /// those of coalesced copy sends and of
    /// [`forward_recv_buf`](crate::SendHalf::forward_recv_buf), which is not
    /// refused at this cap and is bounded by `forward_hold_cap` instead. A
    /// [`forward_to_conn`](crate::RecvHalf::forward_to_conn) whose sink is at
    /// the cap copies its chunk: into the send pool on io_uring, and into the
    /// queued send in a `--cfg ringline_uring_backend` build. A batch counted
    /// below the connection's guard threshold (`send_zc_threshold`, or any
    /// guarded batch once the kernel reported copying one of the connection's
    /// zero-copy sends) that is copied into one pool slot takes no entry and
    /// is not refused at this cap: such sends are bounded by the send pool,
    /// not the slab.
    ///
    /// The cap applies only over half used, so one connection can take half
    /// the slab and each later one `cap` entries: as few as `1 +
    /// (send_slab_slots / 2) / cap` connections whose peers do not read can
    /// fill it (17 with the defaults). After that, a guarded send on any
    /// connection is refused because the slab is full. `usize::MAX` turns the
    /// cap off. A TLS run at the cap is sent with a copying `sendmsg`
    /// ([`tls_send_zc_threshold`](Self::tls_send_zc_threshold)). On mio outside a
    /// `--cfg ringline_uring_backend` build, which has no send slab, the cap
    /// has no effect.
    ///
    /// Default: 16.
    pub fn zero_copy_hold_cap(mut self, cap: usize) -> Self {
        self.config.zero_copy_hold_cap = cap;
        self
    }

    /// Set the number and size of copy-send pool slots.
    ///
    /// On io_uring, every copy send takes slots from the pool. On mio outside a
    /// `--cfg ringline_uring_backend` build, a send takes no slot: `send` and
    /// `send_parts` queue a `Vec`, and the pool bounds only the admission of
    /// [`send_admitted`](crate::SendHalf::send_admitted),
    /// [`send_backpressured`](crate::SendHalf::send_backpressured) and
    /// `submit_batch_admitted` sends, which reserve `ceil(len / slot_size)`
    /// slots (on a TLS connection, enough for the ciphertext bound); in a
    /// `--cfg ringline_uring_backend` build, plaintext `send` data, plaintext
    /// `send_parts` copy parts and TLS records also take pool slots, and a
    /// `send` the pool cannot admit is refused as on io_uring. On both backends the slot size
    /// also caps one `ConnStream` `poll_write`.
    ///
    /// Default: 1024 slots of 16448 bytes. On io_uring and in a
    /// `--cfg ringline_uring_backend` build, one slot is consumed
    /// per chunk of a copy send regardless of how few bytes that chunk holds,
    /// so `count` bounds how many sends can be in flight per worker (in a
    /// `ringline_uring_backend` build, `forward_to_conn` chunks are not
    /// counted), and `slot_size` decides how many slots (and therefore SQEs)
    /// a large send costs.
    ///
    /// On io_uring and in a `--cfg ringline_uring_backend` build, `slot_size`
    /// also sizes TLS records: ciphertext is encrypted into these same slots.
    /// On mio outside `ringline_uring_backend`, records are not written into
    /// slots, but the slot-size check below still applies. One whole
    /// worst-case record is `F + 29` bytes, where `F` is rustls'
    /// `max_fragment_size` minus its 5-byte header (16384 by default) and 29
    /// is the header plus the TLS 1.2 GCM nonce and tag, so 16413 bytes at
    /// the default fragment size. The unbuffered TLS engine (the default)
    /// cannot split a record across slots, so a `slot_size` smaller than one
    /// whole record for any configured TLS config is rejected:
    /// [`ConfigBuilder::build`] checks the server and client configs, and
    /// `launch()` checks each `bind_tls` listener's. The default of 16448
    /// holds one whole record at the default fragment size. With the
    /// `tls-buffered` feature any `slot_size` works with TLS.
    ///
    /// With [`tls_send_zc_threshold`](Self::tls_send_zc_threshold) set, a
    /// zero-copy run keeps its slots until the peer acknowledges its bytes,
    /// and the rule in [`tls_send_zc_threshold`](Self::tls_send_zc_threshold)
    /// keeps those runs to half the pool; size `count` from the slots
    /// zero-copy runs hold: `ringline/tls_zc_pool` gives their mean at a
    /// check, and the pool needs at least twice that (that method's
    /// documentation has measured figures, from 4 repetitions a cell). With
    /// [`tls_send_zc_registered`](Self::tls_send_zc_registered) each slot is
    /// charged to `RLIMIT_MEMLOCK`.
    pub fn send_pool(mut self, count: u16, slot_size: u32) -> Self {
        self.config.send_copy_count = count;
        self.config.send_copy_slot_size = slot_size;
        self
    }

    /// Set the zero-copy guard send threshold in bytes (0 = zero-copy at
    /// every size, until the kernel reports a copy on the connection; see
    /// below).
    ///
    /// Applies on the io_uring driver and in a `--cfg ringline_uring_backend`
    /// build. On mio outside `ringline_uring_backend`, every guard is copied,
    /// so this has no effect.
    ///
    /// Once the kernel reports that it copied one of a connection's zero-copy
    /// sends (`IORING_NOTIF_USAGE_ZC_COPIED`), that connection's guarded
    /// sends are copied into a send-pool slot whatever this threshold, when
    /// one slot can take them, for the rest of the connection;
    /// `ringline/pool` `send_zc_copied` counts such connections. Loopback
    /// reports every send copied. A NIC connection can be reported too when
    /// it submits a zero-copy send before an earlier one's notification has
    /// arrived: on the one rig measured (two Linux 6.12 guests over a bonded
    /// NIC, 16 KiB sends), every connection was, after 8 to 43 zero-copy
    /// sends (257 on one).
    /// [`zero_copy_copied_fallback(false)`](Self::zero_copy_copied_fallback)
    /// keeps zero-copy on such a connection.
    ///
    /// Sends copied this way take send-pool slots, which
    /// [`zero_copy_hold_cap`](Self::zero_copy_hold_cap) does not bound: size
    /// [`send_pool`](Self::send_pool) for them. And while a bounded send
    /// waits for pool capacity on such a connection, a batch of guards that
    /// one slot could take is refused with `Other`, where an unflagged
    /// connection sends it zero-copy ahead of the wait.
    pub fn send_zc_threshold(mut self, bytes: u32) -> Self {
        self.config.send_zc_threshold = bytes;
        self
    }

    /// Whether a connection whose zero-copy send the kernel copied falls back
    /// to copy sends (default `true`).
    ///
    /// With `true`, once the kernel reports that it copied one of a
    /// connection's zero-copy sends (`IORING_NOTIF_USAGE_ZC_COPIED`), that
    /// connection's guarded sends are copied into a send-pool slot when one
    /// slot can take them, and its TLS runs go out as copying `sendmsg`s,
    /// for the rest of the connection (see
    /// [`send_zc_threshold`](Self::send_zc_threshold)). With `false`, such a
    /// report changes nothing: guarded sends at or above
    /// [`send_zc_threshold`](Self::send_zc_threshold) keep going out
    /// zero-copy, `send_zc_threshold(0)` sends every guard zero-copy, and
    /// [`tls_send_zc_threshold`](Self::tls_send_zc_threshold) keeps choosing
    /// how TLS runs go out. `ringline/pool` `send_zc_copied` counts the
    /// connections that reported a copy either way.
    ///
    /// Loopback reports every zero-copy send copied. A NIC connection can be
    /// reported too when it submits a zero-copy send before an earlier one's
    /// notification has arrived, as ringline does when sends are pipelined.
    /// On the one rig measured (two Linux 6.12 guests over a bonded NIC,
    /// 16 KiB sends), about 70% of a probe's notifications reported a copy
    /// when it sent that way, and none did when each send waited for the
    /// previous notification. There the fallback moved every ringline
    /// connection observed to copy sends, after 8 to 43 zero-copy sends (257
    /// on one). `false` keeps such a connection sending zero-copy.
    ///
    /// When `false` pays off. Consider it only in a program whose connections
    /// all leave through a NIC. On a plaintext connection the fallback acts on
    /// a guard send of at least [`send_zc_threshold`](Self::send_zc_threshold)
    /// bytes whose parts together fit one send-pool slot; `false` does not
    /// change a larger one. At the default 16448-byte slot
    /// ([`send_pool`](Self::send_pool)) that covers a 16 KiB guard send and
    /// not one of 32 to 64 KiB, which stays zero-copy either way. The fallback
    /// also acts on TLS runs and on
    /// [`forward_to_conn`](crate::RecvHalf::forward_to_conn) chunks (on the
    /// io_uring driver by the same slot rule, in a
    /// `--cfg ringline_uring_backend` build whatever their size). The figures
    /// below are for plaintext guard sends only.
    ///
    /// On the rig above (1 worker, 8 connections, paced at 1.2 GB/s, a
    /// 66560-byte slot, a 65535-entry slab and no hold cap, 8 rounds a size),
    /// `false` used 10.2% less process CPU per GB at 48 KiB, 9.7% less at
    /// 32 KiB and 3.8% less at 16 KiB; at 64 KiB it used 7.2% less, within the
    /// noise floor. Both settings held the paced rate, so these runs do not
    /// compare maximum throughput.
    ///
    /// The slab it needs. A connection kept zero-copy holds each guard in the
    /// send slab until its notification arrives, after the peer's
    /// acknowledgement. In those runs up to 25,605 guards (at 32 KiB) were
    /// held at once after the first 2 s. Before that, most likely in the first
    /// half second, which was not paced, the whole slab filled and refused
    /// sends in 14 of 16 runs at 16 KiB. The default
    /// [`send_slab_slots`](Self::send_slab_slots) of 512 and
    /// [`zero_copy_hold_cap`](Self::zero_copy_hold_cap) of 16 refuse far
    /// below that, so before turning the fallback off, size the slab for the
    /// peak your senders reach and raise or turn off the cap.
    ///
    /// The loopback cost. ringline does not tell a loopback connection from a
    /// NIC one, and loopback copies every zero-copy send, so `false` can make
    /// a loopback connection slower. With both ends in one guest of that rig
    /// (16 KiB guard sends, unpaced, 1 worker, 8 connections, a 66560-byte
    /// slot, the default slab and hold cap, 4 rounds), `false` used 70.8% more
    /// process CPU per GB, and the default ran at 1.71 times its throughput.
    ///
    /// The measurements are in `docs/journal/2026-12-zc-nic-size-sweep.md`
    /// (RINGLINE-192).
    ///
    /// `false` is also for measuring zero-copy where the kernel copies every
    /// send, such as over loopback.
    ///
    /// Applies on the io_uring driver and in a `--cfg ringline_uring_backend`
    /// build; elsewhere nothing reports a copy, so it has no effect.
    pub fn zero_copy_copied_fallback(mut self, on: bool) -> Self {
        self.config.zero_copy_copied_fallback = on;
        self
    }

    /// Send sealed TLS records zero-copy (`SENDMSG_ZC`) when the run of
    /// send-pool slots queued on a connection holds at least `bytes`; `0`
    /// (the default) turns this off.
    ///
    /// On io_uring a TLS send seals its records into send-pool slots, and
    /// consecutive queued slots go out as one `sendmsg` of up to 32 slots.
    /// A copying `sendmsg` has the kernel copy the ciphertext into socket
    /// buffers. A zero-copy one has the kernel send from the slots instead
    /// of copying them, and holds them until the kernel's notification,
    /// which comes after the peer has acknowledged the bytes, so more of the
    /// pool is in use at once. The kernel still copies on loopback and on a
    /// device without scatter-gather, and can on other NIC connections (see
    /// [`zero_copy_copied_fallback`](Self::zero_copy_copied_fallback)). The
    /// run is still one operation in the connection's send queue, so records
    /// stay in order.
    ///
    /// The threshold applies only to runs of two or more queued slots,
    /// whichever sends the slots came from; a slot sent alone is always
    /// sent with a copying `send`. A run is sent with a
    /// copying `sendmsg` instead when the connection is Unix-domain, when
    /// the connection holds `zero_copy_hold_cap` send slab entries while the
    /// slab is over half used, or when the slots held by zero-copy runs, with
    /// this run's own added, would exceed half the send pool, so that
    /// zero-copy runs waiting for notifications cannot take the pool from
    /// the worker's other sends. Ciphertext queued behind a connection's send
    /// in the kernel, and copying sends, do not count against that half: only
    /// the slots of runs already sent zero-copy, from their push to their
    /// last notification, do. Size [`send_pool`](Self::send_pool) for the
    /// slots zero-copy runs hold; see the measured holdings below.
    /// From Linux 6.15 a zero-copy send is charged to `RLIMIT_MEMLOCK`
    /// while in flight, unless the process has `CAP_IPC_LOCK` in the initial
    /// user namespace; a run that does not fit is sent with copying
    /// `sendmsg`s, one per attempt as room appears, and counted in
    /// `ringline/pool` `send_zc_enomem`.
    ///
    /// Sizing. Measured on EC2 (c8gn.8xlarge, Linux 7.3.4 patched for the
    /// huge-page socket memory charge, which a registered huge-page pool
    /// needs; 4 repetitions a cell) with 4 MiB TLS replies, 32 connections a
    /// worker and 2048 slots, the zero-copy runs held about 450 slots a check
    /// and a run was refused under 0.1% of checks in the steady-state
    /// measurement window.
    ///
    /// On a second testbed (Debian, Linux 7.1, base-page pool, 4 workers, 128
    /// connections, 4 MiB, 2048 slots, 4 repetitions) the zero-copy runs
    /// reached their 1024-slot bound on 15% of checks. Holdings depend on the
    /// platform, so measure them with `ringline/tls_zc_pool`: a pool smaller
    /// than twice the peak holdings refuses some runs, so twice the mean is a
    /// lower bound for sizing. The rule allocates nothing.
    ///
    /// Applies on the io_uring driver (the default Linux build) and in a
    /// `--cfg ringline_uring_backend` build; on mio outside
    /// `ringline_uring_backend`, it has no effect.
    pub fn tls_send_zc_threshold(mut self, bytes: u32) -> Self {
        self.config.tls_send_zc_threshold = bytes;
        self
    }

    /// Register each worker's send pool as a fixed buffer, and send the TLS
    /// zero-copy runs of [`tls_send_zc_threshold`](Self::tls_send_zc_threshold)
    /// as a `SENDMSG_ZC` that names it (`IORING_RECVSEND_FIXED_BUF`), so the
    /// kernel takes the pages from the registration instead of looking up and
    /// pinning them on each send. Default: `false`.
    ///
    /// Takes effect only with a non-zero `tls_send_zc_threshold`,
    /// [`fixed_buffer_sends`](Self::fixed_buffer_sends) on, and
    /// [`max_registered_regions`](Self::max_registered_regions) below
    /// 16384, since the pool takes the slot past the regions'. Launch
    /// runs the fixed-buffer send probe before it checks `RLIMIT_MEMLOCK`.
    /// When the probe did not pass a fixed `SENDMSG_ZC` for the pool's kind
    /// of memory (base pages, or huge pages with
    /// [`tls_send_zc_pool_huge_pages`](Self::tls_send_zc_pool_huge_pages)),
    /// which needs Linux 6.15 or later, launch turns this setting off, logs
    /// the reason at `warn`, and runs go out as the unregistered
    /// `SENDMSG_ZC` they use without it; the pool is then neither registered
    /// nor charged. Launch also turns it off, with a `warn` line, when
    /// `RLIMIT_MEMLOCK`'s hard limit has no room for the probe beside what
    /// the workers need at the default ring sizes.
    ///
    /// Otherwise each worker maps its pool (on base pages: advised
    /// `MADV_NOHUGEPAGE` before anything touches it), registers it, and logs
    /// one line at `info` with the pool's size, whether `/proc/self/smaps`
    /// shows it in base pages, its `AnonHugePages`, and whether runs name
    /// it. If smaps shows the pool in the other kind of memory than the
    /// probe passed, runs do not name it and the line says so.
    ///
    /// The registration pins the whole pool mapping, `count * slot_size`
    /// rounded up to a page per worker (16,842,752 bytes at the default
    /// [`send_pool`](Self::send_pool)), and charges it to `RLIMIT_MEMLOCK`
    /// unless the process has `CAP_IPC_LOCK` in the initial user namespace.
    /// Launch counts it in the limit it raises or reports, as it does for
    /// `registered_regions`.
    ///
    /// Applies on the io_uring driver (the default Linux build) and in a
    /// `--cfg ringline_uring_backend` build, and only when `tls` or
    /// `tls_client` is configured or a listener is bound with
    /// `RinglineBuilder::bind_tls`; on mio outside `ringline_uring_backend`,
    /// and without TLS, it has no effect.
    pub fn tls_send_zc_registered(mut self, on: bool) -> Self {
        self.config.tls_send_zc_registered = on;
        self
    }

    /// Map the registered send pool of
    /// [`tls_send_zc_registered`](Self::tls_send_zc_registered) on 2 MiB
    /// transparent huge pages: 2 MiB-aligned, its length rounded up to
    /// 2 MiB, advised `MADV_HUGEPAGE` and prefaulted before it is
    /// registered. Default: `false` (base pages).
    ///
    /// A fixed send from huge pages is charged to the socket's send buffer
    /// by its offset in the huge page on kernels without the fix described
    /// in `docs/fixed-buffer-sends.md`; the probe measures that charge, and
    /// on such a kernel launch turns `tls_send_zc_registered` off. Whether
    /// the kernel backs the pool with huge pages depends on THP's `enabled`
    /// (`madvise` or `always`) and `defrag` settings and on free memory;
    /// the worker's `info` line gives the pool's `AnonHugePages`. The
    /// memlock charge is the mapping, rounded up to 2 MiB per worker.
    pub fn tls_send_zc_pool_huge_pages(mut self, on: bool) -> Self {
        self.config.tls_send_zc_pool_huge_pages = on;
        self
    }

    /// Whether a send whose parts are all guards in one registered region
    /// names that region's buffer (`IORING_RECVSEND_FIXED_BUF`), so the kernel
    /// does not look up and pin the pages of each send. A send of one guard
    /// goes out as `SEND_ZC`, and a send of several as `SENDMSG_ZC`.
    /// Default: `true`.
    ///
    /// When `true`, a probe of the running kernel decides, once per process.
    /// It runs at the first launch with
    /// [`registered_regions`](Self::registered_regions), the first
    /// [`Runtime::register_region`](crate::Runtime::register_region), or the
    /// first [`Runtime::fixed_buffer_sends`](crate::Runtime::fixed_buffer_sends),
    /// whichever comes first, and that call blocks while it runs. Each kind of
    /// send names the buffer only when the kernel takes the flag on its
    /// opcode (`SEND_ZC` from Linux 6.0, `SENDMSG_ZC` from 6.15) and charges
    /// it to the socket's send buffer the same as the send from plain iovecs.
    /// The probe decides separately for a region in base pages only, which
    /// the kernel charges correctly whether or not it carries the fix to how
    /// sends from huge pages are charged.
    /// [`Runtime::region_fixed_buffer_sends`](crate::Runtime::region_fixed_buffer_sends)
    /// reports the result for a region, and `Runtime::fixed_buffer_sends` the
    /// result for regions not in base pages only.
    ///
    /// The probe's duration has not been measured. Its waits on the sockets
    /// and the ring are bounded at about 165 s in all. Allocating the huge
    /// page can wait for memory compaction, and the checks of its buffers
    /// read `/proc/self/smaps`; neither is bounded. It maps 6 MiB, collapses
    /// a 2 MiB transparent huge page inside it, maps four base pages advised
    /// `MADV_NOHUGEPAGE`, registers both on a ring of its own, and unmaps them
    /// when done; if a send's completion does not arrive, the mappings and the
    /// ring are kept for the life of the process.
    ///
    /// Each launch with this on, until the probe has run, raises the soft
    /// `RLIMIT_MEMLOCK` when it is below what the workers need plus the probe's
    /// charge (2 MiB and four base pages, plus a small ring on a kernel that
    /// charges rings), to that sum if the hard limit allows, whether or not
    /// regions are registered. Processes started afterwards inherit the raised
    /// limit. When the hard limit does not allow it, the probe does not run and
    /// fixed sends stay off.
    ///
    /// With fixed sends on, a guard-only send from a region uses the region's
    /// slot until it completes; see
    /// [`Runtime::unregister_region`](crate::Runtime::unregister_region).
    ///
    /// A send with a copy part, a guard outside a registered region, or
    /// guards in more than one region uses plain iovecs, as does a send on a
    /// Unix-domain connection. A fixed send that the kernel returns short or
    /// refuses with `EAGAIN` is resent from plain iovecs.
    /// The mio backend ignores this setting outside a
    /// `ringline_uring_backend` build.
    pub fn fixed_buffer_sends(mut self, enabled: bool) -> Self {
        self.config.fixed_buffer_sends = enabled;
        self
    }

    /// Set the number of scatter-gather send slab slots.
    ///
    /// Applies on the io_uring driver and in a `--cfg ringline_uring_backend`
    /// build. On mio outside `ringline_uring_backend`, there is no send slab:
    /// the value is validated and otherwise unused there.
    pub fn send_slab_slots(mut self, n: u16) -> Self {
        self.config.send_slab_slots = n;
        self
    }

    /// Set the order in which each worker admits bounded sends
    /// ([`send_admitted`](crate::SendHalf::send_admitted) and
    /// [`send_backpressured`](crate::SendHalf::send_backpressured)) to its
    /// send copy pool.
    ///
    /// A bounded send that does not fit the pool's free slots waits in a FIFO
    /// shared by the worker's connections. Under
    /// [`Strict`](crate::SendAdmissionOrder::Strict) only the oldest waiter
    /// is admitted, so a small send waits behind a large one that does not
    /// fit. Under [`Budget`](crate::SendAdmissionOrder::Budget) a waiter that
    /// fits can be admitted ahead of an older waiter on another connection,
    /// while the slots held by sends admitted that way, with its own, are at
    /// most min(`slots`, P - H) (P the pool's slot count, H the slots the
    /// FIFO's head needs), and only onto a connection with no send queued or
    /// in flight whose last send did not wait for room in the socket. The
    /// sends on one connection are admitted in the order they were made under
    /// either order.
    ///
    /// [`build`](Self::build) refuses `Budget { slots: 0 }`. A `slots` larger
    /// than the pool's slot count admits as the slot count does.
    ///
    /// Default: `Budget { slots: 32 }`.
    pub fn send_admission_order(mut self, order: crate::SendAdmissionOrder) -> Self {
        self.config.send_admission_order = order;
        self
    }

    // ── Task/timer settings ──────────────────────────────────────────

    /// Set the maximum number of standalone async tasks per worker. Default:
    /// 256.
    ///
    /// A spawn on a full slab fails with
    /// [`WouldBlock`](std::io::ErrorKind::WouldBlock), and the
    /// `standalone_tasks_exhausted` pool counter records it. A slot frees when a
    /// task on the worker finishes, and nothing signals that.
    pub fn standalone_task_capacity(mut self, n: u32) -> Self {
        self.config.standalone_task_capacity = n;
        self
    }

    // ── Timing settings ──────────────────────────────────────────────

    /// Set the tick interval in microseconds: the longest a worker waits for
    /// I/O before calling [`on_tick`](crate::AsyncEventHandler::on_tick)
    /// again (default 10,000, 10 ms). 0 = no tick: the wait ends only at a
    /// completion, a cross-thread wake, or the worker's earliest timer or
    /// deadline. Timers fire at their own deadlines whatever this is. Both
    /// backends honour it.
    ///
    /// On io_uring the tick also sets how often a worker publishes its
    /// connection count to the other workers, which merged accept mode reads
    /// to place connections. On an idle worker it sets how long work
    /// deferred by a full submission queue or a full peer channel waits for
    /// its retry: one tick for the eventfd read that carries cross-thread
    /// wakes, and four ticks for a Close or `shutdown`.
    /// Sends, receive arms and hangup polls the ring refused are retried on
    /// the push-retry backoff (50 µs doubling to 10 ms) whatever the tick
    /// is. An idle worker
    /// wakes once per tick: at 1 ms one pinned worker used 3.5% of a core,
    /// and at 10 ms 0.5% (Linux 6.12 VM).
    pub fn tick_timeout_us(mut self, us: u64) -> Self {
        self.config.tick_timeout_us = us;
        self
    }

    /// Set the deadline-based flush interval in microseconds. 0 = disabled.
    /// Default 100.
    ///
    /// While a worker handles the completions one wait returned, it reads
    /// the clock every 16 completions and, once this interval has passed
    /// since the wait returned or since its last such flush, submits the
    /// SQEs queued so far without waiting, so they reach the kernel before
    /// the batch ends. The portable driver on io_uring
    /// (`ringline_uring_backend`) also submits the connections' queued sends
    /// first. Ignored under [`sqpoll`](Self::sqpoll), where the kernel's
    /// thread submits, and on `MioBackend` and the Ringkern build, which
    /// start operations only in their wait or poll.
    pub fn flush_interval_us(mut self, us: u64) -> Self {
        self.config.flush_interval_us = us;
        self
    }

    // ── UDP settings ─────────────────────────────────────────────────

    /// Add a UDP bind address. Can be called multiple times. A zero port
    /// behaves as in [`RinglineBuilder::bind_udp`](crate::RinglineBuilder::bind_udp).
    pub fn udp_bind(mut self, addr: SocketAddr) -> Self {
        self.config.udp_bind.push(addr);
        self.config.udp_connect_peers.push(None);
        self
    }

    /// Add a UDP bind address that is then `connect(2)`ed to `peer`. The
    /// kernel filters incoming datagrams to `peer`, on both backends. On
    /// io_uring a send to `peer` without GSO segmentation also uses a plain
    /// `send` instead of `sendmsg`.
    ///
    /// `launch` returns an error if `connect(2)` fails, for example when
    /// `peer` is in a different address family from `local`. A `send_to` an
    /// address other than `peer` is sent on Linux; on macOS it fails with
    /// `EISCONN`.
    ///
    /// A zero local port behaves as in
    /// [`RinglineBuilder::bind_udp_connected`](crate::RinglineBuilder::bind_udp_connected).
    pub fn udp_bind_connected(mut self, local: SocketAddr, peer: SocketAddr) -> Self {
        self.config.udp_bind.push(local);
        self.config.udp_connect_peers.push(Some(peer));
        self
    }

    /// Set the number of concurrent in-flight UDP sends per socket.
    pub fn udp_send_slots(mut self, n: u16) -> Self {
        self.config.udp_send_slots = n;
        self
    }

    /// Set the UDP recv buffer configuration (ring_size, buffer_size).
    /// The `bgid` is left at its default; override it with
    /// [`udp_recv_buffer_bgid`](Self::udp_recv_buffer_bgid).
    ///
    /// On io_uring and in a `--cfg ringline_uring_backend` build, every bound
    /// UDP socket has a ring of its own on each worker, so memory use is
    /// `ring_size * buffer_size` per socket and worker. A process binding many
    /// sockets should choose a small ring. On a kernel that charges rings
    /// (Linux 6.14 to 7.2, except 7.2.y from 7.2.11 and 6.18.y from 6.18.58)
    /// each ring also charges at least one page to `RLIMIT_MEMLOCK`.
    pub fn udp_recv_buffer(mut self, ring_size: u16, buffer_size: u32) -> Self {
        self.config.udp_recv_buffer.ring_size = ring_size;
        self.config.udp_recv_buffer.buffer_size = buffer_size;
        self
    }

    /// Set the UDP recv buffer group ID (bgid) of the first bound socket.
    /// Socket `n` uses `bgid + n`, and the last must fit in `u16`.
    pub fn udp_recv_buffer_bgid(mut self, bgid: u16) -> Self {
        self.config.udp_recv_buffer.bgid = bgid;
        self
    }

    /// Set the per-UDP-socket recv queue capacity.
    ///
    /// Datagrams that arrive while the queue is full are dropped and
    /// counted in `udp::DATAGRAMS_DROPPED`. Default: 1024.
    ///
    /// On the io_uring backend and in a `--cfg ringline_uring_backend` build,
    /// each queued datagram pins one provided ring buffer until it is
    /// consumed, so the effective capacity is clamped to `udp_recv_buffer`
    /// ring_size. At that depth the socket stops reading: later datagrams wait
    /// in its kernel receive buffer and the kernel drops what does not fit,
    /// which this counter does not see. On mio outside `ringline_uring_backend`,
    /// datagrams are copied into owned buffers and the full configured depth
    /// is honored.
    pub fn udp_recv_queue_capacity(mut self, capacity: usize) -> Self {
        self.config.udp_recv_queue_capacity = capacity;
        self
    }

    /// Enable UDP GRO on bound UDP sockets. Remember
    /// to size `udp_recv_buffer` to hold a full coalesced datagram (~64 KiB).
    pub fn udp_gro(mut self, enabled: bool) -> Self {
        self.config.udp_gro = enabled;
        self
    }

    // ── Optional subsystems ──────────────────────────────────────────

    /// Enable NVMe passthrough (on io_uring, and on the portable driver in a
    /// `ringline_uring_backend` build). On those builds each worker reserves
    /// `max_devices` fixed-file slots and allocates its device table and
    /// command slab; on mio (without `ringline_uring_backend`) and Ringkern
    /// the config is accepted and every NVMe call fails with `Unsupported`
    /// (`nvme_read` and `nvme_write` resolve to it).
    pub fn nvme(mut self, config: crate::nvme::NvmeConfig) -> Self {
        self.config.nvme = Some(config);
        self
    }

    /// Enable direct I/O ([`crate::direct_io`]), with its own file table and
    /// command slab sized by `config`. On io_uring each worker reserves
    /// `max_files` fixed-file slots for it; on mio its operations run on the
    /// disk-I/O pool (with the `ringkern` feature on Hermit, reads and writes
    /// on a block device run on Ringkern's completion ring; in a
    /// `ringline_uring_backend` build all direct I/O operations run on the
    /// worker's ring).
    pub fn direct_io(mut self, config: crate::direct_io::DirectIoConfig) -> Self {
        self.config.direct_io = Some(config);
        self
    }

    /// Configure filesystem I/O, which is on by default with
    /// `FsConfig::default()`. On io_uring each worker reserves `max_files`
    /// fixed-file slots and allocates its file table and command slab; on
    /// mio the operations run on the disk-I/O pool (with the `ringkern`
    /// feature on Hermit, reads and writes on a block device on Ringkern's
    /// completion ring; in a `ringline_uring_backend` build all filesystem
    /// operations run on the worker's ring), at most
    /// [`max_commands_in_flight`](crate::fs::FsConfig::max_commands_in_flight)
    /// in flight. [`no_fs`](Self::no_fs) turns it off.
    pub fn fs(mut self, config: crate::fs::FsConfig) -> Self {
        self.config.fs = Some(config);
        self
    }

    /// Disable filesystem I/O support entirely.
    ///
    /// `fs` defaults to enabled (unlike `nvme` and `direct_io`), so its
    /// per-worker file table and command slab are otherwise always
    /// allocated. Workloads that never touch [`crate::fs`] can reclaim
    /// that footprint; fs operations will then fail with "filesystem I/O
    /// not configured".
    pub fn no_fs(mut self) -> Self {
        self.config.fs = None;
        self
    }

    /// Set the number of DNS resolver threads. 0 = disabled.
    pub fn resolver_threads(mut self, threads: usize) -> Self {
        self.config.resolver_threads = threads;
        self
    }

    /// Set the number of process spawner threads. 0 = disabled.
    pub fn spawner_threads(mut self, threads: usize) -> Self {
        self.config.spawner_threads = threads;
        self
    }

    /// Set the number of blocking threads. 0 = disabled.
    pub fn blocking_threads(mut self, threads: usize) -> Self {
        self.config.blocking_threads = threads;
        self
    }

    /// Set the number of disk I/O threads per worker (mio backend only): each
    /// worker with fs or direct I/O configured runs its own pool, so a runtime
    /// runs `workers × threads` of them, named `rl-disk-<worker>-<thread>`.
    ///
    /// 0 means no pool: on the mio backend (outside `ringline_uring_backend`)
    /// `build()` then fails while `fs` (on by default; see
    /// [`no_fs`](Self::no_fs)) or `direct_io` is set. On io_uring and
    /// `ringline_uring_backend` the value is accepted and unused.
    pub fn disk_io_threads(mut self, threads: usize) -> Self {
        self.config.disk_io_threads = threads;
        self
    }

    /// Set TLS server configuration.
    pub fn tls(mut self, config: TlsConfig) -> Self {
        self.config.tls = Some(config);
        self
    }

    /// How long a TLS handshake may take before the connection is closed.
    ///
    /// An inbound connection's timeout starts when its worker registers it,
    /// and an outbound one's when its TCP connect completes. A connection
    /// whose handshake has not completed by then is closed, and an outbound
    /// `connect(..).tls(..)` resolves
    /// [`TimedOut`](std::io::ErrorKind::TimedOut). No task holds an inbound
    /// connection before its handshake completes, so a peer that keeps the
    /// socket open and sends nothing would otherwise hold it until the worker
    /// exits.
    /// [`metrics::conn::TLS_HANDSHAKE_TIMEOUT`](crate::metrics::conn::TLS_HANDSHAKE_TIMEOUT)
    /// counts the closes. [`TcpConnect::timeout`] covers the TCP connect
    /// only.
    ///
    /// Must be greater than zero and at most 60 s. Default: 10 s.
    ///
    /// [`TcpConnect::timeout`]: crate::TcpConnect::timeout
    pub fn tls_handshake_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.config.tls_handshake_timeout = timeout;
        self
    }

    /// Set TLS client configuration for outbound connections.
    pub fn tls_client(mut self, config: TlsClientConfig) -> Self {
        self.config.tls_client = Some(config);
        self
    }

    // ── Memory regions ───────────────────────────────────────────────

    /// Set the user-registered memory regions occupying the initial
    /// registered-buffer slots.
    pub fn registered_regions(mut self, regions: Vec<MemoryRegion>) -> Self {
        self.config.registered_regions = regions;
        self
    }

    /// Set the maximum number of fixed-buffer slots to reserve. Must be
    /// `>= registered_regions.len()` and at most 16384, the most slots
    /// io_uring's registered-buffer table has; `build()` refuses a larger
    /// value on every backend. The registered send pool
    /// ([`tls_send_zc_registered`](Self::tls_send_zc_registered)) uses one
    /// more slot, so it is registered only when this is below 16384. The
    /// io_uring test `sparse_buffer_table_limit_is_16384` registers 16384
    /// slots (accepted) and 16385 (`EINVAL`) on Linux 6.12 and 7.3.4.
    /// Default: 64.
    pub fn max_registered_regions(mut self, n: u16) -> Self {
        self.config.max_registered_regions = n;
        self
    }

    // ── Terminal ─────────────────────────────────────────────────────

    /// Validate and build the final [`Config`].
    pub fn build(self) -> Result<Config, crate::error::Error> {
        self.config.validate()?;
        Ok(self.config)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sqpoll_cpu_offsets_each_worker_by_its_index() {
        let cpus = super::sq_thread_cpus(Some(&super::SqpollCpus::Base(4)), 3).unwrap();
        assert_eq!(cpus, [Some(4), Some(5), Some(6)]);
    }

    #[test]
    fn sqpoll_cpu_past_u32_is_a_launch_error() {
        let err = super::sq_thread_cpus(Some(&super::SqpollCpus::Base(u32::MAX)), 2).unwrap_err();
        assert!(err.to_string().contains("worker 1"), "{err}");
    }

    #[test]
    fn sqpoll_cpus_list_gives_worker_i_entry_i_and_may_repeat() {
        let list = super::SqpollCpus::List(vec![7, 7, 2]);
        let cpus = super::sq_thread_cpus(Some(&list), 3).unwrap();
        assert_eq!(cpus, [Some(7), Some(7), Some(2)]);
    }

    #[test]
    fn sqpoll_cpus_list_of_the_wrong_length_is_a_launch_error() {
        let list = super::SqpollCpus::List(vec![0]);
        let err = super::sq_thread_cpus(Some(&list), 2).unwrap_err();
        assert!(matches!(err, crate::error::Error::RingSetup(_)), "{err:?}");
        assert!(
            err.to_string().contains("sqpoll_cpus has 1 entries"),
            "{err}"
        );
    }

    #[test]
    fn no_sqpoll_cpu_leaves_every_sq_thread_unpinned() {
        assert_eq!(super::sq_thread_cpus(None, 2).unwrap(), [None, None]);
    }

    #[test]
    fn the_last_of_sqpoll_cpu_and_sqpoll_cpus_applies() {
        let c = super::ConfigBuilder::new()
            .sqpoll_cpus(&[1, 2])
            .sqpoll_cpu(5);
        assert_eq!(c.config.sqpoll_cpu, Some(super::SqpollCpus::Base(5)));
        let c = super::ConfigBuilder::new()
            .sqpoll_cpu(5)
            .sqpoll_cpus(&[1, 2]);
        assert_eq!(
            c.config.sqpoll_cpu,
            Some(super::SqpollCpus::List(vec![1, 2]))
        );
    }

    use super::*;
    use std::time::Duration;

    /// Helper: create a Config with a single field override.
    /// Avoids clippy::field_reassign_with_default on the multi-field Config struct.
    fn config_with(f: impl FnOnce(&mut Config)) -> Config {
        let mut c = Config::default();
        f(&mut c);
        c
    }

    /// On mio, `disk_io_threads(0)` with the file subsystems on is refused at
    /// `build()`, since every file operation would fail; with `no_fs` it
    /// builds.
    #[cfg(not(any(has_io_uring, uring_engine_only)))]
    #[test]
    fn disk_io_threads_zero_with_fs_is_rejected_on_mio() {
        let err = ConfigBuilder::new()
            .disk_io_threads(0)
            .build()
            .err()
            .expect("fs is on by default, so no pool to run it on is an error");
        assert!(err.to_string().contains("no_fs"), "{err}");
        let err = ConfigBuilder::new()
            .no_fs()
            .direct_io(crate::direct_io::DirectIoConfig::default())
            .disk_io_threads(0)
            .build()
            .err()
            .expect("direct I/O with no pool is an error");
        assert!(err.to_string().contains("direct_io"), "{err}");
        ConfigBuilder::new()
            .no_fs()
            .disk_io_threads(0)
            .build()
            .expect("no file subsystem needs the pool");
    }

    #[test]
    fn validate_default_config_passes() {
        Config::default()
            .validate()
            .expect("default config should be valid");
    }

    #[test]
    fn loop_diag_defaults_off_and_builder_enables_it() {
        assert!(!Config::default().loop_diag);
        let c = ConfigBuilder::new().loop_diag(true).build().unwrap();
        assert!(c.loop_diag);
    }

    #[test]
    fn default_recv_accumulator_max_is_bounded() {
        // Principle 7: growth that cannot terminate is bounded by default.
        let c = Config::default();
        assert_eq!(c.recv_accumulator_max, 1024 * 1024 * 1024);
    }

    #[test]
    fn validate_recv_accumulator_max_zero_rejected() {
        assert!(
            config_with(|c| c.recv_accumulator_max = 0)
                .validate()
                .is_err()
        );
        assert!(
            config_with(|c| c.recv_accumulator_max = 1)
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn tls_handshake_timeout_defaults_to_10_s() {
        let config = ConfigBuilder::new().build().expect("default config");
        assert_eq!(config.tls_handshake_timeout, Duration::from_secs(10));
    }

    #[test]
    fn tls_handshake_timeout_is_bounded() {
        let build = |t| ConfigBuilder::new().tls_handshake_timeout(t).build();
        assert!(build(Duration::ZERO).is_err());
        assert!(build(Duration::from_nanos(1)).is_ok());
        assert!(build(Duration::from_secs(60)).is_ok());
        assert!(build(Duration::from_secs(60) + Duration::from_nanos(1)).is_err());
    }

    #[test]
    fn validate_send_slab_slots_zero_rejected() {
        assert!(config_with(|c| c.send_slab_slots = 0).validate().is_err());
    }

    #[test]
    fn validate_zero_copy_hold_cap_zero_rejected() {
        assert!(
            config_with(|c| c.zero_copy_hold_cap = 0)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn validate_accept_queue_capacity_zero_rejected() {
        // bounded(0) is a rendezvous channel, and workers only try_recv.
        assert!(
            config_with(|c| c.accept_queue_capacity = 0)
                .validate()
                .is_err()
        );
    }

    fn udp_config_with(f: impl FnOnce(&mut Config)) -> Config {
        config_with(|c| {
            c.udp_bind = vec!["127.0.0.1:0".parse().unwrap()];
            f(c);
        })
    }

    #[test]
    fn validate_udp_gro_requires_large_buffer() {
        // Default udp buffer (2048) is far too small for a coalesced datagram.
        let err = udp_config_with(|c| c.udp_gro = true)
            .validate()
            .unwrap_err();
        assert!(format!("{err}").contains("udp_gro"));
    }

    #[test]
    fn validate_udp_gro_accepts_large_buffer() {
        udp_config_with(|c| {
            c.udp_gro = true;
            c.udp_recv_buffer.buffer_size = 1 << 17;
        })
        .validate()
        .expect("udp_gro with a 128 KiB buffer should be valid");
    }

    #[test]
    fn validate_tcp_user_timeout_range() {
        use std::time::Duration;
        let with = |t: Duration| ConfigBuilder::new().tcp_user_timeout(t).build();
        assert!(
            ConfigBuilder::new()
                .build()
                .unwrap()
                .tcp_user_timeout
                .is_none()
        );
        for bad in [
            Duration::ZERO,
            Duration::from_micros(999),
            MAX_TCP_USER_TIMEOUT + Duration::from_millis(1),
        ] {
            let Err(err) = with(bad) else {
                panic!("{bad:?} was accepted");
            };
            assert!(format!("{err}").contains("tcp_user_timeout"), "{bad:?}");
        }
        for good in [Duration::from_millis(1), MAX_TCP_USER_TIMEOUT] {
            let config = with(good).expect("in range");
            assert_eq!(config.tcp_user_timeout, Some(good));
        }
    }

    #[test]
    fn validate_udp_buffer_ceiling_raised() {
        // The ceiling moved from 64 KiB to 256 KiB to accommodate GRO.
        udp_config_with(|c| c.udp_recv_buffer.buffer_size = 1 << 18)
            .validate()
            .expect("256 KiB udp buffer should be accepted");
        assert!(
            udp_config_with(|c| c.udp_recv_buffer.buffer_size = (1 << 18) + 1)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn validate_udp_ring_size_not_power_of_two_rejected() {
        assert!(
            udp_config_with(|c| c.udp_recv_buffer.ring_size = 3)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn validate_udp_buffer_groups_fit_in_u16() {
        let addr: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let groups = |bgid| {
            udp_config_with(|c| {
                c.udp_bind = vec![addr; 3];
                c.udp_recv_buffer.bgid = bgid;
            })
        };
        assert!(groups(u16::MAX - 2).validate().is_ok());
        assert!(groups(u16::MAX - 1).validate().is_err());
    }

    #[test]
    fn validate_sq_entries_not_power_of_two_rejected() {
        assert!(config_with(|c| c.sq_entries = 3).validate().is_err());
    }

    /// Linux refuses an SQ above 32768 entries, a CQ above 65536, and a CQ
    /// smaller than the SQ, with EINVAL (#835, #831).
    #[test]
    fn validate_queue_sizes_past_the_kernel_limits_rejected() {
        assert!(
            config_with(|c| {
                c.sq_entries = 32768;
                c.cq_entries = 65536;
            })
            .validate()
            .is_ok()
        );
        let err = config_with(|c| c.sq_entries = 65536)
            .validate()
            .expect_err("an SQ of 65536 entries");
        assert!(err.to_string().contains("at most 32768"), "{err}");
        let err = config_with(|c| c.cq_entries = 131072)
            .validate()
            .expect_err("a CQ of 131072 entries");
        assert!(err.to_string().contains("at most 65536"), "{err}");
        let err = config_with(|c| {
            c.sq_entries = 1024;
            c.cq_entries = 512;
        })
        .validate()
        .expect_err("a CQ smaller than the SQ");
        assert!(err.to_string().contains("at least sq_entries"), "{err}");
        assert!(config_with(|c| c.cq_entries = 3000).validate().is_err());
    }

    #[test]
    fn the_default_queues_are_4096_and_65536() {
        let config = ConfigBuilder::new().build().expect("defaults are valid");
        assert_eq!((config.sq_entries, config.cq_entries), (4096, 65536));
    }

    #[test]
    fn validate_sq_entries_zero_rejected() {
        assert!(config_with(|c| c.sq_entries = 0).validate().is_err());
    }

    /// `abort` pushes a disconnect, a close lead and the Close as one chain
    /// of three, which the engine refuses on a smaller SQ; 4 is the smallest
    /// power of two that holds it.
    #[test]
    fn validate_sq_entries_below_four_rejected() {
        assert!(config_with(|c| c.sq_entries = 1).validate().is_err());
        assert!(config_with(|c| c.sq_entries = 2).validate().is_err());
        assert!(config_with(|c| c.sq_entries = 4).validate().is_ok());
    }

    #[test]
    fn validate_max_connections_zero_rejected() {
        assert!(config_with(|c| c.max_connections = 0).validate().is_err());
    }

    #[test]
    fn validate_max_connections_too_large_rejected() {
        assert!(
            config_with(|c| c.max_connections = 1 << 24)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn validate_send_copy_slot_size_zero_rejected() {
        assert!(
            config_with(|c| c.send_copy_slot_size = 0)
                .validate()
                .is_err()
        );
    }

    /// The send pool is registered only with TLS configured: a plaintext
    /// runtime with the same options registers and charges nothing.
    #[test]
    fn the_send_pool_is_registered_only_with_tls() {
        let base = || {
            ConfigBuilder::new()
                .tls_send_zc_threshold(65536)
                .tls_send_zc_registered(true)
        };
        let plain = base().build().unwrap();
        assert!(!plain.registers_send_pool());
        let client = base()
            .tls_client(TlsClientConfig::builder().build().unwrap())
            .build()
            .unwrap();
        assert_eq!(
            client.registers_send_pool(),
            cfg!(any(has_io_uring, uring_engine_only))
        );
        let server = base().tls(tls_server_config(None)).build().unwrap();
        assert_eq!(
            server.registers_send_pool(),
            cfg!(any(has_io_uring, uring_engine_only))
        );
        // TLS only on a listener bound with `bind_tls` (RINGLINE-65: before
        // this, such a server never registered the pool).
        let mut listener = base().build().unwrap();
        listener.listener_tls = vec![None, Some(tls_server_config(None))];
        assert_eq!(
            listener.registers_send_pool(),
            cfg!(any(has_io_uring, uring_engine_only))
        );
        listener.listener_tls = vec![None];
        assert!(!listener.registers_send_pool());
    }

    #[test]
    fn max_registered_regions_is_bounded_by_the_kernel_table() {
        assert!(
            ConfigBuilder::new()
                .max_registered_regions(16384)
                .build()
                .is_ok()
        );
        let err = ConfigBuilder::new()
            .max_registered_regions(16385)
            .build()
            .err()
            .expect("16385 is refused")
            .to_string();
        assert!(err.contains("max_registered_regions (16385)"), "{err}");
        assert!(err.contains("16384"), "{err}");
        let tls = |n| {
            ConfigBuilder::new()
                .tls_send_zc_threshold(65536)
                .tls_send_zc_registered(true)
                .tls(tls_server_config(None))
                .max_registered_regions(n)
                .build()
                .unwrap()
        };
        assert!(!tls(16384).registers_send_pool());
        assert_eq!(
            tls(16383).registers_send_pool(),
            cfg!(any(has_io_uring, uring_engine_only))
        );
    }

    /// A TLS server config with `max_fragment_size` pinned, for the slot-size
    /// checks below. The certificate is irrelevant to validation — only the
    /// fragment size is read.
    #[cfg(test)]
    fn tls_server_config(max_fragment_size: Option<usize>) -> TlsConfig {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = ringline_tls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let cert_der = ringline_tls::pki_types::CertificateDer::from(cert.cert);
        let mut builder = TlsConfig::builder().cert(vec![cert_der], key.into());
        if let Some(size) = max_fragment_size {
            builder = builder.max_fragment_size(size);
        }
        builder.build().unwrap()
    }

    // The shipped default holds one whole record at the default fragment
    // size (16448 against F + 29 = 16413).
    #[test]
    fn validate_default_slot_size_accepts_default_tls() {
        config_with(|c| c.tls = Some(tls_server_config(None)))
            .validate()
            .expect("the shipped default must accept TLS");
    }

    // Without TLS the slot size means only "chunking granularity", and a small
    // one is a legitimate tuning choice. Validation must not touch it.
    #[test]
    fn validate_small_slot_size_is_fine_without_tls() {
        config_with(|c| c.send_copy_slot_size = 512)
            .validate()
            .expect("a small slot size is only a TLS concern");
    }

    // On the unbuffered engine the threshold is exactly one whole record:
    // 16413 is accepted and 16412 is not, and the error names the knob and
    // the minimum.
    #[test]
    #[cfg(not(feature = "tls-buffered"))]
    fn validate_rejects_a_slot_below_one_whole_record() {
        config_with(|c| {
            c.tls = Some(tls_server_config(None));
            c.send_copy_slot_size = 16413;
        })
        .validate()
        .expect("16413 holds one whole record");
        let err = config_with(|c| {
            c.tls = Some(tls_server_config(None));
            c.send_copy_slot_size = 16412;
        })
        .validate()
        .expect_err("16412 is one byte short of a whole record");
        let msg = err.to_string();
        assert!(
            msg.contains("send_copy_slot_size") && msg.contains("16413"),
            "the error must name the knob and the minimum: {msg}"
        );
    }

    // The threshold follows the configured fragment size: at a
    // max_fragment_size of 2048 one whole record is 2043 + 29 = 2072 bytes.
    #[test]
    #[cfg(not(feature = "tls-buffered"))]
    fn validate_threshold_follows_max_fragment_size() {
        config_with(|c| {
            c.tls = Some(tls_server_config(Some(2048)));
            c.send_copy_slot_size = 2072;
        })
        .validate()
        .expect("2072 holds one whole 2048-byte-fragment record");
        config_with(|c| {
            c.tls = Some(tls_server_config(Some(2048)));
            c.send_copy_slot_size = 2071;
        })
        .validate()
        .expect_err("2071 is one byte short");
    }

    // At the smallest fragment size rustls accepts (32, so F = 27) one whole
    // record is 56 bytes, under `MIN_ENCRYPT_DST`; the floor applies.
    #[test]
    #[cfg(not(feature = "tls-buffered"))]
    fn validate_applies_the_min_encrypt_dst_floor() {
        config_with(|c| {
            c.tls = Some(tls_server_config(Some(32)));
            c.send_copy_slot_size = 63;
        })
        .validate()
        .expect_err("63 is below MIN_ENCRYPT_DST");
        config_with(|c| {
            c.tls = Some(tls_server_config(Some(32)));
            c.send_copy_slot_size = 64;
        })
        .validate()
        .expect("64 is MIN_ENCRYPT_DST and holds a 56-byte record");
    }

    // The buffered engine packs records across slots, so any slot works.
    #[test]
    #[cfg(feature = "tls-buffered")]
    fn validate_accepts_a_small_slot_with_buffered_tls() {
        config_with(|c| {
            c.tls = Some(tls_server_config(None));
            c.send_copy_slot_size = 32;
        })
        .validate()
        .expect("the buffered engine straddles slots");
    }

    // A client config reaches the same check: outbound TLS connections
    // encrypt through the same pool.
    #[test]
    #[cfg(not(feature = "tls-buffered"))]
    fn validate_checks_the_client_config_too() {
        let client = |max_fragment_size: Option<usize>| {
            let mut builder = TlsClientConfig::builder();
            if let Some(size) = max_fragment_size {
                builder = builder.max_fragment_size(size);
            }
            builder.build().unwrap()
        };
        config_with(|c| {
            c.tls_client = Some(client(None));
            c.send_copy_slot_size = 16384;
        })
        .validate()
        .expect_err("an outbound TLS connection uses the same pool");
        config_with(|c| {
            c.tls_client = Some(client(Some(2048)));
            c.send_copy_slot_size = 4096;
        })
        .validate()
        .expect("4096 holds one whole 2048-byte-fragment record");
    }

    // A `bind_tls` listener's config counts, and the largest fragment size
    // among all configs sets the threshold.
    #[test]
    #[cfg(not(feature = "tls-buffered"))]
    fn validate_checks_listener_configs_too() {
        config_with(|c| {
            c.tls = Some(tls_server_config(Some(2048)));
            c.listener_tls = vec![None, Some(tls_server_config(None))];
            c.send_copy_slot_size = 4096;
        })
        .validate()
        .expect_err("the listener's default fragment size needs 16413");
        config_with(|c| {
            c.listener_tls = vec![Some(tls_server_config(Some(2048)))];
            c.send_copy_slot_size = 4096;
        })
        .validate()
        .expect("4096 holds the listener's whole record");
    }

    // Without TLS there is no floor at all: the slot size is purely a
    // plain-send tuning knob.
    #[test]
    fn validate_tiny_slot_size_is_fine_without_tls() {
        config_with(|c| c.send_copy_slot_size = 32)
            .validate()
            .expect("no TLS, no record to hold");
    }

    #[test]
    fn validate_send_copy_count_zero_rejected() {
        assert!(config_with(|c| c.send_copy_count = 0).validate().is_err());
    }

    /// `Budget` needs at least one slot; any larger budget is accepted,
    /// above the pool's slot count too, and so is `Strict`.
    #[test]
    fn validate_budget_needs_a_slot() {
        let with = |order| config_with(|c| c.send_admission_order = order).validate();
        let budget = |slots| crate::SendAdmissionOrder::Budget { slots };
        let err = with(budget(0)).expect_err("a budget of 0");
        assert!(err.to_string().contains("slots > 0"), "{err}");
        assert!(with(budget(1)).is_ok());
        assert!(with(budget(u16::MAX)).is_ok(), "above the 1024 slots");
        assert!(with(crate::SendAdmissionOrder::Strict).is_ok());
        assert_eq!(
            Config::default().send_admission_order,
            budget(32),
            "the default"
        );
    }

    #[test]
    fn validate_standalone_task_capacity_too_large_rejected() {
        assert!(
            config_with(|c| c.standalone_task_capacity = 1 << 31)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn send_zc_threshold_default() {
        assert_eq!(Config::default().send_zc_threshold, 4096);
    }

    #[test]
    fn send_zc_threshold_builder_zero() {
        let cfg = ConfigBuilder::default()
            .send_zc_threshold(0)
            .build()
            .expect("zero send_zc_threshold should be valid");
        assert_eq!(cfg.send_zc_threshold, 0);
    }

    #[test]
    fn zero_copy_copied_fallback_defaults_on() {
        assert!(Config::default().zero_copy_copied_fallback);
        let cfg = ConfigBuilder::default()
            .zero_copy_copied_fallback(false)
            .build()
            .expect("valid");
        assert!(!cfg.zero_copy_copied_fallback);
    }
}
