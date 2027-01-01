//! ringline — async I/O runtime with io_uring and mio backends.
//!
//! ringline is a thread-per-core I/O framework with two compile-time
//! selectable backends: io_uring (Linux, default) and mio (cross-platform).
//! It provides an async/await API ([`AsyncEventHandler`]) on a single-threaded
//! executor with no work-stealing.
//!
//! # Quick Start
//!
//! ```rust,no_run
//! use ringline::{AsyncEventHandler, Config, Connection, ParseResult, RinglineBuilder};
//!
//! struct Echo;
//!
//! impl AsyncEventHandler for Echo {
//!     fn on_accept(&self, mut conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
//!         async move {
//!             let (mut tx, mut rx) = conn.split();
//!             loop {
//!                 let n = rx.with_data(|data| {
//!                     let _ = tx.send(data);
//!                     ParseResult::Consumed(data.len())
//!                 }).await;
//!                 if n == 0 { break; }
//!             }
//!         }
//!     }
//!     fn create_for_worker(_id: usize) -> Self { Echo }
//! }
//!
//! fn main() -> Result<(), ringline::Error> {
//!     let config = Config::default();
//!     let (_runtime, handles) = RinglineBuilder::new(config)
//!         .bind("127.0.0.1:7878".parse().unwrap())
//!         .launch::<Echo>()?;
//!     for h in handles { h.join().unwrap()?; }
//!     Ok(())
//! }
//! ```
//!
//! # Architecture
//!
//! Ringline uses a thread-per-core model with no cross-thread task migration:
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────┐
//! │                        Application                              │
//! └─────────────────────────────────────────────────────────────────┘
//!                              │
//!                              ▼
//! ┌─────────────────────────────────────────────────────────────────┐
//! │        Acceptor Thread, one per listener (TCP or Unix)          │
//! │  accept4() until EAGAIN, poll -> round-robin to worker channels │
//! └─────────────────────────────────────────────────────────────────┘
//!                              │
//!              ┌───────────────┼───────────────┐
//!              ▼               ▼               ▼
//! ┌─────────────────┐ ┌─────────────────┐ ┌─────────────────┐
//! │  Worker Thread  │ │  Worker Thread  │ │  Worker Thread  │
//! │      (Core 0)   │ │      (Core 1)   │ │      (Core N)   │
//! │                 │ │                 │ │                 │
//! │  ┌───────────┐  │ │  ┌───────────┐  │ │  ┌───────────┐  │
//! │  │ io_uring  │  │ │  │ io_uring  │  │ │  │ io_uring  │  │
//! │  │   Ring    │  │ │  │   Ring    │  │ │  │   Ring    │  │
//! │  └─────┬─────┘  │ │  └─────┬─────┘  │ │  └─────┬─────┘  │
//! │        │        │ │        │        │ │        │        │
//! │  ┌─────▼─────┐  │ │  ┌─────▼─────┐  │ │  ┌─────▼─────┐  │
//! │  │ Executor  │  │ │  │ Executor  │  │ │  │ Executor  │  │
//! │  │ (tasks)   │  │ │  │ (tasks)   │  │ │  │ (tasks)   │  │
//! │  └───────────┘  │ │  └───────────┘  │ │  └───────────┘  │
//! └─────────────────┘ └─────────────────┘ └─────────────────┘
//! ```
//!
//! ## Event Loop (per worker)
//!
//! Each worker runs `AsyncEventLoop::run()`:
//!
//! 1. Block until a CQE arrives or the earliest of the next tick, the earliest
//!    timer and the earliest TLS handshake or close deadline passes
//! 2. `drain_completions()` — decode CQEs via `OpTag` + `UserData`, dispatch to
//!    handlers, then wake the tasks whose timers have passed
//! 3. `collect_wakeups()` — drain thread-local `READY_QUEUE` and the cross-thread wake inbox into executor's ready list
//! 4. `poll_ready_tasks()` — poll all Ready futures (sets `CURRENT_DRIVER` thread-local)
//! 5. `on_tick()` — call handler's sync tick callback
//!
//! ## Key Abstractions
//!
//! - **[`AsyncEventHandler`]** — Users implement this trait. `on_accept(Connection)`
//!   returns a future that runs for the connection's lifetime.
//!
//! - **[`Connection`]** — An owned connection, from `on_accept` or [`connect`].
//!   `with_data()`/`with_bytes()` for recv, `send()` for send, and
//!   `split()` for independently borrowable halves. Internally indexes into the driver's
//!   connection table via `(conn_index, generation)`.
//!
//! - **[`RinglineBuilder`]** — Builder for launching workers. Call `.bind(addr)`
//!   to enable the acceptor, then `.launch::<Handler>()` to start workers.
//!
//! ## Fire/Recv Pipelining Pattern
//!
//! Protocol clients in the ringline ecosystem (e.g., `ringline_redis::Client`,
//! `ringline_memcache::Client`) support a fire/recv pattern for pipelined
//! request-response without blocking on each individual response:
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────┐
//! │                        Application                              │
//! │                                                                 │
//! │   client.fire_get("key1", 1)?;  ──┐                            │
//! │   client.fire_get("key2", 2)?;  ──┼───→ [send on wire]         │
//! │   client.fire_get("key3", 3)?;  ──┘                            │
//! │                                                                 │
//! │   let r1 = client.recv().await?;  ←── [response 1, user_data=1]│
//! │   let r2 = client.recv().await?;  ←── [response 2, user_data=2]│
//! │   let r3 = client.recv().await?;  ←── [response 3, user_data=3]│
//! │                                                                 │
//! └─────────────────────────────────────────────────────────────────┘
//! ```
//!
//! This overlaps network round trips for higher throughput. See the
//! `ringline_redis` and `ringline_memcache` crates for detailed examples
//! of the fire/recv API.
//!
//! # Platform
//!
//! Requires a 64-bit target.
//!
//! The backend is selected at build time by `build.rs`: a Linux host whose
//! kernel is 6.8+ gets the io_uring backend, everything else gets mio.
//!
//! io_uring backend: Linux 6.8+. Its driver, the io_uring driver, requires
//! io_uring with multishot recv, ring-provided buffers, SendMsgZc, fixed file
//! table support, setsockopt on a fixed file, and fixed-fd install. Launch
//! fails with [`Error::RingSetup`] when the running kernel is older than 6.8,
//! or when the kernel or a seccomp profile refuses `io_uring_setup(2)`, naming
//! the cause (for example the `kernel.io_uring_disabled` sysctl).
//!
//! mio backend (the portable driver): works on Linux and macOS; forced on Linux
//! with the `force-mio` cargo feature (`--features ringline/force-mio` from a
//! dependent crate). NVMe passthrough and zero-copy sends are not available.
//! Filesystem and direct I/O operations run on a dedicated thread pool.
//!
//! The portable driver on io_uring: an opt-in, experimental build. On a
//! Linux 6.8+ host, `RUSTFLAGS="--cfg ringline_uring_backend"` builds the
//! portable driver on io_uring in place of mio, and does not compile the
//! io_uring driver. [`backend`] then returns
//! `Backend::PortableIoUring`. Plaintext zero-copy sends
//! ([`SendHalf::send_parts`], [`AsyncSendBuilder::build`],
//! [`AsyncSendBuilder::submit_batch`],
//! [`AsyncSendBuilder::submit_batch_admitted`],
//! [`SendHalf::zero_copy_capped`], [`ConfigBuilder::send_zc_threshold`],
//! [`ConfigBuilder::send_slab_slots`], [`ConfigBuilder::zero_copy_hold_cap`],
//! [`SendHalf::forward_recv_buf`] of a reader's whole accumulator, bounded
//! by [`ConfigBuilder::forward_hold_cap`], and the chunks of
//! [`RecvHalf::forward_to_conn`] at or above the threshold), TLS zero-copy sends ([`ConfigBuilder::tls_send_zc_threshold`],
//! [`ConfigBuilder::tls_send_zc_registered`],
//! [`ConfigBuilder::tls_send_zc_pool_huge_pages`], sealing TLS records into
//! send-pool slots with mid-pass ring submits after 64 KiB of sealed records,
//! counted in `ringline/ring` `op=submit_mid_pass`), registered memory regions
//! ([`ConfigBuilder::registered_regions`], [`Runtime::register_region`],
//! [`Runtime::unregister_region`]), and fixed-buffer sends from one registered
//! region ([`ConfigBuilder::fixed_buffer_sends`],
//! [`Runtime::fixed_buffer_sends`], [`Runtime::region_fixed_buffer_sends`])
//! work as on the io_uring driver: guarded sends and coalesced TLS ciphertext
//! runs use `SEND_ZC`/`SENDMSG_ZC` (with copying fallback on `-ENOMEM` and on
//! Unix-domain sockets) and hold each guard or send-pool slot until its kernel
//! notification lands. A plaintext [`SendHalf::send`] copies into send-pool
//! slots and is refused when the pool cannot admit the whole buffer, as on
//! the io_uring driver. NVMe passthrough ([`open_nvme_device`],
//! [`close_nvme_device`], [`nvme_lba_size`], [`nvme_read`], [`nvme_write`],
//! [`nvme_flush`]) runs through `IORING_OP_URING_CMD` (using
//! `IORING_URING_CMD_FIXED` when a buffer names a registered region), as on
//! the io_uring driver. `process::Child::wait`,
//! filesystem opens and metadata operations (`open`/`create`, `direct_io::open`,
//! `stat`/`symlink_metadata`, `rename`, `remove`, `mkdir`), `fsync`, and file
//! reads and writes run on the ring, using `READ_FIXED` and `WRITE_FIXED` when
//! their buffer names a registered region (capping single-call transfer lengths
//! at 0x7fff_f000 bytes as Linux does); no disk-I/O thread pool is started. UDP sockets use multishot `RECVMSG` with per-socket
//! provided buffer rings (preserving `UDP_GRO` segment boundaries and
//! `MSG_TRUNC` dropping on both connected and unconnected sockets) and
//! asynchronous datagram sends with up to [`ConfigBuilder::udp_send_slots`]
//! operations in flight per socket and `UDP_SEGMENT` GSO, so
//! [`supports`]`(`[`Capability::UdpSendSlots`]`)` and
//! [`supports`]`(`[`Capability::UdpRecvBufferRing`]`)` return `true`. Launch
//! checks the kernel version and `RLIMIT_MEMLOCK` (for each worker's ring,
//! configured regions, registered TLS send pool when enabled, and UDP provided
//! buffer rings) and runs the fixed-buffer send probe as the io_uring driver
//! does.
//!
//! The portable driver on Ringkern: an experimental build for Hermit
//! unikernels on Ringkern, a Hermit fork. The `ringkern-backend` feature runs
//! the portable driver on Ringkern's ring2 kernel ring in place of mio, and
//! [`backend`] returns `Backend::Ringkern`. TCP sockets, and reads and writes
//! on the NVMe block device, complete on one ring per worker; fsync runs on
//! the disk-I/O thread pool. UDP is not supported: a UDP bind fails at launch
//! with `Unsupported`. Regions in [`ConfigBuilder::registered_regions`] are
//! registered with each worker's ring at launch, and
//! [`Runtime::register_region`] registers one later. A read or write on the
//! block device from a buffer in a registered region transfers without the
//! kernel driver's bounce buffer. A configured region the kernel refuses is
//! logged and its transfers take the bounce buffer, whereas
//! `register_region` returns the error. Each worker's ring has a slot for
//! every operation the worker can have in flight: 7 per connection in
//! [`ConfigBuilder::max_connections`], plus each enabled fs and direct I/O
//! subsystem's commands in flight and two per file, up to 262,144. Past
//! that, operations other than cancels wait in the backend in submission
//! order for a slot, which an operation queued behind idle receives may
//! never get. Ringkern allocates the slots' state when the ring is set up,
//! so a worker's memory grows with `max_connections`. The build needs a
//! Ringkern kernel built with its `ring2` and `nvme` features, and on
//! x86_64 at or after commit `fd8746355ccffff587c078470efcb4e220a1e268`, to
//! link.
//!
//! TLS on Hermit uses the same aws-lc-rs provider as every other target, and
//! every Hermit build of ringline compiles AWS-LC, since TLS is not
//! optional: it needs clang and newlib's headers for Hermit. Linking AWS-LC
//! needs the pthread functions it calls, newlib's `libc.a` and a kernel that
//! runs `.init_array`. The Hermit section of the `ringline_tls_config` crate
//! docs lists them, with the handshake cost.
//!
//! [`supports`]`(`[`Capability::IoUringWorkers`]`)` is true in the two builds
//! whose workers run on io_uring, the io_uring driver and the portable driver
//! on io_uring. It is false where the portable driver runs on `MioBackend`
//! (for example macOS, `force-mio` builds on Linux, a Linux build host below
//! 6.8, and Hermit without `ringkern-backend`) and on Ringkern. A caller that
//! runs its own io_uring alongside the workers should test that rather than
//! compare [`backend`] with a [`Backend`].
//!
//! In this crate's documentation, "on io_uring", "the io_uring backend" and
//! "io_uring only" mean the io_uring driver, the default Linux build; a
//! statement made for it says nothing about the `ringline_uring_backend`
//! build. "On mio" and "the mio backend" mean the portable driver, in that
//! build too. A statement that holds only where the portable driver runs on
//! mio itself (one about mio's readiness polling, or the system calls it
//! makes) names the `ringline_uring_backend` build as an exception or
//! describes it separately, and so does a statement that does not hold on
//! the Ringkern build.

// A stub-engine build (`RINGLINE_STUB_ENGINE=1`) only checks that the
// driver compiles without `UringEngine`; nothing reads the operations it
// builds.
#![cfg_attr(all(has_io_uring, not(uring_engine)), allow(dead_code))]

// ── Internal modules ────────────────────────────────────────────────────
pub(crate) mod accept;
pub(crate) mod acceptor;
pub(crate) mod accumulator;

/// Internal types re-exported for the crate's own criterion benches.
/// Not public API — no stability guarantees.
#[doc(hidden)]
pub mod bench_internal {
    pub use crate::accumulator::AccumulatorTable;
}

/// The completion-backend contract suite on the Ringkern backend, for a
/// guest application that runs it inside a Ringkern unikernel. The
/// `contract-suite` feature is for backend test harnesses and is outside
/// semver.
#[cfg(all(
    target_os = "hermit",
    feature = "ringkern-backend",
    feature = "contract-suite"
))]
#[doc(hidden)]
pub mod __contract {
    /// Each contract function by name, as a `fn()` that builds a new
    /// harness and runs it, panicking on a failure. The kernel must use its
    /// loopback network device (no NIC driver) and boot with
    /// `ip=127.0.0.1/8`: the harness connects over `127.0.0.1`. Omits [`ringkern_skipped`].
    pub fn ringkern_tests() -> Vec<(&'static str, fn())> {
        crate::backend::portable::ringkern::contract_harness::tests()
    }

    /// The contract functions [`ringkern_tests`] omits: those that need a
    /// datagram socket, which the Ringkern backend refuses.
    pub fn ringkern_skipped() -> &'static [&'static str] {
        crate::backend::completion_backend::contract::DATAGRAM_TESTS
    }
}

pub(crate) mod backend;
pub(crate) mod blocking;
pub mod buf;
#[cfg_attr(not(has_io_uring), allow(dead_code))]
pub(crate) mod buffer;
#[cfg_attr(not(has_io_uring), allow(dead_code))]
pub(crate) mod completion;
pub(crate) mod connection;
pub mod direct_io;
#[cfg(not(has_io_uring))]
pub(crate) mod disk_io_pool;
pub(crate) mod disk_order;
pub(crate) mod driver_ops;
#[cfg_attr(not(has_io_uring), allow(dead_code))]
pub mod fs;
pub(crate) mod handoff;
pub(crate) mod listen_gate;
pub(crate) mod listener_sockets;
#[cfg(any(has_io_uring, uring_engine_only, test))]
pub(crate) mod memlock;
pub mod metrics;
#[cfg_attr(not(any(has_io_uring, uring_engine_only)), allow(dead_code))]
pub mod nvme;
pub mod process;
pub(crate) mod recv;
#[cfg_attr(not(has_io_uring), allow(dead_code))]
pub(crate) mod region_registry;
pub(crate) mod resolver;
#[cfg(target_os = "linux")]
pub(crate) mod reuseport_bpf;
pub(crate) mod runtime;
#[cfg_attr(not(has_io_uring), allow(dead_code))]
pub(crate) mod smaps;
pub(crate) mod spawner;
// Under io_uring the file wrappers and `linger` are unused; they serve the
// mio backend.
#[cfg_attr(has_io_uring, allow(dead_code, unused_imports))]
pub(crate) mod sys;
pub(crate) mod task_panic;
#[cfg_attr(not(has_io_uring), allow(dead_code))]
pub(crate) mod tls;
pub mod topology;
pub(crate) mod wakeup;
pub(crate) mod worker;

// ── Backend detection ───────────────────────────────────────────────────

/// The I/O backend selected at compile time.
///
/// More backends may be added, so a `match` on it needs a wildcard arm. To
/// decide whether a feature is available, use [`supports`] rather than
/// comparing backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Backend {
    /// io_uring backend (Linux 6.8+).
    IoUring,
    /// mio backend (cross-platform fallback).
    Mio,
    /// The portable driver on io_uring: the opt-in build with
    /// `--cfg ringline_uring_backend` (Linux 6.8+). Experimental.
    #[cfg(uring_engine_only)]
    PortableIoUring,
    /// The portable driver on Ringkern's ring2 kernel ring: Hermit with the
    /// `ringkern-backend` feature. Experimental.
    #[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
    Ringkern,
}

impl std::fmt::Display for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Backend::IoUring => f.write_str("io_uring"),
            Backend::Mio => f.write_str("mio"),
            #[cfg(uring_engine_only)]
            Backend::PortableIoUring => f.write_str("portable-io_uring"),
            #[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
            Backend::Ringkern => f.write_str("ringkern"),
        }
    }
}

/// Returns the I/O backend selected at compile time.
pub fn backend() -> Backend {
    #[cfg(has_io_uring)]
    {
        Backend::IoUring
    }
    #[cfg(uring_engine_only)]
    {
        Backend::PortableIoUring
    }
    #[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
    {
        Backend::Ringkern
    }
    #[cfg(not(any(
        has_io_uring,
        uring_engine_only,
        all(target_os = "hermit", feature = "ringkern-backend")
    )))]
    {
        Backend::Mio
    }
}

/// A feature that some backends have and others do not. Ask with
/// [`supports`].
///
/// More capabilities may be added, so a `match` on it needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Capability {
    /// UDP sends go through send slots and complete later.
    ///
    /// When true, [`UdpSendHalf::send_to`] copies the datagram into a slot of
    /// the worker's send copy pool and returns before the kernel sends it. At
    /// most [`udp_send_slots`](ConfigBuilder::udp_send_slots) sends per socket
    /// are in flight. With no free socket slot or pool slot, `send_to` returns
    /// [`UdpSendError::PoolExhausted`], and [`UdpSendHalf::send_ready`]
    /// resolves once a completion frees one. A `send_to` datagram, or a
    /// [`send_to_gso`](UdpSendHalf::send_to_gso) buffer, longer than a UDP
    /// datagram can carry (65,507 bytes to an IPv4 or IPv4-mapped peer,
    /// 65,527 to another IPv6 peer) is refused with [`UdpSendError::Io`] of
    /// `EMSGSIZE`; a shorter one longer than the pool's `slot_size`
    /// ([`send_pool`](ConfigBuilder::send_pool)) is refused with
    /// [`UdpSendError::Io`] of kind `InvalidInput`. A send that fails in the
    /// kernel is reported by a later `send_to` or `send_to_gso`, which returns
    /// it before any of the checks above, or by [`UdpSendHalf::take_error`].
    ///
    /// When false, `send_to` is a synchronous non-blocking send.
    /// `PoolExhausted` means the socket's send buffer is full (`WouldBlock`),
    /// `send_ready` resolves after yielding to the executor once, and the
    /// longest datagram is the kernel's limit.
    UdpSendSlots,
    /// UDP receives land in a ring of fixed-size buffers.
    ///
    /// When true, each bound UDP socket receives into a ring of `ring_size`
    /// buffers of `buffer_size` bytes
    /// ([`udp_recv_buffer`](ConfigBuilder::udp_recv_buffer)). On every bound
    /// socket, a datagram longer than `buffer_size` minus 144 bytes (a 16-byte
    /// receive header and a 128-byte address region), and minus 32 more bytes
    /// for the GRO control message when [`udp_gro`](ConfigBuilder::udp_gro) is
    /// on, is dropped, and the socket keeps receiving. When
    /// [`udp_recv_queue_capacity`](ConfigBuilder::udp_recv_queue_capacity) is
    /// at least `ring_size` and every buffer holds a datagram the task has not
    /// received, further datagrams wait in the socket's kernel receive buffer,
    /// and the kernel drops them when it is full.
    ///
    /// When false, each receive reads into a 64 KiB buffer, so a datagram of
    /// up to 64 KiB arrives whole. `udp_recv_buffer` sets no buffer size,
    /// though [`ConfigBuilder::build`] still validates it.
    UdpRecvBufferRing,
    /// The workers' I/O goes through io_uring on Linux.
    ///
    /// When true, each worker runs its event loop on its own io_uring ring:
    /// it submits its connections' sends, receives and connects, and its file
    /// operations, to that ring and waits on it. This holds for the io_uring
    /// driver and for the portable driver on io_uring
    /// (`--cfg ringline_uring_backend`). Launch refuses a running kernel older
    /// than Linux 6.8, and a kernel setting or seccomp profile that refuses
    /// `io_uring_setup(2)`, with [`Error::RingSetup`], and returns `Ok` only
    /// after every worker has set up its ring. After a launch has returned
    /// `Ok`, a thread with the privileges and seccomp filters the workers had
    /// at launch can set up io_uring rings of its own, for example to submit
    /// its own file writes. The kernel checks each setup, so one made after
    /// the process drops privileges or installs a filter can be refused.
    ///
    /// On a kernel that charges rings to `RLIMIT_MEMLOCK`
    /// ([`ConfigBuilder::cq_entries`] lists the versions), such a ring is
    /// charged too, unless the process holds `CAP_IPC_LOCK` in the initial
    /// user namespace. Launch does not count it when it checks or raises the
    /// limit, so its setup fails with `ENOMEM` when the limit has no room left
    /// for it.
    ///
    /// Before a launch, true does not say that the running kernel permits
    /// io_uring.
    ///
    /// When false, the workers use no io_uring ring: the portable driver on
    /// `MioBackend` (including `force-mio` builds on Linux) and on the
    /// Ringkern backend. It says nothing about whether the kernel would permit
    /// a ring.
    IoUringWorkers,
}

/// Whether this build's backend has `cap`.
///
/// The answer is the same on every call in a process, and computing it opens
/// no ring or socket. Use it to choose a code path or skip a test by
/// the feature it needs, instead of comparing [`backend`] against a
/// [`Backend`].
pub fn supports(cap: Capability) -> bool {
    match cap {
        // Supported on the io_uring driver and on the portable driver running
        // on `UringBackend` (`--cfg ringline_uring_backend`), both of which
        // use per-socket provided buffer rings with multishot `RECVMSG` and
        // copy-pool-backed asynchronous UDP send slots. On `MioBackend`, UDP
        // sends are synchronous and receives read into an owned 64 KiB buffer;
        // on the Ringkern backend there is no UDP at all.
        Capability::UdpSendSlots | Capability::UdpRecvBufferRing => {
            cfg!(any(has_io_uring, uring_engine_only))
        }
        // The io_uring driver, and the portable driver on `UringBackend`.
        // Both launch only after `check_kernel_floor` and a ring setup per
        // worker. `MioBackend` and `RingkernBackend` open no io_uring ring.
        Capability::IoUringWorkers => cfg!(any(has_io_uring, uring_engine_only)),
    }
}

// ── Public modules ──────────────────────────────────────────────────────
pub mod config;
pub mod error;
pub mod guard;
pub mod handler;
pub mod signal;

/// Number of physical CPU cores the process may run on — the default worker
/// thread count. See [`topology::physical_core_count`] for details.
pub use topology::physical_core_count;

// ── Re-exports: Handler types ─────────────────────────────────────────

/// Where connections are accepted.
#[cfg(any(feature = "unstable-accept", test))]
pub use accept::AcceptMode;
/// Peer address for a connection — TCP or Unix domain socket.
pub use connection::PeerAddr;
/// Identifies a connection.
pub use handler::ConnId;
/// Identifies which listener a connection arrived on.
pub use handler::ListenerId;
/// Pre-classified part for scatter-gather sends via `submit_batch`.
pub use handler::SendPart;
/// When the bytes a connection's most recent reader call consumed arrived.
pub use recv::arrival::RecvArrival;
/// Nanoseconds on the clock of [`RecvArrival`]'s times.
pub use recv::arrival::monotonic_ns;

// ── Re-exports: Async API ───────────────────────────────────────────────

/// Error returned by a failed [`RecvHalf::forward_to_conn()`].
pub use error::ForwardError;
/// Error returned by [`try_sleep()`] and [`try_timeout()`] when the timer pool is full.
pub use error::TimerExhausted;
/// Errors returned by UDP send operations.
pub use error::UdpSendError;
/// Opens deferred listeners from any thread.
pub use listen_gate::ListenHandle;
/// Begin listening on a deferred listener, from any code on a ringline worker.
pub use listen_gate::begin_listening;
/// Begin listening on every deferred listener, from any code on a worker.
pub use listen_gate::begin_listening_all;
pub use runtime::TIMER_SLOTS;
/// Trait for async event handlers (one task per connection).
pub use runtime::handler::AsyncEventHandler;
/// Future returned by [`SendHalf::send_admitted()`]: waits for send-pool
/// capacity and resolves once the send is admitted, with a [`SendCompletion`].
pub use runtime::io::Admission;
/// Async scatter-gather send builder.
pub use runtime::io::AsyncSendBuilder;
/// Future returned by [`SendHalf::send_backpressured()`]: a send that waits
/// for send-pool capacity instead of failing when the pool is full.
pub use runtime::io::BackpressuredSend;
/// Future returned by [`spawn_blocking()`]. Resolves to the closure's return value, or a [`JoinError`] if it panicked.
pub use runtime::io::BlockingJoinHandle;
/// Future that completes when a connect finishes.
pub use runtime::io::ConnectFuture;
/// An owned connection: its two halves, from `on_accept` or `connect`.
pub use runtime::io::Connection;
/// A monotonic clock deadline for absolute timers.
pub use runtime::io::Deadline;
/// Future that awaits a disk-I/O completion that carries no buffer
/// (`fs::fsync`, `fs::rename`, `fs::remove`, `fs::mkdir`, `direct_io::fsync`,
/// `nvme_flush`).
pub use runtime::io::DiskIoFuture;
/// Error returned when a [`timeout()`] expires.
pub use runtime::io::Elapsed;
/// Future returned by [`RecvHalf::forward_to_conn()`].
pub use runtime::io::ForwardFuture;
/// Handle to a spawned task's return value, obtained from [`spawn_with_handle()`].
pub use runtime::io::JoinHandle;
/// Result of a parse closure: consumed bytes or need more data.
pub use runtime::io::ParseResult;
/// The exclusive read side of a connection, from [`Connection::split()`].
pub use runtime::io::RecvHalf;
/// Future that resolves when recv data is available (sink, accumulator, or close).
pub use runtime::io::RecvReadyFuture;
/// Future returned by [`resolve()`].
pub use runtime::io::ResolveFuture;
/// Future that completes when a send finishes.
pub use runtime::io::SendCompletion;
/// The single-owner write side of a connection, from [`Connection::split()`].
pub use runtime::io::SendHalf;
/// Future returned by [`sleep()`].
pub use runtime::io::SleepFuture;
/// Builder for an outbound TCP connection, from [`connect`].
pub use runtime::io::TcpConnect;
/// Future returned by [`timeout()`].
pub use runtime::io::TimeoutFuture;
/// Future returned by [`UdpRecvHalf::recv_batch()`].
pub use runtime::io::UdpRecvBatchFuture;
/// Future returned by [`UdpRecvHalf::recv_batch_timed()`].
pub use runtime::io::UdpRecvBatchTimedFuture;
/// Future returned by [`UdpRecvHalf::recv_from()`].
pub use runtime::io::UdpRecvFuture;
/// The read side of a [`UdpSocket`].
pub use runtime::io::UdpRecvHalf;
/// The write side of a [`UdpSocket`].
pub use runtime::io::UdpSendHalf;
/// Future returned by [`UdpSendHalf::send_ready()`].
pub use runtime::io::UdpSendReadyFuture;
/// A UDP socket, from `on_udp_bind`.
pub use runtime::io::UdpSocket;
/// Future returned by [`UdpRecvHalf::with_datagram()`].
pub use runtime::io::UdpWithDatagramFuture;
/// Builder for an outbound Unix-domain connection, from [`connect_unix`] or,
/// on Linux, `connect_unix_abstract`.
pub use runtime::io::UnixConnect;
/// Future that provides received data as zero-copy `Bytes`.
pub use runtime::io::WithBytesFuture;
/// Future that provides received data.
pub use runtime::io::WithDataFuture;
/// Future that resolves with recv data, `Ok(0)` on clean close, or the transport error.
pub use runtime::io::WithDataResultFuture;
/// Future returned by [`yield_now()`].
pub use runtime::io::YieldNow;
/// Close an NVMe device.
pub use runtime::io::close_nvme_device;
/// Begin an outbound TCP connection; awaiting resolves to a `Connection`.
pub use runtime::io::connect;
/// Begin an outbound Unix-domain connection; awaiting resolves to a `Connection`.
pub use runtime::io::connect_unix;
/// Begin an outbound connection to an abstract Unix-domain name (Linux only).
#[cfg(target_os = "linux")]
pub use runtime::io::connect_unix_abstract;
/// Submit an NVMe flush and return a future for the result.
pub use runtime::io::nvme_flush;
/// The logical block size of an NVMe device's namespace.
pub use runtime::io::nvme_lba_size;
/// Read NVMe logical blocks into an owned buffer.
pub use runtime::io::nvme_read;
/// Write NVMe logical blocks from an owned buffer.
pub use runtime::io::nvme_write;
/// Open an NVMe device from any async task.
pub use runtime::io::open_nvme_device;
/// Request graceful shutdown from any async task.
pub use runtime::io::request_shutdown;
/// Resolve a hostname to a `SocketAddr` using the dedicated resolver pool.
pub use runtime::io::resolve;
/// Create a future that completes after a duration.
pub use runtime::io::sleep;
/// Create a future that completes at an absolute deadline.
pub use runtime::io::sleep_until;
/// Spawn a standalone async task on the current worker.
pub use runtime::io::spawn;
/// Offload a blocking closure to the dedicated blocking thread pool.
pub use runtime::io::spawn_blocking;
/// Spawn a standalone async task and return a handle to await its result.
pub use runtime::io::spawn_with_handle;
/// Wrap a future with a deadline.
pub use runtime::io::timeout;
/// Wrap a future with an absolute deadline.
pub use runtime::io::timeout_at;
/// Fallible sleep that returns an error if the timer pool is exhausted.
pub use runtime::io::try_sleep;
/// Fallible sleep_until that returns an error if the timer pool is exhausted.
pub use runtime::io::try_sleep_until;
/// Fallible timeout that returns an error if the timer pool is exhausted.
pub use runtime::io::try_timeout;
/// Fallible timeout_at that returns an error if the timer pool is exhausted.
pub use runtime::io::try_timeout_at;
/// Return control to the worker's event loop once.
pub use runtime::io::yield_now;
pub use runtime::io::{BatchAdmission, BatchAdmitted, BatchRefused};
/// Future returned by [`join()`].
pub use runtime::join::Join;
/// Future returned by [`join3()`].
pub use runtime::join::Join3;
/// Future returned by [`join_all()`].
pub use runtime::join::JoinAll;
/// Poll two futures concurrently, returning both outputs when complete.
pub use runtime::join::join;
/// Poll any number of futures concurrently, returning every output in order.
pub use runtime::join::join_all;
/// [`join_all`] with at most a given number of futures running at a time.
pub use runtime::join::join_all_limited;
/// Poll three futures concurrently, returning all outputs when complete.
pub use runtime::join::join3;
/// Result of [`select()`] — which branch completed.
pub use runtime::select::Either;
/// Result of [`select3()`] — which branch completed.
pub use runtime::select::Either3;
/// Future returned by [`select()`].
pub use runtime::select::Select;
/// Future returned by [`select3()`].
pub use runtime::select::Select3;
/// Poll two futures concurrently, returning whichever completes first.
pub use runtime::select::select;
/// Poll three futures concurrently, returning whichever completes first.
pub use runtime::select::select3;
/// What admission did on a worker: sends that passed a waiting head and the
/// slots they hold.
#[doc(hidden)]
pub use runtime::send_completion::SendAdmissionCounters;
/// The order in which each worker admits bounded sends to its send copy pool.
pub use runtime::send_completion::SendAdmissionOrder;
/// The current worker's admission counters.
#[doc(hidden)]
pub use runtime::send_completion::send_admission_counters;
/// Opaque handle for a standalone spawned task.
pub use runtime::task::TaskId;
/// Why a task's handle did not produce a value: it panicked or was cancelled.
pub use task_panic::JoinError;
/// What the runtime does when a task panics.
pub use task_panic::TaskPanicPolicy;

// ── Re-exports: Cancellation ────────────────────────────────────────────

/// Token for cooperative cancellation of async tasks.
pub use runtime::cancellation::CancellationToken;
/// Future returned by [`CancellationToken::cancelled()`].
pub use runtime::cancellation::CancelledFuture;

// ── Re-exports: Channels ────────────────────────────────────────────────

/// Error returned by [`oneshot::Receiver`] when the sender is dropped.
pub use runtime::channel::RecvError;
/// Error returned by [`mpsc::Sender::send`] when the receiver is dropped.
pub use runtime::channel::SendError;
/// Error returned by [`mpsc::Receiver::try_recv`].
pub use runtime::channel::TryRecvError;
/// Error returned by [`mpsc::Sender::try_send`].
pub use runtime::channel::TrySendError;
/// Bounded multi-producer, single-consumer async channel.
pub use runtime::channel::mpsc;
/// Single-use async channel for sending exactly one value.
pub use runtime::channel::oneshot;

// ── Re-exports: Signal handling ──────────────────────────────────────────

/// A caught signal (`SIGINT` or `SIGTERM`).
pub use signal::Signal;

// ── Re-exports: Stream adapter ──────────────────────────────────────────

/// Wraps a [`Connection`] and implements `futures_io::{AsyncRead, AsyncWrite, AsyncBufRead}`.
pub use runtime::stream::ConnStream;

// ── Re-exports: Shared types ────────────────────────────────────────────

/// Whether guard-only sends use a registered buffer; see
/// [`Runtime::region_fixed_buffer_sends`] and [`Runtime::fixed_buffer_sends`].
pub use buffer::fixed::FixedBufferSends;
/// Memory region for io_uring fixed buffer registration.
pub use buffer::fixed::MemoryRegion;
/// Region identifier for [`SendGuard`] implementations.
pub use buffer::fixed::RegionId;
/// Runtime configuration.
pub use config::Config;
/// Builder for [`Config`] with discoverable methods and `build()` validation.
pub use config::ConfigBuilder;
/// Direct I/O configuration.
pub use direct_io::DirectIoConfig;
/// Direct I/O file handle.
pub use direct_io::DirectIoFile;
/// Options for opening a direct I/O file.
pub use direct_io::DirectIoOpenOptions;
/// Runtime errors.
pub use error::Error;
/// Zero-copy send guard trait.
pub use guard::{GuardBox, SendGuard};
/// NVMe passthrough configuration.
pub use nvme::NvmeConfig;
/// NVMe passthrough device handle.
pub use nvme::NvmeDevice;
/// The status word of an NVMe command the device failed.
pub use nvme::NvmeStatus;
/// Refcounted handle for waking a worker thread from any thread.
pub use wakeup::WakeHandle;
/// Builder for launching ringline workers.
pub use worker::RinglineBuilder;
/// Returned by `launch()`; controls the workers and shuts them down when dropped.
pub use worker::Runtime;

// ── Re-exports: TLS ─────────────────────────────────────────────────────

/// Client-side TLS configuration.
pub use config::TlsClientConfig;
/// Server-side TLS configuration.
pub use config::TlsConfig;
/// The TLS configuration crate: the builders, their errors and the rustls
/// escape hatch, [`tls_config::rustls`].
pub use ringline_tls_config as tls_config;
/// TLS protocol versions and cipher suites, as [`TlsInfo`] reports them.
pub use ringline_tls_config::{CipherSuite, TlsVersion};
/// TLS session info (protocol version, cipher suite, etc.).
pub use tls::TlsInfo;

/// Temporary mutation switch (not for commit).
#[allow(dead_code)]
pub(crate) fn r203_mut(n: u32) -> bool {
    static M: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *M.get_or_init(|| std::env::var("R203_MUT").ok().and_then(|v| v.parse().ok()).unwrap_or(0)) == n
}
