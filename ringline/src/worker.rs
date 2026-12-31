use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::acceptor::{AcceptorConfig, run_acceptor};
use crate::backend::ActiveDriver;
use crate::config::Config;
use crate::driver_ops::DriverLaunch;
use crate::listener_sockets::ListenerSockets;
use crate::runtime::handler::AsyncEventHandler;

/// Result type for `launch` / `RinglineBuilder::launch` to avoid type-complexity warnings.
type LaunchResult = Result<
    (
        Runtime,
        Vec<thread::JoinHandle<Result<(), crate::error::Error>>>,
    ),
    crate::error::Error,
>;
type WorkerHandle = thread::JoinHandle<Result<(), crate::error::Error>>;

/// What a worker thread reports to `launch()` once its fallible setup is
/// done: `Ok` after `prepare_run`, or the typed error it hit (`RingSetup`,
/// `ResourceLimit`, an `Io` from pinning or socket setup, or an `Io`
/// carrying a startup panic's payload). Typed rather than a message so the
/// actionable variants from #360/#361 reach the caller intact.
type StartupResult = Result<(), crate::error::Error>;

/// Returned from a worker thread after the real error was reported over the
/// startup channel; `rollback_workers` only reads it as a fallback.
fn startup_failure_placeholder() -> crate::error::Error {
    crate::error::Error::Io(io::Error::other(
        "worker startup failure reported to launch()",
    ))
}

/// Render a panic payload for the startup error without consuming it, so
/// the payload can still be re-raised. `panic!("..")` and `panic!("{x}")`
/// give `&'static str` and `String`; anything else is opaque.
fn panic_payload(payload: &(dyn Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else if let Some(message) = payload.downcast_ref::<&'static str>() {
        (*message).to_string()
    } else {
        "non-string panic payload".to_string()
    }
}

fn rollback_workers(
    shutdown_flag: &Arc<AtomicBool>,
    worker_wake_fds: &[crate::wakeup::WakeFd],
    handles: Vec<WorkerHandle>,
) -> Option<crate::error::Error> {
    shutdown_flag.store(true, Ordering::SeqCst);
    for wake in worker_wake_fds {
        wake.wake();
    }

    let mut first_error = None;
    for handle in handles {
        if let Ok(Err(error)) = handle.join()
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    first_error
}

/// The error a failed `launch()` returns after rolling back the workers. A
/// task panic on a worker, under `TaskPanicPolicy::Shutdown`, is what made
/// the launch fail, so it wins over the error the launch saw.
fn launch_error(
    joined: Option<crate::error::Error>,
    error: crate::error::Error,
) -> crate::error::Error {
    match joined {
        Some(panicked @ crate::error::Error::TaskPanicked(_)) => panicked,
        _ => error,
    }
}

/// Returned by `launch()` with the workers' join handles. Controls shutdown,
/// listener addresses, deferred listeners and registered
/// regions.
///
/// Dropping it calls [`shutdown`](Self::shutdown); join the handles to wait
/// for the workers to exit. [`ListenHandle`](crate::ListenHandle) and
/// [`WakeHandle`](crate::WakeHandle) implement `Clone`, and dropping them does
/// not shut the workers down.
pub struct Runtime {
    /// Shared with the workers, so a task panic can shut the runtime down.
    shutdown: Arc<RuntimeShutdown>,
    worker_wake_handles: Vec<crate::wakeup::WakeHandle>,
    /// One entry per listener, in `bind()` call order — the same order that
    /// gives each its [`ListenerId`](crate::ListenerId).
    listeners: Vec<ListenerHandle>,
    /// Which workers are currently in the accept rotation, for merged-mode
    /// listeners. Index is the worker id; all true until something takes a
    /// worker out. Shared with the workers, whose accept-time placement must
    /// skip anyone steered out — otherwise the drop in that worker's load
    /// would make it the preferred handoff target and undo the steering.
    ///
    /// Only read by `set_worker_accepting`, which is Linux-only because
    /// reuseport steering is.
    #[cfg_attr(
        not(all(target_os = "linux", any(feature = "unstable-accept", test))),
        allow(dead_code)
    )]
    accepting: Arc<Vec<std::sync::atomic::AtomicBool>>,
    /// Passed to the driver by `register_region`, `unregister_region` and
    /// `region_fixed_buffer_sends`; `MioBackend` does not read it.
    region_registrar: Arc<crate::region_registry::RegionRegistrar>,
    /// The listen gates, for [`listen_handle`](Self::listen_handle).
    /// `shutdown()` reaches them through `RuntimeShutdown`.
    listen_gates: Arc<crate::listen_gate::ListenGates>,
    /// The address of each UDP bind, in `Config::udp_bind` order: `Some` with a
    /// zero port replaced by the port the kernel chose, `None` for a connected
    /// zero-port bind, whose workers each have their own port.
    udp_addrs: Vec<Option<SocketAddr>>,
    /// Each worker's `max_connections`, `sq_entries` and `cq_entries`, after
    /// launch fitted them to `RLIMIT_MEMLOCK`.
    max_connections: u32,
    sq_entries: u32,
    cq_entries: u32,
    /// [`ConfigBuilder::fixed_buffer_sends`](crate::ConfigBuilder::fixed_buffer_sends).
    fixed_buffer_sends: bool,
}

impl Runtime {
    /// Each worker's connection limit: the configured
    /// [`max_connections`](crate::ConfigBuilder::max_connections), or the
    /// lower value launch chose to fit `RLIMIT_MEMLOCK` when it was left at
    /// the default (see [`cq_entries`](crate::ConfigBuilder::cq_entries)).
    pub fn max_connections(&self) -> u32 {
        self.max_connections
    }

    /// Each worker's SQ size: the configured
    /// [`sq_entries`](crate::ConfigBuilder::sq_entries), or the lower value
    /// launch chose to fit `RLIMIT_MEMLOCK`. Unused on the mio backend.
    pub fn sq_entries(&self) -> u32 {
        self.sq_entries
    }

    /// Each worker's CQ size: the configured
    /// [`cq_entries`](crate::ConfigBuilder::cq_entries), or the lower value
    /// launch chose to fit `RLIMIT_MEMLOCK`. Unused on the mio backend.
    pub fn cq_entries(&self) -> u32 {
        self.cq_entries
    }

    /// The actual TCP address of the **first** TCP listener, if any. Returns
    /// `Some` for a TCP `bind()` (the port may have been zero-resolved) or an
    /// inet `bind_fd()`, and `None` for client-only mode or when every
    /// listener is a Unix socket.
    ///
    /// With more than one listener, prefer [`bound_addr_of`] or
    /// [`bound_addrs`]: this returns the first TCP bind and cannot express
    /// the rest.
    ///
    /// [`bound_addr_of`]: Runtime::bound_addr_of
    /// [`bound_addrs`]: Runtime::bound_addrs
    pub fn bound_addr(&self) -> Option<SocketAddr> {
        self.listeners.iter().find_map(|l| l.bound_addr)
    }

    /// The address a specific listener bound to, by the [`ListenerId`](crate::ListenerId) its
    /// `bind()` call order gives it. `None` for a Unix listener or an id
    /// past the end.
    pub fn bound_addr_of(&self, listener: crate::ListenerId) -> Option<SocketAddr> {
        self.listeners
            .get(listener.index() as usize)
            .and_then(|l| l.bound_addr)
    }

    /// Every listener's bound address, in `bind()` call order. Unix
    /// listeners contribute `None`, so the indices line up with
    /// [`ListenerId`](crate::ListenerId).
    pub fn bound_addrs(&self) -> Vec<Option<SocketAddr>> {
        self.listeners.iter().map(|l| l.bound_addr).collect()
    }

    /// The address of the first UDP bind. `None` if there is no UDP bind, or
    /// if the first one has no single address (see [`bound_udp_addrs`]).
    ///
    /// With more than one UDP bind, use [`bound_udp_addrs`].
    ///
    /// [`bound_udp_addrs`]: Runtime::bound_udp_addrs
    pub fn bound_udp_addr(&self) -> Option<SocketAddr> {
        self.udp_addrs.first().copied().flatten()
    }

    /// Every UDP bind's address, in the order [`UdpSocket::index`] uses:
    /// `ConfigBuilder::udp_bind` / `udp_bind_connected` addresses first, then
    /// `RinglineBuilder::bind_udp` / `bind_udp_connected`, each in call order.
    ///
    /// A zero port reports the port the kernel chose, which every worker's
    /// socket for that bind shares. A connected zero-port bind reports
    /// `None`. Each worker's socket has its own port and receives the replies
    /// to what it sent.
    ///
    /// [`UdpSocket::index`]: crate::UdpSocket::index
    pub fn bound_udp_addrs(&self) -> Vec<Option<SocketAddr>> {
        self.udp_addrs.clone()
    }

    /// A handle for opening deferred listeners from any thread.
    ///
    /// The returned [`ListenHandle`](crate::ListenHandle) can be cloned and
    /// moved to other threads, and dropping it does not shut the workers
    /// down. After [`shutdown`](Self::shutdown), the `ListenHandle`'s calls
    /// return an error.
    pub fn listen_handle(&self) -> crate::ListenHandle {
        crate::ListenHandle::new(Arc::clone(&self.listen_gates))
    }

    /// Take a worker out of the accept rotation, or put it back.
    ///
    /// Only affects listeners in `AcceptMode::Merged`:
    /// each worker owns a socket in a `SO_REUSEPORT` group, and this re-steers
    /// the group so the kernel stops choosing that worker's socket. The socket
    /// stays open, which is the point — closing one **resets** whatever is
    /// already queued on it.
    ///
    /// Two things it does not do:
    ///
    /// - **It does not drain.** Connections already queued on that worker's
    ///   socket stay there and are still accepted. Exclusion stops new
    ///   arrivals; it does not empty the queue.
    /// - **It does not move live connections.** Everything a running
    ///   connection owns is thread-local, so a worker keeps serving what it
    ///   already has.
    ///
    /// Returns `InvalidInput` if this would leave no worker accepting — a
    /// group that can select nothing accepts nothing, which is worse than the
    /// imbalance it was meant to fix — or to put back a worker that has
    /// stopped.
    ///
    /// A worker taken out returns to the rotation by itself if every worker
    /// in it stops.
    ///
    /// Otherwise a no-op when no listener is steerable (pool mode, Unix
    /// listeners, client-only, or a non-Linux build).
    ///
    /// Requires the `unstable-accept` feature. Outside semver.
    #[cfg(all(target_os = "linux", any(feature = "unstable-accept", test)))]
    pub fn set_worker_accepting(&self, worker: usize, accepting: bool) -> io::Result<()> {
        use std::sync::atomic::Ordering;
        if worker >= self.accepting.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker index out of range",
            ));
        }
        let _steering = self
            .shutdown
            .steering
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if accepting && self.shutdown.has_exited(worker) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker has exited",
            ));
        }
        if self.accepting[worker].load(Ordering::Acquire) == accepting {
            return Ok(());
        }
        self.accepting[worker].store(accepting, Ordering::Release);

        let live: Vec<u32> = self
            .accepting
            .iter()
            .enumerate()
            .filter(|(_, f)| f.load(Ordering::Acquire))
            .map(|(i, _)| i as u32)
            .collect();
        if live.is_empty() {
            // Put it back before returning: the caller's view of the rotation
            // must match the kernel's.
            self.accepting[worker].store(true, Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to leave no worker accepting",
            ));
        }

        for listener in &self.listeners {
            if !listener.steerable {
                continue;
            }
            // Gone once the workers have exited after a shutdown.
            let Some(sockets) = listener.sockets.upgrade() else {
                continue;
            };
            let Some(fd) = sockets.fds().next() else {
                continue;
            };
            // The program governs the whole group, so one member is enough.
            crate::reuseport_bpf::attach_live_set(fd, &live)?;
        }
        Ok(())
    }

    /// How many listeners this runtime bound. Zero in client-only mode.
    pub fn listener_count(&self) -> usize {
        self.listeners.len()
    }

    /// Number of worker threads launched.
    pub fn worker_count(&self) -> usize {
        self.worker_wake_handles.len()
    }

    /// Refcounted wake handle for the given worker, or `None` if `idx` is
    /// out of range.
    ///
    /// The returned handle can be cloned and moved to other threads, and
    /// stays valid past [`Runtime`] drop: what it wakes through is
    /// reference-counted and released when the last clone drops. After the
    /// workers join, [`wake`](crate::WakeHandle::wake) has no effect.
    pub fn worker_wake_handle(&self, idx: usize) -> Option<crate::wakeup::WakeHandle> {
        self.worker_wake_handles.get(idx).cloned()
    }

    /// Register a memory region with every worker's io_uring fixed-buffer
    /// table. Blocks until every worker has acknowledged the kernel-side
    /// update.
    ///
    /// The returned [`RegionId`](crate::RegionId) is valid for
    /// [`SendGuard::region`](crate::SendGuard::region) and
    /// [`IoBuf::region`](crate::buf::IoBuf::region) on any worker.
    ///
    /// The first registration in the process runs the fixed-buffer send
    /// probe first, when
    /// [`ConfigBuilder::fixed_buffer_sends`](crate::ConfigBuilder::fixed_buffer_sends)
    /// is on and no earlier call ran it, and blocks while it runs. With the
    /// setting on, the registration also reads `/proc/self/smaps` to find
    /// whether the region is in base pages only, which decides which of the
    /// probe's results applies to it
    /// ([`region_fixed_buffer_sends`](Self::region_fixed_buffer_sends)), and
    /// logs the result for the region: at `debug` when its sends use its
    /// buffer, and when they do not at `warn` for the first region of its
    /// kind in the process and at `debug` after that. The kernel builds
    /// `/proc/self/smaps` by walking every mapping's page tables, so the read
    /// takes longer the more memory the process has mapped: about 13.5 ms per
    /// GiB, measured with one 50 GiB mapping on Linux 7.1. A region whose
    /// mappings each hold a region registered since the last
    /// [`unregister_region`](Self::unregister_region), and that
    /// `/proc/self/maps` shows unchanged since the last read, is decided from
    /// that read once the kernel shows each mapping's huge page advice and
    /// huge pages as the read did: `madvise(MADV_COLLAPSE)` over one page,
    /// which collapses nothing, shows whether the mapping is advised
    /// `MADV_NOHUGEPAGE`, and a `PAGEMAP_SCAN` (about 1 ms per GiB) shows
    /// the huge pages: over the part of the mapping in the region when the
    /// read showed none, and over the whole mapping, stopping at the first
    /// huge page, when it showed some. So a mapping registered in
    /// pieces is read once. A region is decided from the kept read as in base
    /// pages only if the scan of the region finds no huge page; huge pages
    /// put since the read into another part of the mapping are not checked,
    /// where a new read would show the mapping, and so the region, not in
    /// base pages. smaps is read again where a check cannot be made: a
    /// kernel without `MADV_COLLAPSE` (before 6.1) or without `PAGEMAP_SCAN`
    /// (before 6.7), a process that set `PR_SET_THP_DISABLE`, or a mapping
    /// that holds no whole PMD-aligned block. Each runtime keeps its own
    /// read. A layout that registers many separate mappings still reads
    /// smaps in full for the first region in each mapping.
    ///
    /// # Errors
    ///
    /// - `io::ErrorKind::Other` "registered-region table is full" if the
    ///   table has no free slots (size set by
    ///   [`ConfigBuilder::max_registered_regions`](crate::ConfigBuilder::max_registered_regions)).
    /// - The first kernel error reported by any worker if the underlying
    ///   `register_buffers_update` call fails. The slot is then released on
    ///   every worker, and reused by a later registration if every release
    ///   succeeds. io_uring charges `RLIMIT_MEMLOCK` once for each worker's
    ///   ring, so under a finite limit an `ENOMEM` error (kind
    ///   `OutOfMemory`) also gives the regions already registered and the
    ///   total the rings need with this one.
    /// - `io::ErrorKind::Other` if a worker has exited. The slot is not
    ///   reused, so each such failure leaves one fewer free slot.
    /// - On the mio backend: always returns `io::ErrorKind::Unsupported`,
    ///   except in a `ringline_uring_backend` build (which registers the region
    ///   on each worker's io_uring ring as on the io_uring backend) and on
    ///   Hermit with the `ringkern-backend` feature, where each worker
    ///   registers the region with its ring2 ring for direct I/O reads and
    ///   writes, and the first error a worker's ring reports is returned.
    ///
    /// # Caller contract
    ///
    /// The memory must outlive the registration: do not unmap or free
    /// `region` until [`unregister_region`](Self::unregister_region) has
    /// returned, or until the runtime has fully shut down.
    pub fn register_region(
        &self,
        region: crate::buffer::fixed::MemoryRegion,
    ) -> io::Result<crate::buffer::fixed::RegionId> {
        ActiveDriver::register_region(&self.region_registrar, self.fixed_buffer_sends, region)
    }

    /// Whether a send whose parts are all guards in one registered region
    /// names that region's buffer
    /// ([`ConfigBuilder::fixed_buffer_sends`](crate::ConfigBuilder::fixed_buffer_sends)),
    /// and if not, why, for a region not shown to be in base pages only: one
    /// that may lie in huge pages. With `Enabled { multi_guard: false }`, only
    /// a send of one guard does. A region in base pages only can have a
    /// different result ([`region_fixed_buffer_sends`](Self::region_fixed_buffer_sends)).
    /// The first call runs the kernel probe if no earlier call ran it, and
    /// blocks for it. The result holds for the life of the process. On the
    /// mio backend it is always
    /// [`Unsupported`](crate::FixedBufferSends::Unsupported), whatever the
    /// setting, except in a `ringline_uring_backend` build, which runs the
    /// same probe as the io_uring backend.
    pub fn fixed_buffer_sends(&self) -> crate::FixedBufferSends {
        ActiveDriver::fixed_buffer_sends(self.fixed_buffer_sends)
    }

    /// As [`fixed_buffer_sends`](Self::fixed_buffer_sends), for the registered
    /// region `id`. A region whose registration found it in base pages only
    /// (private anonymous memory advised `MADV_NOHUGEPAGE` before it was
    /// first touched, with no huge page in it, while no multi-page folio size
    /// below a PMD is set to `always`) takes the probe's result for
    /// base pages, which the kernel charges correctly whether or not it
    /// carries the fix to how sends from huge pages are charged; any other
    /// region takes `fixed_buffer_sends`. `None` when `id` names no
    /// registered region, and always on the mio backend outside a
    /// `ringline_uring_backend` build, which has no fixed-buffer sends.
    pub fn region_fixed_buffer_sends(
        &self,
        id: crate::buffer::fixed::RegionId,
    ) -> Option<crate::FixedBufferSends> {
        ActiveDriver::region_fixed_buffer_sends(&self.region_registrar, self.fixed_buffer_sends, id)
    }

    /// Unregister a previously registered region. Blocks until every worker
    /// has acknowledged. The slot is returned to the free list on success.
    ///
    /// # Caller contract
    ///
    /// No SQE referencing the slot may be in flight when this is called.
    /// After it returns, the underlying memory may be safely unmapped.
    ///
    /// With [`region_fixed_buffer_sends(id)`](Self::region_fixed_buffer_sends)
    /// `Some(Enabled { .. })`, a send of one guard naming this region, and
    /// with `multi_guard` a send of several guards all naming it, references
    /// the slot from
    /// the call that submits it until its
    /// [`SendCompletion`](crate::SendCompletion) resolves, including while it
    /// waits in the connection's send queue. Await those sends first: one
    /// submitted after the slot is cleared fails with `EFAULT`, and the
    /// connection closes.
    ///
    /// On the mio backend, always returns `io::ErrorKind::Unsupported`,
    /// except in a `ringline_uring_backend` build (which unregisters the slot
    /// from each worker's io_uring ring as on the io_uring backend) and on
    /// Hermit with the `ringkern-backend` feature, where no later operation
    /// names the region. Ringkern keeps each registration's page list until
    /// the worker's ring closes, so a worker can make at most 65,535
    /// registrations in its life.
    pub fn unregister_region(&self, id: crate::buffer::fixed::RegionId) -> io::Result<()> {
        ActiveDriver::unregister_region(&self.region_registrar, id)
    }

    /// Block the calling thread until `SIGINT` or `SIGTERM` is received, a
    /// task panic shuts the runtime down under
    /// [`TaskPanicPolicy::Shutdown`](crate::TaskPanicPolicy::Shutdown), or a
    /// worker stops, then trigger graceful shutdown.
    ///
    /// Returns which signal was caught,
    /// [`Signal::TaskPanic`](crate::signal::Signal::TaskPanic), or
    /// [`Signal::WorkerExited`](crate::signal::Signal::WorkerExited). After a
    /// task panic, the handle of each worker on which a task panicked returns
    /// [`Error::TaskPanicked`](crate::Error::TaskPanicked).
    ///
    /// A worker stops on a panic in the runtime or an error from its ring or
    /// poll, under either policy. Its handle returns the error or the panic,
    /// or [`Error::TaskPanicked`](crate::Error::TaskPanicked) if a task panicked
    /// on it first under `Shutdown`. Its connections close and the other
    /// workers keep serving until the runtime shuts down, so a process that
    /// does not call this method runs on with fewer workers, and
    /// [`register_region`](Self::register_region) and
    /// [`unregister_region`](Self::unregister_region) fail from then on.
    pub fn wait_on_signal(&self) -> crate::signal::Signal {
        let sig = crate::signal::wait_or_ready(self.shutdown.panic_fd(), self.shutdown.exit_fd());
        self.shutdown();
        sig
    }

    /// Block until `SIGINT` or `SIGTERM` is received, a task panic shuts the
    /// runtime down under
    /// [`TaskPanicPolicy::Shutdown`](crate::TaskPanicPolicy::Shutdown), or a
    /// worker stops, and return which, without shutting the runtime down.
    ///
    /// The first task panic under `Shutdown`, and each worker stop, is
    /// returned once: a later call waits for the next event. Under
    /// `TaskPanicPolicy::Contain` the other workers keep serving after a
    /// worker stop; under `Shutdown` a worker stop also shuts the runtime
    /// down, and that shutdown may not have started when
    /// [`Signal::WorkerExited`](crate::signal::Signal::WorkerExited) is
    /// returned. A task panic shuts the runtime down before
    /// [`Signal::TaskPanic`](crate::signal::Signal::TaskPanic) is returned.
    /// The process-wide signal handlers are installed on the first call, as by
    /// [`signal::install`](crate::signal::install).
    ///
    /// With [`stop_accepting`](Self::stop_accepting), this splits
    /// [`wait_on_signal`](Self::wait_on_signal) into steps: wait for
    /// `SIGTERM`, stop accepting, finish the work that needs the workers, then
    /// call [`shutdown`](Self::shutdown).
    ///
    /// An event returned here is not returned by a later `wait_on_signal`; a
    /// `wait_on_signal` already waiting when it arrives returns it too. A task
    /// panic or worker stop already returned by `wait_on_signal` is returned
    /// here too.
    pub fn next_signal(&self) -> crate::signal::Signal {
        crate::signal::next_or_ready(self.shutdown.panic_fd(), self.shutdown.exit_fd())
    }

    /// Stop accepting connections without shutting the workers down, and wait
    /// until every connection already accepted has reached its worker.
    ///
    /// This is the first phase of a restart that hands a listening socket to
    /// the next process: after it returns, the workers keep polling tasks and
    /// I/O and serve the connections they hold. Call
    /// [`shutdown`](Self::shutdown) afterwards to close what is left.
    ///
    /// It closes every listen gate (a [`ListenHandle`](crate::ListenHandle)'s
    /// calls return an error from then on), signals every acceptor thread to
    /// stop, and waits for each to exit. An acceptor holding a connection no
    /// worker has room for waits until a worker takes it. Then it waits until
    /// each worker that is still running has taken every connection placed
    /// in its accept channel and either spawned its accept task (`on_accept`
    /// has been called) or closed it (connection table full, registration
    /// failed, or TLS state creation failed). On a TLS listener, `on_accept`
    /// is called after the handshake, so it may be called after this returns.
    ///
    /// A listener from [`RinglineBuilder::bind`],
    /// [`bind_unix`](RinglineBuilder::bind_unix) or
    /// [`bind_tls`](RinglineBuilder::bind_tls) is shut down with `SHUT_RD`
    /// when its acceptor exits: on Linux, for a TCP listener, the kernel
    /// resets the connections in its backlog and refuses new ones. A listener
    /// from [`RinglineBuilder::bind_fd`] keeps listening, and new connections
    /// wait in its backlog for another process that holds the socket. The
    /// socket file of a `bind_unix` listener is removed, if the path still
    /// names it.
    ///
    /// With the `unstable-accept` feature in `AcceptMode::Merged`, the
    /// workers' listeners are shut down with `SHUT_RD`, and a connection a
    /// worker accepted before the `SHUT_RD` may reach `on_accept`, on that
    /// worker or another, after this returns.
    ///
    /// Returns `Ok(())` at once if the runtime has shut down, and also if it
    /// shuts down during the wait. A second call repeats the wait, which
    /// returns at once when nothing has been placed since. A `timeout` too
    /// long to add to the current time, such as `Duration::MAX`, waits
    /// without a deadline.
    ///
    /// # Errors
    ///
    /// - [`io::ErrorKind::TimedOut`] if an acceptor has not exited, or a worker
    ///   has not taken the connections in its channel, within `timeout`: for
    ///   example a worker blocked in synchronous code. Accepting stays stopped,
    ///   and an acceptor still holding a connection keeps trying to place it
    ///   until a worker takes it or [`shutdown`](Self::shutdown) closes it.
    /// - [`io::ErrorKind::Deadlock`] at once if called on one of this runtime's
    ///   worker threads, which would wait for its own channel.
    pub fn stop_accepting(&self, timeout: Duration) -> io::Result<()> {
        self.shutdown.stop_accepting(timeout)
    }

    /// Signal all workers to shut down gracefully.
    ///
    /// Workers stop accepting new connections, close all active connections (on
    /// io_uring, cancelling each connection's operations in flight and waiting up
    /// to 10 s for the connections to close and for file and NVMe
    /// operations in flight to complete or be cancelled; on mio outside
    /// `ringline_uring_backend`, waiting up to 10 s for the disk-I/O pool's
    /// reads and writes already running, and with the `ringkern` feature on
    /// Hermit first waiting up to 10 s, without cancelling them, for the reads
    /// and writes in Ringkern's completion ring, so up to 20 s there; in a
    /// `ringline_uring_backend` build, cancelling the reads, writes and NVMe
    /// commands running on the ring and waiting up to 10 s for them), and
    /// exit their event loops returning `Ok(())`, or
    /// [`Error::TaskPanicked`](crate::Error::TaskPanicked) under
    /// [`TaskPanicPolicy::Shutdown`](crate::TaskPanicPolicy::Shutdown) for a
    /// worker on which a task panicked.
    ///
    /// A worker checks for shutdown once per event-loop iteration. Once it sees
    /// the request it polls no task again and, unless it leaks them (below),
    /// drops every task's future. The futures' `Drop` implementations run, and
    /// a task does not resume from the `.await` it is suspended at.
    ///
    /// An io_uring worker cancels its file and NVMe operations in
    /// flight; a mio worker outside `ringline_uring_backend` has its disk-I/O
    /// pool skip the requests it has not started, and in a
    /// `ringline_uring_backend` build cancels the reads, writes and NVMe
    /// commands running on its ring; with the `ringkern` feature on Hermit it
    /// cancels nothing in Ringkern's completion ring. If an io_uring
    /// operation, a read or write on either of those rings, or a read or write
    /// a mio pool thread has started is still running when its 10 s run out,
    /// or the ring fails during that wait, the worker does not drop its tasks
    /// or its event loop: it leaks them, since the operation can
    /// still use their memory, closes its sockets, and logs a line at `warn`.
    /// Its join result is the same as without the leak.
    ///
    /// A task woken after the worker's last poll pass is dropped even when
    /// what it awaited is ready. On both backends a task can be woken after the
    /// iteration's last poll pass, for example from `on_tick`, by a send
    /// result, by released send capacity or from another thread. On io_uring
    /// the check also comes after the completions its wait returned are
    /// drained, so a task woken by one of those completions is dropped too.
    /// Work that must finish before exit has to complete before shutdown is
    /// requested.
    ///
    /// The listeners stop accepting at once. Apart from a listener from
    /// [`RinglineBuilder::bind_fd`] (below), a listener's sockets close, and
    /// its port is free, once the threads accepting on it have exited: its
    /// acceptor thread, or with the `unstable-accept` feature in merged accept
    /// mode the workers. An acceptor exits at once, within about 1 ms if it
    /// holds a connection no worker has room for, or within 10 ms if it is
    /// backing off after `EMFILE` or a similar error. This method, and any
    /// call made while it runs, returns after every acceptor thread has
    /// exited. This `Runtime` does not hold the sockets open.
    ///
    /// A listener from [`RinglineBuilder::bind_fd`] is not shut down with
    /// `SHUT_RD`: its socket keeps listening, and stays open in any other
    /// process that holds it; its port is held for as long as any process
    /// holds the socket.
    pub fn shutdown(&self) {
        self.shutdown.shutdown();
    }
}

/// Everything [`Runtime::shutdown`] acts on, shared with the workers so that a
/// task panic under [`TaskPanicPolicy::Shutdown`](crate::TaskPanicPolicy::Shutdown)
/// shuts the runtime down the same way.
pub(crate) struct RuntimeShutdown {
    flag: Arc<AtomicBool>,
    listen_gates: Arc<crate::listen_gate::ListenGates>,
    /// Each listener's sockets and whether it is merged, added as `launch()`
    /// creates the listeners and released by `shutdown()`.
    listeners: std::sync::Mutex<Vec<(Arc<ListenerSockets>, bool)>>,
    /// Raised by `shutdown()` and `stop_accepting()`; wakes every acceptor
    /// from `poll`.
    stop: crate::acceptor::StopSignal,
    /// The `stop_accepting()` flag and the per-worker accept counts, shared
    /// with the acceptors and the workers.
    accept: Arc<crate::acceptor::AcceptState>,
    /// The acceptor threads `launch()` started, and the reaper thread
    /// (`start_reaper`), joined by `shutdown()`, or by `stop_accepting()` once
    /// they have exited.
    acceptors: std::sync::Mutex<Vec<thread::JoinHandle<()>>>,
    wake: crate::wakeup::WakeKeepAlive,
    /// Readable once a task panic has shut the runtime down;
    /// [`Runtime::wait_on_signal`] polls it alongside the signal pipe.
    panic_read: OwnedFd,
    panic_write: OwnedFd,
    panicked: AtomicBool,
    /// Readable once a worker has stopped abnormally.
    /// [`Runtime::wait_on_signal`] polls it alongside the signal pipe.
    exit_read: OwnedFd,
    exit_write: OwnedFd,
    /// The workers that stopped, abnormally or on their own
    /// `request_shutdown()`, while the runtime ran on.
    exited: std::sync::Mutex<Vec<usize>>,
    /// The accept rotation, set by `launch()`. See `Runtime::accepting`.
    accepting: std::sync::OnceLock<Arc<Vec<AtomicBool>>>,
    /// Held from reading the rotation through attaching the program built from
    /// it, so two changes cannot attach out of order.
    #[cfg(target_os = "linux")]
    steering: std::sync::Mutex<()>,
    /// The workers whose drain has ended after they stopped while the runtime
    /// ran on. The reaper closes what reaches their merged sockets.
    #[cfg(target_os = "linux")]
    drained: std::sync::Mutex<Vec<usize>>,
    /// Whether the reaper thread has been started (`start_reaper`).
    #[cfg(target_os = "linux")]
    reaper_started: std::sync::Mutex<bool>,
    /// Readable when `drained` or the listeners change, so the reaper polls
    /// the new set of sockets.
    #[cfg(target_os = "linux")]
    reap_read: OwnedFd,
    #[cfg(target_os = "linux")]
    reap_write: OwnedFd,
}

/// Records in `AcceptState` that a worker thread has ended when dropped, so
/// `stop_accepting` does not wait for a channel nobody drains.
struct WorkerDone(Arc<crate::acceptor::AcceptState>, usize);

impl Drop for WorkerDone {
    fn drop(&mut self) {
        self.0.worker_done(self.1);
    }
}

/// How often `stop_accepting` checks whether the acceptors have exited and
/// the workers have taken what was placed in their channels.
const STOP_ACCEPTING_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// What [`close_queued`] found once it stopped accepting.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueClosed {
    /// The queue is empty.
    Empty,
    /// `accept` failed with an error that a retry at once would likely meet
    /// again, such as a full fd table (`AcceptErrorAction::Backoff`). Connections
    /// may still be queued; the caller tries again later.
    Backoff,
    /// The socket cannot accept (`AcceptErrorAction::Stop`), as a socket that
    /// is not listening cannot.
    Stopped,
}

/// Accept and close every connection queued on a listening socket, until the
/// queue is empty or `accept` fails with an error that a retry at once would
/// not get past. Errors that end one pending connection
/// ([`classify_accept_error`](crate::acceptor::classify_accept_error) returns
/// `Retry`) are retried at once. It does not wait: worker threads call it on
/// their exit path, and the reaper waits out a `Backoff` itself.
#[cfg(target_os = "linux")]
fn close_queued(fd: RawFd) -> QueueClosed {
    use crate::acceptor::AcceptErrorAction;
    let nonblocking: libc::c_int = 1;
    unsafe { libc::ioctl(fd, libc::FIONBIO, &nonblocking) };
    loop {
        let conn = unsafe {
            libc::accept4(
                fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if conn < 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
                return QueueClosed::Empty;
            }
            match crate::acceptor::classify_accept_error(errno) {
                AcceptErrorAction::Retry => continue,
                AcceptErrorAction::Backoff => return QueueClosed::Backoff,
                AcceptErrorAction::Stop => return QueueClosed::Stopped,
            }
        }
        unsafe { libc::close(conn) };
    }
}

/// How the reaper treats a socket that reports something other than a
/// connection to accept: it leaves the socket out of its poll set until the
/// next change to the set (`RuntimeShutdown::reap_changed`).
#[cfg(target_os = "linux")]
const REAP_GIVE_UP: libc::c_short = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;

/// A non-blocking, close-on-exec pipe: `(read end, write end)`.
fn nonblocking_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    #[cfg(target_os = "hermit")]
    let fds = {
        let (r, w) = crate::sys::token_pair()?;
        [r, w]
    };
    #[cfg(not(target_os = "hermit"))]
    let mut fds = [0 as RawFd; 2];
    #[cfg(target_os = "linux")]
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(any(target_os = "linux", target_os = "hermit")))]
    {
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in fds {
            unsafe {
                libc::fcntl(
                    fd,
                    libc::F_SETFL,
                    libc::fcntl(fd, libc::F_GETFL, 0) | libc::O_NONBLOCK,
                );
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
    }
    // SAFETY: `pipe` returned two fresh descriptors nothing else owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

impl RuntimeShutdown {
    fn new(
        flag: Arc<AtomicBool>,
        listen_gates: Arc<crate::listen_gate::ListenGates>,
        wake: crate::wakeup::WakeKeepAlive,
        workers: usize,
    ) -> io::Result<Self> {
        let (panic_read, panic_write) = nonblocking_pipe()?;
        let (exit_read, exit_write) = nonblocking_pipe()?;
        #[cfg(target_os = "linux")]
        let (reap_read, reap_write) = nonblocking_pipe()?;
        Ok(RuntimeShutdown {
            flag,
            listen_gates,
            listeners: std::sync::Mutex::new(Vec::new()),
            stop: crate::acceptor::StopSignal::new()?,
            accept: Arc::new(crate::acceptor::AcceptState::new(workers)),
            acceptors: std::sync::Mutex::new(Vec::new()),
            wake,
            panic_read,
            panic_write,
            panicked: AtomicBool::new(false),
            exit_read,
            exit_write,
            exited: std::sync::Mutex::new(Vec::new()),
            accepting: std::sync::OnceLock::new(),
            #[cfg(target_os = "linux")]
            steering: std::sync::Mutex::new(()),
            #[cfg(target_os = "linux")]
            drained: std::sync::Mutex::new(Vec::new()),
            #[cfg(target_os = "linux")]
            reaper_started: std::sync::Mutex::new(false),
            #[cfg(target_os = "linux")]
            reap_read,
            #[cfg(target_os = "linux")]
            reap_write,
        })
    }

    fn add_listener(&self, sockets: Arc<ListenerSockets>, merged: bool) {
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((sockets, merged));
        // A reaper already running polls the new listener's sockets too.
        #[cfg(target_os = "linux")]
        if merged {
            self.reap_changed();
        }
        // A shutdown that ran before this listener was added did not shut it
        // down; run it again now that it is added. Idempotent.
        if self.flag.load(Ordering::Acquire) {
            self.shutdown();
        }
    }

    /// Set the shutdown flag, release the listen gates, stop the acceptors,
    /// shut the listener sockets down, wake every worker, and join the
    /// acceptor threads and, in merged mode, the reaper thread (`reap`).
    /// Idempotent.
    ///
    /// Releases this struct's hold on the sockets, as `ListenGates::shutdown`
    /// releases the gates'. They close when the threads that accept on them,
    /// the acceptor or in merged mode the workers and the reaper, have exited.
    ///
    /// May run on a worker thread (`shutdown_for_panic`, `worker_exited`).
    /// The join does not wait on that worker: with the flag set, an acceptor
    /// holding a connection leaves `send_when_room` within
    /// `ROOM_POLL_INTERVAL`, one backing off after an accept error within
    /// `ACCEPT_ERROR_BACKOFF`, and one in `poll` wakes on the stop signal.
    /// The reaper waits, in its backoff too, only in a `poll` that includes
    /// the stop signal, and checks the flag before each wait. If that `poll`
    /// itself fails for lack of memory, it sleeps `ACCEPT_ERROR_BACKOFF`.
    pub(crate) fn shutdown(&self) {
        self.flag.store(true, Ordering::Release);
        // An acceptor parked on a gate that was never opened is not in
        // `poll`; this releases it, and after this call no gate starts a
        // socket listening.
        self.listen_gates.shutdown();
        // Wakes every acceptor in `poll`; `wait_for_connection` returning
        // false ends it.
        self.stop.raise();
        let listeners =
            std::mem::take(&mut *self.listeners.lock().unwrap_or_else(|e| e.into_inner()));
        for (sockets, _) in listeners {
            // In merged mode, ends the multishot accept a worker has armed on
            // each socket; on Linux, takes a pool socket out of the listening
            // state unless it came from `bind_fd`.
            sockets.shut_down();
        }
        // Wake all workers so they see the flag even if blocked on I/O.
        for wh in self.wake.iter() {
            wh.wake();
        }
        // Held across the joins, so a concurrent caller (a worker's
        // `worker_exited` beside `wait_on_signal`) waits for them too. No
        // acceptor takes this lock.
        let mut acceptors = self.acceptors.lock().unwrap_or_else(|e| e.into_inner());
        for acceptor in acceptors.drain(..) {
            // A panic in an acceptor has already been reported by the panic
            // hook, and the listener is shut down either way.
            let _ = acceptor.join();
        }
    }

    /// The signal acceptors poll beside their listening socket.
    fn stop_signal(&self) -> crate::acceptor::StopSignal {
        self.stop.clone()
    }

    /// See [`Runtime::stop_accepting`].
    fn stop_accepting(&self, timeout: Duration) -> io::Result<()> {
        if self.flag.load(Ordering::Acquire) {
            return Ok(());
        }
        if crate::listen_gate::is_worker_of(&self.listen_gates) {
            return Err(io::Error::new(
                io::ErrorKind::Deadlock,
                "stop_accepting() called on a worker thread, which would wait for its own \
                 accept channel",
            ));
        }
        // `None` when `timeout` is too long to add to now: no deadline.
        let deadline = Instant::now().checked_add(timeout);
        let expired = || deadline.is_some_and(|d| Instant::now() >= d);
        self.accept.begin_stopping();
        // After this no gate starts a socket listening, and an acceptor
        // parked on a gate that was never opened returns.
        self.listen_gates.shutdown();
        // Wakes an acceptor waiting in `poll`; it then sees `stopping`.
        self.stop.raise();
        // Merged listeners have no acceptor; their workers' multishot accepts
        // end on `SHUT_RD`. A connection a worker is handing to another as
        // this runs may be placed after the counts below are read.
        for (sockets, merged) in self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            if *merged {
                sockets.shut_down();
            }
        }

        // Each acceptor exits at its next stop check. One holding a
        // connection no worker has room for places it first.
        loop {
            {
                let mut acceptors = self.acceptors.lock().unwrap_or_else(|e| e.into_inner());
                let mut i = 0;
                while i < acceptors.len() {
                    if acceptors[i].is_finished() {
                        // A panic in an acceptor has already been reported
                        // by the panic hook.
                        let _ = acceptors.swap_remove(i).join();
                    } else {
                        i += 1;
                    }
                }
                if acceptors.is_empty() {
                    break;
                }
            }
            if self.flag.load(Ordering::Acquire) {
                return Ok(());
            }
            if expired() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "stop_accepting(): an acceptor did not exit in time",
                ));
            }
            thread::sleep(STOP_ACCEPTING_POLL_INTERVAL);
        }

        // Every acceptor has exited, so these counts are final for the
        // connections they placed.
        let workers = self.accept.workers();
        let placed: Vec<u64> = (0..workers).map(|w| self.accept.placed_count(w)).collect();
        loop {
            let exited = self
                .exited
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            // A worker that has stopped, or whose thread has ended, closed
            // what was left in its channel.
            let pending = placed.iter().enumerate().any(|(w, &n)| {
                !exited.contains(&w) && !self.accept.is_done(w) && self.accept.handled_count(w) < n
            });
            if !pending {
                return Ok(());
            }
            if self.flag.load(Ordering::Acquire) {
                return Ok(());
            }
            if expired() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "stop_accepting(): a worker did not take the connections in its accept \
                     channel in time",
                ));
            }
            thread::sleep(STOP_ACCEPTING_POLL_INTERVAL);
        }
    }

    /// Hold an acceptor thread for `shutdown()` to join. One started after a
    /// shutdown exits on its own and is joined by the next `shutdown()`
    /// (`Drop for Runtime` runs one).
    fn add_acceptor(&self, handle: thread::JoinHandle<()>) {
        self.acceptors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(handle);
    }

    /// Shut down after a task panic, and wake [`Runtime::wait_on_signal`].
    pub(crate) fn shutdown_for_panic(&self) {
        self.shutdown();
        if !self.panicked.swap(true, Ordering::AcqRel) {
            crate::sys::write_token(self.panic_write.as_raw_fd());
        }
    }

    fn panic_fd(&self) -> RawFd {
        self.panic_read.as_raw_fd()
    }

    fn exit_fd(&self) -> RawFd {
        self.exit_read.as_raw_fd()
    }

    /// Record that `worker` stopped abnormally: take it out of the accept
    /// rotation, wake [`Runtime::wait_on_signal`], and shut the runtime down if
    /// `shutdown` is set. Runs on that worker's thread, before it closes its
    /// connections.
    pub(crate) fn worker_exited(&self, worker: usize, shutdown: bool) {
        self.exited
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(worker);
        #[cfg(target_os = "linux")]
        self.steer_away_from(worker);
        crate::sys::write_token(self.exit_write.as_raw_fd());
        if shutdown {
            self.shutdown();
        }
    }

    /// Record that `worker` is stopping because its handler called
    /// [`request_shutdown`](crate::request_shutdown), while the runtime runs
    /// on: take it out of the accept rotation and close what is queued on its
    /// merged sockets, as [`worker_exited`](Self::worker_exited) does, but
    /// wake no [`Runtime::wait_on_signal`] and shut nothing else down, since a
    /// requested stop is not a failure. If it was the last worker accepting,
    /// the merged listeners are shut down, so a connect is refused rather than
    /// left queued with nobody to accept it. Returns `false`, and does
    /// nothing, once the runtime is shutting down: every worker then stops
    /// and the shutdown closes the listeners. Runs on that worker's thread,
    /// before it closes its connections.
    pub(crate) fn worker_stopped(&self, worker: usize) -> bool {
        if self.flag.load(Ordering::Acquire) {
            return false;
        }
        {
            let mut exited = self.exited.lock().unwrap_or_else(|e| e.into_inner());
            if exited.contains(&worker) {
                return false;
            }
            exited.push(worker);
        }
        #[cfg(target_os = "linux")]
        self.steer_away_from(worker);
        true
    }

    #[cfg(all(target_os = "linux", any(feature = "unstable-accept", test)))]
    fn has_exited(&self, worker: usize) -> bool {
        self.exited
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&worker)
    }

    /// Steer the merged listeners away from `worker` and close what is queued
    /// on its sockets. The sockets stay bound until the runtime shuts down:
    /// closing one reorders its group, and a steering program selects by
    /// position in the group. With no worker left to accept, the listeners are
    /// shut down. If only workers taken out of the rotation are left, they go
    /// back in.
    #[cfg(target_os = "linux")]
    fn steer_away_from(&self, worker: usize) {
        let Some(accepting) = self.accepting.get() else {
            return;
        };
        let _steering = self.steering.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flag) = accepting.get(worker) {
            flag.store(false, Ordering::Release);
        }
        let exited = self
            .exited
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let alive: Vec<u32> = (0..accepting.len() as u32)
            .filter(|i| !exited.contains(&(*i as usize)))
            .collect();
        let mut live: Vec<u32> = alive
            .iter()
            .copied()
            .filter(|i| accepting[*i as usize].load(Ordering::Acquire))
            .collect();
        if live.is_empty() && !alive.is_empty() {
            // On the worker's exit path (`report_worker_exit`,
            // `report_worker_stopped`), ahead of its drain.
            crate::task_panic::log_guarded(|| {
                log::warn!("worker {worker} stopped; returning {alive:?} to the accept rotation")
            });
            for i in &alive {
                accepting[*i as usize].store(true, Ordering::Release);
            }
            live = alive;
        }
        let listeners = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        for (sockets, _) in listeners.iter().filter(|(_, merged)| *merged) {
            if live.is_empty() {
                sockets.shut_down();
                continue;
            }
            if let Some(fd) = sockets.fds().next()
                && let Err(e) = crate::reuseport_bpf::attach_live_set(fd, &live)
            {
                crate::task_panic::log_guarded(|| {
                    log::warn!("steering around worker {worker} failed: {e}")
                });
            }
            close_queued(sockets.fd(worker));
        }
    }

    /// Close what reached `worker`'s merged sockets while it drained, and from
    /// then on what reaches them until the runtime shuts down or stops
    /// accepting: a handshake whose SYN chose the worker's socket before the
    /// steering changed finishes on that socket, after the drain as easily as
    /// during it. The sockets stay bound (see
    /// [`steer_away_from`](Self::steer_away_from)), so the reaper thread
    /// (`reap`) accepts and closes each such connection as it arrives, and its
    /// client sees the connection end.
    ///
    /// The close here, before the reaper takes the sockets, is redundant with
    /// the reaper, which would close the same connections once it polls them,
    /// but closes them at once. If the reaper thread cannot be spawned, the
    /// failure is logged at `warn` and nothing closes what reaches the
    /// worker's sockets after this close; the next drain tries to start it
    /// again.
    pub(crate) fn worker_drained(self: &Arc<Self>, worker: usize) {
        #[cfg(target_os = "linux")]
        {
            for (sockets, merged) in self
                .listeners
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
            {
                if *merged {
                    close_queued(sockets.fd(worker));
                }
            }
            {
                let mut drained = self.drained.lock().unwrap_or_else(|e| e.into_inner());
                if !drained.contains(&worker) {
                    drained.push(worker);
                }
            }
            self.start_reaper();
        }
        #[cfg(not(target_os = "linux"))]
        let _ = worker;
    }

    /// Start the reaper thread if it has not been started, or tell the running
    /// one that the set of sockets it polls has changed. Nothing once the
    /// runtime is shutting down, since the shutdown takes every socket out of
    /// the listening state, or while there is no merged listener (the
    /// portable driver, or a launch that has not added its listeners yet;
    /// `reapply_exits` calls this again once it has).
    #[cfg(target_os = "linux")]
    fn start_reaper(self: &Arc<Self>) {
        if self.flag.load(Ordering::Acquire) {
            return;
        }
        let any_merged = self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|(_, merged)| *merged);
        if !any_merged {
            return;
        }
        let mut started = self
            .reaper_started
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *started {
            // Written under the lock, so a reaper that ends on a poll error
            // either reads this token or has cleared the flag first (`reap`).
            crate::sys::write_token(self.reap_write.as_raw_fd());
            return;
        }
        let shutdown = Arc::clone(self);
        match thread::Builder::new()
            .name("rl-reap".into())
            .spawn(move || shutdown.reap())
        {
            Ok(handle) => {
                *started = true;
                drop(started);
                // Joined by `shutdown()`. The reaper leaves on the stop
                // signal, so `stop_accepting()` sees it finish too.
                self.add_acceptor(handle);
            }
            Err(e) => crate::task_panic::log_guarded(|| {
                log::warn!("starting the thread that closes a stopped worker's connections: {e}")
            }),
        }
    }

    /// Wake the reaper to poll the current set of drained workers' sockets.
    #[cfg(target_os = "linux")]
    fn reap_changed(&self) {
        // The token is written under the lock: see `reap`'s poll error.
        let started = self
            .reaper_started
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *started {
            crate::sys::write_token(self.reap_write.as_raw_fd());
        }
    }

    /// The reaper thread: wait on the merged sockets of every drained worker,
    /// and accept and close whatever reaches them, until the stop signal is
    /// raised (`shutdown()`, `stop_accepting()`). A socket that reports a
    /// hangup or an error, or that `accept` reports cannot accept, such as one
    /// the last worker's stop shut down, is left out until the set changes, so
    /// that it does not spin the thread. A socket whose `accept` failed with an
    /// error a retry at once would likely meet again (a full fd table, no
    /// memory) stays in the set but is not polled for
    /// [`ACCEPT_ERROR_BACKOFF`](crate::acceptor::ACCEPT_ERROR_BACKOFF), counted
    /// in `ACCEPT_ERROR_BACKOFF` as the acceptors count it; the stop signal
    /// still ends the wait.
    ///
    /// A `poll` that fails with an error other than `EINTR` or `ENOMEM` ends
    /// the thread, which clears `reaper_started` so that the next drain starts
    /// a new one. A drain that saw the flag still set wrote a change token
    /// instead, under the same lock (`start_reaper`, `reap_changed`): the
    /// thread reads the token under that lock before clearing the flag, and
    /// carries on if one is there. If its next `poll` fails too, it ends, and
    /// the next drain starts a new one.
    #[cfg(target_os = "linux")]
    fn reap(&self) {
        let stop_fd = self.stop.fd();
        let changed_fd = self.reap_read.as_raw_fd();
        // (listener, worker) pairs left out of the poll set.
        let mut given_up: Vec<(usize, usize)> = Vec::new();
        // (listener, worker) pairs not polled until the time given.
        let mut backing_off: Vec<((usize, usize), Instant)> = Vec::new();
        loop {
            if self.flag.load(Ordering::Acquire) {
                return;
            }
            let now = Instant::now();
            backing_off.retain(|(_, until)| *until > now);
            let drained = self
                .drained
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            // Held across the poll, so the fds stay open.
            let sockets: Vec<Arc<ListenerSockets>> = self
                .listeners
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .filter(|(_, merged)| *merged)
                .map(|(sockets, _)| Arc::clone(sockets))
                .collect();
            let mut targets: Vec<((usize, usize), RawFd)> = Vec::new();
            for s in &sockets {
                let listener = Arc::as_ptr(s) as usize;
                for &w in &drained {
                    let key = (listener, w);
                    if let Some(fd) = s.fds().nth(w)
                        && !given_up.contains(&key)
                        && !backing_off.iter().any(|(k, _)| *k == key)
                    {
                        targets.push((key, fd));
                    }
                }
            }
            let mut pfds: Vec<libc::pollfd> = [stop_fd, changed_fd]
                .into_iter()
                .chain(targets.iter().map(|(_, fd)| *fd))
                .map(|fd| libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect();
            let timeout = backing_off
                .iter()
                .map(|(_, until)| until.saturating_duration_since(now))
                .min()
                .map_or(-1, |d| {
                    // Round up, so the wait does not end before the backoff.
                    d.as_nanos()
                        .div_ceil(1_000_000)
                        .min(libc::c_int::MAX as u128) as libc::c_int
                });
            let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout) };
            if n < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    // No memory for the poll's own tables: wait, as the
                    // acceptors do for an `accept` that meets it, and try
                    // again. The stop signal still ends the wait.
                    Some(libc::ENOMEM) => {
                        let mut stop = libc::pollfd {
                            fd: stop_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        let ms = crate::acceptor::ACCEPT_ERROR_BACKOFF.as_millis() as libc::c_int;
                        if unsafe { libc::poll(&mut stop, 1, ms) } < 0 {
                            thread::sleep(crate::acceptor::ACCEPT_ERROR_BACKOFF);
                        } else if stop.revents != 0 {
                            return;
                        }
                        continue;
                    }
                    _ => {}
                }
                // Let the next drain start the reaper again. A change token
                // written before the lock was taken here came from a drain
                // that saw the reaper running and so started none: carry on
                // for it. A drain that takes the lock after this finds the
                // flag cleared and starts a new reaper (`start_reaper`).
                {
                    let mut started = self
                        .reaper_started
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if crate::sys::read_token(changed_fd) {
                        while crate::sys::read_token(changed_fd) {}
                        drop(started);
                        given_up.clear();
                        continue;
                    }
                    *started = false;
                }
                crate::task_panic::log_guarded(|| {
                    log::warn!(
                        "the thread that closes a stopped worker's connections stopped: {err}"
                    )
                });
                return;
            }
            if pfds[0].revents != 0 {
                return;
            }
            if pfds[1].revents != 0 {
                while crate::sys::read_token(changed_fd) {}
                given_up.clear();
            }
            for ((key, fd), pfd) in targets.iter().zip(&pfds[2..]) {
                if pfd.revents == 0 {
                    continue;
                }
                let found = if pfd.revents & libc::POLLIN != 0 {
                    close_queued(*fd)
                } else {
                    QueueClosed::Stopped
                };
                match found {
                    QueueClosed::Backoff => {
                        crate::metrics::CONNECTIONS
                            .increment(crate::metrics::conn::ACCEPT_ERROR_BACKOFF);
                        backing_off
                            .push((*key, Instant::now() + crate::acceptor::ACCEPT_ERROR_BACKOFF));
                    }
                    QueueClosed::Stopped => given_up.push(*key),
                    QueueClosed::Empty if pfd.revents & REAP_GIVE_UP != 0 => given_up.push(*key),
                    QueueClosed::Empty => {}
                }
            }
        }
    }

    /// Apply earlier worker exits to listeners added since, and start the
    /// reaper for a worker whose drain ended before they were added.
    fn reapply_exits(self: &Arc<Self>) {
        #[cfg(target_os = "linux")]
        {
            let exited = self
                .exited
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            for worker in exited {
                self.steer_away_from(worker);
            }
            if !self
                .drained
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            {
                self.start_reaper();
            }
        }
    }
}

// `Drop` calls `shutdown()` so that `drop(runtime); for h in handles { h.join() }`
// returns. `shutdown()` is idempotent, so an earlier explicit call is harmless.
impl Drop for Runtime {
    fn drop(&mut self) {
        // `shutdown()` is idempotent:
        //   * `shutdown_flag.store(true)` is monotonic — a second store
        //     is a no-op.
        //   * `ListenerSockets::shut_down` sets a socket option, calls
        //     `shutdown(SHUT_RD)`, and removes a Unix socket file whose
        //     device and inode still match; all three can repeat.
        //   * `WakeHandle::wake` after the workers have joined goes to an
        //     eventfd (io_uring) or a backend waker (mio) that is still
        //     open but unread, and reports no error.
        // Calling it unconditionally here makes the RAII idiom work
        // while leaving the explicit `.shutdown()` path unchanged.
        self.shutdown();
    }
}

/// Internal enum for the bound listen address.
enum BindAddr {
    Tcp(SocketAddr),
    Unix(PathBuf),
    /// An abstract name from `RinglineBuilder::bind_unix_abstract`: the bytes
    /// after the leading NUL.
    #[cfg(target_os = "linux")]
    UnixAbstract(Vec<u8>),
    /// A socket from `RinglineBuilder::bind_fd`.
    Fd(OwnedFd),
}

impl BindAddr {
    fn is_unix(&self) -> bool {
        match self {
            BindAddr::Tcp(_) => false,
            BindAddr::Unix(_) => true,
            #[cfg(target_os = "linux")]
            BindAddr::UnixAbstract(_) => true,
            BindAddr::Fd(fd) => socket_family(fd.as_raw_fd()) == Some(crate::sys::AF_UNIX),
        }
    }
}

/// The address family a socket is bound in, from `getsockname(2)`.
fn socket_family(fd: RawFd) -> Option<libc::c_int> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockname(
            fd,
            &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
            &mut len,
        )
    };
    (rc == 0).then_some(storage.ss_family as libc::c_int)
}

/// Whether a Unix-domain socket is bound to a path or, on Linux, an abstract
/// name. An unbound one reports no bytes after the family from `getsockname`
/// on Linux, and an empty path (16 bytes, the first NUL) on macOS.
fn unix_socket_is_bound(fd: RawFd) -> bool {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockname(
            fd,
            &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
            &mut len,
        )
    };
    if rc != 0 {
        return false;
    }
    let path_offset = std::mem::offset_of!(crate::sys::sockaddr_un, sun_path);
    if (len as usize) <= path_offset {
        return false;
    }
    // SAFETY: `storage` is large enough for a `sockaddr_un`.
    let un =
        unsafe { &*(&storage as *const libc::sockaddr_storage as *const crate::sys::sockaddr_un) };
    // A leading NUL is an abstract name on Linux, and no path elsewhere.
    cfg!(target_os = "linux") || un.sun_path[0] != 0
}

/// Why `fd` cannot be a listener from `RinglineBuilder::bind_fd`, if it
/// cannot: it must be a `SOCK_STREAM` socket bound in `AF_INET`, `AF_INET6`
/// or `AF_UNIX` and not connected, and an inet socket must not be on port 0,
/// which is what `getsockname` reports for one that was never bound.
///
/// Hermit has no `SO_TYPE` option, so there the socket type is not checked
/// and a datagram socket fails later, when it is listened on or accepted
/// from.
fn check_listener_fd(fd: RawFd) -> Result<(), String> {
    #[cfg(not(target_os = "hermit"))]
    check_stream_socket(fd)?;
    check_unconnected_and_bound(fd)
}

/// `fd` is a `SOCK_STREAM` socket (`SO_TYPE`).
#[cfg(not(target_os = "hermit"))]
fn check_stream_socket(fd: RawFd) -> Result<(), String> {
    let mut kind: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            &mut kind as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(format!(
            "bind_fd(): fd {fd} is not a socket: {}",
            io::Error::last_os_error()
        ));
    }
    if kind != libc::SOCK_STREAM {
        return Err(format!("bind_fd(): fd {fd} is not a SOCK_STREAM socket"));
    }
    Ok(())
}

/// `fd` is not connected and is bound in `AF_INET`, `AF_INET6` or `AF_UNIX`.
fn check_unconnected_and_bound(fd: RawFd) -> Result<(), String> {
    // A connected stream socket cannot listen. `getpeername` fails with
    // `ENOTCONN` on one that is not connected.
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut peer_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            fd,
            &mut peer as *mut libc::sockaddr_storage as *mut libc::sockaddr,
            &mut peer_len,
        )
    } == 0
    {
        return Err(format!("bind_fd(): fd {fd} is a connected socket"));
    }
    match socket_family(fd) {
        Some(crate::sys::AF_UNIX) if unix_socket_is_bound(fd) => Ok(()),
        Some(crate::sys::AF_UNIX) => Err(format!("bind_fd(): fd {fd} is not bound to a path")),
        Some(libc::AF_INET) | Some(libc::AF_INET6) => match getsockname_v4_v6(fd) {
            Some(addr) if addr.port() != 0 => Ok(()),
            _ => Err(format!("bind_fd(): fd {fd} is not bound to a port")),
        },
        _ => Err(format!(
            "bind_fd(): fd {fd} is not an AF_INET, AF_INET6 or AF_UNIX socket"
        )),
    }
}

/// What a `bind*()` call asked for, before anything is bound. One per call, in
/// call order, so its position becomes its
/// [`ListenerId`](crate::ListenerId).
struct ListenerSpec {
    addr: BindAddr,
    /// TLS for this listener only. `None` falls back to the process-wide
    /// `ConfigBuilder::tls()`, so single-listener setups are unchanged.
    tls: Option<crate::config::TlsConfig>,
    /// Bind this listener but do not listen on it until a handler calls
    /// [`begin_listening`](crate::begin_listening). `false`, the default,
    /// listens during `launch()`.
    defer_listen: bool,
}

/// A listener the runtime owns, after binding. One per `bind*()` call, in
/// call order, so its position is its [`ListenerId`](crate::ListenerId).
struct ListenerHandle {
    /// One socket in pool mode. In merged mode, one `SO_REUSEPORT` socket per
    /// worker, all bound to the same address. Weak, so the sockets close once
    /// the threads accepting on them exit after a shutdown, while the
    /// `Runtime` is still alive.
    #[cfg_attr(
        not(all(target_os = "linux", any(feature = "unstable-accept", test))),
        allow(dead_code)
    )]
    sockets: std::sync::Weak<ListenerSockets>,
    /// `Some` for a TCP listener (after zero-port resolution), `None` for Unix.
    bound_addr: Option<SocketAddr>,
    /// Whether `sockets` form a `SO_REUSEPORT` group that can be steered —
    /// true only for a merged-mode TCP listener, where socket `i` belongs to
    /// worker `i`. A pool-mode listener has a single socket and no group to steer.
    ///
    /// Only read by `set_worker_accepting`, which is Linux-only because
    /// reuseport steering is.
    #[cfg_attr(
        not(all(target_os = "linux", any(feature = "unstable-accept", test))),
        allow(dead_code)
    )]
    steerable: bool,
}

/// Resolve the bound address of a socket via `getsockname(2)`. Returns
/// `None` if the fd is not an IPv4 or IPv6 socket or the syscall fails.
pub(crate) fn getsockname_v4_v6(fd: RawFd) -> Option<SocketAddr> {
    use std::mem::{MaybeUninit, size_of};

    let mut storage: MaybeUninit<libc::sockaddr_storage> = MaybeUninit::zeroed();
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockname(
            fd,
            storage.as_mut_ptr() as *mut libc::sockaddr,
            &mut len as *mut _,
        )
    };
    if rc != 0 {
        return None;
    }
    let s = unsafe { storage.assume_init() };
    match s.ss_family as i32 {
        libc::AF_INET => {
            let addr_in: libc::sockaddr_in =
                unsafe { std::ptr::read(&s as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(addr_in.sin_addr.s_addr));
            let port = u16::from_be(addr_in.sin_port);
            Some(SocketAddr::from((ip, port)))
        }
        libc::AF_INET6 => {
            let addr_in6: libc::sockaddr_in6 =
                unsafe { std::ptr::read(&s as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(addr_in6.sin6_addr.s6_addr);
            let port = u16::from_be(addr_in6.sin6_port);
            Some(SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

/// Builder for launching ringline workers with optional listener/acceptor.
///
/// Create a builder with [`RinglineBuilder::new(config)`](Self::new), optionally
/// call [`.bind(addr)`](Self::bind) to listen for inbound connections, then
/// call [`.launch::<Handler>()`](Self::launch) to start the worker threads.
///
/// If no bind address is set, ringline runs in client-only mode: no TCP
/// listener or acceptor thread is created, and workers can initiate outbound
/// connections via [`AsyncEventHandler::on_start`].
///
/// # Example: Echo Server
///
/// ```no_run
/// use ringline::{AsyncEventHandler, Config, Connection, ParseResult, RinglineBuilder};
///
/// struct Echo;
///
/// impl AsyncEventHandler for Echo {
///     fn on_accept(&self, mut conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
///         async move {
///             let (mut tx, mut rx) = conn.split();
///             loop {
///                 let n = rx.with_data(|data| {
///                     let _ = tx.send(data);
///                     ParseResult::Consumed(data.len())
///                 }).await;
///                 if n == 0 { break; }
///             }
///         }
///     }
///     fn create_for_worker(_id: usize) -> Self { Echo }
/// }
///
/// fn main() -> Result<(), ringline::Error> {
///     let config = Config::default();
///     let (runtime, handles) = RinglineBuilder::new(config)
///         .bind("0.0.0.0:7878".parse().unwrap())
///         .launch::<Echo>()?;
///
///     // Wait for shutdown signal
///     runtime.wait_on_signal();
///
///     // Join all worker threads
///     for h in handles {
///         h.join().unwrap()?;
///     }
///     Ok(())
/// }
/// ```
///
/// # Example: Client-Only Mode
///
/// ```no_run
/// use ringline::{AsyncEventHandler, Config, RinglineBuilder};
/// use std::pin::Pin;
/// use std::future::Future;
///
/// struct ClientHandler;
///
/// impl AsyncEventHandler for ClientHandler {
///     fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
///         Some(Box::pin(async {
///             // Connect to Redis on startup
///             match ringline::connect("127.0.0.1:6379".parse().unwrap()).await {
///                 Ok(_conn) => println!("Connected to Redis"),
///                 Err(e) => eprintln!("Failed to connect: {e}"),
///             }
///         }))
///     }
///     fn on_accept(&self, _conn: ringline::Connection) -> impl std::future::Future<Output = ()> + 'static {
///         async {} // No inbound connections in client-only mode
///     }
///     fn create_for_worker(_id: usize) -> Self { ClientHandler }
/// }
///
/// fn main() -> Result<(), ringline::Error> {
///     let config = Config::default();
///     let (runtime, handles) = RinglineBuilder::new(config)
///         // No .bind() call = client-only mode
///         .launch::<ClientHandler>()?;
///
///     runtime.wait_on_signal();
///     for h in handles { h.join().unwrap()?; }
///     Ok(())
/// }
/// ```
///
/// # Example: Unix Domain Socket
///
/// ```no_run
/// use ringline::{AsyncEventHandler, Config, Connection, ParseResult, RinglineBuilder};
///
/// struct Handler;
/// impl AsyncEventHandler for Handler {
///     fn on_accept(&self, mut conn: Connection) -> impl std::future::Future<Output = ()> + 'static {
///         async move {
///             let (mut tx, mut rx) = conn.split();
///             loop {
///                 let n = rx.with_data(|_data| ParseResult::Consumed(0)).await;
///                 if n == 0 { break; }
///             }
///         }
///     }
///     fn create_for_worker(_id: usize) -> Self { Handler }
/// }
///
/// fn main() -> Result<(), ringline::Error> {
///     let config = Config::default();
///     let (runtime, handles) = RinglineBuilder::new(config)
///         .bind_unix("/tmp/app.sock")
///         .launch::<Handler>()?;
///
///     runtime.wait_on_signal();
///     for h in handles { h.join().unwrap()?; }
///     Ok(())
/// }
/// ```
pub struct RinglineBuilder {
    config: Config,
    listeners: Vec<ListenerSpec>,
    /// `defer_listen()` was called with no listener to apply it to. Reported
    /// by `launch()` rather than panicking at the call, so it reads like
    /// every other configuration error.
    defer_listen_without_bind: bool,
}

impl RinglineBuilder {
    /// Create a new builder with the given config.
    pub fn new(config: Config) -> Self {
        RinglineBuilder {
            config,
            listeners: Vec::new(),
            defer_listen_without_bind: false,
        }
    }

    /// Set the bind address for the TCP listener. If not set, no listener
    /// or acceptor thread is created (client-only mode).
    pub fn bind(mut self, addr: SocketAddr) -> Self {
        self.listeners.push(ListenerSpec {
            addr: BindAddr::Tcp(addr),
            tls: None,
            defer_listen: false,
        });
        self
    }

    /// Set the bind path for a Unix domain socket listener. If not set, no
    /// listener or acceptor thread is created (client-only mode).
    ///
    /// An existing socket file at the given path is removed before binding
    /// only if nothing is listening on it: the runtime connects to it, and a
    /// refused connection marks it stale. If the connection succeeds, or on
    /// Linux fails because the listener's backlog is full, the launch fails
    /// with `AddrInUse` and the file is left alone. A listener
    /// that refuses connections counts as stale and its file is removed: on
    /// macOS, one whose backlog is full; on any platform, one bound with
    /// [`defer_listen`](RinglineBuilder::defer_listen) that has not been
    /// opened yet. A file of another type is left in place and the launch
    /// fails. When the listener's acceptor exits (at [`Runtime::shutdown`],
    /// [`Runtime::stop_accepting`], or when every worker has exited), the
    /// runtime removes the socket file it created, provided the path still
    /// names the same file (same device and inode), so a socket another
    /// process has since bound at the path is not removed. To replace a
    /// running server's socket, remove the file before `launch`. A path
    /// longer than `sun_path` allows (103 bytes on macOS, 107 on Linux) fails
    /// with `InvalidInput`, and so does a path containing a NUL byte at any
    /// position, as `std::os::unix::net::UnixListener::bind` does. A leading
    /// NUL does not select an abstract name; on Linux, use
    /// `bind_unix_abstract` for that. An empty path fails with
    /// `InvalidInput` too.
    ///
    /// [`Runtime::bound_addr_of`] reports `None` for a Unix listener.
    pub fn bind_unix(mut self, path: impl AsRef<Path>) -> Self {
        self.listeners.push(ListenerSpec {
            addr: BindAddr::Unix(path.as_ref().to_path_buf()),
            tls: None,
            defer_listen: false,
        });
        self
    }

    /// Add a Unix-domain socket listener bound to an abstract name (Linux
    /// only). Accumulates like [`bind`](Self::bind).
    ///
    /// `name` is the bytes after the leading NUL, as
    /// `std::os::unix::net::SocketAddr::from_abstract_name` takes it, and may
    /// contain NUL bytes. No trailing NUL is added, so a client that passes
    /// the same bytes to `from_abstract_name`, or to
    /// [`connect_unix_abstract`](crate::connect_unix_abstract), reaches the
    /// listener. A name longer than 107 bytes fails the launch with
    /// `InvalidInput`.
    ///
    /// An abstract name has no file: nothing is probed or removed before the
    /// bind or at shutdown. A name another socket holds fails the launch with
    /// `AddrInUse`, and the name is released when the listener's socket
    /// closes. [`Runtime::bound_addr_of`] reports `None`, as for
    /// [`bind_unix`](Self::bind_unix).
    #[cfg(target_os = "linux")]
    pub fn bind_unix_abstract(mut self, name: impl AsRef<[u8]>) -> Self {
        self.listeners.push(ListenerSpec {
            addr: BindAddr::UnixAbstract(name.as_ref().to_vec()),
            tls: None,
            defer_listen: false,
        });
        self
    }

    /// Add a listener on a socket the caller made or received, such as one
    /// systemd passes in `LISTEN_FDS` or keeps in its fd store.
    ///
    /// The socket must be a `SOCK_STREAM` socket in `AF_INET`, `AF_INET6` or
    /// `AF_UNIX`, bound (an inet socket to a port other than 0) and not
    /// connected; `launch()` refuses anything else. It may already be
    /// listening. A Unix-domain socket's path is neither created nor removed.
    /// Accumulates like [`bind`](Self::bind).
    ///
    /// The runtime owns `fd`: it closes it when the listener closes, or when
    /// `launch()` fails. To keep using the socket, pass a duplicate
    /// ([`OwnedFd::try_clone`]). Systemd keeps its own copy of a socket it
    /// passes or stores.
    ///
    /// The runtime changes the socket, and every process holding it sees the
    /// changes, since they are on the socket or its open file description: it
    /// sets close-on-exec, `O_NONBLOCK` and `SO_REUSEADDR`, and calls
    /// `listen(2)` with [`ConfigBuilder::backlog`](crate::ConfigBuilder::backlog),
    /// at launch or, with [`defer_listen()`](Self::defer_listen), when the
    /// gate opens. On a socket already listening, that sets its backlog,
    /// replacing systemd's `Backlog=`. It does not change the socket's
    /// `TCP_NODELAY`. Each TCP connection accepted from it gets the value of
    /// [`ConfigBuilder::tcp_nodelay`](crate::ConfigBuilder::tcp_nodelay), on
    /// or off, and, when
    /// [`ConfigBuilder::tcp_user_timeout`](crate::ConfigBuilder::tcp_user_timeout)
    /// is set, that `TCP_USER_TIMEOUT`.
    ///
    /// The runtime never calls `shutdown(SHUT_RD)` on this socket, which
    /// would take it out of the listening state for every process holding it
    /// and reset the connections in its backlog. When its acceptor exits for
    /// any reason, such as [`Runtime::shutdown`](crate::Runtime::shutdown),
    /// every worker exiting, or a fatal accept error, it keeps listening, and
    /// connections wait in its backlog until another holder accepts them or
    /// the last holder closes it. Connections already taken from the backlog
    /// are closed at shutdown, including any not yet handed to a handler, and
    /// the acceptor can take one more if it is in `accept` when the shutdown
    /// begins.
    ///
    /// With `defer_listen()`, a socket that is already listening defers only
    /// `accept`: the kernel completes handshakes and queues them, so a TCP
    /// check passes before the gate opens.
    ///
    /// TLS falls back to the process-wide
    /// [`ConfigBuilder::tls`](crate::ConfigBuilder::tls), as for `bind`. There
    /// is no per-listener TLS variant, so a TLS listener from an fd cannot sit
    /// beside plaintext listeners.
    ///
    /// With the `unstable-accept` feature, not supported with
    /// `AcceptMode::Merged` on the io_uring backend, where `launch()` refuses
    /// it.
    pub fn bind_fd(mut self, fd: OwnedFd) -> Self {
        self.listeners.push(ListenerSpec {
            addr: BindAddr::Fd(fd),
            tls: None,
            defer_listen: false,
        });
        self
    }

    /// Bind a TCP listener that terminates TLS with its own configuration.
    ///
    /// The config applies to this listener alone, so one process can serve
    /// plaintext on one port and TLS on another — or two ports with different
    /// certificates. Accumulates like [`bind`](Self::bind).
    ///
    /// A listener bound with plain `bind()` falls back to the process-wide
    /// [`ConfigBuilder::tls`](crate::ConfigBuilder::tls) if one is set, which
    /// is how single-listener TLS setups behaved before per-listener configs
    /// existed. To serve a plaintext listener alongside a TLS one, leave the
    /// process-wide config unset and use `bind_tls` for the TLS listener.
    pub fn bind_tls(mut self, addr: SocketAddr, tls: crate::config::TlsConfig) -> Self {
        self.listeners.push(ListenerSpec {
            addr: BindAddr::Tcp(addr),
            tls: Some(tls),
            defer_listen: false,
        });
        self
    }

    /// Bind the most recently added listener without listening on it.
    ///
    /// The port is reserved against sockets that do not set `SO_REUSEADDR`.
    /// On Linux 7.4, any stable kernel with upstream commit 947ccedf683e, and
    /// on mio below Linux 6.8, a socket that sets it can also bind the port, but cannot
    /// listen on it while the port is held. The kernel does not complete
    /// handshakes on this listener, so a TCP readiness probe fails while the
    /// server is not ready. On Linux the peer is refused with `ECONNREFUSED`;
    /// on macOS and the BSDs the SYN is dropped and the peer times out.
    ///
    /// Call [`begin_listening()`](crate::begin_listening) with this
    /// listener's [`ListenerId`](crate::ListenerId) once the server can
    /// serve. [`on_start`](crate::AsyncEventHandler::on_start) is the usual
    /// place, since work that needs the runtime (outbound connections,
    /// timers, fs) runs there. From a thread that is not a ringline worker,
    /// call [`ListenHandle::begin_listening`](crate::ListenHandle::begin_listening)
    /// on the handle from [`Runtime::listen_handle`] instead.
    ///
    /// The first `begin_listening` call opens the listener for every worker,
    /// and connections are then spread across all of them. `on_start` runs
    /// on each worker, so if each worker has its own warmup, count completions
    /// and call `begin_listening` from the last one to finish.
    ///
    /// `listen(2)` is not called on the socket until `begin_listening` is. A
    /// socket that listens but does not accept still completes handshakes, so
    /// a TCP check passes against it; a bound socket that does not listen does
    /// not.
    ///
    /// Applies to the listener added by the most recent
    /// [`bind`](Self::bind), [`bind_unix`](Self::bind_unix),
    /// [`bind_tls`](Self::bind_tls) or [`bind_fd`](Self::bind_fd) call, so it
    /// is written immediately after one. UDP binds are not listeners and are
    /// unaffected. Calling it before any of those is a configuration error
    /// that `launch()` reports.
    ///
    /// With the `unstable-accept` feature, not supported with
    /// `AcceptMode::Merged` on the io_uring backend, where `launch()` refuses
    /// the combination.
    ///
    /// ```no_run
    /// # use ringline::{Config, RinglineBuilder};
    /// # fn example(config: Config) -> Result<(), ringline::Error> {
    /// let builder = RinglineBuilder::new(config)
    ///     .bind("0.0.0.0:8080".parse().unwrap())  // health, serving at once
    ///     .bind("0.0.0.0:9090".parse().unwrap())  // data, gated
    ///     .defer_listen();
    /// # let _ = builder;
    /// # Ok(())
    /// # }
    /// ```
    pub fn defer_listen(mut self) -> Self {
        match self.listeners.last_mut() {
            Some(spec) => spec.defer_listen = true,
            // Recorded rather than panicked: the builder reports every other
            // misconfiguration through `launch()`.
            None => self.defer_listen_without_bind = true,
        }
        self
    }

    /// Bind a UDP socket on each worker (with `SO_REUSEPORT`).
    ///
    /// Can be called multiple times to bind multiple UDP addresses.
    /// Each worker creates its own socket per address. With a zero port,
    /// `launch` chooses one port and every worker binds it. The kernel
    /// delivers each datagram to one worker, so with more than one worker a
    /// reply can arrive at a worker other than the one that sent the request.
    /// Read the port back with [`Runtime::bound_udp_addrs`].
    pub fn bind_udp(mut self, addr: SocketAddr) -> Self {
        self.config.udp_bind.push(addr);
        self.config.udp_connect_peers.push(None);
        self
    }

    /// Bind a UDP socket on each worker (with `SO_REUSEPORT`) and immediately
    /// `connect(2)` it to `peer`. The kernel then filters incoming datagrams
    /// to `peer`, on both backends. On io_uring a send to `peer` without GSO
    /// segmentation also uses a plain `send` instead of `sendmsg`.
    ///
    /// `launch` returns an error if `connect(2)` fails, for example when
    /// `peer` is in a different address family from `local`. A `send_to` an
    /// address other than `peer` is sent on Linux; on macOS it fails with
    /// `EISCONN`.
    ///
    /// With a zero local port, each worker's socket gets its own port and
    /// receives the replies to what it sent. [`Runtime::bound_udp_addrs`]
    /// reports `None` for this bind.
    pub fn bind_udp_connected(mut self, local: SocketAddr, peer: SocketAddr) -> Self {
        self.config.udp_bind.push(local);
        self.config.udp_connect_peers.push(Some(peer));
        self
    }

    /// Check the listener configuration, before `launch_inner` builds
    /// anything.
    ///
    /// These depend only on the builder, so they run beside
    /// `Config::validate` rather than after the worker threads, channel pairs
    /// and thread pools exist.
    fn validate_listeners(&self) -> Result<(), crate::error::Error> {
        if self.defer_listen_without_bind {
            return Err(crate::error::Error::RingSetup(
                "defer_listen() was called before any bind(): it applies to the listener \
                 added by the preceding bind call, so it belongs immediately after one"
                    .into(),
            ));
        }
        // Merged mode arms accept on the worker rings rather than in an
        // acceptor thread, so a gate would have to reach `arm_merged_accepts`
        // per listener rather than the single process-wide `merged_accept_live`
        // flag it reads. Refused rather than ignored: a deferral that does not defer
        // would pass a readiness probe against a server that cannot serve.
        let merged = self.config.accept_mode == crate::accept::AcceptMode::Merged
            && ActiveDriver::MERGED_ACCEPT;
        if merged && self.listeners.iter().any(|spec| spec.defer_listen) {
            return Err(crate::error::Error::RingSetup(
                "defer_listen() is not supported with AcceptMode::Merged; use the default \
                 AcceptMode::Pool, or bind that listener without deferring"
                    .into(),
            ));
        }
        for spec in &self.listeners {
            if let BindAddr::Fd(fd) = &spec.addr {
                if merged {
                    return Err(crate::error::Error::RingSetup(
                        "bind_fd() is not supported with AcceptMode::Merged; use the default \
                         AcceptMode::Pool"
                            .into(),
                    ));
                }
                check_listener_fd(fd.as_raw_fd()).map_err(crate::error::Error::RingSetup)?;
            }
        }
        Ok(())
    }

    /// Launch worker threads with the async `AsyncEventHandler`.
    ///
    /// Each accepted connection gets a long-lived async task. The executor
    /// polls futures on the same thread-per-core model. `launch()` waits for
    /// each worker to construct and prepare its backend before creating the
    /// listener. Errors from the subsequent event-loop run can still surface
    /// through the returned worker handles after the listener is live.
    pub fn launch<A: AsyncEventHandler>(self) -> LaunchResult {
        self.launch_inner(
            |worker_id,
             config,
             accept_rx,
             eventfd,
             shutdown_flag,
             resolve_rx,
             resolve_tx,
             resolver,
             spawn_rx,
             spawn_tx,
             spawner,
             blocking_rx,
             blocking_tx,
             blocking_pool,
             region_rx,
             startup_tx| {
                let handler = A::create_for_worker(worker_id);
                let event_loop_result = ActiveDriver::new_event_loop(
                    &config,
                    handler,
                    accept_rx,
                    eventfd,
                    shutdown_flag,
                    resolve_rx,
                    resolve_tx,
                    resolver,
                    spawn_rx,
                    spawn_tx,
                    spawner,
                    blocking_rx,
                    blocking_tx,
                    blocking_pool,
                    region_rx,
                );

                let mut event_loop = match event_loop_result {
                    Ok(event_loop) => event_loop,
                    Err(e) => {
                        let _ = startup_tx.send(Err(e));
                        return Err(startup_failure_placeholder());
                    }
                };

                // Keep `event_loop` in this final local binding from
                // preparation through `run()`: the io_uring eventfd-read SQE
                // points into its inline driver storage, so moving the value
                // after `prepare_run()` would invalidate that pointer.
                if let Err(e) = event_loop.prepare_run() {
                    let _ = startup_tx.send(Err(e));
                    return Err(startup_failure_placeholder());
                }

                // Signal only after the backend preparation Ringline knows can
                // fail before `run()`. This lets `launch()` surface those
                // errors rather than burying them in an unjoined worker.
                let _ = startup_tx.send(Ok(()));
                drop(startup_tx);
                // An unwind out of here would free memory the kernel can
                // still use and skip the close of every connection, so a
                // panic in the runtime is caught where `event_loop` outlives
                // it.
                let run_result = catch_unwind(AssertUnwindSafe(|| event_loop.run()));
                let cause = match &run_result {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(e.to_string()),
                    Err(payload) => Some(format!("panic: {}", panic_payload(&**payload))),
                };
                let mut drain_panicked = false;
                // A worker that stopped itself while the runtime runs on was
                // steered away before its drain (`report_worker_stopped`):
                // close what reached its merged sockets meanwhile.
                if cause.is_none() && event_loop.stopped_itself() {
                    event_loop.report_worker_drained(worker_id);
                }
                if let Some(cause) = cause {
                    event_loop.report_worker_exit(worker_id, &cause);
                    let drained =
                        catch_unwind(AssertUnwindSafe(|| event_loop.drain_after_failure()));
                    event_loop.report_worker_drained(worker_id);
                    drain_panicked = drained.is_err();
                }
                // A drain that panicked, or that ended with a disk operation
                // in flight, leaves memory the kernel (io_uring) or a disk-I/O
                // pool thread (mio) can still use: leak the event loop, tasks
                // included, since a task's read or write future can own the
                // buffer (#824, #856).
                let memory_in_use = !drain_panicked && event_loop.memory_in_use_at_exit();
                if memory_in_use {
                    crate::task_panic::log_guarded(|| {
                        log::warn!(
                            "worker {worker_id} exited with a disk operation still in \
                             flight; leaking its tasks and event loop"
                        )
                    });
                }
                if drain_panicked || memory_in_use {
                    let task_panic = event_loop.take_task_panic();
                    // Safety: `event_loop` is leaked on the next line, so
                    // nothing uses the ring again.
                    unsafe { event_loop.close_ring() };
                    std::mem::forget(event_loop);
                    return match (task_panic, run_result) {
                        (Some(panic), _) => Err(crate::error::Error::TaskPanicked(panic)),
                        (None, Ok(result)) => result,
                        (None, Err(payload)) => std::panic::resume_unwind(payload),
                    };
                }
                event_loop.drop_tasks();
                // Under `TaskPanicPolicy::Shutdown`, a panic on this worker
                // shut the runtime down; report it as this worker's result,
                // ahead of any error from the drain that followed.
                let task_panic = event_loop.take_task_panic();
                // A `Drop` that panics here must not replace the panic below.
                if run_result.is_err() {
                    let _ = crate::task_panic::drop_caught(event_loop);
                } else {
                    drop(event_loop);
                }
                match (task_panic, run_result) {
                    (Some(panic), _) => Err(crate::error::Error::TaskPanicked(panic)),
                    (None, Ok(result)) => result,
                    (None, Err(payload)) => std::panic::resume_unwind(payload),
                }
            },
        )
    }

    /// Common infrastructure setup for launch.
    #[allow(clippy::needless_range_loop)]
    #[allow(clippy::type_complexity)]
    fn launch_inner<F>(mut self, worker_fn: F) -> LaunchResult
    where
        F: Fn(
                usize,
                Config,
                Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
                (crate::wakeup::WakeSource, crate::wakeup::WakeFd),
                Arc<AtomicBool>,
                Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
                Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
                Option<Arc<crate::resolver::ResolverPool>>,
                Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
                Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
                Option<Arc<crate::spawner::SpawnerPool>>,
                Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
                Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
                Option<Arc<crate::blocking::BlockingPool>>,
                crate::region_registry::RegionControlRx,
                crossbeam_channel::Sender<StartupResult>,
            ) -> Result<(), crate::error::Error>
            + Send
            + Clone
            + 'static,
    {
        // Re-validate: RinglineBuilder::bind_udp / bind_udp_connected mutate
        // udp_bind AFTER ConfigBuilder::build() ran validate(), and every
        // UDP check is gated on !udp_bind.is_empty() — so builder-bound UDP
        // sockets used to skip validation entirely (e.g. GRO with a
        // too-small buffer silently truncates datagrams). `bind_tls` adds TLS
        // the same way, so the per-listener configs are filled in first for
        // the TLS slot-size check.
        self.config.listener_tls = self.listeners.iter().map(|l| l.tls.clone()).collect();
        self.config.validate()?;
        self.validate_listeners()?;
        ActiveDriver::check_kernel()?;

        let num_threads = if self.config.worker.threads == 0 {
            crate::topology::physical_core_count()
        } else {
            self.config.worker.threads
        };

        // SMT-aware pinning: when the requested worker range fits within
        // the physical cores the process may run on, treat
        // `core_offset + worker_id` as an index into those cores and pin to
        // each core's first allowed SMT sibling. On machines that enumerate
        // hyperthread siblings adjacently (cpu0/cpu1 = one core), logical
        // ids would stack two workers on one core. Ranges that don't fit
        // index the allowed logical CPUs instead, so deliberate hyperthread
        // layouts remain expressible, and a range past them is refused: a
        // CPU id outside the mask could be one another worker is pinned to.
        // Without a readable mask the index is the CPU id. Checked before any
        // thread starts or limit changes, since only the worker count is needed.
        let allowed_cpus: Option<Vec<usize>> = if self.config.worker.pin_to_core {
            crate::topology::allowed_cpus()
        } else {
            None
        };
        let physical_cpus: Option<Vec<usize>> = if self.config.worker.pin_to_core {
            crate::topology::physical_core_first_cpus().filter(|cpus| {
                self.config.worker.core_offset.saturating_add(num_threads) <= cpus.len()
            })
        } else {
            None
        };
        if let (None, Some(allowed)) = (&physical_cpus, &allowed_cpus)
            && self.config.worker.core_offset.saturating_add(num_threads) > allowed.len()
        {
            return Err(crate::error::Error::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "core_offset {} + {num_threads} workers exceeds the {} CPUs the process \
                     may run on; check ConfigBuilder::core_offset and ConfigBuilder::workers",
                    self.config.worker.core_offset,
                    allowed.len()
                ),
            )));
        }

        // Each worker's SQPOLL thread CPU (#834). A `sqpoll_cpus` list can be
        // checked against the worker count only now that it is known.
        let sq_thread_cpus = if self.config.sqpoll {
            crate::config::sq_thread_cpus(self.config.sqpoll_cpu.as_ref(), num_threads)?
        } else {
            vec![None; num_threads]
        };

        // Each worker binds its own socket per UDP address, so an unresolved
        // zero port gives each worker its own ephemeral port. Resolve it here
        // for every bind that should share one port. The first worker to set
        // up the bind takes the reserving socket as its own, so every socket
        // on the port is read by a worker.
        let (udp_reserved, udp_addrs) =
            resolve_zero_port_udp_binds(&mut self.config.udp_bind, &self.config.udp_connect_peers)?;
        self.config.udp_reserved = udp_reserved
            .into_iter()
            .map(std::sync::Mutex::new)
            .collect::<Vec<_>>()
            .into();

        // Before the descriptor check: fitting the rings to `RLIMIT_MEMLOCK`
        // can lower `max_connections`.
        ActiveDriver::ensure_memlock_limit(&mut self.config, num_threads)?;
        ensure_nofile_limit(&self.config, num_threads)?;
        ActiveDriver::prepare_fixed_buffer_sends(&mut self.config, num_threads);

        crate::metrics::init_metadata();

        // Create per-worker channels and wake handles. `worker_wake_handles`
        // (Arc-based) is what `Runtime` keeps and what
        // `worker_wake_handle()` hands out to users; `worker_wake_fds`
        // (Copy) is what internal request structs and peer handoff use on hot
        // paths; the acceptor takes owning `WakeHandle`s.
        let mut worker_txs = Vec::with_capacity(num_threads);
        let mut worker_rxs = Vec::with_capacity(num_threads);
        let mut worker_eventfds = Vec::with_capacity(num_threads);
        let mut worker_wake_fds = Vec::with_capacity(num_threads);
        let mut worker_wake_handles = Vec::with_capacity(num_threads);

        for _ in 0..num_threads {
            // Bounded so a slow worker applies backpressure on the acceptor
            // rather than queuing fds indefinitely. On full, the acceptor
            // tries the next worker; if every worker is full, it stops
            // accepting until one has room, which leaves connections in the
            // kernel's listen queue.
            let (tx, rx) = crate::handoff::bounded::<crate::acceptor::AcceptedConn>(
                self.config.accept_queue_capacity,
            );
            let (read_fd, wake_handle) =
                crate::wakeup::create_wake_fd().map_err(crate::error::Error::Io)?;
            worker_txs.push(tx);
            worker_rxs.push(rx);
            // Not owning: on io_uring `wake_handle` owns the eventfd and
            // closes it. On mio there is nothing to pass: the worker installs
            // its backend's waker into `wake_handle`.
            worker_eventfds.push(read_fd);
            worker_wake_fds.push(wake_handle.as_wake_fd());
            worker_wake_handles.push(wake_handle);
        }
        // The pool threads and the workers each hold a clone of this for as
        // long as they run; each acceptor holds its own `WakeHandle` clones.
        // The `WakeFd`s those threads carry do not own the fds. This keeps the
        // fds open after `Runtime` drops, until the last such thread exits, so
        // a late wake cannot write into a reused fd number.
        let wake_keep_alive: crate::wakeup::WakeKeepAlive =
            worker_wake_handles.iter().cloned().collect();

        let shutdown_flag = Arc::new(AtomicBool::new(false));

        // Create resolver pool if configured.
        let (resolver_pool, resolve_rxs) = if self.config.resolver_threads > 0 {
            let pool = Arc::new(crate::resolver::ResolverPool::start(
                self.config.resolver_threads,
                wake_keep_alive.clone(),
            ));
            let mut rxs = Vec::with_capacity(num_threads);
            for _ in 0..num_threads {
                let (tx, rx) = crossbeam_channel::unbounded::<crate::resolver::ResolveResponse>();
                rxs.push((tx, rx));
            }
            (Some(pool), Some(rxs))
        } else {
            (None, None)
        };

        // Create spawner pool if configured.
        let (spawner_pool, spawn_rxs) = if self.config.spawner_threads > 0 {
            let pool = Arc::new(crate::spawner::SpawnerPool::start(
                self.config.spawner_threads,
                wake_keep_alive.clone(),
            ));
            let mut rxs = Vec::with_capacity(num_threads);
            for _ in 0..num_threads {
                let (tx, rx) = crossbeam_channel::unbounded::<crate::spawner::SpawnResponse>();
                rxs.push((tx, rx));
            }
            (Some(pool), Some(rxs))
        } else {
            (None, None)
        };

        // Region-registry control channels (one per worker). Always built;
        // drained by the io_uring driver, `UringBackend`, and
        // `RingkernBackend`. `MioBackend`'s `register_region` and
        // `unregister_region` refuse before sending on them.
        let (region_txs, region_rxs) = crate::region_registry::build_worker_channels(num_threads);
        let mut region_rxs_iter: Vec<_> = region_rxs.into_iter().map(Some).collect();

        // Create blocking pool if configured.
        let (blocking_pool, blocking_rxs) = if self.config.blocking_threads > 0 {
            let pool = Arc::new(crate::blocking::BlockingPool::start(
                self.config.blocking_threads,
                wake_keep_alive.clone(),
            ));
            let mut rxs = Vec::with_capacity(num_threads);
            for _ in 0..num_threads {
                let (tx, rx) = crossbeam_channel::unbounded::<crate::blocking::BlockingResponse>();
                rxs.push((tx, rx));
            }
            (Some(pool), Some(rxs))
        } else {
            (None, None)
        };

        // Retain only bind intent and worker senders until every worker has
        // completed fallible setup. No socket is bound or listening yet.
        let pending_listeners = std::mem::take(&mut self.listeners);
        let has_acceptor = !pending_listeners.is_empty();
        // One gate per listener, whether or not it is deferred: an ungated
        // listener is one whose gate `launch()` opens itself, which keeps a
        // single path through `listen(2)`.
        let listen_gates =
            crate::listen_gate::ListenGates::new(pending_listeners.len(), self.config.backlog);
        let runtime_shutdown = Arc::new(
            RuntimeShutdown::new(
                shutdown_flag.clone(),
                listen_gates.clone(),
                wake_keep_alive.clone(),
                num_threads,
            )
            .map_err(crate::error::Error::Io)?,
        );
        // Hand the per-listener TLS configs to every worker: the driver's
        // `TlsTable` selects by `ListenerId` at accept time, so it needs the
        // whole list, indexed the same way.
        self.config.listener_tls = pending_listeners.iter().map(|l| l.tls.clone()).collect();
        // Keep a copy for merged mode's fd handoff: `worker_txs` itself is
        // moved into the acceptor config below, and in merged mode there is no
        // acceptor to move it to.
        let worker_txs_for_peers = worker_txs.clone();
        let pending_worker_txs = if has_acceptor {
            Some(worker_txs)
        } else {
            drop(worker_txs);
            None
        };

        // Spawn worker threads. Each worker reports its setup outcome
        // (Ok / Err) over `startup_rx` so we can surface bind / config
        // errors to the caller of `launch()` instead of silently
        // swallowing them inside a thread that never gets joined.
        let mut handles: Vec<WorkerHandle> = Vec::with_capacity(num_threads);
        let (startup_tx, startup_rx) = crossbeam_channel::bounded::<StartupResult>(num_threads);

        // Merged accept mode: bind every worker's SO_REUSEPORT socket now, but
        // do not listen yet. Binding reserves the port (and resolves a port-0
        // bind once, so all workers share one port instead of scattering across
        // ephemeral ones); listening is what makes the runtime reachable, and
        // that waits until every worker has reported ready. "Listening" and
        // "ready to serve" stay the same instant, which is the guarantee the
        // pool mode gets from creating its listener after the startup barrier.
        //
        // TCP only: SO_REUSEPORT does not apply to Unix sockets, so a Unix
        // listener keeps its acceptor thread even in merged mode.
        let merged_mode = self.config.accept_mode == crate::accept::AcceptMode::Merged
            && ActiveDriver::MERGED_ACCEPT;
        let mut merged_sockets: Vec<(u32, Arc<ListenerSockets>, Option<SocketAddr>)> = Vec::new();
        if merged_mode {
            for (idx, spec) in pending_listeners.iter().enumerate() {
                let BindAddr::Tcp(addr) = &spec.addr else {
                    continue;
                };
                let mut fds: Vec<OwnedFd> = Vec::with_capacity(num_threads);
                let mut resolved: Option<SocketAddr> = None;
                let mut failure = None;
                for _ in 0..num_threads {
                    let target = resolved.unwrap_or(*addr);
                    let socket =
                        bind_reuseport_socket(target, self.config.tcp_nodelay).and_then(|fd| {
                            // Merged accept sets no option on an accepted
                            // socket: it takes this one.
                            crate::acceptor::set_listener_user_timeout(
                                fd.as_raw_fd(),
                                self.config.tcp_user_timeout,
                            )
                            .map_err(crate::error::Error::Io)?;
                            Ok(fd)
                        });
                    match socket {
                        Ok(fd) => {
                            if resolved.is_none() {
                                resolved = getsockname_v4_v6(fd.as_raw_fd());
                            }
                            fds.push(fd);
                        }
                        Err(e) => {
                            failure = Some(e);
                            break;
                        }
                    }
                }
                if let Some(e) = failure {
                    let joined = rollback_workers(&shutdown_flag, &worker_wake_fds, handles);
                    return Err(launch_error(joined, e));
                }
                merged_sockets.push((idx as u32, ListenerSockets::new(fds), resolved));
            }
        }
        let merged_live = if merged_sockets.is_empty() {
            None
        } else {
            Some(Arc::new(AtomicBool::new(false)))
        };
        // Live connection count per worker. Merged mode reads it when placing a
        // newly accepted connection; pool mode places in the acceptor thread and
        // never looks at it.
        let worker_loads: Option<Arc<Vec<std::sync::atomic::AtomicU32>>> =
            if merged_sockets.is_empty() {
                None
            } else {
                Some(Arc::new(
                    (0..num_threads)
                        .map(|_| std::sync::atomic::AtomicU32::new(0))
                        .collect(),
                ))
            };

        // Shared by `Runtime::set_worker_accepting` and every worker's
        // accept-time placement: one mask, so steering and placement cannot
        // disagree about who is in the rotation.
        let worker_accepting: Arc<Vec<AtomicBool>> = Arc::new(
            (0..num_threads)
                .map(|_| std::sync::atomic::AtomicBool::new(true))
                .collect(),
        );
        let _ = runtime_shutdown.accepting.set(worker_accepting.clone());

        for worker_id in 0..num_threads {
            let mut config = self.config.clone();
            // The worker holds every merged listener's sockets until it exits,
            // so they stay open while it can arm an accept on its own one.
            config.merged_listeners = merged_sockets
                .iter()
                .map(|(idx, sockets, _)| (*idx, Arc::clone(sockets)))
                .collect();
            config.merged_accept_live = merged_live.clone();
            // The worker's hold on every wake handle: `config` lives in the worker
            // thread until it exits. On io_uring its event loop reads its own
            // eventfd by number, and in merged accept mode it wakes peers. On
            // mio its driver installs its backend's waker through a `WakeFd`.
            config.wake_keep_alive = Some(wake_keep_alive.clone());
            config.runtime_shutdown = Some(runtime_shutdown.clone());
            config.accept_state = Some(Arc::clone(&runtime_shutdown.accept));
            config.worker_index = worker_id;
            config.sq_thread_cpu = sq_thread_cpus[worker_id];
            config.worker_loads = worker_loads.clone();
            config.worker_accepting = Some(worker_accepting.clone());
            if worker_loads.is_some() {
                // Merged mode has no acceptor thread, so these channels are
                // otherwise unused; they become the fd-handoff path for
                // accept-time placement.
                config.peer_accept = worker_txs_for_peers
                    .iter()
                    .cloned()
                    .zip(worker_wake_fds.iter().copied())
                    .collect();
            }
            let rx = worker_rxs.remove(0);
            // (`WakeSource` and the carrier other threads wake through: on
            // io_uring the eventfd the loop reads and a `WakeFd` on it; on
            // mio `()` and a `WakeFd` the driver installs its backend's
            // waker into.)
            let eventfd = (worker_eventfds.remove(0), worker_wake_fds[worker_id]);
            let worker_shutdown_flag = shutdown_flag.clone();
            let worker_listen_gates = listen_gates.clone();
            let worker_fn = worker_fn.clone();
            let startup_tx = startup_tx.clone();
            let worker_done = WorkerDone(Arc::clone(&runtime_shutdown.accept), worker_id);

            let (worker_resolve_rx, worker_resolve_tx, worker_resolver) =
                if let Some(ref rxs) = resolve_rxs {
                    let (ref tx, ref rx) = rxs[worker_id];
                    (Some(rx.clone()), Some(tx.clone()), resolver_pool.clone())
                } else {
                    (None, None, None)
                };

            let (worker_spawn_rx, worker_spawn_tx, worker_spawner) =
                if let Some(ref rxs) = spawn_rxs {
                    let (ref tx, ref rx) = rxs[worker_id];
                    (Some(rx.clone()), Some(tx.clone()), spawner_pool.clone())
                } else {
                    (None, None, None)
                };

            let (worker_blocking_rx, worker_blocking_tx, worker_blocking_pool) =
                if let Some(ref rxs) = blocking_rxs {
                    let (ref tx, ref rx) = rxs[worker_id];
                    (Some(rx.clone()), Some(tx.clone()), blocking_pool.clone())
                } else {
                    (None, None, None)
                };

            let worker_region_rx = region_rxs_iter[worker_id]
                .take()
                .expect("region rx already consumed");

            let pin_index = self.config.worker.core_offset.saturating_add(worker_id);
            let pin_cpu = match (&physical_cpus, &allowed_cpus) {
                (Some(cpus), _) | (None, Some(cpus)) => cpus[pin_index],
                (None, None) => pin_index,
            };
            let cpu_bound = match (&physical_cpus, &allowed_cpus) {
                (Some(cpus), _) => {
                    format!("the {} physical cores the process may run on", cpus.len())
                }
                (None, Some(cpus)) => format!("the {} CPUs the process may run on", cpus.len()),
                (None, None) => "the logical CPU ids".to_owned(),
            };

            let spawn_result = thread::Builder::new()
                .name(format!("rl-work-{worker_id}"))
                .spawn(move || {
                    // Dropped when this thread ends, however it ends.
                    let _worker_done = worker_done;
                    if config.worker.pin_to_core {
                        let core = pin_cpu;
                        // Report the failure before bailing — otherwise
                        // the launching thread waits indefinitely for
                        // a startup signal that never arrives.
                        if let Err(e) = pin_to_core(core) {
                            // A bare EINVAL here is opaque, so the error names
                            // the knob.
                            let (kind, detail) = match &e {
                                crate::error::Error::Io(io) => (io.kind(), io.to_string()),
                                other => (io::ErrorKind::Other, other.to_string()),
                            };
                            let e = crate::error::Error::Io(io::Error::new(
                                kind,
                                format!(
                                    "failed to pin worker {worker_id} to logical CPU {core}, \
                                     entry {pin_index} (core_offset {} + worker id) of \
                                     {cpu_bound}: {detail}; check ConfigBuilder::core_offset \
                                     and the worker count",
                                    config.worker.core_offset,
                                ),
                            ));
                            crate::task_panic::log_guarded(|| log::error!("{e}"));
                            let _ = startup_tx.send(Err(e));
                            return Err(startup_failure_placeholder());
                        }
                    }

                    metriken::set_thread_shard(worker_id);
                    // Makes `begin_listening()` reachable from any code on this
                    // worker thread.
                    crate::listen_gate::install(worker_listen_gates);

                    let accept_rx = if has_acceptor { Some(rx) } else { None };
                    // A panic before startup completed must reach `launch()`
                    // as an error naming the worker and the payload, not as
                    // a disconnected channel and a generic "worker setup
                    // failed". `panic_tx` is cloned first because
                    // `worker_fn` consumes `startup_tx`.
                    let panic_tx = startup_tx.clone();
                    match catch_unwind(AssertUnwindSafe(|| {
                        worker_fn(
                            worker_id,
                            config,
                            accept_rx,
                            eventfd,
                            worker_shutdown_flag,
                            worker_resolve_rx,
                            worker_resolve_tx,
                            worker_resolver,
                            worker_spawn_rx,
                            worker_spawn_tx,
                            worker_spawner,
                            worker_blocking_rx,
                            worker_blocking_tx,
                            worker_blocking_pool,
                            worker_region_rx,
                            startup_tx,
                        )
                    })) {
                        Ok(result) => result,
                        Err(payload) => {
                            let message = format!(
                                "ringline worker {worker_id} panicked: {}",
                                panic_payload(&*payload)
                            );
                            // `try_send`, never `send`: during rollback the
                            // launcher has stopped receiving but still holds
                            // the receiver, and a blocking send into a full
                            // channel would hang the join. `Full` means the
                            // launcher already has an error to return.
                            // `Disconnected` means `launch()` has returned:
                            // this is a steady-state panic, and the join
                            // result must stay `Err(payload)` as it always
                            // was — re-raise instead of converting.
                            match panic_tx.try_send(Err(crate::error::Error::Io(io::Error::other(
                                message.clone(),
                            )))) {
                                Ok(()) | Err(crossbeam_channel::TrySendError::Full(_)) => {
                                    Err(crate::error::Error::Io(io::Error::other(message)))
                                }
                                Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                                    std::panic::resume_unwind(payload)
                                }
                            }
                        }
                    }
                });

            let handle = match spawn_result {
                Ok(handle) => handle,
                Err(error) => {
                    let joined = rollback_workers(&shutdown_flag, &worker_wake_fds, handles);
                    return Err(launch_error(joined, crate::error::Error::Io(error)));
                }
            };

            handles.push(handle);
        }

        // Drop our copy so `recv()` on the receiver side terminates if
        // every worker happens to die before sending.
        drop(startup_tx);

        // Collect setup outcomes. If any worker failed setup, signal
        // shutdown to the rest, join everyone, and surface the first
        // setup error back to the caller of `launch()`.
        // `Some(Some(e))`: a worker reported `e`. `Some(None)`: the channel
        // disconnected with nothing reported (a worker died before its
        // first send); the joined thread's error is the fallback.
        let mut setup_failure: Option<Option<crate::error::Error>> = None;
        for _ in 0..num_threads {
            match startup_rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    setup_failure = Some(Some(error));
                    break;
                }
                Err(_) => {
                    setup_failure = Some(None);
                    break;
                }
            }
        }

        if let Some(reported) = setup_failure {
            let joined = rollback_workers(&shutdown_flag, &worker_wake_fds, handles);
            return Err(reported.or(joined).unwrap_or_else(|| {
                crate::error::Error::Io(io::Error::other("worker setup failed"))
            }));
        }

        // Commit the listeners only after every worker has completed fallible
        // initialization. Before this point clients cannot connect or enter a
        // kernel listen backlog.
        //
        // One acceptor thread per listener, each accepting from its own
        // socket and feeding the same worker channels. Accepts from different
        // listeners interleave on those channels; each carries its own
        // `ListenerId` so the handler can tell them apart.
        let listeners: Vec<ListenerHandle> = if has_acceptor {
            let worker_txs = pending_worker_txs.expect("worker senders must exist");
            let mut listeners: Vec<ListenerHandle> = Vec::with_capacity(pending_listeners.len());

            for (idx, spec) in pending_listeners.into_iter().enumerate() {
                let is_unix = spec.addr.is_unix();
                let from_fd = matches!(spec.addr, BindAddr::Fd(_));
                let defer_listen = spec.defer_listen;
                // Merged listeners were bound before the workers started; all
                // that is left is to listen, which is the moment the runtime
                // becomes reachable.
                let merged_entry = merged_sockets.iter().find(|(i, _, _)| *i == idx as u32);

                // Bind only. `listen(2)` happens when the gate opens, which
                // for an ungated listener is a few lines below and for a
                // deferred one is whenever the handler releases it. Both go
                // through `ListenGates::open`, so there is one `listen` call
                // site.
                //
                // `getsockname` reports the port of a bound socket, so a
                // zero-port bind still resolves here; merged mode relies on
                // the same.
                let created: Result<
                    (Arc<ListenerSockets>, Option<SocketAddr>),
                    crate::error::Error,
                > = match (spec.addr, merged_entry) {
                    (BindAddr::Tcp(_), Some((_, sockets, resolved))) => {
                        Ok((Arc::clone(sockets), *resolved))
                    }
                    (BindAddr::Tcp(addr), None) => create_listener(addr, self.config.tcp_nodelay)
                        .and_then(|fd| {
                            // Accepted sockets take it from the listener
                            // (`acceptor::accepted_user_timeout`).
                            crate::acceptor::set_listener_user_timeout(
                                fd.as_raw_fd(),
                                self.config.tcp_user_timeout,
                            )
                            .map_err(crate::error::Error::Io)?;
                            Ok(fd)
                        })
                        .map(|fd| {
                            let bound = getsockname_v4_v6(fd.as_raw_fd());
                            (ListenerSockets::new(vec![fd]), bound)
                        }),
                    (BindAddr::Unix(path), _) => {
                        create_unix_listener(&path).map(|sockets| (sockets, None))
                    }
                    #[cfg(target_os = "linux")]
                    (BindAddr::UnixAbstract(name), _) => {
                        create_unix_abstract_listener(&name).map(|sockets| (sockets, None))
                    }
                    // Checked by `validate_listeners`. A socket received from
                    // systemd may not be close-on-exec.
                    (BindAddr::Fd(fd), _) => {
                        unsafe {
                            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFD, 0);
                            libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC);
                        }
                        let bound = getsockname_v4_v6(fd.as_raw_fd());
                        Ok((ListenerSockets::from_fd(fd), bound))
                    }
                };
                let (sockets, bound_addr) = match created {
                    Ok(created) => created,
                    Err(error) => {
                        // Shut down the listeners already bound, or a
                        // listening socket keeps accepting into workers that
                        // are being joined. Their sockets close as the
                        // acceptors exit and `launch()` returns.
                        runtime_shutdown.shutdown();
                        let joined = rollback_workers(&shutdown_flag, &worker_wake_fds, handles);
                        return Err(launch_error(joined, error));
                    }
                };

                // The gate owns the `listen(2)` call for these sockets from
                // here on. `register` itself can listen: a handler whose
                // `on_start` released this gate before `launch()` got here
                // recorded the request, and `register` honours it.
                let registered = listen_gates.register(idx as u32, Arc::clone(&sockets));
                if let Err(error) = registered.and_then(|()| {
                    if defer_listen {
                        Ok(())
                    } else {
                        listen_gates.open(idx as u32)
                    }
                }) {
                    runtime_shutdown.shutdown();
                    // Not yet added to `runtime_shutdown`, and `register` may
                    // have started it listening.
                    sockets.shut_down();
                    let joined = rollback_workers(&shutdown_flag, &worker_wake_fds, handles);
                    return Err(launch_error(joined, crate::error::Error::Io(error)));
                }

                // Merged mode has no acceptor thread: the workers arm their own
                // multishot accept on these sockets. Record the listener and
                // move on.
                runtime_shutdown.add_listener(Arc::clone(&sockets), merged_entry.is_some());
                if merged_entry.is_some() {
                    listeners.push(ListenerHandle {
                        sockets: Arc::downgrade(&sockets),
                        bound_addr,
                        steerable: true,
                    });
                    continue;
                }

                let acceptor_sockets = Arc::clone(&sockets);
                let spawn_result = {
                    let acceptor_config = AcceptorConfig {
                        sockets: Arc::clone(&sockets),
                        listener: crate::ListenerId::from_index(idx as u32),
                        worker_channels: worker_txs.clone(),
                        worker_wake_handles: worker_wake_handles.clone(),
                        shutdown_flag: shutdown_flag.clone(),
                        listen_gates: listen_gates.clone(),
                        tcp_nodelay: crate::acceptor::accepted_nodelay(
                            self.config.tcp_nodelay,
                            is_unix,
                            from_fd,
                        ),
                        tcp_user_timeout: crate::acceptor::accepted_user_timeout(
                            self.config.tcp_user_timeout,
                            is_unix,
                            from_fd,
                        ),
                        conn_chunk_size: self.config.conn_chunk_size,
                        stop: runtime_shutdown.stop_signal(),
                        accept: Arc::clone(&runtime_shutdown.accept),
                    };
                    thread::Builder::new()
                        .name(format!("rl-acpt-{idx}"))
                        .spawn(move || {
                            run_acceptor(acceptor_config);
                            // An acceptor that stops on its own, because every
                            // worker has exited, must not leave the socket
                            // listening with nothing accepting. A socket from
                            // `bind_fd` is left listening whatever ended the
                            // acceptor: other processes may hold it, and its
                            // clients queue in the backlog.
                            acceptor_sockets.shut_down();
                        })
                };

                match spawn_result {
                    Ok(acceptor) => runtime_shutdown.add_acceptor(acceptor),
                    Err(error) => {
                        runtime_shutdown.shutdown();
                        let joined = rollback_workers(&shutdown_flag, &worker_wake_fds, handles);
                        return Err(launch_error(joined, crate::error::Error::Io(error)));
                    }
                }

                listeners.push(ListenerHandle {
                    sockets: Arc::downgrade(&sockets),
                    bound_addr,
                    steerable: false,
                });
            }
            // Every merged socket is listening now, so the workers may arm.
            // Publishing the flag before the wake means a worker that checks on
            // its own schedule still sees it.
            // A task panic during launch shut the runtime down: leave the
            // workers unarmed.
            runtime_shutdown.reapply_exits();
            if let Some(ref live) = merged_live
                && !shutdown_flag.load(Ordering::Acquire)
            {
                live.store(true, Ordering::Release);
                for wh in &worker_wake_fds {
                    wh.wake();
                }
            }

            listeners
        } else {
            Vec::new()
        };

        let region_registrar = Arc::new(crate::region_registry::RegionRegistrar::new(
            self.config.max_registered_regions,
            &self
                .config
                .registered_regions
                .iter()
                .map(|r| (crate::region_registry::page_rounded(r), r.base_pages))
                .collect::<Vec<_>>(),
            region_txs,
            worker_wake_handles.clone(),
        ));

        let runtime = Runtime {
            shutdown: runtime_shutdown,
            worker_wake_handles,
            accepting: worker_accepting,
            listeners,
            region_registrar,
            listen_gates,
            udp_addrs,
            max_connections: self.config.max_connections,
            sq_entries: self.config.sq_entries,
            cq_entries: self.config.cq_entries,
            fixed_buffer_sends: self.config.fixed_buffer_sends,
        };

        Ok((runtime, handles))
    }
}

/// Ensure RLIMIT_NOFILE is high enough for the backend's file slots.
///
/// On io_uring, connections and the extra slots
/// ([`Config::extra_fixed_file_slots`]) live in each worker's fixed file
/// table, not in real fds. Each worker registers `max_connections + extra`
/// slots and the kernel checks that count against RLIMIT_NOFILE per ring, so
/// the requirement does not scale with the worker count. On mio each of these
/// holds a real fd in every worker, so the requirement scales with the worker
/// count. The `ringline_uring_backend` build counts connections as io_uring
/// does and the extra slots as mio does (`nofile_requirement`). All add
/// headroom for ring fds, eventfds, the listen socket and stdio.
fn ensure_nofile_limit(
    config: &crate::config::Config,
    num_workers: usize,
) -> Result<(), crate::error::Error> {
    // Hermit has no resource limits.
    #[cfg(target_os = "hermit")]
    {
        let _ = (config, num_workers);
        Ok(())
    }
    #[cfg(not(target_os = "hermit"))]
    {
        let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
        let ret = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) };
        if ret != 0 {
            return Err(crate::error::Error::Io(io::Error::last_os_error()));
        }

        let required = nofile_requirement(config, num_workers);

        let soft = rlim.rlim_cur;
        let hard = rlim.rlim_max;

        if soft >= required {
            return Ok(());
        }

        if hard >= required || hard == libc::RLIM_INFINITY {
            // Raise soft limit to required (or hard if hard is finite and smaller)
            let new_soft = if hard == libc::RLIM_INFINITY {
                required
            } else {
                std::cmp::min(required, hard)
            };
            rlim.rlim_cur = new_soft;
            let ret = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) };
            if ret != 0 {
                return Err(crate::error::Error::Io(io::Error::last_os_error()));
            }
            Ok(())
        } else {
            Err(crate::error::Error::ResourceLimit(format!(
                "RLIMIT_NOFILE too low: need {} but hard limit is {} (soft: {}). \
             Raise it with: ulimit -n {}",
                required, hard, soft, required
            )))
        }
    }
}

/// The RLIMIT_NOFILE this build's backend needs for `config` with
/// `num_workers` workers.
///
/// - io_uring: connections and the extra slots live in each worker's fixed
///   file table, and the kernel checks the limit per table, so neither
///   scales with the worker count.
/// - mio and Ringkern: they are process descriptors held in each worker, and
///   with TLS configured each worker can also hold the descriptors of closed
///   TLS connections whose close drain runs (`backend::close_drain_cap`).
/// - The portable driver in the `ringline_uring_backend` build: connections,
///   and the closed TLS connections a close drain holds, are only in each
///   worker's fixed file table, so they count once; each worker keeps a
///   process descriptor for each UDP socket and each open file, so the extra
///   slots count per worker, and opens at most `MAX_TEMP_FDS` temporary
///   descriptors at once for system calls on a connection's socket
///   (`backend/portable/uring.rs`), counted per worker too.
#[cfg_attr(target_os = "hermit", allow(dead_code))]
fn nofile_requirement(config: &crate::config::Config, num_workers: usize) -> u64 {
    let workers = num_workers as u64;
    // The io_uring driver's close drain is a request in the close chain and
    // holds no descriptor.
    let drain_fds = if !ActiveDriver::PER_TABLE_FILES
        && (config.tls.is_some() || config.tls_client.is_some())
    {
        crate::backend::close_drain_cap(config.max_connections) as u64
    } else {
        0
    };
    let conns = config.max_connections as u64 + drain_fds;
    let conn_fds = if ActiveDriver::PER_TABLE_CONNECTIONS {
        conns
    } else {
        conns * workers
    };
    let extra_slots = config.extra_fixed_file_slots() as u64;
    let extra_slots = if ActiveDriver::PER_TABLE_FILES {
        extra_slots
    } else {
        extra_slots * workers
    };
    #[cfg(uring_engine_only)]
    let extra_slots = extra_slots + crate::backend::portable::uring::MAX_TEMP_FDS as u64 * workers;
    required_nofile(conn_fds, extra_slots, num_workers)
}

/// The RLIMIT_NOFILE a launch needs: real descriptor slots (connections plus
/// any extra slots the caller has already scaled by the worker count), plus
/// per-worker overhead (ring fd, eventfd, transient socket fds) and global
/// overhead (listen socket, stdio, misc).
#[cfg_attr(target_os = "hermit", allow(dead_code))]
fn required_nofile(conn_fds: u64, extra_slots: u64, num_workers: usize) -> u64 {
    const PER_WORKER_OVERHEAD: u64 = 8;
    const GLOBAL_OVERHEAD: u64 = 64;
    conn_fds + extra_slots + PER_WORKER_OVERHEAD * num_workers as u64 + GLOBAL_OVERHEAD
}

/// Pin the current thread to a specific CPU core.
///
/// A `core` that `cpu_set_t` cannot hold is an `InvalidInput` error.
/// `libc::CPU_SET` panics on it, and the panic cannot unwind, so the process
/// aborts.
#[cfg(target_os = "linux")]
fn pin_to_core(core: usize) -> Result<(), crate::error::Error> {
    let capacity = 8 * std::mem::size_of::<libc::cpu_set_t>();
    if core >= capacity {
        return Err(crate::error::Error::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("CPU {core} is beyond the {capacity} CPUs an affinity mask can name"),
        )));
    }
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(core, &mut set);
        let ret = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
        if ret != 0 {
            return Err(crate::error::Error::Io(io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Move the current thread to core `core` of the Ringkern guest. A core the
/// guest does not have is an `InvalidInput` error.
#[cfg(all(target_os = "hermit", target_arch = "x86_64", feature = "ringkern"))]
fn pin_to_core(core: usize) -> Result<(), crate::error::Error> {
    crate::sys::move_to_core(core).map_err(crate::error::Error::Io)
}

/// Pin the current thread to a specific CPU core (no-op except on Linux and
/// x86_64 Hermit with the `ringkern` feature).
#[cfg(not(any(
    target_os = "linux",
    all(target_os = "hermit", target_arch = "x86_64", feature = "ringkern")
)))]
fn pin_to_core(_core: usize) -> Result<(), crate::error::Error> {
    // Thread pinning is not supported on this platform.
    Ok(())
}

/// Create a `SO_REUSEPORT` socket and bind it, without listening.
///
/// A bound-but-not-listening socket holds the port reservation but takes no
/// connections, which is how `launch()` resolves a port-0 bind for merged mode
/// without opening a listener before the workers are ready.
pub(crate) fn bind_reuseport_socket(
    addr: SocketAddr,
    nodelay: bool,
) -> Result<OwnedFd, crate::error::Error> {
    let domain = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let owned = stream_socket(domain).map_err(crate::error::Error::Io)?;
    let fd = owned.as_raw_fd();
    let optval: libc::c_int = 1;
    // Hermit has no SO_REUSEPORT. This path serves io_uring's merged accept
    // mode, which Hermit never builds; the option list only has to compile.
    #[cfg(not(target_os = "hermit"))]
    let opts = [libc::SO_REUSEADDR, libc::SO_REUSEPORT];
    #[cfg(target_os = "hermit")]
    let opts = [libc::SO_REUSEADDR];
    for opt in opts {
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(crate::error::Error::Io(io::Error::last_os_error()));
        }
    }
    // Merged mode sets no option on an accepted socket: it takes this one.
    crate::acceptor::set_listener_nodelay(fd, nodelay).map_err(crate::error::Error::Io)?;

    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let addr_len = crate::backend::socket_addr_to_sockaddr(addr, &mut storage);
    let ret = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, addr_len) };
    if ret < 0 {
        return Err(crate::error::Error::Io(io::Error::last_os_error()));
    }
    Ok(owned)
}

/// A new close-on-exec stream socket in `domain`.
///
/// Close-on-exec, so a process spawned while the runtime runs does not inherit
/// a listener and hold its port open after the runtime has shut it down.
fn stream_socket(domain: libc::c_int) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    let raw = unsafe { libc::socket(domain, sock_type, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a socket this function just created and owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFD, 0);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(fd)
}

/// The sockets `launch` binds for zero-port UDP binds, parallel to
/// `Config::udp_bind`.
type ReservedUdpSockets = Vec<Option<std::os::fd::OwnedFd>>;

/// Resolve the zero ports in `udp_bind` that every worker should share, and
/// return the sockets reserving them, parallel to `udp_bind`, with each
/// bind's reported address.
///
/// A zero port on an unconnected bind is resolved, and the chosen port
/// written back into the address. A connected zero-port bind is left at
/// port 0, so each worker's socket gets its own port, and reports `None`.
fn resolve_zero_port_udp_binds(
    udp_bind: &mut [SocketAddr],
    connect_peers: &[Option<SocketAddr>],
) -> Result<(ReservedUdpSockets, Vec<Option<SocketAddr>>), crate::error::Error> {
    let mut held = Vec::with_capacity(udp_bind.len());
    let mut reported = Vec::with_capacity(udp_bind.len());
    for (i, addr) in udp_bind.iter_mut().enumerate() {
        let connected = connect_peers.get(i).is_some_and(Option::is_some);
        if addr.port() != 0 {
            held.push(None);
            reported.push(Some(*addr));
        } else if connected {
            held.push(None);
            reported.push(None);
        } else {
            let (fd, resolved) = reserve_udp_port(*addr).map_err(crate::error::Error::Io)?;
            *addr = resolved;
            held.push(Some(fd));
            reported.push(Some(resolved));
        }
    }
    Ok((held, reported))
}

/// A UDP socket bound to an unused port at `addr`, with `SO_REUSEPORT` set so
/// the other workers' sockets can join it, and the address it bound. One
/// worker takes it as its own socket for the bind.
///
/// `SO_REUSEPORT` is set after the bind. Set before it, Linux's search for a
/// free port can return a port another `SO_REUSEPORT` socket of the same user
/// already holds, and the reservation would share that socket's port. The
/// worker sockets leave `SO_REUSEPORT` off for a zero port for the same
/// reason.
fn reserve_udp_port(addr: SocketAddr) -> io::Result<(std::os::fd::OwnedFd, SocketAddr)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let domain = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_DGRAM;
    let raw = unsafe { libc::socket(domain, sock_type, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a socket this function just created and owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFD, 0);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = crate::backend::socket_addr_to_sockaddr(addr, &mut storage);
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &storage as *const _ as *const libc::sockaddr,
            len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    // Hermit has no SO_REUSEPORT, so only one worker can bind a port there.
    #[cfg(not(target_os = "hermit"))]
    {
        let optval: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let resolved = getsockname_v4_v6(fd.as_raw_fd())
        .ok_or_else(|| io::Error::other("getsockname on a bound UDP socket returned no address"))?;
    Ok((fd, resolved))
}

/// Create a bound TCP listener, without SO_REUSEPORT and without listening,
/// with `TCP_NODELAY` on when `nodelay` is and accepted sockets take it from
/// the listener (`acceptor::set_listener_nodelay`).
///
/// SO_REUSEADDR is set for the bind and cleared immediately after it, so a
/// second socket cannot listen on the port, and on Linux 6.8 to 7.3 without
/// 947ccedf683e cannot bind it, while this socket is not yet listening. `ListenGates` sets it again just
/// before `listen(2)`.
pub(crate) fn create_listener(
    addr: SocketAddr,
    nodelay: bool,
) -> Result<OwnedFd, crate::error::Error> {
    let domain = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };

    let owned = stream_socket(domain).map_err(crate::error::Error::Io)?;
    let fd = owned.as_raw_fd();

    // Set SO_REUSEADDR only (no SO_REUSEPORT).
    let optval: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &optval as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    // Accepted sockets take TCP_NODELAY from the listener on Linux, and the
    // acceptor then sets nothing on them (`acceptor::accepted_nodelay`).
    crate::acceptor::set_listener_nodelay(fd, nodelay).map_err(crate::error::Error::Io)?;

    // Bind — use the driver's sockaddr helper.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let addr_len = crate::backend::socket_addr_to_sockaddr(addr, &mut storage);

    let ret = unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, addr_len) };
    if ret < 0 {
        return Err(crate::error::Error::Io(io::Error::last_os_error()));
    }

    // Clear SO_REUSEADDR now that the bind has succeeded, to reserve the port
    // against another process for as long as this socket holds it.
    //
    // Linux lets a second socket bind an address the first holds, while neither
    // is listening, if both have SO_REUSEADDR set. A listener therefore reserves
    // its port exclusively only once it listens, which with a deferred listen is
    // however long the handler takes. Clearing the flag refuses that bind when
    // the kernel runs the conflict check. The check is skipped when
    // `tb->fastreuse` is 1 and the second socket sets the flag, and the first
    // bind sets it to 1 below Linux 6.8 (mio only, since the io_uring backend
    // needs 6.8) and on kernels with 947ccedf683e. On
    // those kernels the second socket binds, but its `listen(2)` fails with
    // EADDRINUSE while this socket has the flag cleared.
    // `listen_all` sets it again immediately before `listen(2)`, which
    // re-checks the port with the current flag and would otherwise fail
    // EADDRINUSE on a TIME_WAIT connection left by a previous instance.
    //
    // No effect on a listener that is not deferred: a listening socket
    // conflicts with a later bind regardless of the flag.
    //
    // Measured on Linux 6.12 aarch64 with plain sockets: left set, a second
    // bind succeeds; cleared after bind, it fails EADDRINUSE. Darwin refuses
    // the second bind either way. If another process binds in the window,
    // its `listen(2)` fails with EADDRINUSE until `listen_all` sets the flag
    // again. Only in the gap between that and this socket's `listen(2)` can it
    // listen first; this socket's `listen` then fails and `begin_listening`
    // reports it.
    //
    // Merged-mode sockets come from `bind_reuseport_socket`, not from here,
    // so SO_REUSEPORT sharing is unaffected.
    //
    // A failure to clear is not checked: the port is then shareable with
    // another SO_REUSEADDR socket until this one listens.
    let clear: libc::c_int = 0;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &clear as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    Ok(owned)
}

/// What a connect to an existing Unix socket file showed.
#[cfg(unix)]
enum UnixProbe {
    /// A listener accepted the connection, or has a full backlog.
    Live,
    /// The connection was refused: nothing listens on the file.
    Stale,
    /// Any other result; the file is left for `bind` to report on.
    Unknown,
}

/// Connects a nonblocking `AF_UNIX` stream socket to `storage`. The socket
/// is nonblocking because a blocking connect to a Linux listener whose
/// backlog is full waits until the listener accepts; nonblocking, it fails
/// at once with `EAGAIN`, which counts as live. macOS refuses a connect to a
/// full backlog with `ECONNREFUSED`, so there a listener with a full backlog
/// counts as stale.
#[cfg(unix)]
fn probe_unix_socket(storage: &libc::sockaddr_storage, addr_len: u32) -> UnixProbe {
    let Ok(fd) = stream_socket(crate::sys::AF_UNIX) else {
        return UnixProbe::Unknown;
    };
    let raw = fd.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(raw, libc::F_GETFL, 0);
        if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return UnixProbe::Unknown;
        }
    }
    let ret = unsafe {
        libc::connect(
            raw,
            storage as *const libc::sockaddr_storage as *const libc::sockaddr,
            addr_len as libc::socklen_t,
        )
    };
    if ret == 0 {
        return UnixProbe::Live;
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ECONNREFUSED) => UnixProbe::Stale,
        Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK || e == libc::EINPROGRESS => {
            UnixProbe::Live
        }
        _ => UnixProbe::Unknown,
    }
}

/// Create a Unix domain socket listener at the given path.
///
/// An existing socket file at `path` is removed only when nothing listens on
/// it: a nonblocking `connect(2)` that fails with `ECONNREFUSED` marks it
/// stale (`probe_unix_socket`). A connect that succeeds, or fails with
/// `EAGAIN` (a full backlog on Linux), returns an `AddrInUse` error before
/// `bind` and removes nothing; any other connect error leaves the file for `bind` to report on.
/// A file of any other type is left in place and `bind` fails with
/// `EADDRINUSE`. A path that does not fit in `sockaddr_un` fails with
/// `InvalidInput`. After `bind`, the file's device and inode are recorded so
/// that shutdown removes only this socket.
fn create_unix_listener(path: &Path) -> Result<Arc<ListenerSockets>, crate::error::Error> {
    // Build the address first: an over-long path must fail before anything
    // is unlinked.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let addr_len = crate::backend::unix_path_to_sockaddr(path, &mut storage)
        .map_err(crate::error::Error::Io)?;

    // Probe an existing socket file; leave anything else for bind to refuse.
    // Hermit has no `FileTypeExt`, and its `socket(2)` below refuses
    // `AF_UNIX` (`sys::AF_UNIX`), so nothing is probed or removed there.
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_socket()
        {
            match probe_unix_socket(&storage, addr_len) {
                UnixProbe::Live => {
                    return Err(crate::error::Error::Io(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("a server is listening on {}", path.display()),
                    )));
                }
                UnixProbe::Stale => {
                    let _ = std::fs::remove_file(path);
                }
                UnixProbe::Unknown => {}
            }
        }
    }

    let fd = stream_socket(crate::sys::AF_UNIX).map_err(crate::error::Error::Io)?;

    let ret = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &storage as *const _ as *const libc::sockaddr,
            addr_len,
        )
    };
    if ret < 0 {
        return Err(crate::error::Error::Io(io::Error::last_os_error()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file_id = std::fs::symlink_metadata(path)
            .ok()
            .map(|m| (m.dev(), m.ino()));
        Ok(ListenerSockets::new_unix(fd, path.to_path_buf(), file_id))
    }
    #[cfg(not(unix))]
    Ok(ListenerSockets::new(vec![fd]))
}

/// Create a Unix domain socket listener bound to the abstract name `name`
/// (the bytes after the leading NUL). There is no file, so nothing is probed
/// before the bind and nothing is recorded for shutdown to remove.
#[cfg(target_os = "linux")]
fn create_unix_abstract_listener(name: &[u8]) -> Result<Arc<ListenerSockets>, crate::error::Error> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let addr_len = crate::backend::sockaddr::unix_abstract_to_sockaddr(name, &mut storage)
        .map_err(crate::error::Error::Io)?;
    let fd = stream_socket(crate::sys::AF_UNIX).map_err(crate::error::Error::Io)?;
    let ret = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &storage as *const _ as *const libc::sockaddr,
            addr_len,
        )
    };
    if ret < 0 {
        return Err(crate::error::Error::Io(io::Error::last_os_error()));
    }
    Ok(ListenerSockets::new(vec![fd]))
}

#[cfg(test)]
mod startup_gate_tests {
    use super::*;
    use std::path::PathBuf;
    #[cfg(target_os = "linux")]
    use std::process::Command;
    use std::time::Duration;

    #[cfg(target_os = "linux")]
    const FD_LEAK_CHILD: &str =
        "worker::startup_gate_tests::worker_startup_failure_closes_all_runtime_fds_child";

    fn unix_socket_path() -> PathBuf {
        std::env::temp_dir().join(format!("ringline-startup-gate-{}.sock", std::process::id()))
    }

    fn one_worker_config() -> Config {
        crate::ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .resolver_threads(0)
            .spawner_threads(0)
            .blocking_threads(0)
            .disk_io_threads(0)
            .no_fs()
            .build()
            .unwrap()
    }

    #[test]
    fn listener_is_not_created_before_worker_startup_succeeds() {
        let path = unix_socket_path();
        let _ = std::fs::remove_file(&path);
        let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
        let (inspect_tx, inspect_rx) = crossbeam_channel::bounded(1);
        let (observed_tx, observed_rx) = crossbeam_channel::bounded(1);
        let launch_path = path.clone();

        let launcher = thread::spawn(move || {
            RinglineBuilder::new(one_worker_config())
                .bind_unix(launch_path)
                .launch_inner(
                    move |_,
                          _,
                          accept_rx,
                          _eventfd,
                          _,
                          _,
                          _,
                          _,
                          _,
                          _,
                          _,
                          _,
                          _,
                          _,
                          _,
                          startup_tx| {
                        ready_tx.send(()).unwrap();
                        inspect_rx.recv().unwrap();
                        let accepted = accept_rx
                            .unwrap()
                            .recv_timeout(Duration::from_millis(250))
                            .ok();
                        observed_tx.send(accepted.is_some()).unwrap();
                        // Dropping `accepted` closes the connection.
                        drop(accepted);
                        let _ = startup_tx.send(Err(crate::error::Error::Io(io::Error::other(
                            "injected worker startup failure",
                        ))));
                        Err(crate::error::Error::Io(io::Error::other(
                            "injected worker startup failure",
                        )))
                    },
                )
        });

        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let absent_before_worker_ready = !path.exists();
        inspect_tx.send(()).unwrap();

        assert!(!observed_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(launcher.join().unwrap().is_err());
        let absent_after_rollback = !path.exists();
        let _ = std::fs::remove_file(path);
        assert!(absent_before_worker_ready);
        assert!(absent_after_rollback);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_startup_failure_closes_all_runtime_fds() {
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", FD_LEAK_CHILD])
            .env("RINGLINE_FD_LEAK_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "spawned by worker_startup_failure_closes_all_runtime_fds"]
    fn worker_startup_failure_closes_all_runtime_fds_child() {
        if std::env::var("RINGLINE_FD_LEAK_CHILD").as_deref() != Ok("1") {
            return;
        }

        fn fd_count() -> usize {
            std::fs::read_dir("/proc/self/fd").unwrap().count()
        }

        let before = fd_count();
        for _ in 0..4 {
            let result = RinglineBuilder::new(one_worker_config()).launch_inner(
                |_, _, _, _eventfd, _, _, _, _, _, _, _, _, _, _, _, startup_tx| {
                    let _ = startup_tx.send(Err(crate::error::Error::Io(io::Error::other(
                        "injected worker startup failure",
                    ))));
                    Err(crate::error::Error::Io(io::Error::other(
                        "injected worker startup failure",
                    )))
                },
            );
            assert!(result.is_err());
        }
        assert_eq!(fd_count(), before);
    }
    /// The error a worker *reports* must be the one `launch()` returns, not
    /// whatever the first joined thread happened to return.
    #[test]
    fn startup_returns_the_reported_error_after_rollback() {
        let result = RinglineBuilder::new(one_worker_config()).launch_inner(
            |_, _, _, _eventfd, _, _, _, _, _, _, _, _, _, _, _, startup_tx| {
                let _ = startup_tx.send(Err(crate::error::Error::Io(io::Error::other(
                    "reported setup failure",
                ))));
                Err(crate::error::Error::Io(io::Error::other(
                    "different joined-worker failure",
                )))
            },
        );
        let error = result
            .err()
            .expect("reported setup failure must fail launch");
        let text = error.to_string();
        assert!(text.contains("reported setup failure"), "{text}");
        assert!(!text.contains("different joined-worker failure"), "{text}");
    }

    /// A panic during worker startup used to surface as a disconnected
    /// channel and "worker setup failed"; the payload and the worker id must
    /// reach the caller.
    #[test]
    fn worker_startup_panic_payload_is_preserved() {
        let result = RinglineBuilder::new(one_worker_config()).launch_inner(
            |_, _, _, _eventfd, _, _, _, _, _, _, _, _, _, _, _, _| {
                panic!("injected bootstrap panic")
            },
        );
        let text = result
            .err()
            .expect("startup panic must fail launch")
            .to_string();
        assert!(text.contains("injected bootstrap panic"), "{text}");
        assert!(text.contains("worker 0 panicked"), "{text}");
    }

    /// A panic after `launch()` has returned is not a startup failure: the
    /// worker's `JoinHandle` must still resolve to `Err(payload)` exactly as
    /// before the startup channel learned to carry panics.
    #[test]
    fn post_startup_panic_keeps_the_join_panic_contract() {
        let (go_tx, go_rx) = crossbeam_channel::bounded::<()>(1);
        let launched = RinglineBuilder::new(one_worker_config())
            .launch_inner(
                move |_, _, _, _eventfd, _, _, _, _, _, _, _, _, _, _, _, startup_tx| {
                    let _ = startup_tx.send(Ok(()));
                    drop(startup_tx);
                    let _ = go_rx.recv();
                    panic!("injected steady-state panic")
                },
            )
            .expect("startup succeeds");
        let (shutdown, handles) = launched;
        // launch() has returned, so the startup receiver is gone; now panic.
        go_tx.send(()).unwrap();
        let mut saw_panic = false;
        for handle in handles {
            match handle.join() {
                Err(payload) => {
                    saw_panic = true;
                    assert_eq!(
                        super::panic_payload(&*payload),
                        "injected steady-state panic"
                    );
                }
                Ok(other) => panic!("join must surface the panic, got {other:?}"),
            }
        }
        assert!(saw_panic);
        drop(shutdown);
    }

    #[test]
    fn panic_payload_renders_common_payload_types() {
        let s: Box<dyn std::any::Any + Send> = Box::new(String::from("owned"));
        assert_eq!(super::panic_payload(&*s), "owned");
        let st: Box<dyn std::any::Any + Send> = Box::new("static");
        assert_eq!(super::panic_payload(&*st), "static");
        let other: Box<dyn std::any::Any + Send> = Box::new(42u32);
        assert_eq!(super::panic_payload(&*other), "non-string panic payload");
    }
}

/// A worker that stops because of a failure in the runtime: reported, steered
/// around, and its connections closed.
#[cfg(test)]
mod worker_exit_tests {
    use std::future::Future;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    #[cfg(has_io_uring)]
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use crate::config::{ConfigBuilder, TestFault};
    use crate::error::Error;
    use crate::signal::Signal;
    use crate::{AcceptMode, AsyncEventHandler, Connection, ParseResult, RinglineBuilder};
    use crate::{Runtime, TaskPanicPolicy};

    /// A message that blocks the worker's thread for [`STALL_FOR`], so that
    /// connections and completions pile up behind it.
    const STALL: &[u8] = b"stall";
    const STALL_FOR: Duration = Duration::from_millis(300);

    struct Echo;

    impl AsyncEventHandler for Echo {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
            async move {
                loop {
                    let mut got = Vec::new();
                    let n = conn
                        .with_data(|d| {
                            got.extend_from_slice(d);
                            ParseResult::Consumed(d.len())
                        })
                        .await;
                    if got == STALL {
                        std::thread::sleep(STALL_FOR);
                    }
                    if n == 0 || conn.send(&got).is_err() {
                        return;
                    }
                }
            }
        }

        fn create_for_worker(_id: usize) -> Self {
            Echo
        }
    }

    type Handles = Vec<JoinHandle<Result<(), Error>>>;

    fn launch(
        workers: usize,
        mode: AcceptMode,
        policy: TaskPanicPolicy,
    ) -> (Arc<Runtime>, Handles, Arc<TestFault>) {
        let mut config = ConfigBuilder::new()
            .workers(workers)
            .pin_to_core(false)
            .sq_entries(64)
            .max_connections(64)
            .send_pool(32, 16384)
            .blocking_threads(1)
            .resolver_threads(0)
            .spawner_threads(0)
            .task_panic_policy(policy)
            .accept_mode(mode)
            .build()
            .expect("valid config");
        let fault = Arc::new(TestFault::default());
        config.test_fault = Some(fault.clone());
        let (runtime, handles) = RinglineBuilder::new(config)
            .bind("127.0.0.1:0".parse().unwrap())
            .launch::<Echo>()
            .expect("launch");
        (Arc::new(runtime), handles, fault)
    }

    fn wake_all(runtime: &Runtime, workers: usize) {
        for i in 0..workers {
            runtime.worker_wake_handle(i).unwrap().wake();
        }
    }

    /// What became of a connection when a byte was echoed through it.
    #[derive(Debug, PartialEq)]
    enum Echoed {
        Yes,
        Closed,
        Hung,
    }

    fn echo(stream: &mut TcpStream) -> Echoed {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        if stream.write_all(b"x").is_err() {
            return Echoed::Closed;
        }
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(1) => Echoed::Yes,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Echoed::Hung
            }
            _ => Echoed::Closed,
        }
    }

    /// Wait for `wait_on_signal` to return, for at most `within`.
    fn signal_within(runtime: &Arc<Runtime>, within: Duration) -> Option<Signal> {
        let waiter = runtime.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(waiter.wait_on_signal());
        });
        rx.recv_timeout(within).ok()
    }

    fn wait_for_exit(handles: &Handles, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while handles.iter().filter(|h| h.is_finished()).count() < count {
            assert!(Instant::now() < deadline, "no worker exited");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn connect_all(addr: std::net::SocketAddr, count: usize) -> Vec<TcpStream> {
        let mut streams: Vec<TcpStream> = (0..count)
            .map(|_| TcpStream::connect(addr).unwrap())
            .collect();
        for stream in &mut streams {
            assert_eq!(echo(stream), Echoed::Yes);
        }
        streams
    }

    /// The dead worker's connections close, the others keep working, and new
    /// connections are served.
    fn check_service_after_exit(runtime: &Runtime, streams: &mut [TcpStream], workers: usize) {
        let results: Vec<Echoed> = streams.iter_mut().map(echo).collect();
        let closed = results.iter().filter(|r| **r == Echoed::Closed).count();
        let served = results.iter().filter(|r| **r == Echoed::Yes).count();
        assert_eq!(
            closed + served,
            results.len(),
            "a connection hung: {results:?}"
        );
        assert!(closed > 0, "no connection closed: {results:?}");
        assert!(served > 0, "no connection survived: {results:?}");
        let addr = runtime.bound_addr().unwrap();
        for _ in 0..workers * 6 {
            let mut fresh = TcpStream::connect(addr).unwrap();
            assert_eq!(echo(&mut fresh), Echoed::Yes);
        }
    }

    #[test]
    fn a_panic_in_the_event_loop_leaves_the_other_workers_serving() {
        let (runtime, handles, fault) = launch(2, AcceptMode::Pool, TaskPanicPolicy::Contain);
        let mut streams = connect_all(runtime.bound_addr().unwrap(), 8);

        fault.panic.store(true, Ordering::Release);
        wake_all(&runtime, 2);

        wait_for_exit(&handles, 1);
        check_service_after_exit(&runtime, &mut streams, 2);

        runtime.shutdown();
        let panicked = handles
            .into_iter()
            .map(|h| h.join())
            .filter(Result::is_err)
            .count();
        assert_eq!(panicked, 1, "the join keeps the panic");
    }

    #[test]
    fn an_error_from_the_event_loop_leaves_the_other_workers_serving() {
        let (runtime, handles, fault) = launch(2, AcceptMode::Pool, TaskPanicPolicy::Contain);
        let mut streams = connect_all(runtime.bound_addr().unwrap(), 8);

        fault.error.store(true, Ordering::Release);
        wake_all(&runtime, 2);

        wait_for_exit(&handles, 1);
        check_service_after_exit(&runtime, &mut streams, 2);

        runtime.shutdown();
        let errors = handles
            .into_iter()
            .map(|h| h.join().expect("no panic"))
            .filter(Result::is_err)
            .count();
        assert_eq!(errors, 1);
    }

    /// `wait_on_signal` returns for a stopped worker, and shuts the runtime
    /// down so a supervisor can restart the process.
    #[test]
    fn wait_on_signal_reports_a_worker_exit_and_shuts_down() {
        for fail in [
            (|fault: &TestFault| fault.panic.store(true, Ordering::Release)) as fn(&TestFault),
            |fault| fault.error.store(true, Ordering::Release),
        ] {
            let (runtime, handles, fault) = launch(2, AcceptMode::Pool, TaskPanicPolicy::Contain);
            fail(&fault);
            wake_all(&runtime, 2);
            assert_eq!(
                signal_within(&runtime, Duration::from_secs(5)),
                Some(Signal::WorkerExited)
            );
            wait_for_exit(&handles, 2);
        }
    }

    /// `next_signal` returns `WorkerExited` once for each stopped worker and
    /// leaves the others serving: of two callers waiting for one stop, one
    /// returns and the other waits for the second stop, after which the exit
    /// pipe is empty.
    #[test]
    fn next_signal_reports_each_worker_exit_once_and_keeps_serving() {
        let (runtime, handles, fault) = launch(3, AcceptMode::Pool, TaskPanicPolicy::Contain);
        let mut streams = connect_all(runtime.bound_addr().unwrap(), 12);

        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..2 {
            let waiter = runtime.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(waiter.next_signal());
            });
        }
        // Both callers in `poll` before the stop, so both are likely to wake
        // for its byte; the kernel re-checks readiness, so one may not.
        std::thread::sleep(Duration::from_millis(50));
        let exit_pipe_readable = || {
            let mut fds = [libc::pollfd {
                fd: runtime.shutdown.exit_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) };
            ready > 0
        };

        fault.error.store(true, Ordering::Release);
        wake_all(&runtime, 3);
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).ok(),
            Some(Signal::WorkerExited)
        );
        wait_for_exit(&handles, 1);
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(300)).ok(),
            None,
            "one worker exit was returned to both callers"
        );
        check_service_after_exit(&runtime, &mut streams, 3);

        fault.error.store(true, Ordering::Release);
        wake_all(&runtime, 3);
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).ok(),
            Some(Signal::WorkerExited)
        );
        wait_for_exit(&handles, 2);
        assert!(
            !exit_pipe_readable(),
            "the worker exit would be returned again"
        );

        runtime.shutdown();
        wait_for_exit(&handles, 3);
    }

    /// `shutdown` returns after the acceptor thread has exited, so the
    /// listener's socket is closed when it returns. Nothing connects, so the
    /// acceptor is in `poll`; on macOS only the stop signal wakes it, and on
    /// Linux `SHUT_RD` also does. `shutdown_joins_every_acceptor` checks the
    /// join without that race.
    #[test]
    fn shutdown_returns_after_the_acceptor_has_exited() {
        let (runtime, handles, _fault) = launch(1, AcceptMode::Pool, TaskPanicPolicy::Contain);
        assert!(runtime.listeners[0].sockets.upgrade().is_some());
        runtime.shutdown();
        assert!(
            runtime.listeners[0].sockets.upgrade().is_none(),
            "shutdown returned while the acceptor still held the listener"
        );
        wait_for_exit(&handles, 1);
    }

    fn bare_shutdown() -> super::RuntimeShutdown {
        super::RuntimeShutdown::new(
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
            crate::listen_gate::ListenGates::new(0, 128),
            Arc::from(Vec::new()),
            0,
        )
        .expect("runtime shutdown")
    }

    /// A thread that sets `done` after `delay`, for `shutdown` to join.
    fn slow_acceptor(delay: Duration) -> (JoinHandle<()>, Arc<std::sync::atomic::AtomicBool>) {
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let set = Arc::clone(&done);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(delay);
            set.store(true, Ordering::Release);
        });
        (handle, done)
    }

    /// `shutdown` returns only after every acceptor thread it holds has
    /// exited.
    #[test]
    fn shutdown_joins_every_acceptor() {
        let shutdown = bare_shutdown();
        let (handle, done) = slow_acceptor(Duration::from_millis(200));
        shutdown.add_acceptor(handle);
        shutdown.shutdown();
        assert!(
            done.load(Ordering::Acquire),
            "shutdown returned before the join"
        );
    }

    /// A second `shutdown` made while the first is joining waits for the same
    /// acceptors, rather than returning because the first has taken them.
    #[test]
    fn a_concurrent_shutdown_waits_for_the_acceptors() {
        let shutdown = Arc::new(bare_shutdown());
        let (handle, done) = slow_acceptor(Duration::from_millis(300));
        shutdown.add_acceptor(handle);
        let first = {
            let shutdown = Arc::clone(&shutdown);
            std::thread::spawn(move || shutdown.shutdown())
        };
        std::thread::sleep(Duration::from_millis(50));
        shutdown.shutdown();
        assert!(
            done.load(Ordering::Acquire),
            "the second shutdown returned while the first was joining"
        );
        first.join().expect("first shutdown panicked");
    }

    /// With nobody in `wait_on_signal`, the `Shutdown` policy stops the runtime.
    #[test]
    fn a_worker_exit_shuts_the_runtime_down_under_the_shutdown_policy() {
        let (runtime, handles, fault) = launch(2, AcceptMode::Pool, TaskPanicPolicy::Shutdown);
        fault.panic.store(true, Ordering::Release);
        wake_all(&runtime, 2);
        wait_for_exit(&handles, 2);
        drop(runtime);
    }

    /// In merged mode the dead worker's socket stays in the `SO_REUSEPORT`
    /// group, so without steering a quarter of these would connect and hang.
    #[cfg(has_io_uring)]
    #[test]
    fn a_merged_listener_stops_choosing_a_dead_worker() {
        const WORKERS: usize = 4;
        let (runtime, handles, fault) =
            launch(WORKERS, AcceptMode::Merged, TaskPanicPolicy::Contain);
        let addr = runtime.bound_addr().unwrap();
        let mut streams = connect_all(addr, 16);

        fault.error.store(true, Ordering::Release);
        wake_all(&runtime, WORKERS);
        wait_for_exit(&handles, 1);
        check_service_after_exit(&runtime, &mut streams, WORKERS);

        let dead = handles.iter().position(|h| h.is_finished()).unwrap();
        assert!(runtime.set_worker_accepting(dead, true).is_err());
        runtime.shutdown();
        for handle in handles {
            let _ = handle.join();
        }
    }

    #[cfg(has_io_uring)]
    static GUARD_DROPPED: AtomicBool = AtomicBool::new(false);
    #[cfg(has_io_uring)]
    static GUARD_SENT: AtomicBool = AtomicBool::new(false);

    #[cfg(has_io_uring)]
    struct FlaggedGuard(Vec<u8>);

    #[cfg(has_io_uring)]
    impl crate::SendGuard for FlaggedGuard {
        fn as_bytes(&self) -> &[u8] {
            &self.0
        }
        fn region(&self) -> crate::RegionId {
            crate::RegionId::UNREGISTERED
        }
    }

    #[cfg(has_io_uring)]
    impl Drop for FlaggedGuard {
        fn drop(&mut self) {
            GUARD_DROPPED.store(true, Ordering::SeqCst);
        }
    }

    /// Sends a guarded body larger than the loopback socket buffers hold, and
    /// keeps the connection open.
    #[cfg(has_io_uring)]
    struct GuardSender;

    #[cfg(has_io_uring)]
    impl AsyncEventHandler for GuardSender {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
            async move {
                conn.with_data(|d| ParseResult::Consumed(d.len())).await;
                let guard = crate::GuardBox::new(FlaggedGuard(vec![7; 4 << 20]));
                conn.send_parts()
                    .build(|b| b.guard(guard).submit())
                    .expect("guard send accepted");
                GUARD_SENT.store(true, Ordering::SeqCst);
                while conn.with_data(|d| ParseResult::Consumed(d.len())).await > 0 {}
            }
        }
        fn create_for_worker(_id: usize) -> Self {
            GuardSender
        }
    }

    /// A stopped worker runs the normal drain, so a zero-copy guard outlives
    /// the kernel's use of it. Dropping the event loop at once would free
    /// memory the kernel still holds.
    #[cfg(has_io_uring)]
    #[test]
    fn a_stopped_worker_holds_a_guard_the_kernel_still_uses() {
        let mut config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(64)
            .max_connections(16)
            .send_pool(16, 16384)
            .build()
            .expect("valid config");
        let fault = Arc::new(TestFault::default());
        config.test_fault = Some(fault.clone());
        let enomem = || {
            crate::metrics::POOL
                .value(crate::metrics::pool::SEND_ZC_ENOMEM)
                .unwrap_or(0)
        };
        let before = enomem();
        let (runtime, handles) = RinglineBuilder::new(config)
            .bind("127.0.0.1:0".parse().unwrap())
            .launch::<GuardSender>()
            .expect("launch");
        let mut peer = TcpStream::connect(runtime.bound_addr().unwrap()).unwrap();
        peer.write_all(b"x").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !GUARD_SENT.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "the send never started");
            std::thread::sleep(Duration::from_millis(1));
        }
        // Bytes on the socket: the send reached the kernel, and a `-ENOMEM` has
        // been handled, so the count below is settled.
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        peer.peek(&mut [0u8; 1]).expect("the send's first bytes");

        fault.error.store(true, Ordering::Release);
        wake_all(&runtime, 1);
        std::thread::sleep(Duration::from_millis(300));
        // Over `RLIMIT_MEMLOCK` the send falls back to plain sends (#642), which
        // owe no notification, so the drain frees the guard.
        if enomem() == before {
            assert!(
                !GUARD_DROPPED.load(Ordering::SeqCst),
                "the guard was freed while its data was queued"
            );
        }
        drop(peer);
        runtime.shutdown();
        for handle in handles {
            let _ = handle.join();
        }
    }

    /// With no worker left, the listeners stop taking connections.
    #[cfg(has_io_uring)]
    fn check_refused_or_closed(runtime: &Runtime) {
        let addr = runtime.bound_addr().unwrap();
        for _ in 0..8 {
            if let Ok(mut fresh) = TcpStream::connect(addr) {
                assert_eq!(echo(&mut fresh), Echoed::Closed);
            }
        }
    }

    #[cfg(has_io_uring)]
    #[test]
    fn a_merged_listener_with_one_worker_stops_taking_connections() {
        let (runtime, handles, fault) = launch(1, AcceptMode::Merged, TaskPanicPolicy::Contain);
        fault.error.store(true, Ordering::Release);
        wake_all(&runtime, 1);
        wait_for_exit(&handles, 1);
        check_refused_or_closed(&runtime);
    }

    #[cfg(has_io_uring)]
    #[test]
    fn a_merged_listener_stops_taking_connections_when_every_worker_stops() {
        let (runtime, handles, fault) = launch(2, AcceptMode::Merged, TaskPanicPolicy::Contain);
        for stopped in 1..=2 {
            fault.error.store(true, Ordering::Release);
            wake_all(&runtime, 2);
            wait_for_exit(&handles, stopped);
        }
        check_refused_or_closed(&runtime);
    }

    /// The last worker in the rotation stops while another was taken out: the
    /// live one goes back in.
    #[cfg(has_io_uring)]
    #[test]
    fn a_worker_out_of_the_rotation_returns_when_the_others_stop() {
        let (runtime, handles, fault) = launch(2, AcceptMode::Merged, TaskPanicPolicy::Contain);
        runtime.set_worker_accepting(0, false).unwrap();
        fault.error_on_worker.store(2, Ordering::Release);
        wake_all(&runtime, 2);
        wait_for_exit(&handles, 1);
        assert!(handles[1].is_finished());
        let addr = runtime.bound_addr().unwrap();
        for _ in 0..8 {
            let mut fresh = TcpStream::connect(addr).unwrap();
            assert_eq!(echo(&mut fresh), Echoed::Yes);
        }
        runtime.shutdown();
        for handle in handles {
            let _ = handle.join();
        }
    }

    /// Connections in a batch of completions when a handler panics are closed,
    /// not lost with the rest of the batch.
    #[cfg(has_io_uring)]
    #[test]
    fn accepted_connections_behind_a_panic_are_closed() {
        let (runtime, handles, fault) = launch(1, AcceptMode::Merged, TaskPanicPolicy::Contain);
        let addr = runtime.bound_addr().unwrap();
        let mut staller = connect_all(addr, 1).pop().unwrap();
        fault.panic_on_accept.store(3, Ordering::Release);
        staller.write_all(STALL).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let mut streams: Vec<TcpStream> =
            (0..8).map(|_| TcpStream::connect(addr).unwrap()).collect();
        wait_for_exit(&handles, 1);
        for stream in &mut streams {
            assert_eq!(echo(stream), Echoed::Closed);
        }
    }

    /// `launch()` returns when a worker stops while `launch()` runs, before or
    /// after it listens, and once the worker has stopped every connection
    /// reaches the other one.
    #[cfg(has_io_uring)]
    #[test]
    fn a_worker_stopping_during_launch_does_not_hang_it() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut config = ConfigBuilder::new()
                .workers(2)
                .pin_to_core(false)
                .sq_entries(64)
                .max_connections(64)
                .send_pool(32, 16384)
                .accept_mode(AcceptMode::Merged)
                .build()
                .expect("valid config");
            let fault = Arc::new(TestFault::default());
            fault.error.store(true, Ordering::Release);
            config.test_fault = Some(fault);
            let (runtime, handles) = RinglineBuilder::new(config)
                .bind("127.0.0.1:0".parse().unwrap())
                .launch::<Echo>()
                .expect("launch");
            // The worker stops on its first loop iteration, before or after
            // `launch()` listens: nothing orders the two. Once it has
            // stopped, its socket is out of the steering and what the
            // socket queued is closed, so every later connection reaches
            // the other worker. A connection made before that can hash to
            // the stopping worker's socket, or be handed to it by placement,
            // and be closed (#783).
            wait_for_exit(&handles, 1);
            let addr = runtime.bound_addr().unwrap();
            let results: Vec<Echoed> = (0..16)
                .map(|_| echo(&mut TcpStream::connect(addr).unwrap()))
                .collect();
            drop(runtime);
            for handle in handles {
                let _ = handle.join();
            }
            let _ = tx.send(results);
        });
        let results = rx
            .recv_timeout(Duration::from_secs(90))
            .expect("launch hung");
        assert!(results.iter().all(|r| *r == Echoed::Yes), "{results:?}");
    }

    /// What is queued on a stopped worker's merged socket closes, when it
    /// leaves the rotation, after its drain, and later (RINGLINE-214).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_stopped_worker_closes_what_is_queued_on_its_socket() {
        use std::os::fd::OwnedFd;
        let listeners: Vec<std::net::TcpListener> = (0..2)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addr = listeners[1].local_addr().unwrap();
        let fds: Vec<OwnedFd> = listeners.into_iter().map(OwnedFd::from).collect();
        let sockets = super::ListenerSockets::new(fds);
        let shutdown = Arc::new(
            super::RuntimeShutdown::new(
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                crate::listen_gate::ListenGates::new(0, 128),
                Arc::from(Vec::new()),
                2,
            )
            .unwrap(),
        );
        let accepting = (0..2)
            .map(|_| std::sync::atomic::AtomicBool::new(true))
            .collect();
        let _ = shutdown.accepting.set(Arc::new(accepting));
        shutdown.add_listener(sockets, true);

        let mut at_exit = TcpStream::connect(addr).unwrap();
        shutdown.worker_exited(1, false);
        assert_eq!(echo(&mut at_exit), Echoed::Closed);

        let mut after_drain = TcpStream::connect(addr).unwrap();
        shutdown.worker_drained(1);
        assert_eq!(echo(&mut after_drain), Echoed::Closed);

        // The reaper closes what reaches the socket from then on.
        let mut later = TcpStream::connect(addr).unwrap();
        assert_eq!(echo(&mut later), Echoed::Closed);
        // Ends and joins the reaper.
        shutdown.shutdown();
    }

    /// A worker that exited before the listener was added is steered around,
    /// and what its socket holds closed, when `reapply_exits` runs after the
    /// listener is added, as `launch()` runs it.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_exit_before_the_listener_is_added_is_applied_once_it_is() {
        use std::os::fd::AsRawFd;
        // A listening `SO_REUSEPORT` group of two sockets, one per worker, as
        // merged mode binds them.
        let first = super::bind_reuseport_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let addr = super::getsockname_v4_v6(first.as_raw_fd()).unwrap();
        let second = super::bind_reuseport_socket(addr, false).unwrap();
        for fd in [first.as_raw_fd(), second.as_raw_fd()] {
            assert_eq!(unsafe { libc::listen(fd, 128) }, 0);
        }
        let sockets = super::ListenerSockets::new(vec![first, second]);
        let shutdown = Arc::new(
            super::RuntimeShutdown::new(
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                crate::listen_gate::ListenGates::new(0, 128),
                Arc::from(Vec::new()),
                2,
            )
            .unwrap(),
        );
        let accepting = (0..2)
            .map(|_| std::sync::atomic::AtomicBool::new(true))
            .collect();
        let _ = shutdown.accepting.set(Arc::new(accepting));

        // Steer every connection to worker 1, so that the one below queues
        // on its socket.
        crate::reuseport_bpf::attach_live_set(sockets.fd(0), &[1]).unwrap();
        let mut queued = TcpStream::connect(addr).unwrap();

        // The exit arrives with no listener to steer. Adding the listener and
        // reapplying steers around worker 1 and closes what its socket holds.
        shutdown.worker_exited(1, false);
        shutdown.add_listener(Arc::clone(&sockets), true);
        shutdown.reapply_exits();
        assert_eq!(echo(&mut queued), Echoed::Closed);

        // Every later connection reaches worker 0's socket.
        let nonblocking: libc::c_int = 1;
        unsafe { libc::ioctl(sockets.fd(0), libc::FIONBIO, &nonblocking) };
        for _ in 0..8 {
            let _conn = TcpStream::connect(addr).unwrap();
            let accepted = accept_within(sockets.fd(0), Duration::from_secs(5));
            assert!(
                accepted >= 0,
                "a connection did not reach worker 0's socket"
            );
            unsafe { libc::close(accepted) };
        }
    }

    /// A worker that stops itself is steered around and what its socket holds
    /// is closed, as for a failed worker, but no exit is signalled
    /// (RINGLINE-210). Once the runtime is shutting down, a stop changes
    /// nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_requested_stop_steers_away_without_signalling_an_exit() {
        use std::os::fd::AsRawFd;
        let first = super::bind_reuseport_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let addr = super::getsockname_v4_v6(first.as_raw_fd()).unwrap();
        let second = super::bind_reuseport_socket(addr, false).unwrap();
        for fd in [first.as_raw_fd(), second.as_raw_fd()] {
            assert_eq!(unsafe { libc::listen(fd, 128) }, 0);
        }
        let sockets = super::ListenerSockets::new(vec![first, second]);
        let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let shutdown = super::RuntimeShutdown::new(
            Arc::clone(&flag),
            crate::listen_gate::ListenGates::new(0, 128),
            Arc::from(Vec::new()),
            2,
        )
        .unwrap();
        let accepting = (0..2)
            .map(|_| std::sync::atomic::AtomicBool::new(true))
            .collect();
        let _ = shutdown.accepting.set(Arc::new(accepting));
        shutdown.add_listener(Arc::clone(&sockets), true);

        crate::reuseport_bpf::attach_live_set(sockets.fd(0), &[1]).unwrap();
        let mut queued = TcpStream::connect(addr).unwrap();
        assert!(shutdown.worker_stopped(1));
        assert_eq!(echo(&mut queued), Echoed::Closed);
        assert!(shutdown.has_exited(1));
        // A second report is not a second stop.
        assert!(!shutdown.worker_stopped(1));

        // No token on the exit pipe: `wait_on_signal` is not woken.
        let mut byte = 0u8;
        let n = unsafe { libc::read(shutdown.exit_fd(), (&raw mut byte).cast(), 1) };
        assert_eq!(n, -1, "a requested stop signalled a worker exit");

        // Every later connection reaches worker 0's socket.
        let nonblocking: libc::c_int = 1;
        unsafe { libc::ioctl(sockets.fd(0), libc::FIONBIO, &nonblocking) };
        for _ in 0..8 {
            let _conn = TcpStream::connect(addr).unwrap();
            let accepted = accept_within(sockets.fd(0), Duration::from_secs(5));
            assert!(
                accepted >= 0,
                "a connection did not reach worker 0's socket"
            );
            unsafe { libc::close(accepted) };
        }

        // During a shutdown the stop of worker 0 leaves the rotation alone.
        flag.store(true, Ordering::Release);
        assert!(!shutdown.worker_stopped(0));
        assert!(!shutdown.has_exited(0));
    }

    /// Accept one connection from the non-blocking listener `fd`, waiting for
    /// at most `timeout` for one to arrive. Negative when none did.
    #[cfg(target_os = "linux")]
    fn accept_within(fd: std::os::fd::RawFd, timeout: Duration) -> std::os::fd::RawFd {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as libc::c_int) };
        unsafe {
            libc::accept4(
                fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        }
    }

    /// How a merged-mode worker stops in `handshakes_finishing_after_a_merged_worker_stops`.
    #[cfg(has_io_uring)]
    #[derive(Clone, Copy, Debug)]
    enum StopKind {
        /// Its handler calls `request_shutdown()`.
        Requested,
        /// Its event loop returns an error.
        Failed,
    }

    /// Handshakes whose SYN chose a merged-mode worker's socket before it
    /// stopped, and that finish after its drain has ended, are closed rather
    /// than left open and silent (RINGLINE-214). `TCP_DEFER_ACCEPT` on worker
    /// 0's socket holds each handshake on that socket until its client sends
    /// data, which stands in for a long round trip: the clients connect while
    /// the steering sends every SYN to worker 0, and send their first byte
    /// once worker 0's thread has ended. Each then sees its connection end
    /// within 5 s (`echo`), and later connections are served by worker 1.
    #[cfg(has_io_uring)]
    fn handshakes_finishing_after_a_merged_worker_stops(kind: StopKind) {
        /// Worker 0 stops on its first accept when `STOP` is set.
        struct StopsWorkerZero<const STOP: bool>(usize);
        impl<const STOP: bool> AsyncEventHandler for StopsWorkerZero<STOP> {
            #[allow(clippy::manual_async_fn)]
            fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
                let id = self.0;
                async move {
                    if id == 0 && STOP {
                        crate::request_shutdown().expect("inside the executor");
                        std::future::pending::<()>().await;
                    }
                    loop {
                        let mut got = Vec::new();
                        let n = conn
                            .with_data(|d| {
                                got.extend_from_slice(d);
                                ParseResult::Consumed(d.len())
                            })
                            .await;
                        if n == 0 || conn.send(&got).is_err() {
                            return;
                        }
                    }
                }
            }
            fn create_for_worker(id: usize) -> Self {
                StopsWorkerZero(id)
            }
        }
        let mut config = ConfigBuilder::new()
            .workers(2)
            .pin_to_core(false)
            .sq_entries(64)
            .cq_entries(256)
            .max_connections(64)
            .send_pool(32, 16384)
            .blocking_threads(0)
            .resolver_threads(0)
            .spawner_threads(0)
            .accept_mode(AcceptMode::Merged)
            .build()
            .expect("valid config");
        let fault = Arc::new(TestFault::default());
        config.test_fault = Some(fault.clone());
        let builder = RinglineBuilder::new(config).bind("127.0.0.1:0".parse().unwrap());
        let (runtime, mut handles) = match kind {
            StopKind::Requested => builder.launch::<StopsWorkerZero<true>>(),
            StopKind::Failed => builder.launch::<StopsWorkerZero<false>>(),
        }
        .expect("launch");
        let addr = runtime.bound_addr().unwrap();
        let sockets = Arc::clone(&runtime.shutdown.listeners.lock().unwrap()[0].0);
        let defer: libc::c_int = 60;
        let rc = unsafe {
            libc::setsockopt(
                sockets.fd(0),
                libc::IPPROTO_TCP,
                libc::TCP_DEFER_ACCEPT,
                (&raw const defer).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(
            rc,
            0,
            "TCP_DEFER_ACCEPT: {}",
            std::io::Error::last_os_error()
        );
        crate::reuseport_bpf::attach_live_set(sockets.fd(0), &[0]).unwrap();

        // Client-side established, held on worker 0's socket until they send.
        let mut held: Vec<TcpStream> = (0..8).map(|_| TcpStream::connect(addr).unwrap()).collect();
        match kind {
            StopKind::Requested => {
                // Worker 0 stops on its first accept.
                let mut trigger = TcpStream::connect(addr).unwrap();
                trigger.write_all(b"x").unwrap();
                wait_for_exit(&handles, 1);
            }
            StopKind::Failed => {
                fault.error_on_worker.store(1, Ordering::Release);
                runtime.worker_wake_handle(0).unwrap().wake();
                wait_for_exit(&handles, 1);
            }
        }
        assert!(handles[0].is_finished() && !handles[1].is_finished());

        let held: Vec<Echoed> = held.iter_mut().map(echo).collect();
        let later: Vec<Echoed> = (0..8)
            .map(|_| echo(&mut TcpStream::connect(addr).unwrap()))
            .collect();

        let rest = handles.split_off(1);
        let first = handles.pop().unwrap().join().expect("worker 0 panicked");
        match kind {
            StopKind::Requested => first.expect("worker 0's stop returned an error"),
            StopKind::Failed => assert!(first.is_err(), "worker 0 did not fail"),
        }
        runtime.shutdown();
        for h in rest {
            let _ = h.join();
        }
        assert!(
            held.iter().all(|e| *e == Echoed::Closed),
            "{kind:?}: held {held:?}"
        );
        assert!(
            later.iter().all(|e| *e == Echoed::Yes),
            "{kind:?}: later {later:?}"
        );
    }

    #[cfg(has_io_uring)]
    #[test]
    fn handshakes_finishing_after_a_requested_stop_are_closed() {
        handshakes_finishing_after_a_merged_worker_stops(StopKind::Requested);
    }

    #[cfg(has_io_uring)]
    #[test]
    fn handshakes_finishing_after_a_worker_fails_are_closed() {
        handshakes_finishing_after_a_merged_worker_stops(StopKind::Failed);
    }

    /// The burst of RINGLINE-214's measurement, for a long round trip:
    /// 40 clients connect at once, each on its own thread, to a two-worker
    /// merged runtime, worker 0 stops on its first accept (on request, then
    /// failing), and 20 more connect after worker 0's thread has ended. Each
    /// client of the burst must be served or see its connection end within
    /// 2 s, and every later one must be served.
    ///
    /// On loopback the round trip is too short for a handshake to outlast
    /// the drain, so this is ignored by default. Run it in a network
    /// namespace with netem delay on `lo`, for example:
    ///
    /// ```text
    /// unshare -rn sh -c 'ip link set lo up && \
    ///   /usr/sbin/tc qdisc add dev lo root netem delay 40ms && \
    ///   RINGLINE_214_ROUNDS=10 cargo test -p ringline --lib \
    ///   merged_stop_with_handshakes_in_flight -- --ignored --nocapture'
    /// ```
    ///
    /// `RINGLINE_214_ROUNDS` (default 1) sets the rounds of each kind.
    #[cfg(has_io_uring)]
    #[test]
    #[ignore = "needs a long round trip: run under netem, see the doc comment"]
    fn merged_stop_with_handshakes_in_flight() {
        #[derive(Default, Debug, Clone, Copy)]
        struct Fates {
            served: usize,
            closed: usize,
            silent: usize,
        }
        fn probe(mut s: TcpStream, fates: &mut Fates) {
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            if s.write_all(b"ping").is_err() {
                fates.closed += 1;
                return;
            }
            let mut buf = [0u8; 4];
            match s.read(&mut buf) {
                Ok(0) => fates.closed += 1,
                Ok(_) => fates.served += 1,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    fates.silent += 1
                }
                Err(_) => fates.closed += 1,
            }
        }
        static FAULT: std::sync::Mutex<Option<Arc<TestFault>>> = std::sync::Mutex::new(None);
        /// Worker 0 stops on its first accept: on request, or when `FAIL` is
        /// set by failing its event loop.
        struct StopsOnAccept<const FAIL: bool>(usize);
        impl<const FAIL: bool> AsyncEventHandler for StopsOnAccept<FAIL> {
            #[allow(clippy::manual_async_fn)]
            fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
                let id = self.0;
                async move {
                    if id == 0 {
                        if FAIL {
                            let fault = FAULT.lock().unwrap().clone().unwrap();
                            fault.error_on_worker.store(1, Ordering::Release);
                        } else {
                            crate::request_shutdown().expect("inside the executor");
                        }
                        std::future::pending::<()>().await;
                    }
                    loop {
                        let mut got = Vec::new();
                        let n = conn
                            .with_data(|d| {
                                got.extend_from_slice(d);
                                ParseResult::Consumed(d.len())
                            })
                            .await;
                        if n == 0 || conn.send(&got).is_err() {
                            return;
                        }
                    }
                }
            }
            fn create_for_worker(id: usize) -> Self {
                StopsOnAccept(id)
            }
        }
        fn round(fail: bool) -> (Fates, Fates) {
            let mut config = ConfigBuilder::new()
                .workers(2)
                .pin_to_core(false)
                .sq_entries(64)
                .cq_entries(256)
                .max_connections(128)
                .send_pool(64, 16384)
                .blocking_threads(0)
                .resolver_threads(0)
                .spawner_threads(0)
                .tick_timeout_us(0)
                .accept_mode(AcceptMode::Merged)
                .build()
                .expect("valid config");
            let fault = Arc::new(TestFault::default());
            *FAULT.lock().unwrap() = Some(fault.clone());
            config.test_fault = Some(fault);
            let builder = RinglineBuilder::new(config).bind("127.0.0.1:0".parse().unwrap());
            let (runtime, mut handles) = if fail {
                builder.launch::<StopsOnAccept<true>>()
            } else {
                builder.launch::<StopsOnAccept<false>>()
            }
            .expect("launch");
            let addr = runtime.bound_addr().unwrap();
            // Concurrent, so that many handshakes are in flight as worker 0
            // stops.
            let connects: Vec<_> = (0..40)
                .map(|_| std::thread::spawn(move || TcpStream::connect(addr).expect("connect")))
                .collect();
            let burst: Vec<TcpStream> = connects.into_iter().map(|t| t.join().unwrap()).collect();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !handles[0].is_finished() {
                assert!(Instant::now() < deadline, "worker 0 never exited");
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(!handles[1].is_finished(), "worker 1 exited");
            let late: Vec<TcpStream> = (0..20)
                .map(|_| TcpStream::connect(addr).expect("late connect"))
                .collect();
            let mut late_fates = Fates::default();
            for c in late {
                probe(c, &mut late_fates);
            }
            let mut burst_fates = Fates::default();
            for c in burst {
                probe(c, &mut burst_fates);
            }
            runtime.shutdown();
            for h in handles.drain(..) {
                let _ = h.join();
            }
            (burst_fates, late_fates)
        }
        let rounds: usize = std::env::var("RINGLINE_214_ROUNDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        let mut failures = Vec::new();
        for fail in [false, true] {
            let kind = if fail { "failed" } else { "requested" };
            for r in 0..rounds {
                let (burst, late) = round(fail);
                eprintln!("{kind} round {r}: burst {burst:?}, late {late:?}");
                if burst.silent > 0 || late.served != 20 {
                    failures.push((kind, r, burst, late));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    /// A connection arriving as the worker stops does not hang.
    #[cfg(has_io_uring)]
    #[test]
    fn connections_arriving_as_a_worker_stops_do_not_hang() {
        const WORKERS: usize = 2;
        let (runtime, handles, fault) =
            launch(WORKERS, AcceptMode::Merged, TaskPanicPolicy::Contain);
        let addr = runtime.bound_addr().unwrap();
        let mut held = connect_all(addr, 16);
        // An armed accept empties the kernel's queue during the iteration, so
        // these reach the worker's ring or the steering, not `close_queued`.
        for stream in &mut held {
            stream.write_all(STALL).unwrap();
        }
        std::thread::sleep(Duration::from_millis(50));
        fault.panic_in_drain.store(true, Ordering::Release);
        fault.error.store(true, Ordering::Release);
        let mut streams: Vec<TcpStream> =
            (0..16).map(|_| TcpStream::connect(addr).unwrap()).collect();
        wake_all(&runtime, WORKERS);
        wait_for_exit(&handles, 1);
        for stream in &mut streams {
            let result = echo(stream);
            assert_ne!(result, Echoed::Hung);
        }
        runtime.shutdown();
        for handle in handles {
            let _ = handle.join();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn close_queued_closes_what_a_listening_socket_holds() {
        use std::os::fd::AsRawFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut queued = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert_eq!(
            super::close_queued(listener.as_raw_fd()),
            super::QueueClosed::Empty
        );
        assert_eq!(echo(&mut queued), Echoed::Closed);
    }

    #[cfg(target_os = "linux")]
    const REAP_EMFILE_CHILD: &str =
        "worker::worker_exit_tests::the_reaper_keeps_a_socket_through_a_full_fd_table_child";

    /// An `accept` that fails with `EMFILE` does not end the reaping of a
    /// stopped worker's socket: once descriptors are free again, the reaper
    /// closes the connection that waited and the ones after it
    /// (RINGLINE-214). `RLIMIT_NOFILE` is per process, and `cargo test` runs
    /// this binary's tests in one process, so the test runs in a child process
    /// of its own.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_reaper_keeps_a_socket_through_a_full_fd_table() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--nocapture", REAP_EMFILE_CHILD])
            .env("RINGLINE_REAP_EMFILE_CHILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&status.stdout);
        let stderr = String::from_utf8_lossy(&status.stderr);
        assert!(
            status.status.success() && stdout.contains("1 passed"),
            "child: {}\n{stdout}\n{stderr}",
            status.status
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "spawned by the_reaper_keeps_a_socket_through_a_full_fd_table"]
    fn the_reaper_keeps_a_socket_through_a_full_fd_table_child() {
        use std::os::fd::{FromRawFd, OwnedFd};
        if std::env::var("RINGLINE_REAP_EMFILE_CHILD").as_deref() != Ok("1") {
            return;
        }
        let listeners: Vec<std::net::TcpListener> = (0..2)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addr = listeners[1].local_addr().unwrap();
        let std::net::SocketAddr::V4(v4) = addr else {
            unreachable!("bound on 127.0.0.1")
        };
        let fds: Vec<OwnedFd> = listeners.into_iter().map(OwnedFd::from).collect();
        let sockets = super::ListenerSockets::new(fds);
        let shutdown = Arc::new(
            super::RuntimeShutdown::new(
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                crate::listen_gate::ListenGates::new(0, 128),
                Arc::from(Vec::new()),
                2,
            )
            .unwrap(),
        );
        let accepting = (0..2)
            .map(|_| std::sync::atomic::AtomicBool::new(true))
            .collect();
        let _ = shutdown.accepting.set(Arc::new(accepting));
        shutdown.add_listener(sockets, true);
        shutdown.worker_exited(1, false);
        // Starts the reaper on worker 1's socket.
        shutdown.worker_drained(1);

        // The client's socket exists before the limit is lowered; connecting
        // it needs no new descriptor in this process, accepting it does.
        let client =
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(client >= 0);
        let mut during = unsafe { TcpStream::from(OwnedFd::from_raw_fd(client)) };
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: v4.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(*v4.ip()).to_be(),
            },
            sin_zero: [0; 8],
        };

        // The lowest free descriptor: with the soft limit there, no new one
        // can be made.
        let lowest = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 0) };
        assert!(lowest >= 0);
        unsafe { libc::close(lowest) };
        let mut saved = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut saved) },
            0
        );
        let lowered = libc::rlimit {
            rlim_cur: lowest as libc::rlim_t,
            rlim_max: saved.rlim_max,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
        let connected = unsafe {
            libc::connect(
                client,
                (&raw const sin).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        let connect_err = std::io::Error::last_os_error();
        // Wait, with the limit held, until the reaper's `accept` has met
        // `EMFILE` and backed off. Nothing here can panic before the limit
        // is restored.
        let backoffs = || {
            crate::metrics::CONNECTIONS
                .value(crate::metrics::conn::ACCEPT_ERROR_BACKOFF)
                .unwrap_or(0)
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        while connected == 0 && backoffs() == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let restored = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &saved) };
        assert_eq!(restored, 0, "restoring RLIMIT_NOFILE");
        assert_eq!(connected, 0, "connect: {connect_err}");
        assert!(backoffs() > 0, "the reaper did not back off within 60 s");

        assert_eq!(echo(&mut during), Echoed::Closed);
        let mut after = TcpStream::connect(addr).unwrap();
        assert_eq!(echo(&mut after), Echoed::Closed);
        // Ends and joins the reaper.
        shutdown.shutdown();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn close_queued_reports_a_socket_that_is_not_listening() {
        use std::os::fd::AsRawFd;
        use std::os::fd::{FromRawFd, OwnedFd};
        // A TCP socket that was never put in the listening state, as one
        // after `shutdown(SHUT_RD)` is not: `accept` fails with `EINVAL`.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0);
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        assert_eq!(
            super::close_queued(socket.as_raw_fd()),
            super::QueueClosed::Stopped
        );
    }

    /// A task panic under `Shutdown` is the worker's result on a failed drain
    /// too.
    #[cfg(has_io_uring)]
    #[test]
    fn a_failed_drain_keeps_the_task_panic() {
        struct Panicker;
        static FAULT: std::sync::OnceLock<Arc<TestFault>> = std::sync::OnceLock::new();
        impl AsyncEventHandler for Panicker {
            fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
                std::future::ready(())
            }
            fn on_start(&self) -> Option<std::pin::Pin<Box<dyn Future<Output = ()> + 'static>>> {
                Some(Box::pin(async {
                    let fault = FAULT.get().unwrap();
                    fault.panic_in_drain.store(true, Ordering::Release);
                    fault.panic.store(true, Ordering::Release);
                    panic!("boom in task");
                }))
            }
            fn create_for_worker(_id: usize) -> Self {
                Panicker
            }
        }
        let mut config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(64)
            .max_connections(16)
            .send_pool(16, 16384)
            .task_panic_policy(TaskPanicPolicy::Shutdown)
            .build()
            .expect("valid config");
        let fault = Arc::new(TestFault::default());
        let _ = FAULT.set(fault.clone());
        config.test_fault = Some(fault);
        let (runtime, mut handles) = RinglineBuilder::new(config)
            .launch::<Panicker>()
            .expect("launch");
        wait_for_exit(&handles, 1);
        drop(runtime);
        let result = handles
            .remove(0)
            .join()
            .expect("no panic out of the worker");
        assert!(
            matches!(&result, Err(Error::TaskPanicked(e)) if e.panic_message() == Some("boom in task")),
            "{result:?}"
        );
    }

    /// A blocking result that cannot reach its stopped worker drops on the pool
    /// thread, and a panic in its `Drop` leaves the pool working.
    #[cfg(has_io_uring)]
    #[test]
    fn a_result_for_a_stopped_worker_leaves_the_blocking_pool_working() {
        struct PanicsWhenDropped;
        impl Drop for PanicsWhenDropped {
            fn drop(&mut self) {
                panic!("boom in result drop");
            }
        }
        static POOL_SERVED: AtomicBool = AtomicBool::new(false);
        struct Blocks(usize);
        impl AsyncEventHandler for Blocks {
            fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
                std::future::ready(())
            }
            fn on_start(&self) -> Option<std::pin::Pin<Box<dyn Future<Output = ()> + 'static>>> {
                let id = self.0;
                Some(Box::pin(async move {
                    if id == 0 {
                        let held = crate::spawn_blocking(|| {
                            std::thread::sleep(Duration::from_millis(200));
                            PanicsWhenDropped
                        })
                        .expect("spawn_blocking");
                        crate::sleep(Duration::from_secs(3600)).await;
                        drop(held);
                    } else {
                        crate::sleep(Duration::from_millis(500)).await;
                        let served = crate::spawn_blocking(|| ())
                            .expect("spawn_blocking")
                            .await
                            .is_ok();
                        POOL_SERVED.store(served, Ordering::SeqCst);
                    }
                }))
            }
            fn create_for_worker(id: usize) -> Self {
                Blocks(id)
            }
        }
        let mut config = ConfigBuilder::new()
            .workers(2)
            .pin_to_core(false)
            .sq_entries(64)
            .max_connections(16)
            .send_pool(16, 16384)
            .blocking_threads(1)
            .build()
            .expect("valid config");
        let fault = Arc::new(TestFault::default());
        config.test_fault = Some(fault.clone());
        let (runtime, handles) = RinglineBuilder::new(config)
            .launch::<Blocks>()
            .expect("launch");
        std::thread::sleep(Duration::from_millis(50));
        fault.error_on_worker.store(1, Ordering::Release);
        wake_all(&runtime, 2);
        wait_for_exit(&handles, 1);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !POOL_SERVED.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(POOL_SERVED.load(Ordering::SeqCst), "the pool thread died");
        drop(runtime);
        for handle in handles {
            let _ = handle.join();
        }
    }

    /// After a failed drain nothing waits on the stopped worker.
    #[cfg(has_io_uring)]
    #[test]
    fn a_failed_drain_does_not_block_a_region_update() {
        let (runtime, handles, fault) = launch(2, AcceptMode::Pool, TaskPanicPolicy::Contain);
        fault.panic_in_drain.store(true, Ordering::Release);
        fault.panic.store(true, Ordering::Release);
        wake_all(&runtime, 2);
        wait_for_exit(&handles, 1);

        let mut backing = vec![0u8; 4096];
        let region = unsafe { crate::MemoryRegion::new(backing.as_mut_ptr(), 4096) };
        let registrar = runtime.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(registrar.register_region(region).is_err());
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
        runtime.shutdown();
        for handle in handles {
            let _ = handle.join();
        }
        drop(backing);
    }

    /// A drain that panics leaves the ring to the kernel: its connections close
    /// and the process carries on.
    #[cfg(has_io_uring)]
    #[test]
    fn a_failed_drain_still_closes_the_connections() {
        let (runtime, handles, fault) = launch(2, AcceptMode::Pool, TaskPanicPolicy::Contain);
        let mut streams = connect_all(runtime.bound_addr().unwrap(), 8);

        fault.panic_in_drain.store(true, Ordering::Release);
        fault.panic.store(true, Ordering::Release);
        wake_all(&runtime, 2);
        wait_for_exit(&handles, 1);
        check_service_after_exit(&runtime, &mut streams, 2);

        runtime.shutdown();
        for handle in handles {
            let _ = handle.join();
        }
    }
}

/// Worker exit and the fs, direct I/O and NVMe operations in flight (#824 on
/// io_uring, #856 on mio).
#[cfg(test)]
// The portable driver over io_uring runs only the cancel test, which does not
// complete the read.
#[cfg_attr(uring_engine_only, allow(dead_code))]
mod disk_exit_tests {
    use std::future::Future;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use crate::config::{ConfigBuilder, TestFault};
    use crate::error::Error;
    use crate::fs::{FsConfig, OpenFlags};
    use crate::{AsyncEventHandler, Connection, RinglineBuilder, Runtime};

    /// The tests share the statics below, and `cargo test` runs them on
    /// parallel threads.
    static SERIAL: Mutex<()> = Mutex::new(());
    /// The file the task reads: a FIFO where the read runs on io_uring (the
    /// io_uring driver, or `UringBackend` in a `ringline_uring_backend`
    /// build), and waits in the kernel for data; a regular file on
    /// `MioBackend`, where the pool's hold (`TestFault::hold_disk_io`) keeps
    /// the read from finishing.
    static TARGET: Mutex<Option<PathBuf>> = Mutex::new(None);
    /// mio: a second file, read after the first when set. With one disk-I/O
    /// pool thread, its read waits in the pool's queue behind the first.
    static SECOND_TARGET: Mutex<Option<PathBuf>> = Mutex::new(None);
    /// mio: the task has opened its files and waits for `GO` to read.
    static OPENED: AtomicBool = AtomicBool::new(false);
    static GO: AtomicBool = AtomicBool::new(false);
    static READ_QUEUED: AtomicBool = AtomicBool::new(false);
    static TASK_DROPPED: AtomicBool = AtomicBool::new(false);
    /// The read's result, once it resolves.
    static READ_RESULT: Mutex<Option<String>> = Mutex::new(None);

    /// Records that the connection's task, which owns it, was dropped.
    struct OnDrop;

    impl Drop for OnDrop {
        fn drop(&mut self) {
            TASK_DROPPED.store(true, Ordering::SeqCst);
        }
    }

    /// Reads into a buffer the task's future owns, with a read the kernel
    /// (io_uring) or a pool thread (mio) holds in flight until the test
    /// completes it, to check that shutdown does not drop the task first.
    struct ReadsIntoTaskBuffer;

    impl AsyncEventHandler for ReadsIntoTaskBuffer {
        #[allow(clippy::manual_async_fn)]
        fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
            async move {
                // Held for the task's life: dropping the connection closes it,
                // and closing it drops this task.
                let _conn = conn;
                let _guard = OnDrop;
                let target = TARGET.lock().unwrap().clone().unwrap();
                let second = SECOND_TARGET.lock().unwrap().clone();
                // Read-write, so the open of a FIFO does not wait for a
                // writer and the read waits for data.
                let file = crate::fs::open(&target, OpenFlags::READ_WRITE, 0)
                    .unwrap()
                    .await
                    .unwrap();
                let file2 = match second {
                    Some(path) => Some(
                        crate::fs::open(&path, OpenFlags::READ_WRITE, 0)
                            .unwrap()
                            .await
                            .unwrap(),
                    ),
                    None => None,
                };
                // mio: the test holds the pool before the reads are queued, so
                // the opens above are not held.
                OPENED.store(true, Ordering::SeqCst);
                while !GO.load(Ordering::SeqCst) {
                    crate::sleep(Duration::from_millis(1)).await;
                }
                let read = crate::fs::read_into(file, 0, Vec::with_capacity(4096));
                let read2 = file2.map(|f| crate::fs::read_into(f, 0, Vec::with_capacity(4096)));
                READ_QUEUED.store(true, Ordering::SeqCst);
                let (result, _buf) = read.await;
                *READ_RESULT.lock().unwrap() = Some(format!("{result:?}"));
                if let Some(read2) = read2 {
                    let _ = read2.await;
                }
            }
        }
        fn create_for_worker(_id: usize) -> Self {
            ReadsIntoTaskBuffer
        }
    }

    /// What ends the read in flight: a write to the FIFO (a read on io_uring),
    /// or clearing the pool's hold (`MioBackend`).
    #[derive(Clone)]
    struct Completer {
        #[cfg(any(has_io_uring, uring_engine_only))]
        fifo: PathBuf,
        #[cfg(not(any(has_io_uring, uring_engine_only)))]
        fault: Arc<TestFault>,
    }

    impl Completer {
        /// Best effort on io_uring: once the worker has closed its end of the
        /// FIFO the open fails with `ENXIO`, and the caller's assertions report
        /// what happened.
        fn complete(&self) {
            #[cfg(any(has_io_uring, uring_engine_only))]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                // Without waiting: the worker's open is a reader.
                if let Ok(mut w) = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&self.fifo)
                {
                    let _ = w.write_all(b"done");
                }
            }
            #[cfg(not(any(has_io_uring, uring_engine_only)))]
            self.fault.hold_disk_io.store(false, Ordering::Release);
        }
    }

    struct Launched {
        dir: PathBuf,
        runtime: Runtime,
        handles: Vec<JoinHandle<Result<(), Error>>>,
        completer: Completer,
        _client: std::net::TcpStream,
    }

    /// Starts a one-worker runtime whose one connection's task has a read in
    /// flight. Where the read runs on io_uring it waits on a FIFO, and with
    /// `keep` the io_uring driver's exit submits no cancel for it, standing in
    /// for an operation a cancel cannot end. On `MioBackend` the read is held
    /// on the pool's one thread
    /// after it has started, and a started request cannot be cancelled. With
    /// `second` (mio), a second read waits in the pool's queue.
    fn launch_with_read_in_flight(name: &str, keep: bool, second: bool) -> Launched {
        OPENED.store(false, Ordering::SeqCst);
        GO.store(false, Ordering::SeqCst);
        READ_QUEUED.store(false, Ordering::SeqCst);
        TASK_DROPPED.store(false, Ordering::SeqCst);
        *READ_RESULT.lock().unwrap() = None;
        let dir = std::env::temp_dir().join(format!("ringline-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        #[cfg(any(has_io_uring, uring_engine_only))]
        {
            let c = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        }
        #[cfg(not(any(has_io_uring, uring_engine_only)))]
        std::fs::write(&target, [7u8; 4096]).unwrap();
        *TARGET.lock().unwrap() = Some(target.clone());
        *SECOND_TARGET.lock().unwrap() = second.then(|| {
            let path = dir.join("target2");
            std::fs::write(&path, [9u8; 4096]).unwrap();
            path
        });

        let mut config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(64)
            .max_connections(16)
            .send_pool(16, 16384)
            .blocking_threads(0)
            .resolver_threads(0)
            .spawner_threads(0)
            .fs(FsConfig::default().max_files(4).max_commands_in_flight(64))
            .disk_io_threads(1)
            .build()
            .expect("valid config");
        let fault = Arc::new(TestFault::default());
        #[cfg(has_io_uring)]
        fault
            .keep_disk_commands_at_exit
            .store(keep, Ordering::Release);
        #[cfg(not(has_io_uring))]
        let _ = keep;
        config.test_fault = Some(Arc::clone(&fault));
        let (runtime, handles) = RinglineBuilder::new(config)
            .bind("127.0.0.1:0".parse().unwrap())
            .launch::<ReadsIntoTaskBuffer>()
            .expect("launch");
        let client = std::net::TcpStream::connect(runtime.bound_addr().unwrap()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while !OPENED.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "the files were never opened");
            std::thread::sleep(Duration::from_millis(5));
        }
        #[cfg(not(any(has_io_uring, uring_engine_only)))]
        fault.hold_disk_io.store(true, Ordering::Release);
        GO.store(true, Ordering::SeqCst);
        while !READ_QUEUED.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "the read was never queued");
            std::thread::sleep(Duration::from_millis(5));
        }
        // io_uring: the read's SQE is submitted at the loop's next flush.
        #[cfg(any(has_io_uring, uring_engine_only))]
        std::thread::sleep(Duration::from_millis(100));
        // mio: the pool thread has started the read and is holding it.
        #[cfg(not(any(has_io_uring, uring_engine_only)))]
        while !fault.disk_io_held.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "the pool never started the read");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            *READ_RESULT.lock().unwrap(),
            None,
            "the read resolved before shutdown"
        );
        assert!(
            !TASK_DROPPED.load(Ordering::SeqCst),
            "the task ended before shutdown"
        );
        Launched {
            dir,
            runtime,
            handles,
            completer: Completer {
                #[cfg(any(has_io_uring, uring_engine_only))]
                fifo: target,
                #[cfg(not(any(has_io_uring, uring_engine_only)))]
                fault,
            },
            _client: client,
        }
    }

    /// Shuts the runtime down and returns how long its workers took to exit.
    fn shut_down_and_join(launched: &mut Launched) -> Duration {
        let start = Instant::now();
        launched.runtime.shutdown();
        for h in std::mem::take(&mut launched.handles) {
            h.join().expect("worker panicked").expect("worker failed");
        }
        start.elapsed()
    }

    fn remove(launched: &Launched) {
        *SECOND_TARGET.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&launched.dir);
    }

    /// Ends the read `delay` from now, on another thread.
    fn complete_after(launched: &Launched, delay: Duration) -> JoinHandle<()> {
        let completer = launched.completer.clone();
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            completer.complete();
        })
    }

    /// A read the exit's cancel ends does not hold the worker: it exits at
    /// once and drops its tasks. Only where the read runs on io_uring (the
    /// io_uring driver, or `UringBackend` in a `ringline_uring_backend`
    /// build): on `MioBackend` a started pool request cannot be cancelled.
    #[cfg(any(has_io_uring, uring_engine_only))]
    #[test]
    fn worker_exit_cancels_a_disk_read_in_flight() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut launched = launch_with_read_in_flight("exit-cancels", false, false);
        let waited = shut_down_and_join(&mut launched);
        remove(&launched);

        assert!(
            waited < Duration::from_secs(5),
            "the worker took {waited:?} to exit: the read was not cancelled"
        );
        assert!(
            TASK_DROPPED.load(Ordering::SeqCst),
            "the worker leaked its tasks although the read was cancelled"
        );
    }

    /// A read the exit does not cancel, which completes during the drain, is
    /// waited for, and the worker then drops its tasks.
    ///
    /// Not on the portable driver over io_uring: its exit cancels every ring
    /// operation, and `TestFault::keep_disk_commands_at_exit` belongs to the
    /// io_uring driver.
    #[cfg(not(uring_engine_only))]
    #[test]
    fn worker_exit_waits_for_a_disk_read_it_does_not_cancel() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut launched = launch_with_read_in_flight("exit-waits", true, false);

        const DELAY: Duration = Duration::from_millis(500);
        let start = Instant::now();
        let completer = complete_after(&launched, DELAY);
        launched.runtime.shutdown();
        for h in std::mem::take(&mut launched.handles) {
            h.join().expect("worker panicked").expect("worker failed");
        }
        let waited = start.elapsed();
        completer.join().unwrap();
        remove(&launched);

        assert!(
            waited >= DELAY,
            "the worker exited after {waited:?}, before the read completed at {DELAY:?}"
        );
        assert!(
            waited < Duration::from_secs(5),
            "the worker took {waited:?}: the read's completion did not end the wait"
        );
        assert!(
            TASK_DROPPED.load(Ordering::SeqCst),
            "the worker leaked its tasks although the read completed"
        );
    }

    /// A read still in flight at the drain's 10 s bound leaves the task that
    /// owns its buffer undropped: the worker leaks its event loop.
    ///
    /// Not on the portable driver over io_uring: its exit cancels every ring
    /// operation, and `TestFault::keep_disk_commands_at_exit` belongs to the
    /// io_uring driver.
    #[cfg(not(uring_engine_only))]
    #[test]
    fn worker_exit_leaks_its_tasks_when_a_disk_read_outlasts_the_drain() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut launched = launch_with_read_in_flight("exit-leaks", true, false);
        let waited = shut_down_and_join(&mut launched);
        let dropped = TASK_DROPPED.load(Ordering::SeqCst);
        launched.completer.complete();
        remove(&launched);

        assert!(
            waited >= Duration::from_secs(9),
            "the worker exited after {waited:?} with a read in flight"
        );
        assert!(
            !dropped,
            "the task owning the in-flight read's buffer was dropped"
        );
    }

    /// mio: a read still queued for the pool's one thread when the worker exits
    /// is answered without running, so exit waits only for the read the thread
    /// is running.
    #[cfg(not(any(has_io_uring, uring_engine_only)))]
    #[test]
    fn worker_exit_skips_a_disk_read_the_pool_has_not_started() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut launched = launch_with_read_in_flight("exit-skips", true, true);

        const DELAY: Duration = Duration::from_millis(500);
        let start = Instant::now();
        let completer = complete_after(&launched, DELAY);
        launched.runtime.shutdown();
        for h in std::mem::take(&mut launched.handles) {
            h.join().expect("worker panicked").expect("worker failed");
        }
        let waited = start.elapsed();
        completer.join().unwrap();
        // The pool thread reaches the queued read once the first one ends,
        // which can be after the worker has exited.
        let deadline = Instant::now() + Duration::from_secs(5);
        while launched
            .completer
            .fault
            .disk_io_skipped
            .load(Ordering::Acquire)
            == 0
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        let skipped = launched
            .completer
            .fault
            .disk_io_skipped
            .load(Ordering::Acquire);
        remove(&launched);

        assert_eq!(skipped, 1, "the queued read ran after the worker exited");
        assert!(
            waited >= DELAY,
            "the worker exited after {waited:?}, before the running read completed"
        );
        assert!(
            waited < Duration::from_secs(5),
            "the worker took {waited:?}: the drain waited for a request that was not running"
        );
        assert!(
            TASK_DROPPED.load(Ordering::SeqCst),
            "the worker leaked its tasks although no read was left running"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod pin_tests {
    use super::pin_to_core;

    /// `libc::CPU_SET` panics on a CPU past the mask, and the panic cannot
    /// unwind, so `pin_to_core` refuses it first.
    #[test]
    fn pin_to_core_refuses_a_cpu_an_affinity_mask_cannot_name() {
        let capacity = 8 * std::mem::size_of::<libc::cpu_set_t>();
        match pin_to_core(capacity) {
            Err(crate::error::Error::Io(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput, "{e}")
            }
            other => panic!("pinned to CPU {capacity}: {:?}", other.err()),
        }
    }
}

#[cfg(test)]
mod nofile_tests {
    use super::*;
    use crate::config::ConfigBuilder;

    /// A builder with the given connection count, fs files and UDP binds.
    fn nofile_builder(
        max_connections: u32,
        udp: usize,
        fs_files: u16,
    ) -> crate::config::ConfigBuilder {
        let mut builder = ConfigBuilder::new()
            .max_connections(max_connections)
            .fs(crate::fs::FsConfig::default().max_files(fs_files));
        for i in 0..udp {
            builder = builder.udp_bind(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                40000 + i as u16,
            )));
        }
        builder
    }

    #[test]
    fn nofile_requirement_covers_the_issue_s_table() {
        // #1031: 1 worker, 16000 connections, 64 fs files, 16 UDP sockets.
        // The io_uring driver registers 16000 + 16 + 64 = 16080 slots.
        let config = nofile_builder(16000, 16, 64).build().unwrap();
        let required = nofile_requirement(&config, 1);
        let registered = (config.max_connections + config.extra_fixed_file_slots()) as u64;
        assert_eq!(registered, 16080);
        assert!(required >= registered, "required {required} < {registered}");
        #[cfg(not(uring_engine_only))]
        assert_eq!(required, 16080 + 8 + 64);
        // The worker's temporary descriptors.
        #[cfg(uring_engine_only)]
        assert_eq!(required, 16080 + 8 + 8 + 64);
    }

    #[test]
    fn nofile_requirement_matches_this_build_s_backend() {
        // 100 connections, 2 UDP sockets, 3 fs files, 4 workers.
        let config = nofile_builder(100, 2, 3).build().unwrap();
        let required = nofile_requirement(&config, 4);
        #[cfg(has_io_uring)]
        assert_eq!(required, 100 + 5 + 4 * 8 + 64, "per-ring table slots");
        #[cfg(uring_engine_only)]
        assert_eq!(
            required,
            100 + 4 * 5 + 4 * 8 + 4 * 8 + 64,
            "connections in each table; UDP sockets, files and the temporary \
             descriptors per worker"
        );
        #[cfg(not(any(has_io_uring, uring_engine_only)))]
        assert_eq!(required, 4 * (100 + 5) + 4 * 8 + 64, "real fds per worker");
    }

    /// On the portable driver a closed TLS connection's descriptor can be
    /// held for its close drain after its slot is released, so with TLS
    /// configured each worker needs room for `close_drain_cap` more: process
    /// descriptors on mio, counted per worker, and fixed-file slots in the
    /// `ringline_uring_backend` build, counted once.
    #[test]
    fn nofile_requirement_counts_tls_close_drains() {
        let tls = |max_connections| {
            nofile_builder(max_connections, 0, 3)
                .send_pool(16, 16448)
                .tls_client(
                    ringline_tls_config::TlsClientConfig::builder()
                        .build()
                        .expect("a default client config builds"),
                )
                .build()
                .unwrap()
        };
        let small = nofile_requirement(&tls(100), 2);
        let large = nofile_requirement(&tls(1000), 2);
        #[cfg(has_io_uring)]
        {
            assert_eq!(small, 100 + 3 + 2 * 8 + 64, "no descriptor held");
            assert_eq!(large, 1000 + 3 + 2 * 8 + 64, "no descriptor held");
        }
        #[cfg(uring_engine_only)]
        {
            assert_eq!(
                small,
                100 + 100 + 2 * 3 + 2 * 8 + 2 * 8 + 64,
                "cap = max_connections"
            );
            assert_eq!(large, 1000 + 256 + 2 * 3 + 2 * 8 + 2 * 8 + 64, "cap = 256");
        }
        #[cfg(not(any(has_io_uring, uring_engine_only)))]
        {
            assert_eq!(
                small,
                2 * (100 + 100 + 3) + 2 * 8 + 64,
                "cap = max_connections"
            );
            assert_eq!(large, 2 * (1000 + 256 + 3) + 2 * 8 + 64, "cap = 256");
        }
    }

    #[test]
    fn nofile_requirement_counts_direct_io_files() {
        let config = nofile_builder(100, 0, 3)
            .direct_io(crate::direct_io::DirectIoConfig::default().max_files(5))
            .build()
            .unwrap();
        let required = nofile_requirement(&config, 2);
        #[cfg(has_io_uring)]
        assert_eq!(required, 100 + 3 + 5 + 2 * 8 + 64);
        #[cfg(uring_engine_only)]
        assert_eq!(required, 100 + 2 * (3 + 5) + 2 * 8 + 2 * 8 + 64);
        #[cfg(not(any(has_io_uring, uring_engine_only)))]
        assert_eq!(required, 2 * (100 + 3 + 5) + 2 * 8 + 64);
    }

    #[test]
    fn extra_fixed_file_slots_counts_only_configured_subsystems() {
        // no_fs: no fs slots.
        let no_fs = ConfigBuilder::new().no_fs().build().unwrap();
        assert_eq!(no_fs.extra_fixed_file_slots(), 0);
        // fs is on by default with 64 files.
        let default_fs = ConfigBuilder::new().build().unwrap();
        assert_eq!(default_fs.extra_fixed_file_slots(), 64);
        // NVMe is available on io_uring and `ringline_uring_backend`; under
        // mio and Ringkern it counts zero.
        let with_nvme = ConfigBuilder::new()
            .no_fs()
            .nvme(crate::nvme::NvmeConfig::default().max_devices(4))
            .build()
            .unwrap();
        #[cfg(any(has_io_uring, uring_engine_only))]
        assert_eq!(with_nvme.extra_fixed_file_slots(), 4);
        #[cfg(not(any(has_io_uring, uring_engine_only)))]
        assert_eq!(with_nvme.extra_fixed_file_slots(), 0);
    }
}
