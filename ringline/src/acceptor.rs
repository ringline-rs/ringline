use std::net::SocketAddr;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::handoff::{Sender, TrySendError};

/// One accepted connection on its way to a worker.
///
/// Owns the socket. A worker drops its channel's receiver when it exits, which
/// closes a connection still queued for it (`crate::handoff`).
pub struct AcceptedConn {
    pub fd: OwnedFd,
    pub listener: crate::ListenerId,
    pub peer: crate::connection::PeerAddr,
}

/// The runtime's signal to its acceptors to stop: raised by shutdown and by
/// `Runtime::stop_accepting`.
///
/// An fd from [`create_signal_fd`](crate::wakeup::create_signal_fd) that is
/// written and never read, so once raised it stays readable. Every acceptor
/// polls it beside its listening socket. Clones share the fd, which stays
/// open while any clone is held.
#[derive(Clone)]
pub(crate) struct StopSignal {
    fd: RawFd,
    handle: crate::wakeup::WakeHandle,
}

impl StopSignal {
    pub(crate) fn new() -> std::io::Result<Self> {
        let (fd, handle) = crate::wakeup::create_signal_fd()?;
        Ok(StopSignal { fd, handle })
    }

    /// Make the fd readable. Idempotent.
    pub(crate) fn raise(&self) {
        self.handle.wake();
    }

    /// The fd to poll. Valid while `self` is.
    pub(crate) fn fd(&self) -> RawFd {
        self.fd
    }
}

/// The runtime's record of accepting, for `Runtime::stop_accepting`: whether
/// it has begun, and per worker, how many connections have been placed in the
/// worker's accept channel and how many the worker has taken from it and
/// installed or closed.
///
/// A connection is counted as placed by the thread that sends it: an acceptor,
/// or in merged accept mode the worker that accepted it and hands it to
/// another. The receiving worker counts it after `install_accepted` (io_uring)
/// or after the item's turn in `drain_channels` (mio).
pub(crate) struct AcceptState {
    /// Set by `Runtime::stop_accepting` before it raises the stop signal.
    /// An acceptor checks it before each `accept`.
    stopping: AtomicBool,
    placed: Box<[PaddedCount]>,
    handled: Box<[PaddedCount]>,
    /// Set when a worker thread ends, however it ends. Its accept channel is
    /// gone, and what was left in it is closed.
    done: Box<[AtomicBool]>,
}

/// One counter on its own cache line: `placed` is written by the senders and
/// `handled` by the worker.
#[repr(align(128))]
struct PaddedCount(AtomicU64);

impl AcceptState {
    pub(crate) fn new(workers: usize) -> Self {
        let counts = || {
            (0..workers)
                .map(|_| PaddedCount(AtomicU64::new(0)))
                .collect()
        };
        AcceptState {
            stopping: AtomicBool::new(false),
            placed: counts(),
            handled: counts(),
            done: (0..workers).map(|_| AtomicBool::new(false)).collect(),
        }
    }

    /// How many workers this counts for.
    pub(crate) fn workers(&self) -> usize {
        self.placed.len()
    }

    pub(crate) fn begin_stopping(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// Count a connection placed in `worker`'s accept channel.
    pub(crate) fn placed(&self, worker: usize) {
        if let Some(count) = self.placed.get(worker) {
            count.0.fetch_add(1, Ordering::Release);
        }
    }

    /// Count a connection `worker` took from its accept channel and installed
    /// or closed.
    pub(crate) fn handled(&self, worker: usize) {
        if let Some(count) = self.handled.get(worker) {
            count.0.fetch_add(1, Ordering::Release);
        }
    }

    /// Record that `worker`'s thread has ended.
    pub(crate) fn worker_done(&self, worker: usize) {
        if let Some(done) = self.done.get(worker) {
            done.store(true, Ordering::Release);
        }
    }

    pub(crate) fn is_done(&self, worker: usize) -> bool {
        self.done
            .get(worker)
            .is_some_and(|done| done.load(Ordering::Acquire))
    }

    pub(crate) fn placed_count(&self, worker: usize) -> u64 {
        self.placed
            .get(worker)
            .map_or(0, |count| count.0.load(Ordering::Acquire))
    }

    pub(crate) fn handled_count(&self, worker: usize) -> u64 {
        self.handled
            .get(worker)
            .map_or(0, |count| count.0.load(Ordering::Acquire))
    }
}

/// Configuration for one acceptor thread.
pub struct AcceptorConfig {
    /// The listener's socket. The acceptor's hold keeps it open while the
    /// acceptor runs.
    pub sockets: Arc<crate::listener_sockets::ListenerSockets>,
    /// Which listener this acceptor serves. Travels with every accepted fd so
    /// the handler can tell connections from different listeners apart.
    pub listener: crate::ListenerId,
    /// Per-worker channels that carry each `AcceptedConn`.
    pub worker_channels: Vec<Sender<AcceptedConn>>,
    /// Per-worker wake handles to wake the event loop after sending a
    /// connection. Owning, so a worker's wake handle stays alive while this
    /// acceptor can still wake it.
    pub worker_wake_handles: Vec<crate::wakeup::WakeHandle>,
    /// Shared flag set by `Runtime::shutdown` to signal the acceptor to stop.
    pub shutdown_flag: Arc<AtomicBool>,
    /// Raised by `Runtime::shutdown` after it sets `shutdown_flag`, and by
    /// `Runtime::stop_accepting` after it sets `accept.stopping`; wakes the
    /// acceptor from `poll`.
    pub(crate) stop: StopSignal,
    /// Whether `Runtime::stop_accepting` has begun, and where this acceptor
    /// counts each connection it places.
    pub(crate) accept: Arc<AcceptState>,
    /// The runtime's listen gates. This acceptor waits on its gate before
    /// accepting. `ListenGates::open` calls `listen(2)`; until it runs, the
    /// socket is bound and not listening.
    pub listen_gates: Arc<crate::listen_gate::ListenGates>,
    /// The `TCP_NODELAY` value to set on each accepted socket, or `None` to
    /// leave the socket with the value it took from the listener. Computed by
    /// [`accepted_nodelay`].
    pub tcp_nodelay: Option<bool>,
    /// The `TCP_USER_TIMEOUT`, in milliseconds, to set on each accepted
    /// socket, or `None` for no call. Computed by [`accepted_user_timeout`].
    pub tcp_user_timeout: Option<libc::c_int>,
    /// Connections to assign to each worker before moving to the next.
    /// 1 = round-robin. See [`ConfigBuilder::conn_chunk_size`](crate::ConfigBuilder::conn_chunk_size).
    pub conn_chunk_size: usize,
}

/// Whether a socket accepted on this platform takes `TCP_NODELAY` from its
/// listening socket.
///
/// Measured on Linux 6.8 (Ubuntu 24.04, 6.8.0-142-generic) and 7.4-rc2, IPv4
/// and IPv6, through `accept4(2)`, io_uring `IORING_OP_ACCEPT` and multishot
/// accept (armed before and after the connection arrived): the accepted socket
/// has the value the listener had when the connection was established. That
/// includes an option set after `listen(2)`; a connection already queued
/// when the listener's option changes keeps the old value.
/// `tests::an_accepted_socket_takes_tcp_nodelay_from_its_listener` asserts
/// the `accept4(2)` cases.
///
/// Elsewhere (macOS, Hermit) the acceptor still sets the option on each
/// accepted socket.
pub(crate) const NODELAY_FROM_LISTENER: bool = cfg!(target_os = "linux");

/// Set `TCP_NODELAY` on a listening socket the runtime creates, before
/// `listen(2)`, so the sockets accepted from it take the value from it
/// ([`NODELAY_FROM_LISTENER`]). Does nothing where they do not, or when
/// `nodelay` is off: a new socket starts with the option off.
pub(crate) fn set_listener_nodelay(fd: RawFd, nodelay: bool) -> std::io::Result<()> {
    if !NODELAY_FROM_LISTENER || !nodelay {
        return Ok(());
    }
    let optval: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &optval as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The `TCP_NODELAY` value to set on each socket accepted from a listener,
/// or `None` for no call.
///
/// - A Unix-domain listener: `None`, there is no TCP option.
/// - A socket from `RinglineBuilder::bind_fd`: the configured value, on or
///   off. The runtime does not set the option on a caller's socket, which
///   other processes may hold, and the caller's socket may have it on while
///   `tcp_nodelay(false)` is configured. A socket that was already listening
///   can also hold connections established before the runtime got it.
/// - A listener the runtime created: `None` where accepted sockets take the
///   option from it ([`NODELAY_FROM_LISTENER`], set by
///   [`set_listener_nodelay`]); otherwise `Some(true)` when `nodelay` is on,
///   and `None` when it is off, since the listener's option is off.
pub(crate) fn accepted_nodelay(nodelay: bool, unix: bool, from_fd: bool) -> Option<bool> {
    if unix {
        None
    } else if from_fd {
        Some(nodelay)
    } else if NODELAY_FROM_LISTENER {
        None
    } else {
        nodelay.then_some(true)
    }
}

/// `ConfigBuilder::tcp_user_timeout` as the `TCP_USER_TIMEOUT` value: whole
/// milliseconds, which `Config::validate` keeps within 1 to `i32::MAX`.
fn user_timeout_ms(timeout: std::time::Duration) -> libc::c_int {
    libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX)
}

/// Set `TCP_USER_TIMEOUT` on a TCP listening socket the runtime creates, so
/// the sockets accepted from it take the value from it. Does nothing when
/// `timeout` is `None`, which leaves the kernel's default, or off Linux,
/// where there is no such option.
///
/// Measured on Linux 7.2 (7.2.12), IPv4 and IPv6, through `accept4(2)`: an
/// accepted socket has the value its listener had when the connection was
/// established, set before or after `listen(2)`; a connection already
/// queued when the listener's option is set keeps the default (0).
/// `tests::an_accepted_socket_takes_tcp_user_timeout_from_its_listener`
/// asserts it. `tests/tcp_user_timeout.rs` shows the inherited option ending
/// a connection on every accept path: the acceptor thread on both backends,
/// and merged accept's multishot `IORING_OP_ACCEPT` on io_uring.
pub(crate) fn set_listener_user_timeout(
    fd: RawFd,
    timeout: Option<std::time::Duration>,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(timeout) = timeout {
        set_user_timeout(fd, user_timeout_ms(timeout))?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (fd, timeout);
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_user_timeout(fd: RawFd, ms: libc::c_int) -> std::io::Result<()> {
    // SAFETY: `ms` is valid for the call; a bad `fd` fails it.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            (&raw const ms).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The `TCP_USER_TIMEOUT`, in milliseconds, to set on each socket accepted
/// from a listener, or `None` for no call.
///
/// - Off Linux, or with the option off: `None`. Off, a socket keeps what it
///   has: a created listener's sockets the kernel's default, and a caller's
///   socket whatever the caller set.
/// - A Unix-domain listener: `None`, there is no TCP option.
/// - A socket from `RinglineBuilder::bind_fd`: the configured value. The
///   runtime does not set options on a caller's socket, which other
///   processes may hold.
/// - A listener the runtime created: `None`, since accepted sockets take the
///   option from it ([`set_listener_user_timeout`]).
pub(crate) fn accepted_user_timeout(
    timeout: Option<std::time::Duration>,
    unix: bool,
    from_fd: bool,
) -> Option<libc::c_int> {
    if !cfg!(target_os = "linux") || unix || !from_fd {
        return None;
    }
    timeout.map(user_timeout_ms)
}

/// Apply the per-connection socket options an accepted fd needs: set
/// `TCP_NODELAY` to `nodelay` when it is `Some` ([`accepted_nodelay`]), and
/// `TCP_USER_TIMEOUT` to `user_timeout` milliseconds when it is `Some`
/// ([`accepted_user_timeout`]).
///
/// Shared by both accept paths. It used to live inline in the acceptor loop,
/// which meant merged accept mode — which has no acceptor thread — applied
/// none of them: `ConfigBuilder::tcp_nodelay(true)` was accepted, documented
/// and ignored there. Nagle on a TLS handshake's small writes then met the
/// client's 40 ms delayed ACK, and merged mode measured 29x slower than the
/// pool with its workers idle (#460). On Linux the option now comes from the
/// listener in both modes, and this is called with `None` for the listeners
/// the runtime created.
///
/// One function, called from both paths, so the two cannot drift again.
pub(crate) fn apply_accepted_sockopts(
    fd: RawFd,
    nodelay: Option<bool>,
    user_timeout: Option<libc::c_int>,
) {
    #[cfg(target_os = "linux")]
    if let Some(ms) = user_timeout {
        let _ = set_user_timeout(fd, ms);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = user_timeout;
    if let Some(on) = nodelay {
        let optval: libc::c_int = on.into();
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Run one listener's acceptor loop, until shutdown, `Runtime::stop_accepting`,
/// a fatal accept error, or every worker has exited.
///
/// Accepts connections with `accept_nonblock` until the listener has none,
/// then waits in `poll` on the listener and the stop signal. Distributes the
/// connections to workers round-robin, waking each worker through its wake
/// fd. One of these runs per listener; they share the worker channels, so
/// accepts from different listeners interleave and each carries its own
/// `ListenerId`.
pub fn run_acceptor(config: AcceptorConfig) {
    let num_workers = config.worker_channels.len();
    if num_workers == 0 {
        return;
    }

    // Wait for this listener's gate. It is already open unless the caller
    // asked for a deferred listen, in which case the socket is bound and not
    // listening, and `accept4` on it would fail with EINVAL, which ends the
    // acceptor loop.
    //
    // A `false` return is shutdown, and the socket may never have listened.
    if !config.listen_gates.wait_open(config.listener.index()) {
        return;
    }

    // `accept` must not block: the loop waits in `wait_for_connection`, where
    // the stop signal can wake it, and goes back there on `EAGAIN`. The flag
    // is on the open file description, so every holder of the socket sees it.
    unsafe {
        let listen_fd = config.sockets.fd(0);
        let flags = libc::fcntl(listen_fd, libc::F_GETFL, 0);
        libc::fcntl(listen_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }

    let chunk_size = config.conn_chunk_size.max(1);
    let mut conn_count = 0usize; // successfully dispatched connections
    let mut addr_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut alive = vec![true; num_workers];

    loop {
        if config.shutdown_flag.load(Ordering::Acquire) || config.accept.is_stopping() {
            return;
        }
        let mut addr_len: libc::socklen_t =
            std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;

        let fd = accept_nonblock(config.sockets.fd(0), &mut addr_storage, &mut addr_len);

        if fd < 0 {
            let err = std::io::Error::last_os_error();
            let errno = err.raw_os_error().unwrap_or(0);
            // A shutdown that began during the `accept` may have made it fail
            // (`EINVAL` after `SHUT_RD`), and a retry would only fail again.
            if config.shutdown_flag.load(Ordering::Acquire) || config.accept.is_stopping() {
                return;
            }
            // No connection queued: wait for one, or for the stop signal.
            if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK {
                if !wait_for_connection(config.sockets.fd(0), &config.stop) {
                    return;
                }
                continue;
            }
            match classify_accept_error(errno) {
                AcceptErrorAction::Retry => {}
                AcceptErrorAction::Backoff => {
                    crate::metrics::CONNECTIONS
                        .increment(crate::metrics::conn::ACCEPT_ERROR_BACKOFF);
                    std::thread::sleep(ACCEPT_ERROR_BACKOFF);
                }
                AcceptErrorAction::Stop => {
                    crate::metrics::CONNECTIONS.increment(crate::metrics::conn::ACCEPTOR_STOPPED);
                    log::error!(
                        "acceptor for listener {} stopped: {err}",
                        config.listener.index()
                    );
                    return;
                }
            }
            continue;
        }

        apply_accepted_sockopts(fd, config.tcp_nodelay, config.tcp_user_timeout);

        // Parse peer address from the sockaddr_storage filled by accept4.
        // A Unix accept has no `SocketAddr` — its peer is normally unnamed, so
        // the kernel returns family-only and `sockaddr_to_peer_addr` yields
        // `Unix("")`. Substituting a `SocketAddr` here is how an accepted Unix
        // connection used to reach the handler as `Tcp(0.0.0.0:0)`.
        //
        // The fallback covers only address families the helper does not know;
        // AF_INET, AF_INET6 and AF_UNIX all resolve above.
        let peer_addr = crate::backend::sockaddr::sockaddr_to_peer_addr(&addr_storage, addr_len)
            .unwrap_or_else(|| {
                crate::connection::PeerAddr::Tcp(SocketAddr::from(([0, 0, 0, 0], 0)))
            });

        // Pick a target worker based on chunk assignment, then fall back to
        // adjacent workers if that worker's channel is full or it has exited.
        // `try_send` lets us distinguish a full queue (skip) from a
        // disconnected channel (mark dead).
        let primary = (conn_count / chunk_size) % num_workers;
        // SAFETY: `accept4` returned a fresh descriptor that nothing else owns.
        let mut pending = Some(AcceptedConn {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            listener: config.listener,
            peer: peer_addr,
        });
        for i in 0..num_workers {
            let worker_idx = (primary + i) % num_workers;

            if !alive[worker_idx] {
                continue;
            }

            let accepted = pending.take().expect("connection not yet sent");
            match config.worker_channels[worker_idx].try_send(accepted) {
                Ok(()) => {
                    config.accept.placed(worker_idx);
                    config.worker_wake_handles[worker_idx].wake();
                    conn_count = conn_count.wrapping_add(1);
                    break;
                }
                Err(TrySendError::Full(accepted)) => {
                    // Worker is backlogged — try the next one.
                    pending = Some(accepted);
                    continue;
                }
                Err(TrySendError::Disconnected(accepted)) => {
                    // Worker has exited — mark dead. With none left, dropping
                    // the connection closes it.
                    alive[worker_idx] = false;
                    if !alive.contains(&true) {
                        return;
                    }
                    pending = Some(accepted);
                    continue;
                }
            }
        }

        // Every live worker is backlogged. Hold this connection until one has
        // room: not calling `accept4` leaves the rest in the kernel's listen
        // queue, whose overflow the peer's TCP retries. `stop_accepting` does
        // not end the wait; it waits for this acceptor to place the
        // connection.
        if let Some(accepted) = pending {
            crate::metrics::CONNECTIONS.increment(crate::metrics::conn::ACCEPT_QUEUE_FULL);
            if !send_when_room(&config, &mut alive, accepted) {
                return;
            }
            conn_count = conn_count.wrapping_add(1);
        }
    }
}

/// What the acceptor does after `accept` fails with an errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcceptErrorAction {
    /// Call `accept` again at once.
    Retry,
    /// Wait [`ACCEPT_ERROR_BACKOFF`], then call `accept` again.
    Backoff,
    /// The listener cannot accept again: end the acceptor.
    Stop,
}

/// How long the acceptor waits after an error that a retry at once would
/// likely meet again: a full fd table, or no memory for the new socket.
pub(crate) const ACCEPT_ERROR_BACKOFF: std::time::Duration = std::time::Duration::from_millis(10);

/// Classify an `accept` errno. Only an error that means the listening socket
/// is unusable stops the acceptor, since a stopped acceptor leaves its
/// listener accepting nothing while the workers run. An errno not listed here
/// backs off and is counted, rather than stopping.
pub(crate) fn classify_accept_error(errno: i32) -> AcceptErrorAction {
    match errno {
        // Not a socket, or not listening (also what `SHUT_RD` gives).
        libc::EBADF | libc::ENOTSOCK | libc::EINVAL => AcceptErrorAction::Stop,
        // EINTR: a signal. EAGAIN: `run_acceptor` handles it before calling
        // this, by waiting in `wait_for_connection`. ECONNABORTED, ECONNRESET
        // and EPERM end one pending connection. EPROTO, ENETDOWN,
        // ENETUNREACH, EHOSTDOWN, EHOSTUNREACH, ENONET, EOPNOTSUPP and
        // ENOPROTOOPT are the errors accept(2) says Linux passes through from
        // the new socket, to be retried like EAGAIN; ETIMEDOUT is one it says
        // some kernels return. EOPNOTSUPP also means a listener that is not
        // SOCK_STREAM, which cannot occur here: ringline creates every other
        // listener itself, and `validate_listeners` refuses a `bind_fd`
        // socket that is not SOCK_STREAM.
        libc::EINTR
        | libc::EAGAIN
        | libc::ECONNABORTED
        | libc::ECONNRESET
        | libc::EPERM
        | libc::EPROTO
        | libc::ENETDOWN
        | libc::ENETUNREACH
        | libc::EHOSTDOWN
        | libc::EHOSTUNREACH
        | libc::EOPNOTSUPP
        | libc::ENOPROTOOPT
        | libc::ETIMEDOUT => AcceptErrorAction::Retry,
        #[cfg(target_os = "linux")]
        libc::ENONET => AcceptErrorAction::Retry,
        // EMFILE, ENFILE, ENOBUFS and ENOMEM clear only when something else
        // frees an fd or memory, and an errno not listed above is treated the
        // same way.
        _ => AcceptErrorAction::Backoff,
    }
}

/// How often an acceptor waiting for queue room counts the wait.
const QUEUE_FULL_COUNT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// How often an acceptor holding a connection retries the full queues.
const ROOM_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(1);

/// Block until a live worker's queue takes `accepted`. Returns false, closing
/// the connection, when the runtime is shutting down or every worker has
/// exited.
///
/// Retries every live queue, [`ROOM_POLL_INTERVAL`] apart: `std::sync::mpsc`
/// has no wait on several senders at once. The acceptor is here only while
/// every worker's queue is full, so the interval adds about a millisecond
/// to a connection already waiting behind `accept_queue_capacity` others.
fn send_when_room(config: &AcceptorConfig, alive: &mut [bool], accepted: AcceptedConn) -> bool {
    let mut accepted = accepted;
    let mut counted = std::time::Instant::now();
    loop {
        for (worker_idx, tx) in config.worker_channels.iter().enumerate() {
            if !alive[worker_idx] {
                continue;
            }
            match tx.try_send(accepted) {
                Ok(()) => {
                    config.accept.placed(worker_idx);
                    config.worker_wake_handles[worker_idx].wake();
                    return true;
                }
                Err(TrySendError::Full(returned)) => accepted = returned,
                // That worker has exited.
                Err(TrySendError::Disconnected(returned)) => {
                    alive[worker_idx] = false;
                    accepted = returned;
                }
            }
        }
        if !alive.contains(&true) || config.shutdown_flag.load(Ordering::Acquire) {
            return false;
        }
        if counted.elapsed() >= QUEUE_FULL_COUNT_INTERVAL {
            crate::metrics::CONNECTIONS.increment(crate::metrics::conn::ACCEPT_QUEUE_FULL);
            counted = std::time::Instant::now();
        }
        std::thread::sleep(ROOM_POLL_INTERVAL);
    }
}

/// Block until `listen_fd` has a connection to accept or reports an error.
/// Returns false once `stop` is raised.
fn wait_for_connection(listen_fd: RawFd, stop: &StopSignal) -> bool {
    loop {
        let mut fds = [
            libc::pollfd {
                fd: listen_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stop.fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        match unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } {
            -1 if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) => {}
            _ if fds[1].revents != 0 => return false,
            // Ready, or an error `accept` reports.
            _ if fds[0].revents != 0 => return true,
            _ => {}
        }
    }
}

/// Accept a connection and set the **returned** fd to non-blocking +
/// close-on-exec.
///
/// The listener is non-blocking, so with no connection queued this fails with
/// `EAGAIN`. On Linux it is one `accept4(SOCK_NONBLOCK | SOCK_CLOEXEC)` call;
/// elsewhere `accept()` and then `fcntl()`.
fn accept_nonblock(
    listen_fd: libc::c_int,
    addr: &mut libc::sockaddr_storage,
    addr_len: &mut libc::socklen_t,
) -> libc::c_int {
    #[cfg(target_os = "linux")]
    {
        unsafe {
            libc::accept4(
                listen_fd,
                addr as *mut _ as *mut libc::sockaddr,
                addr_len,
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let fd =
            unsafe { libc::accept(listen_fd, addr as *mut _ as *mut libc::sockaddr, addr_len) };
        if fd >= 0 {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL, 0);
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                let fd_flags = libc::fcntl(fd, libc::F_GETFD, 0);
                libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
            }
        }
        fd
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// An acceptor parked on a gate that never opens must still exit when the
    /// runtime shuts down.
    ///
    /// `Runtime::shutdown` joins the acceptor threads, so an acceptor that
    /// stayed parked would hang it.
    #[test]
    fn a_gated_acceptor_exits_on_shutdown() {
        use std::sync::atomic::AtomicBool;

        let gates = crate::listen_gate::ListenGates::new(1, 128);
        // `TcpListener::bind` listens, so an acceptor that skipped the gate
        // would wait in `poll` rather than exit. The assertions below
        // separate the two: a gated acceptor exits on `gates.shutdown()`, one
        // in `poll` does not.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let (tx, _rx) = crate::handoff::bounded::<AcceptedConn>(1);

        let config = AcceptorConfig {
            sockets: crate::listener_sockets::ListenerSockets::new(vec![listener.into()]),
            listener: crate::ListenerId::from_index(0),
            worker_channels: vec![tx],
            worker_wake_handles: Vec::new(),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            listen_gates: Arc::clone(&gates),
            tcp_nodelay: None,
            tcp_user_timeout: None,
            conn_chunk_size: 1,
            stop: StopSignal::new().expect("stop signal"),
            accept: Arc::new(AcceptState::new(1)),
        };

        let handle = std::thread::spawn(move || run_acceptor(config));
        // Give the thread time to enter `wait_open`. The assertion holds
        // either way: `wait_open` rechecks the predicate before it sleeps.
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            !handle.is_finished(),
            "the acceptor exited before the gate opened or shut"
        );

        gates.shutdown();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            handle.is_finished(),
            "shutdown did not release the acceptor parked on an unopened gate"
        );
        handle.join().expect("acceptor panicked");
    }

    /// The listener, gates and acceptor config for one worker, whose queue
    /// holds one connection and is already full.
    fn acceptor_with_a_full_queue(
        wake: crate::wakeup::WakeHandle,
    ) -> (
        std::net::SocketAddr,
        Arc<crate::listener_sockets::ListenerSockets>,
        Arc<crate::listen_gate::ListenGates>,
        crate::handoff::Receiver<AcceptedConn>,
        AcceptorConfig,
    ) {
        use std::sync::atomic::AtomicBool;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("listener address");
        let sockets = crate::listener_sockets::ListenerSockets::new(vec![listener.into()]);
        let gates = crate::listen_gate::ListenGates::new(1, 128);
        gates.register(0, Arc::clone(&sockets)).expect("register");
        gates.open(0).expect("open");

        let (tx, rx) = crate::handoff::bounded::<AcceptedConn>(1);
        let filler = std::net::UdpSocket::bind("127.0.0.1:0").expect("filler socket");
        tx.send(AcceptedConn {
            fd: filler.into(),
            listener: crate::ListenerId::from_index(0),
            peer: crate::connection::PeerAddr::Tcp(addr),
        })
        .expect("fill the queue");
        let config = AcceptorConfig {
            sockets: Arc::clone(&sockets),
            listener: crate::ListenerId::from_index(0),
            worker_channels: vec![tx],
            worker_wake_handles: vec![wake],
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            listen_gates: Arc::clone(&gates),
            tcp_nodelay: None,
            tcp_user_timeout: None,
            conn_chunk_size: 1,
            stop: StopSignal::new().expect("stop signal"),
            accept: Arc::new(AcceptState::new(1)),
        };
        (addr, sockets, gates, rx, config)
    }

    /// Only an error that leaves the listening socket unusable stops the
    /// acceptor; one that ends a single pending connection, or that clears
    /// when the process frees an fd or memory, does not (#828).
    #[test]
    fn only_a_dead_listener_stops_the_acceptor() {
        use AcceptErrorAction::{Backoff, Retry, Stop};
        for errno in [libc::EBADF, libc::ENOTSOCK, libc::EINVAL] {
            assert_eq!(classify_accept_error(errno), Stop, "errno {errno}");
        }
        for errno in [
            libc::EINTR,
            libc::EAGAIN,
            libc::ECONNABORTED,
            libc::ECONNRESET,
            libc::EPERM,
            libc::EPROTO,
            libc::ENETDOWN,
            libc::ENETUNREACH,
            libc::EHOSTDOWN,
            libc::EHOSTUNREACH,
            libc::EOPNOTSUPP,
            libc::ENOPROTOOPT,
            libc::ETIMEDOUT,
        ] {
            assert_eq!(classify_accept_error(errno), Retry, "errno {errno}");
        }
        #[cfg(target_os = "linux")]
        assert_eq!(classify_accept_error(libc::ENONET), Retry);
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert_eq!(classify_accept_error(errno), Backoff, "errno {errno}");
        }
        // An errno with no case of its own backs off rather than stopping.
        assert_eq!(classify_accept_error(libc::EIO), Backoff);
        assert_eq!(classify_accept_error(0), Backoff);
    }

    /// An acceptor whose listener stops accepting while the runtime is not
    /// shutting down exits and counts it, instead of exiting unseen.
    ///
    /// Linux only: there `SHUT_RD` makes `poll` report the listener and
    /// `accept4` fail with `EINVAL`; on macOS it does not wake `poll`.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_acceptor_whose_listener_dies_stops_and_counts_it() {
        let stopped = || {
            crate::metrics::CONNECTIONS
                .value(crate::metrics::conn::ACCEPTOR_STOPPED)
                .unwrap_or(0)
        };
        let before = stopped();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let sockets = crate::listener_sockets::ListenerSockets::new(vec![listener.into()]);
        let gates = crate::listen_gate::ListenGates::new(1, 128);
        gates.register(0, Arc::clone(&sockets)).expect("register");
        gates.open(0).expect("open");
        let (tx, _rx) = crate::handoff::bounded::<AcceptedConn>(1);
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let config = AcceptorConfig {
            sockets: Arc::clone(&sockets),
            listener: crate::ListenerId::from_index(0),
            worker_channels: vec![tx],
            worker_wake_handles: Vec::new(),
            shutdown_flag: Arc::clone(&shutdown_flag),
            listen_gates: Arc::clone(&gates),
            tcp_nodelay: None,
            tcp_user_timeout: None,
            conn_chunk_size: 1,
            stop: StopSignal::new().expect("stop signal"),
            accept: Arc::new(AcceptState::new(1)),
        };
        let handle = std::thread::spawn(move || run_acceptor(config));
        std::thread::sleep(std::time::Duration::from_millis(30));

        // The listener fails every `accept` from here on; the flag stays false.
        sockets.shut_down();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(handle.is_finished(), "the acceptor did not stop");
        handle.join().expect("acceptor panicked");
        assert!(!shutdown_flag.load(Ordering::Acquire));
        assert!(
            stopped() > before,
            "the acceptor stopped without counting it"
        );
    }

    fn queue_full_count() -> u64 {
        crate::metrics::CONNECTIONS
            .value(crate::metrics::conn::ACCEPT_QUEUE_FULL)
            .unwrap_or(0)
    }

    /// A connection no worker has room for is held until one does, rather than
    /// closed (#658), and the worker is woken for it.
    #[test]
    fn a_connection_every_worker_is_too_busy_for_waits_for_room() {
        use std::io::{Read, Write};
        use std::time::Duration;

        let (read_fd, wake) = crate::wakeup::create_wake_fd().expect("wake fd");
        // Whether the worker was woken: on io_uring the eventfd reads a
        // count; in the portable driver no worker installed a waker, so the handle
        // counts the wake.
        #[cfg(has_io_uring)]
        let woken = move || {
            let mut counter = [0u8; 8];
            unsafe { libc::read(read_fd, counter.as_mut_ptr().cast(), counter.len()) > 0 }
        };
        #[cfg(not(has_io_uring))]
        let woken = {
            let () = read_fd;
            let probe = wake.clone();
            move || probe.take_early_wakes() > 0
        };
        let (addr, sockets, gates, rx, config) = acceptor_with_a_full_queue(wake);
        let shutdown_flag = Arc::clone(&config.shutdown_flag);
        let stop = config.stop.clone();
        let before = queue_full_count();
        let handle = std::thread::spawn(move || run_acceptor(config));

        let mut client = std::net::TcpStream::connect(addr).expect("connect");
        client.write_all(b"go").expect("write");
        // `connect` returns once the kernel has queued the connection, which
        // can be before the acceptor thread has accepted it.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while queue_full_count() == before && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(queue_full_count() > before, "the wait was not counted");
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("read timeout");
        let mut b = [0u8; 1];
        let read = client.read(&mut b);
        assert!(
            matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the connection was closed while the queue was full: {read:?}"
        );

        // Room appears: the held connection takes it, and the worker is woken.
        drop(rx.recv().expect("the filler"));
        let accepted = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the held connection reached the queue");
        // The fd is non-blocking and the `WakeHandle` owns it. The wake
        // follows the send, so it may land just after the receive above.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !woken() {
            assert!(
                std::time::Instant::now() < deadline,
                "the worker was not woken"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut served = std::net::TcpStream::from(accepted.fd);
        let mut request = [0u8; 2];
        served.read_exact(&mut request).expect("read the request");
        assert_eq!(&request, b"go");

        // As `RuntimeShutdown::shutdown` does: the flag, then the stop signal.
        shutdown_flag.store(true, Ordering::Release);
        gates.shutdown();
        stop.raise();
        sockets.shut_down();
        handle.join().expect("acceptor panicked");
    }

    /// An acceptor holding a connection does not wait for the workers to exit
    /// at shutdown.
    #[test]
    fn shutdown_ends_an_acceptor_waiting_for_room() {
        use std::time::Duration;

        let (_read_fd, wake) = crate::wakeup::create_wake_fd().expect("wake fd");
        let (addr, sockets, gates, _rx, config) = acceptor_with_a_full_queue(wake);
        let flag = Arc::clone(&config.shutdown_flag);
        let before = queue_full_count();
        let handle = std::thread::spawn(move || run_acceptor(config));

        let client = std::net::TcpStream::connect(addr).expect("connect");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while queue_full_count() == before && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!handle.is_finished(), "the acceptor exited before shutdown");

        flag.store(true, Ordering::Release);
        gates.shutdown();
        sockets.shut_down();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(handle.is_finished(), "shutdown did not end the acceptor");
        handle.join().expect("acceptor panicked");
        drop(client);
    }

    /// The last worker exiting ends an acceptor holding a connection.
    #[test]
    fn the_last_worker_exiting_ends_an_acceptor_waiting_for_room() {
        use std::time::Duration;

        let (_read_fd, wake) = crate::wakeup::create_wake_fd().expect("wake fd");
        let (addr, sockets, gates, rx, config) = acceptor_with_a_full_queue(wake);
        let before = queue_full_count();
        let handle = std::thread::spawn(move || run_acceptor(config));

        let client = std::net::TcpStream::connect(addr).expect("connect");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while queue_full_count() == before && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }

        drop(rx);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            handle.is_finished(),
            "the worker's exit did not end the acceptor"
        );
        handle.join().expect("acceptor panicked");
        gates.shutdown();
        sockets.shut_down();
        drop(client);
    }

    #[test]
    fn wait_for_connection_returns_when_a_peer_connects() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("listener address");
        let _client = std::net::TcpStream::connect(addr).expect("connect");
        let stop = StopSignal::new().expect("stop signal");
        assert!(wait_for_connection(
            std::os::fd::AsRawFd::as_raw_fd(&listener),
            &stop
        ));
    }

    #[test]
    fn wait_for_connection_returns_false_once_stop_is_raised() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let listen_fd = std::os::fd::AsRawFd::as_raw_fd(&listener);
        let stop = StopSignal::new().expect("stop signal");
        let raiser = stop.clone();
        let waiter = std::thread::spawn(move || wait_for_connection(listen_fd, &stop));
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(!waiter.is_finished(), "returned with nothing to accept");
        raiser.raise();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !waiter.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(waiter.is_finished(), "the stop signal did not end the wait");
        assert!(!waiter.join().expect("waiter panicked"));
        // `listener` is still listening: nothing but the signal woke the wait.
        drop(listener);
    }

    /// An idle acceptor exits at shutdown with no peer connecting, on every
    /// platform (#560).
    #[test]
    fn shutdown_ends_an_idle_acceptor() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let sockets = crate::listener_sockets::ListenerSockets::new(vec![listener.into()]);
        let gates = crate::listen_gate::ListenGates::new(1, 128);
        gates.register(0, Arc::clone(&sockets)).expect("register");
        gates.open(0).expect("open");

        let (tx, _rx) = crate::handoff::bounded::<AcceptedConn>(8);
        let flag = Arc::new(AtomicBool::new(false));
        let config = AcceptorConfig {
            sockets: Arc::clone(&sockets),
            listener: crate::ListenerId::from_index(0),
            worker_channels: vec![tx],
            worker_wake_handles: Vec::new(),
            shutdown_flag: Arc::clone(&flag),
            listen_gates: Arc::clone(&gates),
            tcp_nodelay: None,
            tcp_user_timeout: None,
            conn_chunk_size: 1,
            stop: StopSignal::new().expect("stop signal"),
            accept: Arc::new(AcceptState::new(1)),
        };
        let stop = config.stop.clone();
        let handle = std::thread::spawn(move || run_acceptor(config));
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(!handle.is_finished(), "the acceptor exited before shutdown");

        // No `SHUT_RD`: the socket stays listening, and the stop signal alone
        // wakes the acceptor from `poll`.
        flag.store(true, Ordering::Release);
        gates.shutdown();
        stop.raise();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(handle.is_finished(), "shutdown did not end the acceptor");
        handle.join().expect("acceptor panicked");
    }

    /// On Linux, `SHUT_RD` alone also ends an acceptor in `poll`: `poll`
    /// reports the listener and `accept4` fails with `EINVAL`. `shut_down`
    /// leaves the fd open for the acceptor to drop.
    ///
    /// Linux only: on macOS `SHUT_RD` does not wake `poll`.
    #[cfg(target_os = "linux")]
    #[test]
    fn shutting_the_sockets_down_ends_a_blocked_acceptor() {
        use std::sync::atomic::AtomicBool;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let sockets = crate::listener_sockets::ListenerSockets::new(vec![listener.into()]);
        let gates = crate::listen_gate::ListenGates::new(1, 128);
        gates.register(0, Arc::clone(&sockets)).expect("register");
        gates.open(0).expect("open");

        let (tx, _rx) = crate::handoff::bounded::<AcceptedConn>(8);
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let config = AcceptorConfig {
            sockets: Arc::clone(&sockets),
            listener: crate::ListenerId::from_index(0),
            worker_channels: vec![tx],
            worker_wake_handles: Vec::new(),
            shutdown_flag: Arc::clone(&shutdown_flag),
            listen_gates: Arc::clone(&gates),
            tcp_nodelay: None,
            tcp_user_timeout: None,
            conn_chunk_size: 1,
            stop: StopSignal::new().expect("stop signal"),
            accept: Arc::new(AcceptState::new(1)),
        };
        let handle = std::thread::spawn(move || run_acceptor(config));
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(!handle.is_finished(), "the acceptor exited before shutdown");

        // As `RuntimeShutdown::shutdown` does: the flag first.
        shutdown_flag.store(true, Ordering::Release);
        gates.shutdown();
        sockets.shut_down();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(handle.is_finished(), "shut_down did not wake the acceptor");
        handle.join().expect("acceptor panicked");

        assert!(
            unsafe { libc::fcntl(sockets.fd(0), libc::F_GETFD, 0) } >= 0,
            "shut_down closed the socket"
        );
        assert_eq!(
            Arc::strong_count(&sockets),
            1,
            "the acceptor or the gates kept a hold after shutdown"
        );
    }

    /// The option is actually applied, not merely requested.
    ///
    /// This covers the helper.
    /// `the_acceptor_hands_over_sockets_with_tcp_nodelay_as_configured` covers
    /// the acceptor thread, `merged_accept_keeps_the_listeners_tcp_nodelay`
    /// (io_uring) covers merged accept, and `tests/accepted_nodelay.rs` covers
    /// what `launch()` passes to them.
    #[test]
    fn nodelay_is_set_when_asked() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = std::net::TcpStream::connect(addr).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");

        // Start from the opposite state, so a no-op helper cannot pass.
        let off: libc::c_int = 0;
        unsafe {
            libc::setsockopt(
                accepted.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                &off as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        assert_eq!(read_nodelay(accepted.as_raw_fd()), 0, "precondition");

        apply_accepted_sockopts(accepted.as_raw_fd(), Some(true), None);
        // Non-zero, not `== 1`: Linux reports 1, macOS reports the internal
        // TF_NODELAY flag bits (4). The contract is on-versus-off.
        assert_ne!(
            read_nodelay(accepted.as_raw_fd()),
            0,
            "TCP_NODELAY should be on"
        );
        drop(client);
    }

    #[test]
    fn nodelay_is_left_alone_when_not_asked() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = std::net::TcpStream::connect(addr).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");

        let off: libc::c_int = 0;
        unsafe {
            libc::setsockopt(
                accepted.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                &off as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        apply_accepted_sockopts(accepted.as_raw_fd(), None, None);
        assert_eq!(read_nodelay(accepted.as_raw_fd()), 0);
        drop(client);
    }

    fn set_nodelay(fd: RawFd, on: bool) {
        let v: libc::c_int = on.into();
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                &v as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt: {}", std::io::Error::last_os_error());
    }

    /// An accepted socket has the `TCP_NODELAY` its listener had when the
    /// connection was established, IPv4 and IPv6, through `accept4(2)`
    /// (`NODELAY_FROM_LISTENER`). A connection queued before the listener's
    /// option changes keeps the old value.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_accepted_socket_takes_tcp_nodelay_from_its_listener() {
        use std::os::fd::{FromRawFd, OwnedFd};
        // (case, option before listen, option after listen, connect before
        // the second set, expected)
        let cases = [
            ("unset", None, None, false, false),
            ("on before listen", Some(true), None, false, true),
            ("on after listen", None, Some(true), false, true),
            ("on after a queued connect", None, Some(true), true, false),
            ("off after listen", Some(true), Some(false), false, false),
        ];
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let addr: std::net::SocketAddr = addr.parse().unwrap();
            if addr.is_ipv6() && std::net::TcpListener::bind(addr).is_err() {
                continue; // No IPv6 loopback on this host.
            }
            for (name, before, after, queued, expected) in cases {
                let fd = crate::worker::create_listener(addr, false).expect("create_listener");
                if let Some(on) = before {
                    set_nodelay(fd.as_raw_fd(), on);
                }
                assert_eq!(unsafe { libc::listen(fd.as_raw_fd(), 16) }, 0);
                let bound = crate::worker::getsockname_v4_v6(fd.as_raw_fd()).expect("bound");
                let early = queued.then(|| std::net::TcpStream::connect(bound).expect("connect"));
                if let Some(on) = after {
                    set_nodelay(fd.as_raw_fd(), on);
                }
                let _late =
                    (!queued).then(|| std::net::TcpStream::connect(bound).expect("connect"));
                let accepted = unsafe {
                    libc::accept4(
                        fd.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_CLOEXEC,
                    )
                };
                assert!(
                    accepted >= 0,
                    "accept4: {}",
                    std::io::Error::last_os_error()
                );
                let accepted = unsafe { OwnedFd::from_raw_fd(accepted) };
                assert_eq!(
                    read_nodelay(accepted.as_raw_fd()) != 0,
                    expected,
                    "{addr} {name}"
                );
                drop(early);
            }
        }
    }

    /// Which accepted sockets the acceptor sets `TCP_NODELAY` on.
    #[test]
    fn accepted_nodelay_sets_it_only_where_the_listener_does_not() {
        for nodelay in [false, true] {
            assert_eq!(accepted_nodelay(nodelay, true, false), None, "unix");
            assert_eq!(accepted_nodelay(nodelay, true, true), None, "unix fd");
            assert_eq!(
                accepted_nodelay(nodelay, false, true),
                Some(nodelay),
                "a caller's socket"
            );
        }
        let created = |nodelay| accepted_nodelay(nodelay, false, false);
        if NODELAY_FROM_LISTENER {
            assert_eq!(created(true), None);
        } else {
            assert_eq!(created(true), Some(true));
        }
        assert_eq!(created(false), None);
    }

    /// Run an acceptor on `sockets`, listened through the gates as `launch()`
    /// does, connect once to `addr` (after `pre_connect`'s connection, if any),
    /// and return, for each socket the worker receives, in accept order,
    /// whether it has `TCP_NODELAY` on and its `TCP_USER_TIMEOUT`.
    fn accepted_through_the_acceptor(
        sockets: Arc<crate::listener_sockets::ListenerSockets>,
        addr: std::net::SocketAddr,
        tcp_nodelay: Option<bool>,
        tcp_user_timeout: Option<libc::c_int>,
        pre_connect: Option<std::net::TcpStream>,
    ) -> Vec<(bool, libc::c_int)> {
        use std::sync::atomic::AtomicBool;
        use std::time::Duration;
        let gates = crate::listen_gate::ListenGates::new(1, 128);
        gates.register(0, Arc::clone(&sockets)).expect("register");
        gates.open(0).expect("open");
        let (_read_fd, wake) = crate::wakeup::create_wake_fd().expect("wake fd");
        let (tx, rx) = crate::handoff::bounded::<AcceptedConn>(8);
        let flag = Arc::new(AtomicBool::new(false));
        let config = AcceptorConfig {
            sockets: Arc::clone(&sockets),
            listener: crate::ListenerId::from_index(0),
            worker_channels: vec![tx],
            worker_wake_handles: vec![wake],
            shutdown_flag: Arc::clone(&flag),
            listen_gates: Arc::clone(&gates),
            tcp_nodelay,
            tcp_user_timeout,
            conn_chunk_size: 1,
            stop: StopSignal::new().expect("stop signal"),
            accept: Arc::new(AcceptState::new(1)),
        };
        let stop = config.stop.clone();
        let handle = std::thread::spawn(move || run_acceptor(config));
        let expected = 1 + usize::from(pre_connect.is_some());
        let client = std::net::TcpStream::connect(addr).expect("connect");
        let mut seen = Vec::new();
        for _ in 0..expected {
            let conn = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("the acceptor handed over the connection");
            let fd = conn.fd.as_raw_fd();
            seen.push((read_nodelay(fd) != 0, read_user_timeout(fd)));
        }
        flag.store(true, Ordering::Release);
        gates.shutdown();
        stop.raise();
        sockets.shut_down();
        handle.join().expect("acceptor panicked");
        drop((client, pre_connect));
        seen
    }

    /// In pool mode, the sockets a worker receives have `TCP_NODELAY` as
    /// configured, from a listener the runtime created (IPv4 and IPv6) and
    /// from a caller's socket (`bind_fd`) whose own option is on or off,
    /// including a connection the caller's socket queued before the runtime
    /// got it.
    #[test]
    fn the_acceptor_hands_over_sockets_with_tcp_nodelay_as_configured() {
        for nodelay in [false, true] {
            for addr in ["127.0.0.1:0", "[::1]:0"] {
                let addr: std::net::SocketAddr = addr.parse().unwrap();
                if addr.is_ipv6() && std::net::TcpListener::bind(addr).is_err() {
                    continue; // No IPv6 loopback on this host.
                }
                let fd = crate::worker::create_listener(addr, nodelay).expect("create_listener");
                let bound = crate::worker::getsockname_v4_v6(fd.as_raw_fd()).expect("bound");
                let sockets = crate::listener_sockets::ListenerSockets::new(vec![fd]);
                let seen = accepted_through_the_acceptor(
                    sockets,
                    bound,
                    accepted_nodelay(nodelay, false, false),
                    None,
                    None,
                );
                let seen: Vec<bool> = seen.into_iter().map(|(on, _)| on).collect();
                assert_eq!(
                    seen,
                    [nodelay],
                    "created listener {addr}, nodelay {nodelay}"
                );
            }
            for callers in [false, true] {
                let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
                set_nodelay(listener.as_raw_fd(), callers);
                let bound = listener.local_addr().expect("addr");
                // Queued in the caller's backlog before the runtime has it.
                let early = std::net::TcpStream::connect(bound).expect("connect");
                let sockets = crate::listener_sockets::ListenerSockets::from_fd(listener.into());
                let seen = accepted_through_the_acceptor(
                    sockets,
                    bound,
                    accepted_nodelay(nodelay, false, true),
                    None,
                    Some(early),
                );
                let seen: Vec<bool> = seen.into_iter().map(|(on, _)| on).collect();
                assert_eq!(
                    seen,
                    [nodelay, nodelay],
                    "caller's socket with the option {callers}, nodelay {nodelay}"
                );
            }
        }
    }

    /// Zero means off; any non-zero means on (the value differs by platform).
    fn read_nodelay(fd: RawFd) -> libc::c_int {
        let mut val: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                &mut val as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt failed");
        val
    }

    /// `TCP_USER_TIMEOUT` in milliseconds; 0 (the default) off Linux.
    fn read_user_timeout(fd: RawFd) -> libc::c_int {
        #[cfg(target_os = "linux")]
        {
            let mut val: libc::c_int = -1;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `val` and `len` are valid for the call.
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_USER_TIMEOUT,
                    (&raw mut val).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt failed");
            val
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = fd;
            0
        }
    }

    /// An accepted socket has the `TCP_USER_TIMEOUT` its listener had when
    /// the connection was established, IPv4 and IPv6, through `accept4(2)`,
    /// set before or after `listen(2)`. A connection queued before the
    /// listener's option is set keeps the default.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_accepted_socket_takes_tcp_user_timeout_from_its_listener() {
        use std::os::fd::{FromRawFd, OwnedFd};
        let timeout = Some(std::time::Duration::from_millis(1234));
        // (case, set before listen, set after listen, connect before the
        // set after listen, expected)
        let cases = [
            ("unset", false, false, false, 0),
            ("before listen", true, false, false, 1234),
            ("after listen", false, true, false, 1234),
            ("after a queued connect", false, true, true, 0),
        ];
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let addr: std::net::SocketAddr = addr.parse().unwrap();
            if addr.is_ipv6() && std::net::TcpListener::bind(addr).is_err() {
                continue; // No IPv6 loopback on this host.
            }
            for (name, before, after, queued, expected) in cases {
                let fd = crate::worker::create_listener(addr, false).expect("create_listener");
                if before {
                    set_listener_user_timeout(fd.as_raw_fd(), timeout).expect("set");
                }
                assert_eq!(unsafe { libc::listen(fd.as_raw_fd(), 16) }, 0);
                let bound = crate::worker::getsockname_v4_v6(fd.as_raw_fd()).expect("bound");
                let early = queued.then(|| std::net::TcpStream::connect(bound).expect("connect"));
                if after {
                    set_listener_user_timeout(fd.as_raw_fd(), timeout).expect("set");
                }
                let _late =
                    (!queued).then(|| std::net::TcpStream::connect(bound).expect("connect"));
                let accepted = unsafe {
                    libc::accept4(
                        fd.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        libc::SOCK_CLOEXEC,
                    )
                };
                assert!(
                    accepted >= 0,
                    "accept4: {}",
                    std::io::Error::last_os_error()
                );
                let accepted = unsafe { OwnedFd::from_raw_fd(accepted) };
                assert_eq!(
                    read_user_timeout(accepted.as_raw_fd()),
                    expected,
                    "{addr} {name}"
                );
                drop(early);
            }
        }
    }

    /// Which accepted sockets the acceptor sets `TCP_USER_TIMEOUT` on: only
    /// those from a caller's socket, on Linux, with the option on.
    #[test]
    fn accepted_user_timeout_sets_it_only_on_a_callers_socket() {
        let t = Some(std::time::Duration::from_millis(1500));
        for (unix, from_fd) in [(true, false), (true, true), (false, false)] {
            assert_eq!(accepted_user_timeout(t, unix, from_fd), None);
        }
        assert_eq!(accepted_user_timeout(None, false, true), None);
        let expected = cfg!(target_os = "linux").then_some(1500);
        assert_eq!(accepted_user_timeout(t, false, true), expected);
    }

    /// Through the acceptor thread, an accepted socket has the configured
    /// `TCP_USER_TIMEOUT`: from a listener the runtime created, by
    /// inheritance, and from a caller's socket (`bind_fd`) that does not
    /// have it, by the acceptor's call, including a connection the caller's
    /// socket queued before the runtime got it. With the option off, both
    /// keep the default.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_acceptor_hands_over_sockets_with_tcp_user_timeout_as_configured() {
        for timeout in [None, Some(std::time::Duration::from_millis(2500))] {
            let expected = timeout.map_or(0, |t| t.as_millis() as libc::c_int);
            for addr in ["127.0.0.1:0", "[::1]:0"] {
                let addr: std::net::SocketAddr = addr.parse().unwrap();
                if addr.is_ipv6() && std::net::TcpListener::bind(addr).is_err() {
                    continue; // No IPv6 loopback on this host.
                }
                let fd = crate::worker::create_listener(addr, false).expect("create_listener");
                set_listener_user_timeout(fd.as_raw_fd(), timeout).expect("set");
                let bound = crate::worker::getsockname_v4_v6(fd.as_raw_fd()).expect("bound");
                let sockets = crate::listener_sockets::ListenerSockets::new(vec![fd]);
                let seen = accepted_through_the_acceptor(
                    sockets,
                    bound,
                    None,
                    accepted_user_timeout(timeout, false, false),
                    None,
                );
                let seen: Vec<_> = seen.into_iter().map(|(_, t)| t).collect();
                assert_eq!(seen, [expected], "created listener {addr}, {timeout:?}");
            }
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let bound = listener.local_addr().expect("addr");
            let early = std::net::TcpStream::connect(bound).expect("connect");
            let sockets = crate::listener_sockets::ListenerSockets::from_fd(listener.into());
            let seen = accepted_through_the_acceptor(
                sockets,
                bound,
                None,
                accepted_user_timeout(timeout, false, true),
                Some(early),
            );
            let seen: Vec<_> = seen.into_iter().map(|(_, t)| t).collect();
            assert_eq!(seen, [expected, expected], "caller's socket, {timeout:?}");
        }
    }
}
