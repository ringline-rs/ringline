// Shared sockaddr helpers used by both backends.
pub(crate) mod sockaddr;

// The per-operation backend trait, which the portable driver runs on; it
// compiles in every build so that both backends' CI jobs check it.
// `macro_use` carries `contract_tests!` to `portable::mio`'s tests.
#[cfg_attr(any(test, feature = "contract-suite"), macro_use)]
pub(crate) mod completion_backend;

// What a UDP socket does after a receive fails (both backends).
pub(crate) mod udp_drain;

// Shared UDP GRO helpers (cmsg parsing + constants) used by both backends.
// GRO is a Linux UDP feature (`UDP_GRO`); the module is Linux-only.
#[cfg(target_os = "linux")]
pub(crate) mod udp_gro;

pub(crate) use sockaddr::UnixAddr;
#[allow(unused_imports)]
pub(crate) use sockaddr::sockaddr_to_peer_addr;
#[allow(unused_imports)]
pub(crate) use sockaddr::sockaddr_to_socket_addr;
pub(crate) use sockaddr::socket_addr_to_sockaddr;
pub(crate) use sockaddr::unix_path_to_sockaddr;

// ── io_uring backend (Linux 6.8+) ──────────────────────────────────────

// The io_uring driver (`has_io_uring`), or only the ring and engine that
// `portable::uring::UringBackend` runs on (`uring_engine_only`).
#[cfg(any(has_io_uring, uring_engine_only))]
pub(crate) mod uring;

/// The most bytes the receive before a TLS connection's `Close` reads and
/// discards, on both backends (RINGLINE-57). Until the peer's FIN arrives a TLS
/// connection receives only for a parked read, so a task that returns without
/// reading can leave records, a close_notify, session tickets or a KeyUpdate in
/// the socket, and Linux then sends an RST in place of a FIN when the socket is
/// closed with unread data in its receive queue, discarding this side's
/// close_notify and any response not yet transmitted. More than this is left in
/// the socket, and the close is an RST, as for bytes that arrive after the
/// `Close`. io_uring: `Ring::submit_close_draining`; mio: `CloseDrain` in the
/// portable driver.
pub(crate) const CLOSE_DRAIN_BYTES: usize = 16 * 1024;

/// The most descriptors the portable driver's TLS close drains
/// (`CloseDrain`) hold at once per worker, counting those whose `Close` has
/// not completed: `max_connections` or 256, whichever is smaller. A drain
/// holds its descriptor for at most 10 ms after the connection's slot is
/// released, so 256 covers about 25,600 TLS closes per second per worker; a
/// close beyond the cap closes at once without draining. When `tls` or
/// `tls_client` is configured, launch adds the cap to the RLIMIT_NOFILE it
/// requires (`nofile_requirement`): per worker on mio, and once in a
/// `ringline_uring_backend` build, where a drain holds a fixed-file slot and
/// no process descriptor. `backend_limits` sizes the backend for it in every
/// configuration. The io_uring driver holds no
/// descriptor: its drain is a request in the close chain.
pub(crate) fn close_drain_cap(max_connections: u32) -> usize {
    (max_connections as usize).min(256)
}

#[cfg(has_io_uring)]
pub(crate) use uring::ctx::DriverCtx;
/// The driver this build runs: the io_uring driver.
#[cfg(has_io_uring)]
pub(crate) type ActiveDriver = uring::driver::Driver;
#[cfg(has_io_uring)]
pub use uring::conn_io::ForwardFuture;
#[cfg(has_io_uring)]
pub(crate) use uring::event_loop::AsyncEventLoop;
#[cfg(any(has_io_uring, uring_engine_only))]
pub(crate) use uring::provided::ProvidedBufRing;
#[cfg(has_io_uring)]
pub(crate) use uring::ring::Ring;
#[cfg(has_io_uring)]
pub(crate) use uring::wake;

// ── portable backend (cross-platform fallback) ─────────────────────────

#[cfg(not(has_io_uring))]
pub(crate) mod portable;

#[cfg(not(has_io_uring))]
pub(crate) use self::portable::ctx::DriverCtx;
/// The driver this build runs: the portable (mio) driver.
#[cfg(not(has_io_uring))]
pub(crate) type ActiveDriver = self::portable::driver::Driver;
#[cfg(not(has_io_uring))]
pub use self::portable::conn_io::ForwardFuture;
#[cfg(not(has_io_uring))]
pub(crate) use self::portable::event_loop::AsyncEventLoop;
#[cfg(not(has_io_uring))]
pub(crate) use self::portable::wake;
