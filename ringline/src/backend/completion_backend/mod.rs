//! The per-operation interface between a driver and the I/O mechanism
//! beneath it.
//!
//! A driver registers descriptors with a [`CompletionBackend`], submits an
//! [`Op`] on one with a `user_data` of its choosing, and later receives
//! exactly one final [`Completion`] carrying that `user_data` from
//! [`CompletionBackend::wait`] or [`CompletionBackend::poll`]. A `Send` or
//! `SendV` may also have progress completions before its final one
//! (contract 4). The trait requires `Sized`, so it is used through generics
//! and every call is static.
//!
//! The trait is crate-private: adding an operation or a method breaks no
//! user.
//!
//! # Contract
//!
//! Every backend meets these, and a driver built on the trait relies on
//! them. The first two keep the driver free of submission-queue retries and
//! of io_uring's `IOSQE_IO_LINK` chains.
//!
//! 1. [`CompletionBackend::submit`] never asks the caller to retry. There is no
//!    `EBUSY` or `EAGAIN` backpressure on submission while the driver stays
//!    within the [`Limits`] it passed to [`CompletionBackend::setup`].
//! 2. [`Op::Close`] completes after every other operation on its descriptor
//!    has completed, those still pending with `-ECANCELED`. The driver needs
//!    no link chain to order them. A driver submits a graceful (non-reset)
//!    `Close` only after the descriptor's sends have completed or its close
//!    deadline has passed, so a graceful close cancels nothing the driver
//!    still wants.
//! 3. A stream socket has at most one receive-side operation ([`Op::Recv`],
//!    [`Op::Hangup`]) and one send-side operation ([`Op::Send`],
//!    [`Op::SendV`], [`Op::Writable`], [`Op::ShutdownWrite`],
//!    [`Op::Connect`]) in flight. This is the caller's obligation. A backend
//!    may fail a second operation on the same side or run it; the driver
//!    submits none. `ShutdownWrite` is send-side, so the driver submits it
//!    after the previous send-side operation has completed. A datagram
//!    socket has at most one [`Op::RecvFrom`] in flight; its sends go
//!    through [`CompletionBackend::try_send_to`].
//! 4. `Send` and `SendV` are never short. A send waits for room inside the
//!    backend; the driver never resubmits a remainder. A backend that stops
//!    a `Send` or `SendV` to wait for room, after writing bytes it has not
//!    yet reported, first completes it with [`F_PROGRESS`] and the bytes
//!    written so far, counted from the start of the operation. It may report
//!    progress at other times too. A progress completion does not end the
//!    operation: its buffers stay the backend's, it still counts against
//!    [`Limits::max_in_flight`], and its final completion follows, with the
//!    full length or an error. One operation's progress results strictly
//!    increase and lie between 0 and the length, exclusive. An operation has
//!    at most one progress completion that `wait` or `poll` has not yet
//!    returned: a backend that writes more before that one is returned
//!    raises its result instead of adding another. So the completions
//!    waiting to be returned are at most the operations in flight plus the
//!    sends among them. Bytes a progress completion reported were written,
//!    also when the final completion is an error or `-ECANCELED`.
//! 5. Completions of different operations arrive in any order. Completions
//!    of one operation arrive in order: its progress completions, then its
//!    final one.
//! 6. Nothing outside the backend makes a system call on a registered
//!    descriptor: no `read`, `write`, `poll`, `getsockopt` or `close`.
//!    Exception: the mio driver reads `SO_SNDBUF` on a stream's descriptor
//!    through `BackendConn::fd`, for `SendHalf::send_buffer_size`. This is
//!    safe only for `MioBackend`, whose descriptors stay open until it runs
//!    their `Close`; the driver drops its copy of the descriptor when it
//!    submits the `Close`.
//! 7. [`F_MORE`] and [`F_EOF`] are hints a backend is free never to set: a
//!    `Recv` that returns 0 is the authoritative end of stream, and the
//!    driver is correct without them. A backend without
//!    [`Caps::SEND_WAITED`] is free never to set [`F_WAITED`]. Without
//!    `F_WAITED`, `SendCompletion::waited_for_room` misses a send that found
//!    the socket full and completed within the same backend wait. A backend
//!    that sets `F_WAITED` on every `Send` and `SendV` that waited for room
//!    may report `Caps::SEND_WAITED`, and the driver then marks a send as
//!    waited only from the flag. Without the capability the driver also
//!    marks every `Send` and `SendV` still in flight after the wait that
//!    followed its submission. That inference holds only for a backend that
//!    attempts each send within that wait: for such a backend, a send still
//!    in flight after the wait found the socket full. A backend that can
//!    keep a send in flight while the socket has room must report
//!    `Caps::SEND_WAITED`, or the driver reports waits that did not happen,
//!    and under `SendAdmissionOrder::Budget` admits sends in a different
//!    order from io_uring. With the capability a send is marked no earlier
//!    than the first completion of its operation, progress or final, that
//!    carries `F_WAITED`. `F_WAITED` on a progress completion means the
//!    socket was full at some point before that completion. The mio driver
//!    marks the queued sends that the progress completion did not settle; a
//!    send it settled was taken whole before the operation stopped for room.
//! 8. After [`CompletionBackend::drain`] returns, no operation reads or
//!    writes driver memory except the buffers of operations whose final
//!    completion it has not returned; `drain` returns how many there are. A
//!    backend whose kernel can still touch a buffer after teardown counts its
//!    operation as outstanding, and the driver leaks those buffers. After
//!    `drain` the driver calls no method on the backend and may only drop
//!    it. Dropping a backend with operations in flight is allowed only after
//!    `drain`.
//!
//! # Reserved for later extensions
//!
//! The following are not allowed today. Each will be used only when
//! [`CompletionBackend::caps`] reports the extension that needs it, and each contract
//! test that the extension relaxes says so in a `Relaxed when:` line, so
//! the relaxation is one visible change:
//!
//! - Operations with more than one final completion: a zero-copy send
//!   completes once with its result and again with [`F_NOTIF`], and its
//!   buffer stays the backend's until the second; a multishot datagram
//!   receive completes once per datagram. Progress completions of `Send` and
//!   `SendV` (contract 4) are part of the base contract, not one of these.
//! - Buffers the backend lends to the driver: a multishot receive with
//!   provided buffers names a backend-owned buffer in its completion, which
//!   the driver returns after use.
//! - More than one datagram operation in flight on one socket. Contract 3
//!   stays as stated for stream sockets.
//!
//! # Tests
//!
//! `contract` holds a test suite generic over a `contract::Harness`, which
//! sets up one backend and drives the peer ends of its sockets. Each backend
//! runs the suite through `contract_tests!` with its own harness.
//! `test_backend::TestBackend` is a scripted backend that meets the contract
//! and runs the suite in several completion orders.
//!
//! # Backends
//!
//! `mio_backend::MioBackend` implements the trait over mio's readiness
//! events, in builds without io_uring, and runs the suite on loopback
//! sockets. The mio driver receives and sends on its connected streams,
//! plaintext and TLS, through it.

// The mio driver uses part of the trait (`Recv`, `Hangup`, `Send`, `SendV`,
// `Writable`, `ShutdownWrite`, `Close`); the io_uring build uses none of it.
// Tests use the rest.
#![cfg_attr(not(test), allow(dead_code))]

use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use crate::RegionId;

#[cfg(test)]
#[macro_use]
pub(crate) mod contract;
#[cfg(test)]
pub(crate) mod test_backend;
// Uses the mio driver's selector cfg, so it is compiled where the mio driver
// is.
#[cfg(not(has_io_uring))]
pub(crate) mod mio_backend;

/// One operation on a registered descriptor.
///
/// The driver owns every buffer and address an operation names; the backend
/// may read or write them from [`CompletionBackend::submit`] until the
/// operation's final completion has been returned by
/// [`CompletionBackend::wait`], [`CompletionBackend::poll`] or
/// [`CompletionBackend::drain`]. Every operation has exactly one final
/// completion; a `Send` or `SendV` may have progress completions before it
/// (contract 4, and "Reserved for later extensions" in the module
/// documentation).
///
/// A result is a byte count or other non-negative value, or a negated errno.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Op<F> {
    /// Receive up to `len` bytes into `buf`; `len` is greater than 0. Result:
    /// bytes received; 0 is the end of the stream.
    Recv { fd: F, buf: *mut u8, len: u32 },
    /// Send all `len` bytes of `buf`; `len` is at most `i32::MAX`, since the
    /// result is an `i32`. Completes when every byte has been accepted by the
    /// kernel, with `len` as the result, or with an error. Never short; a
    /// send that stops to wait for room reports the bytes written so far
    /// with [`F_PROGRESS`] first (contract 4).
    Send { fd: F, buf: *const u8, len: u32 },
    /// As `Send`, gathering `iovcnt` slices; the result is their total
    /// length, which is at most `i32::MAX`.
    SendV {
        fd: F,
        iov: *const libc::iovec,
        iovcnt: u32,
    },
    /// Complete with 0 when the socket can take more bytes, or with a
    /// negated errno when it has an error or is shut down in both
    /// directions (`-EPIPE` when no error is recorded). After only a local
    /// `ShutdownWrite`, Linux completes it with 0 and macOS with `-EPIPE`.
    Writable { fd: F },
    /// Complete with 0 when the peer has finished or reset its side and no
    /// bytes are waiting. When bytes are waiting, complete with 1 at once, or
    /// wait for the FIN or reset and complete with 0 or 1. After a 1 the
    /// driver arms a `Recv`, not another `Hangup`. The driver submits it while
    /// no `Recv` is in flight, so it sees a peer that leaves while nothing
    /// reads.
    /// Completing does not consume the socket's pending error; a following
    /// `Recv` reports it after any bytes received before the error.
    Hangup { fd: F },
    /// Connect a socket registered unconnected. Result: 0 or a negated errno
    /// such as `-ECONNREFUSED`.
    Connect {
        fd: F,
        addr: *const libc::sockaddr_storage,
        addr_len: u32,
    },
    /// Send a FIN after every byte of earlier sends. Send-side (contract 3).
    ShutdownWrite { fd: F },
    /// Complete every other operation on `fd` (those not yet complete with
    /// `-ECANCELED`), close the descriptor, then complete (contract 2). With
    /// `reset`, the peer gets a reset instead of a FIN. The descriptor is
    /// not used again after this is submitted.
    Close { fd: F, reset: bool },
    /// Receive one datagram into `buf` and its source into `addr`. Datagram
    /// sockets only. Result: the datagram's length, at most `len`.
    RecvFrom {
        fd: F,
        buf: *mut u8,
        len: u32,
        addr: *mut libc::sockaddr_storage,
    },
    /// Read up to `len` bytes at `offset`. Files and block devices, only
    /// where [`CompletionBackend::file_ops`] is true for `fd`. `region` names a
    /// registered memory region holding `buf`, or
    /// [`RegionId::UNREGISTERED`] for ordinary memory.
    Read {
        fd: F,
        offset: u64,
        buf: *mut u8,
        len: u32,
        region: RegionId,
    },
    /// Write `len` bytes at `offset`; otherwise as `Read`.
    Write {
        fd: F,
        offset: u64,
        buf: *const u8,
        len: u32,
        region: RegionId,
    },
    /// Flush a file's data and metadata. As `Read` for which files.
    Fsync { fd: F },
    // Later extensions add operations here (zero-copy sends, multishot and
    // segmented datagrams, file-system metadata, NVMe passthrough, process
    // exit, socket-option reads, cancel). A backend reports the ones it
    // implements through `caps()`, and the driver submits no other.
}

impl<F: Copy> Op<F> {
    /// The descriptor the operation names.
    pub(crate) fn fd(&self) -> F {
        match *self {
            Op::Recv { fd, .. }
            | Op::Send { fd, .. }
            | Op::SendV { fd, .. }
            | Op::Writable { fd }
            | Op::Hangup { fd }
            | Op::Connect { fd, .. }
            | Op::ShutdownWrite { fd }
            | Op::Close { fd, .. }
            | Op::RecvFrom { fd, .. }
            | Op::Read { fd, .. }
            | Op::Write { fd, .. }
            | Op::Fsync { fd } => fd,
        }
    }
}

/// The result of one operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Completion {
    /// The `user_data` the operation was submitted with, unchanged. The
    /// backend does not interpret it.
    pub user_data: u64,
    /// Bytes or another non-negative value, or a negated errno.
    pub result: i32,
    /// Zero or more of [`F_MORE`], [`F_EOF`], [`F_WAITED`], [`F_PROGRESS`].
    pub flags: u32,
}

/// Hint after a `Recv`: more bytes are buffered in the kernel.
pub(crate) const F_MORE: u32 = 1 << 0;
/// Hint after a `Recv`: the peer's FIN has arrived; `result` may still carry
/// data. The end of stream is still the `Recv` that returns 0 (contract 7).
pub(crate) const F_EOF: u32 = 1 << 1;
/// Reserved: a zero-copy send's second completion, after which the driver
/// may reuse the buffer. No backend sets it yet.
pub(crate) const F_NOTIF: u32 = 1 << 2;
/// Hint after a `Send` or `SendV`: the socket was full at some point before
/// this completion, so the send waited for room. On a progress completion
/// ([`F_PROGRESS`]) it says the socket was full before that completion. A
/// backend without
/// [`Caps::SEND_WAITED`] may leave it unset. For such a backend the mio
/// driver also infers the wait from an operation still in flight after a
/// wait (contract 7).
pub(crate) const F_WAITED: u32 = 1 << 3;
/// A progress completion of a `Send` or `SendV` that is still in flight:
/// `result` is the bytes written so far, counted from the start of the
/// operation, more than any earlier progress result and less than the
/// length. The final completion follows (contract 4).
pub(crate) const F_PROGRESS: u32 = 1 << 4;

/// Append `c` to `ready`, the completions a backend has not yet returned. A
/// progress completion for an operation that already has one in `ready`
/// replaces that one's result and adds its flags instead, so an operation has
/// at most one progress completion waiting (contract 4). The progress is
/// cumulative, so the later result covers the earlier.
///
/// The search stops at a final completion with the same `user_data`: a
/// progress completion before it belongs to an earlier operation that used
/// the same `user_data`.
pub(crate) fn queue_completion(ready: &mut Vec<Completion>, c: Completion) {
    if c.flags & F_PROGRESS != 0
        && let Some(waiting) = ready.iter_mut().rev().find(|w| w.user_data == c.user_data)
        && waiting.flags & F_PROGRESS != 0
    {
        waiting.result = c.result;
        waiting.flags |= c.flags;
        return;
    }
    ready.push(c);
}

/// Optional operations and hints a backend implements. A driver must not
/// submit an operation, or rely on a hint, whose bit is absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Caps(u32);

impl Caps {
    /// No optional operation or hint.
    pub(crate) const NONE: Caps = Caps(0);
    /// The backend may set [`F_MORE`] and [`F_EOF`]. Without it, it sets
    /// neither.
    pub(crate) const RECV_HINTS: Caps = Caps(1 << 0);
    /// The backend sets [`F_WAITED`] on the final completion of every `Send`
    /// and `SendV` that waited for room, and on every progress completion
    /// made after the operation found the socket full. It may keep a send in
    /// flight across a wait while the socket has room. The driver infers no
    /// wait from a send in flight (contract 7).
    pub(crate) const SEND_WAITED: Caps = Caps(1 << 1);

    #[inline]
    pub(crate) const fn union(self, other: Caps) -> Caps {
        Caps(self.0 | other.0)
    }

    #[inline]
    pub(crate) const fn contains(self, other: Caps) -> bool {
        self.0 & other.0 == other.0
    }
}

/// Bounds the driver promises to stay within, so that [`CompletionBackend::submit`]
/// has room for every operation it can have in flight (contract 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    /// Descriptors registered at once.
    pub max_fds: usize,
    /// Operations submitted whose final completion has not been returned,
    /// across all descriptors.
    pub max_in_flight: usize,
}

/// What a descriptor passed to [`CompletionBackend::register`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FdKind {
    /// A connected stream socket, or one to be connected with
    /// [`Op::Connect`].
    Stream,
    /// A bound datagram socket.
    Datagram,
    /// An opened file or block device.
    File,
}

/// Submission, completion, the wait with a timeout and cross-thread wake for
/// one worker. See the module documentation for the contract.
pub(crate) trait CompletionBackend: Sized {
    /// A descriptor the backend holds, for example a mio token or a kernel
    /// fd. Opaque to the driver.
    type Fd: Copy + Eq + std::fmt::Debug;
    /// Wakes this worker from any thread. Clones may outlive the backend.
    type Waker: Wake;

    /// Create the backend for one worker, on its thread.
    fn setup(limits: &Limits) -> io::Result<Self>;

    /// Take an accepted or connected socket, a socket to connect, a bound
    /// datagram socket, or an opened file. The backend owns `fd` from here
    /// on and closes it on [`Op::Close`] or when dropped.
    fn register(&mut self, fd: OwnedFd, kind: FdKind) -> io::Result<Self::Fd>;

    /// Whether `Read`, `Write` and `Fsync` on `fd` run in the backend. When
    /// false the driver sends them elsewhere (the disk-I/O pool).
    fn file_ops(&mut self, fd: Self::Fd) -> bool;

    /// Which optional operations and hints this backend implements.
    fn caps(&self) -> Caps;

    /// Queue `op`. It starts no later than the next `wait` or `poll`.
    ///
    /// Fails only when the driver has exceeded `limits`, which is a driver
    /// bug; the error is never `WouldBlock`, `EAGAIN` or `EBUSY`, and the
    /// driver fails the operation's waiter instead of retrying (contract 1).
    ///
    /// # Safety
    ///
    /// Every pointer in `op` stays valid, and nothing else reads or writes
    /// the memory it names, until the operation's completion is returned.
    unsafe fn submit(&mut self, op: Op<Self::Fd>, user_data: u64) -> io::Result<()>;

    /// Send one datagram now, without waiting: `WouldBlock` when the socket
    /// has no room.
    fn try_send_to(&mut self, fd: Self::Fd, data: &[u8], peer: &SocketAddr) -> io::Result<usize>;

    /// Start queued operations, append ready completions to `out`, and block
    /// until there is at least one, a wake arrives, or `timeout` passes. It
    /// may return early with no completions; the caller treats that as a
    /// spurious wake. `None` waits without a bound. Timers stay in the
    /// executor, which passes its nearest deadline as `timeout`.
    fn wait(&mut self, out: &mut Vec<Completion>, timeout: Option<Duration>) -> io::Result<()>;

    /// As `wait`, without blocking.
    fn poll(&mut self, out: &mut Vec<Completion>) -> io::Result<()>;

    /// A handle that ends this worker's current or next `wait`.
    fn waker(&self) -> Self::Waker;

    /// Worker exit: cancel everything in flight and append completions to
    /// `out` until none is outstanding or `deadline` passes. Returns the
    /// number still outstanding, whose memory the driver must leak
    /// (contract 8).
    fn drain(&mut self, out: &mut Vec<Completion>, deadline: Instant) -> io::Result<usize>;
}

/// Wakes one worker's backend from any thread.
pub(crate) trait Wake: Clone + Send + Sync + 'static {
    /// Make the worker's current or next `wait` return. Never blocks.
    /// Harmless after the worker has exited.
    fn wake(&self);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(user_data: u64, result: i32, flags: u32) -> Completion {
        Completion {
            user_data,
            result,
            flags,
        }
    }

    /// A second progress completion for an operation whose first is still
    /// waiting raises that one's result and adds its flags, in place; other
    /// completions and other operations' progress are appended.
    #[test]
    fn queue_completion_keeps_one_waiting_progress_per_operation() {
        let mut ready = Vec::new();
        queue_completion(&mut ready, c(1, 10, F_PROGRESS));
        queue_completion(&mut ready, c(2, 5, 0));
        queue_completion(&mut ready, c(3, 7, F_PROGRESS));
        queue_completion(&mut ready, c(1, 30, F_PROGRESS | F_WAITED));
        queue_completion(&mut ready, c(1, 40, 0));
        // A later operation with the same `user_data`.
        queue_completion(&mut ready, c(1, 2, F_PROGRESS));
        assert_eq!(
            ready,
            [
                c(1, 30, F_PROGRESS | F_WAITED),
                c(2, 5, 0),
                c(3, 7, F_PROGRESS),
                c(1, 40, 0),
                c(1, 2, F_PROGRESS),
            ]
        );
    }
}
