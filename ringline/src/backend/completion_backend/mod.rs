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
//!    has completed, those still pending with `-ECANCELED`, except that an
//!    [`Op::SendZc`] whose operation completion has already been returned may
//!    remain pending for its [`F_NOTIF`] completion after `Close` completes.
//!    The driver needs no link chain to order them. On a file the `Close`
//!    cancels nothing:
//!    its `Read`, `Write` and `Fsync` complete with their own results first,
//!    since one that reached the device has already moved its data. A
//!    driver submits a graceful (non-reset) `Close` only after the
//!    descriptor's sends have completed or its close deadline has passed, so
//!    a graceful close cancels nothing the driver still wants.
//! 3. A stream socket has at most one receive-side operation ([`Op::Recv`],
//!    [`Op::RecvDontWait`], [`Op::Hangup`]) and one send-side operation
//!    ([`Op::Send`],
//!    [`Op::SendV`], [`Op::SendZc`], [`Op::Writable`],
//!    [`Op::ShutdownWrite`], [`Op::Connect`]) in flight. This is the caller's
//!    obligation. A backend
//!    may fail a second operation on the same side or run it; the driver
//!    submits none. Once an [`Op::SendZc`]'s operation completion has been
//!    returned, the send side is idle even while its [`F_NOTIF`] completion is
//!    still pending. `ShutdownWrite` is send-side, so the driver submits it
//!    after the previous send-side operation has completed. A datagram
//!    socket has at most one [`Op::RecvFrom`] in flight and sends through
//!    [`CompletionBackend::try_send_to`], except under [`Caps::UDP_OPS`],
//!    where it may have one multishot [`Op::RecvMsgMulti`] and multiple
//!    [`Op::SendDatagram`] / [`Op::SendMsgDatagram`] operations in flight
//!    concurrently. [`Op::SockOpt`] (with
//!    [`Op::SetSockOpt`]) and [`Op::ReadClosed`] are on neither side: a
//!    descriptor has at most one of each in flight, beside its receive-side
//!    and send-side operations.
//! 4. `Send` and `SendV` are never short. A send waits for room inside the
//!    backend; the driver never resubmits a remainder. At every stop for room a
//!    backend first posts a progress completion: [`F_PROGRESS`] and
//!    [`F_WAITED`], with the bytes written so far, counted from the start of
//!    the operation, as the result. This includes a stop before the first byte
//!    (result 0) and a stop at a count an earlier progress completion already
//!    reported, except as the bound below allows. A stop is the operation
//!    starting to wait for room, before its first write or after one. A write
//!    attempt that takes no byte continues the current stop, and an operation
//!    that stays waiting across several `wait`s has stopped once. A backend may
//!    post progress at other times too, without `F_WAITED`.
//!
//!    A progress completion does not end the operation: its buffers stay
//!    the backend's, it still counts against [`Limits::max_in_flight`], and
//!    its final completion follows, with the full length or an error. One
//!    operation's progress results do not decrease and are less than its
//!    length. Bytes a progress completion reported were written, also when
//!    the final completion is an error or `-ECANCELED`. The driver reads
//!    each progress completion with `F_WAITED` as the count at which the
//!    operation stopped (contract 7), so a backend never changes a progress
//!    completion it has posted.
//!
//!    A backend that must bound the progress completions it holds (a kernel
//!    ring with a fixed completion queue) may hold an operation's next progress
//!    completion back until `wait` or `poll` has returned the previous one. It
//!    then posts the held-back one no later than the driver's next `wait` or
//!    `poll`, whether or not the operation is waiting. A held-back completion
//!    reports, with `F_WAITED`, the operation's latest stop for room since the
//!    previous one. If there was no stop, the backend may drop it, or post a
//!    count less than the length without `F_WAITED`. So the count an operation
//!    waits at is reported within two `wait`s or `poll`s of the stop. If the
//!    operation finishes while a progress completion is held back, the backend
//!    drops the held-back one and posts the final completion; a send queued
//!    behind the operation during the dropped stop is then not marked as
//!    waited. Such a backend has at most one progress completion and the final
//!    completion of each operation posted and not returned, so a completion
//!    queue of twice [`Limits::max_in_flight`] holds them. A stop that no
//!    progress completion reports leaves no send of the operation unmarked:
//!    each send of the operation unsettled at that stop was unsettled at the
//!    stop reported before it or, if no stop was reported before it, is marked
//!    by the final completion's `F_WAITED` (contract 7); and each send queued
//!    before it is still queued when the driver handles the next reported
//!    completion, if one follows.
//! 5. Completions of different operations arrive in any order. Completions
//!    of one operation arrive in order: its progress completions, then its
//!    final one.
//! 6. Nothing outside the backend makes a system call on a registered
//!    descriptor: no `read`, `write`, `poll`, `connect`, `shutdown`,
//!    `setsockopt`, `getsockopt` or `close`. A driver sets an option it
//!    needs before it registers the descriptor. An accepted stream has
//!    `TCP_NODELAY` as configured before the driver receives it
//!    (`acceptor::accepted_nodelay`), and `TCP_USER_TIMEOUT` when
//!    `tcp_user_timeout` is set (`acceptor::accepted_user_timeout`). The
//!    portable driver sets `TCP_NODELAY` on an outbound socket before its
//!    `Connect`; on a datagram socket it sets `SO_REUSEPORT`, and
//!    `UDP_GRO` when `udp_gro` is on, and for a connected bind connects it
//!    to its configured peer, before it registers it. An option it reads
//!    after registering goes through [`Op::SockOpt`]
//!    (`SendHalf::send_buffer_size` reads `SO_SNDBUF` that way), and one it
//!    sets after registering through [`Op::SetSockOpt`]
//!    (`SendHalf::set_max_pacing_rate`). A file
//!    the driver registers is a duplicate of the descriptor it keeps; the
//!    disk-I/O pool's operations run on the kept one, which is never
//!    registered. Another thread wakes the worker
//!    only through the backend's [`CompletionBackend::waker`].
//! 7. On a `Recv`, [`F_MORE`] and [`F_EOF`] are hints a backend is free never
//!    to set: a `Recv` that returns 0 is the authoritative end of stream, and
//!    the driver is correct without them. On an [`Op::SendZc`] under
//!    [`Caps::ZERO_COPY_SENDS`], [`F_MORE`] is required whenever an
//!    [`F_NOTIF`] completion will follow. A backend without
//!    [`Caps::SEND_WAITED`] is free never to set [`F_WAITED`] on a final
//!    completion. Without it, `SendCompletion::waited_for_room` misses a
//!    send whose write was short and whose next write took the rest without
//!    a stop. A backend that sets `F_WAITED` on the final completion of every
//!    `Send`, `SendV` and `SendZc` that waited for room may report
//!    `Caps::SEND_WAITED`, and the driver then marks a send as
//!    waited only from the flag. Without the capability the driver also
//!    marks every `Send`, `SendV` and `SendZc` still in flight after the wait
//!    that followed its submission. That inference holds only for a backend that
//!    attempts each send within that wait: for such a backend, a send still
//!    in flight after the wait found the socket full. A backend that can
//!    keep a send in flight while the socket has room must report
//!    `Caps::SEND_WAITED`, or the driver reports waits that did not happen,
//!    and under `SendAdmissionOrder::Budget` admits sends in a different
//!    order from io_uring. With the capability a send is marked no earlier
//!    than the first completion carrying `F_WAITED`, progress or final, of
//!    its own operation or of an operation it was queued behind. On a
//!    progress completion `F_WAITED` means the operation stopped for room
//!    after the bytes in its result. The portable driver then marks the sends of
//!    the operation that the completion did not settle, and the sends
//!    queued behind it. A send it settled was written whole before that
//!    stop. A send that straddled an earlier stop was marked by the progress
//!    completion of that stop or of an earlier one, which contract 4
//!    requires of every backend.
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
//! - Operations with more than one completion, other than the progress
//!   completions of contract 4, zero-copy sends under
//!   [`Caps::ZERO_COPY_SENDS`] (which complete once with their result and,
//!   when [`F_MORE`] is set, again with [`F_NOTIF`], keeping their buffers
//!   the backend's until the second), and multishot datagram receives under
//!   [`Caps::UDP_OPS`] (which complete once per datagram with [`F_MORE`] while
//!   armed, and end on a completion without [`F_MORE`]).
//! - Buffers the backend lends to the driver, other than provided buffer rings
//!   under [`Caps::UDP_OPS`], where [`Op::RecvMsgMulti`] names a buffer ID in
//!   [`F_BUFFER`] that the driver replenishes after use.
//! - More than one datagram operation in flight on one socket, other than under
//!   [`Caps::UDP_OPS`]. Contract 3 stays as stated for stream sockets.
//!
//! # Tests
//!
//! `contract` holds a test suite generic over a `contract::Harness`, which
//! sets up one backend and drives the peer ends of its sockets. Each backend
//! runs the suite through `contract_tests!` with its own harness.
//! `contract::all` lists the same functions for a backend whose tests cannot
//! run under libtest; both expand one name list. With the `contract-suite`
//! feature the module is compiled outside tests.
//! `test_backend::TestBackend` is a scripted backend that meets the contract
//! and runs the suite in several completion orders.
//!
//! # Backends
//!
//! `crate::backend::portable::mio::MioBackend` implements the trait over mio's
//! readiness events, in builds without io_uring, and runs the suite on loopback
//! sockets. The portable driver connects, receives on, sends on, shuts down and
//! closes its streams, plaintext and TLS, through it, receives and sends on its
//! UDP sockets through it, and reads `SO_SNDBUF` through it. On Hermit with the
//! `ringkern` feature the backend also runs reads and writes on block devices
//! in Ringkern's completion ring. Its wait, with the driver's nearest deadline
//! as the timeout, is the worker's only wait, and its waker carries every
//! cross-thread wake (`crate::wakeup`). No module of the portable driver outside
//! `backend::portable::mio` names a `mio` item.
//!
//! `crate::backend::portable::ringkern::RingkernBackend` implements the trait
//! on Ringkern's ring2 kernel ring, on Hermit with the `ringkern-backend`
//! feature, where the portable driver runs on it in place of `MioBackend`.
//! Its tests run it on a scripted ring on every target. A host test cannot
//! hand loopback sockets to ring2, so the contract suite runs on it inside a
//! Ringkern guest: with `contract-suite`, `ringline::__contract` returns the
//! suite's functions on `contract_harness::Ring2Harness`, for a guest
//! application to run, except the datagram test.

// The portable driver uses the trait (on `MioBackend` and `RingkernBackend`
// `Fsync` still goes to the disk-I/O pool; on `UringBackend` `Fsync`, fs
// metadata, and pidfd polls run on the backend too); the io_uring build uses
// none of it. Tests use the rest.
#![cfg_attr(not(test), allow(dead_code))]

use std::io;
use std::net::SocketAddr;
use std::os::fd::{OwnedFd, RawFd};
use std::time::{Duration, Instant};

use crate::RegionId;

#[cfg(any(test, feature = "contract-suite"))]
#[macro_use]
pub(crate) mod contract;
#[cfg(test)]
pub(crate) mod test_backend;

/// One operation on a registered descriptor.
///
/// The driver owns every buffer and address an operation names; the backend
/// may read or write them from [`CompletionBackend::submit`] until the
/// operation's final completion has been returned by
/// [`CompletionBackend::wait`], [`CompletionBackend::poll`] or
/// [`CompletionBackend::drain`]. Every operation has exactly one final
/// completion; a `Send`, `SendV` or `SendZc` may have progress completions
/// before it (contract 4, and "Reserved for later extensions" in the module
/// documentation).
///
/// A result is a byte count or other non-negative value, or a negated errno.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Op<F> {
    /// Receive up to `len` bytes into `buf`; `len` is greater than 0. Result:
    /// bytes received; 0 is the end of the stream.
    Recv { fd: F, buf: *mut u8, len: u32 },
    /// Receive up to `len` bytes into `buf` without waiting; `len` is greater
    /// than 0. Completes at once with bytes received, 0 at the end of the
    /// stream, `-EAGAIN` when no byte is queued, or another negated errno.
    /// Only with [`Caps::RECV_DONTWAIT`].
    #[cfg_attr(
        has_io_uring,
        allow(dead_code, reason = "constructed only by the portable driver")
    )]
    RecvDontWait { fd: F, buf: *mut u8, len: u32 },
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
    /// Zero-copy stream send gathering `iovcnt` slices (`iov`), with `region`
    /// naming a registered memory region containing every non-empty slice, or
    /// [`RegionId::UNREGISTERED`] for ordinary memory. Only with
    /// [`Caps::ZERO_COPY_SENDS`].
    ///
    /// Completes with its operation result (the slices' total length, at most
    /// `i32::MAX`, or a negated errno; never short, with progress completions
    /// as in contract 4). When the operation completion carries [`F_MORE`],
    /// the backend is still reading the buffers and posts a final completion
    /// with [`F_NOTIF`] and `result == 0` once the buffers may be released or
    /// reused; without `F_MORE`, no `F_NOTIF` follows and the buffers may be
    /// released at once.
    ///
    /// The send-side slot of contract 3 is free once the operation completion
    /// is returned, even while [`F_NOTIF`] is pending; [`Op::Close`] also
    /// completes and frees its descriptor slot without waiting for pending
    /// `F_NOTIF` completions. The operation still counts against
    /// [`Limits::max_in_flight`] until its `F_NOTIF` (if any) is returned.
    ///
    /// When `region != RegionId::UNREGISTERED`, completes with `-EFAULT` if
    /// `region` is not registered or any non-empty slice lies outside it. An
    /// empty slice is not sent and may lie anywhere. When
    /// [`Caps::FIXED_BUFFER_SENDS`] is set and the backend's fixed-buffer
    /// send probe enabled this send for `region`, it names `region`'s
    /// registered buffer; otherwise it sends as an unregistered zero-copy
    /// send (or a plain send on sockets that refuse zero-copy, such as
    /// `AF_UNIX`, or after `-ENOMEM`).
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    SendZc {
        fd: F,
        iov: *const libc::iovec,
        iovcnt: u32,
        region: RegionId,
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
    /// Complete with 0 once the peer of a stream socket has finished or
    /// reset its side, or the socket has an error, whether or not bytes are
    /// waiting ahead of the end; or with a negated errno. It consumes no
    /// bytes and no pending error. Unlike [`Op::Hangup`], bytes that arrive
    /// before the end do not complete it, so the driver learns of a FIN that
    /// arrives behind bytes nobody has read. On neither side of contract 3;
    /// a descriptor has at most one in flight. Only with
    /// [`Caps::READ_CLOSED`].
    ReadClosed { fd: F },
    /// Connect a socket registered unconnected. Result: 0 or a negated errno
    /// such as `-ECONNREFUSED`.
    Connect {
        fd: F,
        addr: *const libc::sockaddr_storage,
        addr_len: u32,
    },
    /// Send a FIN after every byte of earlier sends. Send-side (contract 3).
    ShutdownWrite { fd: F },
    /// Complete every other operation on `fd` (on a socket, those not yet
    /// complete with `-ECANCELED`), close the descriptor, then complete
    /// (contract 2). With `reset`, the peer gets a reset instead of a FIN.
    /// The descriptor is not used again after this is submitted.
    Close { fd: F, reset: bool },
    /// Receive one datagram into `buf` and its source into `addr`. Datagram
    /// sockets only. Result: the datagram's length, at most `len`. When
    /// `segment` is not null the backend writes there the segment size the
    /// kernel reported for a coalesced (`UDP_GRO`) datagram, or 0 when the
    /// datagram was not coalesced or the backend does not read it.
    RecvFrom {
        fd: F,
        buf: *mut u8,
        len: u32,
        addr: *mut libc::sockaddr_storage,
        segment: *mut u16,
    },
    /// Read the `int` socket option `name` at `level` (`getsockopt`).
    /// Result: its value, at least 0, or a negated errno. The value is read
    /// when the operation runs, not cached at `register`: `SO_SNDBUF` grows
    /// while the kernel tunes it. On neither side of contract 3.
    SockOpt { fd: F, level: i32, name: i32 },
    /// Set the socket option `name` at `level` to the 64-bit `value`
    /// (`setsockopt` with an 8-byte option). Result: 0, or a negated errno.
    /// The portable driver submits it only on Linux, for
    /// `SO_MAX_PACING_RATE`. Like `SockOpt`, on neither side of contract 3,
    /// and a descriptor has at most one `SockOpt` or `SetSockOpt` in flight.
    // Only the portable driver builds it, and only on Linux.
    #[cfg_attr(any(not(target_os = "linux"), has_io_uring), allow(dead_code))]
    SetSockOpt {
        fd: F,
        level: i32,
        name: i32,
        value: u64,
    },
    /// Read up to `len` bytes at `offset`; `len` is at most
    /// [`FILE_OP_MAX_LEN`]. Files and block devices, only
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
    /// Flush a file's data and metadata. As `Read` for which files; a
    /// backend may instead complete it with `-EOPNOTSUPP`.
    Fsync { fd: F },
    /// Ask the backend to end the operation on `fd` that was submitted with
    /// `user_data` `target`: a `Read`, `Write` or `Fsync` under
    /// [`Caps::CANCEL`], or a stream receive-side `Recv` or `Hangup` under
    /// [`Caps::RECV_DONTWAIT`]. The target still has its one final
    /// completion: `-ECANCELED`, or its own result if it finished first or
    /// could not be stopped. The `Cancel` completes with 0 when the target
    /// was in flight and `-ENOENT` when it was not, possibly before the
    /// target does. On neither side of contract 3.
    #[cfg_attr(
        has_io_uring,
        allow(dead_code, reason = "constructed only by the portable driver")
    )]
    Cancel { fd: F, target: u64 },
    /// Open `path` relative to `AT_FDCWD` with `flags` and `mode`. Only with
    /// [`Caps::FS_META`].
    ///
    /// Result: a fresh process file descriptor (`>= 0`, `FD_CLOEXEC` set)
    /// owned by the caller on receipt of the completion, or a negated errno.
    /// During [`CompletionBackend::drain`] or drop, the backend reaps and
    /// closes any fd-bearing completion not handed to the caller.
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    OpenAt {
        path: *const libc::c_char,
        flags: i32,
        mode: u32,
    },
    /// `statx(AT_FDCWD, path, AT_STATX_SYNC_AS_STAT | ..., STATX_BASIC_STATS, buf)`.
    /// With `nofollow`, a final symbolic link is not followed
    /// (`AT_SYMLINK_NOFOLLOW`). `buf` points to a `libc::statx` that stays
    /// valid until the final completion. Result: 0 or a negated errno. Only
    /// with [`Caps::FS_META`].
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    Statx {
        path: *const libc::c_char,
        buf: *mut libc::c_void,
        nofollow: bool,
    },
    /// `renameat(AT_FDCWD, old, AT_FDCWD, new)`. Result: 0 or a negated errno.
    /// Only with [`Caps::FS_META`].
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    RenameAt {
        old: *const libc::c_char,
        new: *const libc::c_char,
    },
    /// `unlinkat(AT_FDCWD, path, flags)`. Result: 0 or a negated errno. Only
    /// with [`Caps::FS_META`].
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    UnlinkAt {
        path: *const libc::c_char,
        flags: i32,
    },
    /// `mkdirat(AT_FDCWD, path, mode)`. Result: 0 or a negated errno. Only
    /// with [`Caps::FS_META`].
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    MkDirAt {
        path: *const libc::c_char,
        mode: u32,
    },
    /// One-shot `POLLIN` poll on a Linux pidfd (`pidfd` is an un-registered
    /// raw file descriptor owned by `Child`). Result: poll mask (`>= 0`) or a
    /// negated errno. Only with [`Caps::PIDFD_POLL`].
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    PidfdPoll { pidfd: RawFd },
    /// Ask the backend to cancel an in-flight [`Op::PidfdPoll`] submitted with
    /// `user_data` `target`. Completes with 0 when found and `-ENOENT` when
    /// not. Only with [`Caps::PIDFD_POLL`].
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    CancelPidfd { target: u64 },
    /// Multishot `recvmsg` on a datagram socket backed by a provided buffer
    /// ring (`buf_group`). Only with [`Caps::UDP_OPS`].
    ///
    /// `msg` is a template whose `msg_namelen` and `msg_controllen` tell the
    /// kernel how to lay out each provided buffer (`io_uring_recvmsg_out` +
    /// name + control + payload); it stays valid until the final completion
    /// (one without [`F_MORE`]) is returned. Each completion carrying
    /// [`F_MORE`] leaves the operation armed; one without [`F_MORE`] ends it
    /// and frees its [`Limits::max_in_flight`] slot. When the kernel selected
    /// a provided buffer, `flags` carries [`F_BUFFER`] and the buffer's 16-bit
    /// ID in bits 16..32 ([`completion_buffer_id`]).
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    RecvMsgMulti {
        fd: F,
        msg: *const libc::c_void,
        buf_group: u16,
    },
    /// Single-shot datagram send on a connected datagram socket without GSO.
    /// Only with [`Caps::UDP_OPS`]. Multiple sends may be in flight at once on
    /// one socket; each completes once with bytes sent or a negated errno.
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    SendDatagram { fd: F, buf: *const u8, len: u32 },
    /// Single-shot `sendmsg` on a datagram socket (with destination address
    /// and optional `UDP_SEGMENT` GSO cmsg in `msg`). Only with
    /// [`Caps::UDP_OPS`]. Multiple sends may be in flight at once on one
    /// socket; each completes once with bytes sent or a negated errno.
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    SendMsgDatagram { fd: F, msg: *const libc::c_void },
    /// 80-byte passthrough command (`IORING_OP_URING_CMD`) on a registered
    /// device descriptor (NVMe-generic `/dev/ng*`). Only with [`Caps::NVME`].
    ///
    /// `cmd` points to the 80-byte command payload, copied by the backend
    /// during [`CompletionBackend::submit`]; any data buffer address embedded
    /// in the command stays valid until the final completion. When `region` is
    /// not [`RegionId::UNREGISTERED`], the command uses `IORING_URING_CMD_FIXED`
    /// with `region`'s registered buffer after checking that
    /// `buf_addr..buf_addr + buf_len` lies inside `region`.
    ///
    /// Result: 0 on success, a negative errno on transport failure, or a
    /// positive device status word when the device failed the command.
    #[cfg_attr(
        not(uring_engine_only),
        allow(
            dead_code,
            reason = "constructed and read only under `uring_engine_only`"
        )
    )]
    UringCmd80 {
        fd: F,
        cmd_op: u32,
        cmd: *const [u8; 80],
        buf_addr: u64,
        buf_len: u32,
        region: RegionId,
    },
}

impl<F: Copy> Op<F> {
    /// The registered descriptor the operation names, or `None` for
    /// descriptorless path and pidfd operations.
    pub(crate) fn fd(&self) -> Option<F> {
        match *self {
            Op::Recv { fd, .. }
            | Op::RecvDontWait { fd, .. }
            | Op::Send { fd, .. }
            | Op::SendV { fd, .. }
            | Op::SendZc { fd, .. }
            | Op::Writable { fd }
            | Op::Hangup { fd }
            | Op::ReadClosed { fd }
            | Op::Connect { fd, .. }
            | Op::ShutdownWrite { fd }
            | Op::Close { fd, .. }
            | Op::RecvFrom { fd, .. }
            | Op::RecvMsgMulti { fd, .. }
            | Op::SendDatagram { fd, .. }
            | Op::SendMsgDatagram { fd, .. }
            | Op::SockOpt { fd, .. }
            | Op::SetSockOpt { fd, .. }
            | Op::Read { fd, .. }
            | Op::Write { fd, .. }
            | Op::Fsync { fd }
            | Op::Cancel { fd, .. }
            | Op::UringCmd80 { fd, .. } => Some(fd),
            Op::OpenAt { .. }
            | Op::Statx { .. }
            | Op::RenameAt { .. }
            | Op::UnlinkAt { .. }
            | Op::MkDirAt { .. }
            | Op::PidfdPoll { .. }
            | Op::CancelPidfd { .. } => None,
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
    /// Zero or more of [`F_MORE`], [`F_EOF`], [`F_NOTIF`], [`F_WAITED`],
    /// [`F_PROGRESS`], [`F_BUFFER`] (with the buffer ID in bits 16..32 when
    /// [`F_BUFFER`] is set).
    pub flags: u32,
}

/// Hint after a `Recv` (under [`Caps::RECV_HINTS`]): more bytes are buffered
/// in the kernel. On an [`Op::SendZc`] operation completion (under
/// [`Caps::ZERO_COPY_SENDS`]): the backend is still reading the send's
/// buffers and will post a final completion with [`F_NOTIF`]. On an
/// [`Op::RecvMsgMulti`] completion (under [`Caps::UDP_OPS`]): the multishot
/// receive stays armed and more completions will follow.
pub(crate) const F_MORE: u32 = 1 << 0;
/// Hint after a `Recv`: the peer's FIN has arrived; `result` may still carry
/// data. The end of stream is still the `Recv` that returns 0 (contract 7).
pub(crate) const F_EOF: u32 = 1 << 1;
/// An [`Op::SendZc`]'s notification completion (under
/// [`Caps::ZERO_COPY_SENDS`]), after which the driver may release or reuse
/// the send's buffers and guards.
pub(crate) const F_NOTIF: u32 = 1 << 2;
/// After a `Send`, `SendV` or `SendZc`. On a final completion, a hint: the socket was
/// full at some point during the operation, so the send waited for room. On
/// a progress completion: the operation stopped for room after the bytes in
/// its result; every stop for room posts one, except as contract 4's bound
/// on held-back progress completions allows. A backend
/// without [`Caps::SEND_WAITED`] may leave it unset on a final completion.
/// For such a backend the portable driver also infers the wait from an operation
/// still in flight after a wait (contract 7).
pub(crate) const F_WAITED: u32 = 1 << 3;
/// A progress completion of a `Send`, `SendV` or `SendZc` that is still in flight:
/// `result` is the bytes written so far, counted from the start of the
/// operation, no fewer than any earlier progress result and less than the
/// length. The final completion follows (contract 4).
pub(crate) const F_PROGRESS: u32 = 1 << 4;
/// On an [`Op::RecvMsgMulti`] completion (under [`Caps::UDP_OPS`]): the kernel
/// selected a buffer from its provided buffer ring, whose 16-bit ID sits in
/// bits 16..32 ([`completion_buffer_id`]).
#[cfg_attr(
    not(uring_engine_only),
    allow(dead_code, reason = "used only under `uring_engine_only`")
)]
pub(crate) const F_BUFFER: u32 = 1 << 5;
/// With [`F_NOTIF`]: the kernel copied the data of at least one of the
/// operation's zero-copy submissions that sent bytes
/// (`IORING_NOTIF_USAGE_ZC_COPIED`). Set only by `UringBackend` (#842).
#[cfg_attr(
    not(uring_engine_only),
    allow(dead_code, reason = "used only under `uring_engine_only`")
)]
pub(crate) const F_ZC_COPIED: u32 = 1 << 6;
#[cfg_attr(
    not(uring_engine_only),
    allow(dead_code, reason = "used only under `uring_engine_only`")
)]
const F_BUFFER_SHIFT: u32 = 16;

/// Extract the provided-buffer ID carried in a [`Completion`]'s `flags`, if
/// [`F_BUFFER`] is set.
#[cfg_attr(
    not(uring_engine_only),
    allow(dead_code, reason = "used only under `uring_engine_only`")
)]
#[inline]
pub(crate) fn completion_buffer_id(flags: u32) -> Option<u16> {
    (flags & F_BUFFER != 0).then_some((flags >> F_BUFFER_SHIFT) as u16)
}

/// Encode a provided-buffer ID into [`Completion::flags`].
#[cfg(uring_engine_only)]
#[inline]
pub(crate) fn encode_buffer_flag(bid: u16) -> u32 {
    F_BUFFER | ((bid as u32) << F_BUFFER_SHIFT)
}

/// The longest `Read` or `Write`: the most one `read(2)` or `write(2)`
/// transfers on Linux (0x7ffff000 bytes, as read(2) documents), and the
/// longest Ringkern's ring accepts. Outside `ringline_uring_backend`, the
/// driver sends a longer transfer to the disk-I/O pool; in a
/// `ringline_uring_backend` build it caps the single-call length at
/// `FILE_OP_MAX_LEN`.
#[cfg_attr(has_io_uring, allow(dead_code, reason = "read only by the mio driver"))]
pub(crate) const FILE_OP_MAX_LEN: u32 = 0x7fff_f000;

/// Optional operations and hints a backend implements. A driver must not
/// submit an operation, or rely on a hint, whose bit is absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Caps(u32);

impl Caps {
    /// No optional operation or hint.
    pub(crate) const NONE: Caps = Caps(0);
    /// The backend may set [`F_MORE`] and [`F_EOF`] on [`Op::Recv`]. Without
    /// it, it sets neither on `Recv`.
    pub(crate) const RECV_HINTS: Caps = Caps(1 << 0);
    /// The backend sets [`F_WAITED`] on the final completion of every `Send`,
    /// `SendV` and `SendZc` that waited for room. It may keep a send in flight
    /// across a wait while the socket has room. The driver infers no wait from
    /// a send in flight (contract 7).
    pub(crate) const SEND_WAITED: Caps = Caps(1 << 1);
    /// [`CompletionBackend::file_ops`] can be true. Without it the driver
    /// registers no file and sends every file operation to the disk-I/O
    /// pool.
    #[cfg_attr(has_io_uring, allow(dead_code, reason = "read only by the mio driver"))]
    pub(crate) const FILE_OPS: Caps = Caps(1 << 2);
    /// The backend implements [`Op::Cancel`] for file operations it runs.
    #[cfg_attr(
        has_io_uring,
        allow(dead_code, reason = "read only by the portable driver")
    )]
    pub(crate) const CANCEL: Caps = Caps(1 << 3);
    /// The driver may defer a parked reader's `Recv` past its next `wait`
    /// (`ConfigBuilder::defer_recv_arm`). Before a `wait` that would block,
    /// it arms the deferred receives when
    /// [`CompletionBackend::completion_pending`] is false, and it does not
    /// block while one stays deferred. Set by a kernel ring configured to
    /// defer; not reported by the public capability query.
    #[cfg_attr(
        has_io_uring,
        allow(dead_code, reason = "read only by the portable driver")
    )]
    pub(crate) const DEFER_RECV_ARM: Caps = Caps(1 << 4);
    /// The backend implements [`Op::ReadClosed`]. Without it the driver
    /// learns of a peer's FIN behind unread bytes only when a `Recv` reaches
    /// it.
    #[cfg_attr(
        has_io_uring,
        allow(dead_code, reason = "read only by the portable driver")
    )]
    pub(crate) const READ_CLOSED: Caps = Caps(1 << 5);
    /// The backend supports registered-region fixed-buffer sends on
    /// [`Op::SendZc`] when `region` names a registered memory region.
    /// Internal; not reported by the public capability query.
    #[cfg_attr(
        not(uring_engine_only),
        allow(dead_code, reason = "read only under `uring_engine_only`")
    )]
    pub(crate) const FIXED_BUFFER_SENDS: Caps = Caps(1 << 6);
    /// The backend implements [`Op::SendZc`] and delivers a zero-copy send's
    /// notification completion with [`F_NOTIF`] whenever its operation
    /// completion carried [`F_MORE`]. Internal; not reported by the public
    /// capability query.
    #[cfg_attr(
        not(uring_engine_only),
        allow(dead_code, reason = "read only under `uring_engine_only`")
    )]
    pub(crate) const ZERO_COPY_SENDS: Caps = Caps(1 << 7);
    /// The backend implements [`Op::OpenAt`], [`Op::Statx`], [`Op::RenameAt`],
    /// [`Op::UnlinkAt`], [`Op::MkDirAt`], and [`Op::Fsync`] on registered
    /// files. Internal; not reported by the public capability query.
    #[cfg_attr(
        not(uring_engine_only),
        allow(dead_code, reason = "read only under `uring_engine_only`")
    )]
    pub(crate) const FS_META: Caps = Caps(1 << 8);
    /// The backend implements [`Op::PidfdPoll`] and [`Op::CancelPidfd`] for
    /// async process exit waits. Internal; not reported by the public
    /// capability query.
    #[cfg_attr(
        not(uring_engine_only),
        allow(dead_code, reason = "read only under `uring_engine_only`")
    )]
    pub(crate) const PIDFD_POLL: Caps = Caps(1 << 9);
    /// The backend implements [`Op::RecvMsgMulti`], [`Op::SendDatagram`], and
    /// [`Op::SendMsgDatagram`] on datagram sockets, with provided buffer rings.
    /// Internal; not reported by the public capability query.
    #[cfg_attr(
        not(uring_engine_only),
        allow(dead_code, reason = "read only under `uring_engine_only`")
    )]
    pub(crate) const UDP_OPS: Caps = Caps(1 << 10);
    /// The backend implements [`Op::UringCmd80`] for NVMe passthrough on
    /// registered NVMe-generic character devices. Internal; not reported by
    /// the public capability query.
    #[cfg_attr(
        not(uring_engine_only),
        allow(dead_code, reason = "read only under `uring_engine_only`")
    )]
    pub(crate) const NVME: Caps = Caps(1 << 11);
    /// The backend implements [`Op::RecvDontWait`] and cancelling an in-flight
    /// stream receive-side operation ([`Op::Recv`] or [`Op::Hangup`]) through
    /// [`Op::Cancel`].
    #[cfg_attr(
        has_io_uring,
        allow(dead_code, reason = "read only by the portable driver")
    )]
    pub(crate) const RECV_DONTWAIT: Caps = Caps(1 << 12);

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
    /// The most `Read`, `Write` and `Fsync` operations the driver may have
    /// in flight: the sum of the disk subsystems'
    /// `max_commands_in_flight`, whether or not any file runs in the
    /// backend. A backend that runs file operations in a kernel ring sizes
    /// the ring from it.
    pub max_file_ops: usize,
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

    /// Whether `Read`, `Write`, and (with [`Caps::FS_META`]) `Fsync` on the
    /// registered file `fd` run in the backend. Backends without
    /// `Caps::FS_META` may complete `Fsync` with `-EOPNOTSUPP`, and the
    /// portable driver sends `Fsync` to the disk-I/O pool on them. When false
    /// the driver submits `fd`'s `Close` and sends the file's operations
    /// elsewhere (the disk-I/O pool). Always false without [`Caps::FILE_OPS`].
    fn file_ops(&mut self, fd: Self::Fd) -> bool;

    /// Which optional operations and hints this backend implements.
    fn caps(&self) -> Caps;

    /// Whether a completion is ready to collect, or the kernel holds work
    /// for the next `wait` or `poll` to run, so that a `wait` would not
    /// block. That work may post no completion. A backend that reports
    /// [`Caps::DEFER_RECV_ARM`] returns true when it cannot tell. The driver
    /// reads it only under that capability, so the default, `false`, is
    /// never read.
    #[cfg_attr(
        has_io_uring,
        allow(dead_code, reason = "read only by the portable driver")
    )]
    fn completion_pending(&self) -> bool {
        false
    }

    /// Queue `op`. It starts no later than the next `wait` or `poll`.
    ///
    /// Fails only when the driver has exceeded `limits`, which is a driver
    /// bug; the error is never `WouldBlock`, `EAGAIN` or `EBUSY`, and the
    /// driver fails the operation's waiter instead of retrying (contract 1).
    ///
    /// # Safety
    ///
    /// Every pointer in `op` stays valid, and nothing else reads or writes
    /// the memory it names, until the operation's final completion is
    /// returned.
    unsafe fn submit(&mut self, op: Op<Self::Fd>, user_data: u64) -> io::Result<()>;

    /// Send one datagram to `peer` now, without waiting: `WouldBlock` when
    /// the socket has no room. `connected` says `peer` is the address the
    /// driver connected the socket to before registering it; the backend
    /// then sends without an address, and when that send fails with
    /// `ECONNREFUSED` (an earlier ICMP port-unreachable reported on this
    /// send, which sent nothing) it sends once more.
    fn try_send_to(
        &mut self,
        fd: Self::Fd,
        data: &[u8],
        peer: &SocketAddr,
        connected: bool,
    ) -> io::Result<usize>;

    /// Start queued operations, append ready completions to `out`, and block
    /// until there is at least one, a wake arrives, or `timeout` passes. It
    /// may return early with no completions; the caller treats that as a
    /// spurious wake. `None` waits without a bound. Timers stay in the
    /// executor, which passes its nearest deadline as `timeout`.
    fn wait(&mut self, out: &mut Vec<Completion>, timeout: Option<Duration>) -> io::Result<()>;

    /// As `wait`, without blocking.
    fn poll(&mut self, out: &mut Vec<Completion>) -> io::Result<()>;

    /// Submit queued operations to the kernel without blocking or collecting
    /// completions. Backends that start operations only in `wait` or `poll`
    /// (`MioBackend`, `RingkernBackend`) inherit the default no-op;
    /// `UringBackend` drains its overflow queue and flushes its ring so
    /// operations submitted so far start before more tasks are polled or more
    /// completions are handled.
    #[cfg_attr(
        has_io_uring,
        allow(dead_code, reason = "called only by the portable driver")
    )]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// A handle that ends this worker's current or next `wait`.
    fn waker(&self) -> Self::Waker;

    /// Whether a [`Wake`] has been observed since the last call, and clear
    /// it. The portable driver calls `AsyncEventHandler::on_notify` only when
    /// this holds, as the io_uring driver calls it only after its wake fd
    /// fires. A wake made while the worker runs may be observed by the next
    /// `wait` instead. A backend that cannot tell a wake from any other
    /// return of `wait` (`RingkernBackend`) keeps the default, `true`, so
    /// `on_notify` runs on every loop iteration there.
    #[cfg_attr(
        has_io_uring,
        allow(dead_code, reason = "called only by the portable driver")
    )]
    fn take_woken(&mut self) -> bool {
        true
    }

    /// Worker exit: cancel everything in flight and append completions to
    /// `out` until none is outstanding or `deadline` passes. Returns the
    /// number still outstanding, whose memory the driver must leak
    /// (contract 8). A pending `Close` with `reset` still resets its stream,
    /// even if `deadline` has already passed.
    fn drain(&mut self, out: &mut Vec<Completion>, deadline: Instant) -> io::Result<usize>;
}

/// Wakes one worker's backend from any thread.
pub(crate) trait Wake: Clone + Send + Sync + 'static {
    /// Make the worker's current or next `wait` return, including a next
    /// `wait` that starts or re-arms operations before it blocks. Never
    /// blocks.
    /// Harmless after the worker has exited.
    fn wake(&self);
}
