//! [`MioBackend`]: the [`CompletionBackend`] over mio's readiness events.
//!
//! Each registered descriptor keeps a "may be readable" and a "may be
//! writable" flag. Both start set. An operation makes its system call while
//! its flag is set and completes unless the call returns `EAGAIN`, which
//! clears the flag; an event for that direction, a hang-up, an error or the
//! send backstop sets it again. Every event is recorded
//! in the flags whether or not an operation is pending, because mio's epoll
//! and kqueue selectors are edge-triggered and do not report a readiness a
//! second time.
//!
//! Per operation:
//!
//! - `Recv` makes one `recv` into the driver's buffer. `RecvFrom` makes one
//!   `recvfrom`, or on Linux, when its `segment` is not null, one `recvmsg`
//!   that also reads the `UDP_GRO` segment size from a control message.
//! - `Send` and `SendV` write until every byte is taken; a remainder waits
//!   inside the backend for writable (contract 4). At each stop for room,
//!   also before its first byte, an operation posts a progress completion
//!   with [`F_PROGRESS`], [`F_WAITED`] and the bytes written so far. A
//!   write after a stop that takes no byte continues that stop and posts
//!   nothing. `ready` is emptied by every `wait` and `poll` that
//!   returns `Ok`, and each advances an operation at most twice, so an
//!   operation has at most two progress completions in one such return.
//! - `Writable`, while the writable flag is set, probes with
//!   `poll(POLLOUT)` and a zero timeout: `POLLERR` or `POLLHUP` completes it
//!   with the socket's error (`-EPIPE` when there is none), even with
//!   `POLLOUT` set; `POLLOUT` alone completes it with 0; neither clears the
//!   flag to wait for a writable event.
//! - `Hangup` peeks one byte with `MSG_PEEK`: a byte completes it with 1
//!   and leaves the bytes for the next `Recv`, end of stream with 0, and a
//!   reset or other error with 0. mio's read-closed and error events set
//!   the readable flag, so the peek runs after a FIN or reset arrives.
//!   Hermit's `recv` refuses every flag (`EINVAL`), so there `Hangup` makes
//!   one plain `recv` of up to [`STAGE_LEN`] bytes into the backend's scratch
//!   buffer and keeps a copy of the bytes read, exactly their length, with
//!   the descriptor ([`HANGUP_STAGING`]) until a `Recv` takes the last of
//!   them or the descriptor is closed: bytes complete it with 1, end of
//!   stream completes it with 0, and an error is kept as a peek's is. While
//!   bytes are staged, a `Hangup` completes with 1 and a `Recv` returns
//!   staged bytes, and only those, without a system call.
//! - `ReadClosed` completes with 0 once mio has reported the read side
//!   closed (`EPOLLRDHUP` or `EPOLLHUP` on epoll, `EV_EOF` on kqueue) or an
//!   error for the socket, or a receive-side call has returned end of stream
//!   or an error. mio registers a stream for reading and writing once,
//!   edge-triggered, so the event arrives whether or not a receive waits.
//!   Not under the poll selector (Hermit): there interest in reading is
//!   armed only while a receive waits, and [`Caps::READ_CLOSED`] is not set.
//! - A socket error that a `Hangup` peek or a `Writable` probe reads may
//!   have been cleared by that read (`SO_ERROR` always, a peek on Linux),
//!   so the backend keeps it. A following `Recv` reports it after any
//!   bytes received before the error, and a `Send` or `SendV` that then
//!   fails with `EPIPE` reports it instead and leaves it kept. A `Recv` or
//!   `Hangup` on a descriptor with a stored error makes its call even when
//!   the readable flag is clear.
//! - `Connect` calls `connect(2)` and, when it is in progress, reads
//!   `SO_ERROR` once the socket is writable. There is no connect timeout;
//!   a caller that wants a timeout submits `Close`.
//! - `ShutdownWrite` is `shutdown(SHUT_WR)`, run after the sends queued
//!   before it.
//! - `Close` completes the descriptor's other operations with
//!   `-ECANCELED`, sets `SO_LINGER {1, 0}` when `reset` is set, closes the
//!   descriptor and completes (contract 2).
//! - `SockOpt` calls `getsockopt` in `submit`, so the value is the one the
//!   kernel holds then, and completes in the next `wait` or `poll`.
//!   `SetSockOpt` calls `setsockopt` in `submit` and completes the same way.
//! - On Hermit with the `ringkern` feature, when [`Limits::max_file_ops`]
//!   is not 0, `Read` and `Write` on a registered block device go to
//!   Ringkern's completion ring (`kernel_ring`) in `submit`, and `wait` and
//!   `poll` reap their completions. A `Close` of the file completes after
//!   them. `Fsync` always completes with `-EOPNOTSUPP`, and `Read` and
//!   `Write` do on any file where `file_ops` is false; `file_ops` is false
//!   everywhere else and for any other file.
//!
//! [`CompletionBackend::try_send_to`] makes one `sendto`, or a `send` when
//! the driver says the peer is the one it connected the socket to (macOS
//! refuses `sendto` with an address on a connected socket). A send to the
//! connected peer that reports an earlier ICMP port-unreachable, and so
//! sends nothing, is made again.
//!
//! A `Send` or `SendV` waiting for room is also retried by a backstop, at
//! most [`SEND_BACKSTOP_INTERVAL`] after it stopped: the first stop after
//! the backstop last ran sets the deadline, which every slot shares, and
//! the deadline bounds `wait`. It is for a state no event
//! reports: a Unix-domain peer's `shutdown(SHUT_RD)` on Linux makes every
//! write fail with `EPIPE` and changes no readiness. On macOS a write after
//! a Unix peer's `SHUT_RD` or full shutdown returns `EAGAIN` until the peer
//! closes, so there the backstop changes nothing and the send waits for the
//! close.
//!
//! The backend sets [`F_WAITED`] on every `Send` or `SendV` that found the
//! socket full, on its progress completions and its final one. It does not
//! report [`Caps::SEND_WAITED`], so the portable driver infers waits. The
//! backend attempts every send in the wait that follows its submission, so a
//! send still in flight after that wait found the socket full. The driver then
//! marks the send as waited before it completes, so
//! `SendCompletion::waited_for_room` reads true before the send settles
//! (contract 7).
//!
//! A descriptor is registered with mio the first time an operation on it
//! waits for a flag, not in [`CompletionBackend::register`]. An unconnected
//! stream socket is therefore registered only once its `Connect` is in
//! progress: poll(2) reports `POLLHUP` for an unconnected TCP socket on
//! Linux, and mio's poll selector drops a descriptor that reports it.
//!
//! The system calls are made on the raw descriptor, not through mio's
//! `try_io`, so the backend tracks mio's interest itself. On epoll and
//! kqueue a stream is registered for READABLE and WRITABLE once and never
//! changed. mio's poll selector (Hermit, or `--cfg
//! mio_unsupported_force_poll_poll` on other Unix targets) is
//! level-triggered, clears an interest when it fires, and drops a
//! descriptor whose poll reports `POLLHUP` or `POLLERR`; there the backend
//! arms exactly the directions that pending operations wait for, with
//! `reregister`, or with `register` again after a drop.
//!
//! `wait` starts the submitted operations first. When some complete at
//! once (a send to a socket with room), it returns them without polling
//! for events, unless the previous `wait` returned that way too, so a
//! worker that submits a send on every pass does not add an
//! `epoll_wait(0)` to each and still polls on every other pass.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use mio::event::Event;
use mio::{Events, Interest, Poll, Token};

#[cfg(all(target_os = "hermit", feature = "ringkern"))]
use super::kernel_ring::KernelRing;
use crate::backend::completion_backend::{
    Caps, Completion, CompletionBackend, F_PROGRESS, F_WAITED, FdKind, Limits, Op, Wake,
};

/// Whether mio uses its poll selector: on Hermit, and on a Unix target built
/// with `--cfg mio_unsupported_force_poll_poll`. That selector clears an
/// interest when it fires and drops a descriptor whose poll reports
/// `POLLHUP` or `POLLERR`.
pub(crate) const MIO_POLL_SELECTOR: bool =
    cfg!(any(target_os = "hermit", mio_unsupported_force_poll_poll));

/// The first token the backend uses: its waker's. Descriptor tokens follow,
/// one per slot.
const FIRST_MANAGED_TOKEN: usize = usize::MAX / 2;
const WAKE_TOKEN: Token = Token(FIRST_MANAGED_TOKEN);
/// The token of Ringkern's completion ring, above every slot's.
#[cfg(all(target_os = "hermit", feature = "ringkern"))]
const RING_TOKEN: Token = Token(usize::MAX - 1);

/// The most iovecs passed to one `writev`/`sendmsg`: `IOV_MAX` on Linux and
/// macOS, and the most entries the portable driver puts in one `SendV`. A
/// `SendV` with more slices takes several calls.
const IOV_BATCH: usize = 1024;

/// The longest a `Send` or `SendV` waits for room before the backstop
/// retries it, as io_uring's `SEND_BACKSTOP_INTERVAL` is. The deadline is
/// shared by every slot, so a send that stops after another has set it is
/// retried sooner.
pub(crate) const SEND_BACKSTOP_INTERVAL: Duration = Duration::from_secs(1);

/// Whether `Hangup` reads into a staging buffer instead of peeking: on
/// Hermit, whose `recv` takes no flags, and in a build with
/// `--cfg ringline_hangup_staging`, which runs that path on other targets.
const HANGUP_STAGING: bool = cfg!(any(target_os = "hermit", ringline_hangup_staging));

/// The most bytes a staging `Hangup` reads, and the size of the backend's
/// scratch buffer for it.
const STAGE_LEN: usize = 8 * 1024;

/// Bytes a staging `Hangup` read that no `Recv` has taken yet:
/// `buf[start..end]`.
struct Staged {
    buf: Box<[u8]>,
    start: usize,
    end: usize,
}

/// A descriptor registered with a [`MioBackend`]. The generation makes an
/// operation on a descriptor that has been closed complete with `-EBADF`
/// instead of reaching a later descriptor in the same slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MioFd {
    slot: u32,
    generation: u32,
}

/// What mio reported for a descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Readiness {
    readable: bool,
    writable: bool,
    error: bool,
    read_closed: bool,
    write_closed: bool,
}

impl Readiness {
    fn of(event: &Event) -> Readiness {
        Readiness {
            readable: event.is_readable(),
            writable: event.is_writable(),
            error: event.is_error(),
            read_closed: event.is_read_closed(),
            write_closed: event.is_write_closed(),
        }
    }
}

/// Wakes a [`MioBackend`] through a `mio::Waker`. A wake after the backend
/// is dropped reaches a selector nobody polls and has no effect.
///
/// A wake also sets a flag that `MioBackend::wait` checks before it polls.
/// Under mio's poll selector (Hermit, or `--cfg mio_unsupported_force_poll_poll`)
/// every register, reregister and deregister writes the selector's notify
/// descriptor and then drains it, and the drain erases a wake written before
/// it. `wait` arms sockets, which reregisters them, before it polls, so
/// without the flag a wake made while the worker runs would not end the next
/// wait.
#[derive(Clone)]
pub(crate) struct MioWaker {
    waker: Arc<mio::Waker>,
    woken: Arc<AtomicBool>,
}

impl Wake for MioWaker {
    fn wake(&self) {
        // The flag first, so a wait that finds the notify descriptor
        // drained still sees it. A read-modify-write, not a store: when two
        // threads wake the worker, the second one's write then continues the
        // first one's release sequence, so the worker's acquire swap that
        // reads it makes both wakers' earlier writes visible. The acquire half
        // pairs with the release half of `wait`'s swaps: when this swap
        // follows the worker's pre-poll swap, the notify write below comes
        // after the drain in the `advance_dirty` call that starts `wait`.
        self.woken.swap(true, Ordering::AcqRel);
        // An error leaves the wait to end at its timeout; there is no one
        // to report it to.
        let _ = self.waker.wake();
    }
}

/// A registered socket. Every system call is made on its raw descriptor;
/// the mio type is held for registration. A Unix-domain stream socket is
/// held as a `TcpStream` too, which only wraps the descriptor.
enum Sock {
    Stream(mio::net::TcpStream),
    Datagram(mio::net::UdpSocket),
    /// Never registered with mio. `ring` when `Read` and `Write` go to
    /// Ringkern's completion ring (`file_ops`).
    File {
        fd: OwnedFd,
        ring: bool,
    },
}

impl Sock {
    fn raw(&self) -> RawFd {
        match self {
            Sock::Stream(s) => s.as_raw_fd(),
            Sock::Datagram(s) => s.as_raw_fd(),
            Sock::File { fd, .. } => fd.as_raw_fd(),
        }
    }
}

struct Pending {
    user_data: u64,
    op: Op<MioFd>,
    /// Bytes of a `Send` or `SendV` written so far.
    progress: usize,
    /// The total length of a `Send` or `SendV`.
    total: usize,
    /// The `progress` of the last [`F_PROGRESS`] completion, 0 before one.
    reported: usize,
    /// The operation has posted a progress completion. Each marks a stop
    /// for room, so the first stop posts one even before the first byte.
    posted: bool,
    /// A `Send` or `SendV` found the socket full: a write took less than it
    /// offered or returned `EAGAIN`, or the socket was already full when
    /// the operation started ([`F_WAITED`]).
    waited: bool,
}

#[derive(Default)]
struct Slot {
    generation: u32,
    sock: Option<Sock>,
    /// A receive-side system call may succeed without `EAGAIN`.
    readable: bool,
    /// A send-side system call may succeed without `EAGAIN`.
    writable: bool,
    /// A socket error read by a `Hangup` peek or a `Writable` probe, which
    /// the read may have cleared (`SO_ERROR` always, a peek on Linux); a
    /// following `Recv` reports it after any bytes received before the
    /// error, and a `Send` or `SendV` that fails with `EPIPE` reports it and
    /// leaves it.
    pending_error: Option<i32>,
    /// `connect(2)` returned `EINPROGRESS`; the result is read on writable.
    connecting: bool,
    registered: bool,
    /// Poll selector only: READABLE is armed with mio and has not fired
    /// since.
    armed_read: bool,
    /// Poll selector only: WRITABLE is armed with mio and has not fired
    /// since.
    armed_write: bool,
    /// Poll selector only: mio dropped the descriptor after `POLLHUP` or
    /// `POLLERR`, so it must be registered again before it waits.
    dropped: bool,
    /// `Recv`, `Hangup`, `RecvFrom`, in submission order.
    recv: VecDeque<Pending>,
    /// `Send`, `SendV`, `Writable`, `ShutdownWrite`, `Connect`.
    send: VecDeque<Pending>,
    /// A submitted `Close`: its `user_data` and `reset`.
    close: Option<(u64, bool)>,
    /// On `MioBackend::dirty`.
    dirty: bool,
    /// On `MioBackend::backstop_list`. Kept across a close, since the
    /// list entry outlives the slot's contents until the next walk.
    in_backstop: bool,
    /// Bytes a staging `Hangup` read ([`HANGUP_STAGING`]).
    staged: Option<Staged>,
    /// The peer's end has arrived: an event reported the read side closed
    /// or an error, or a receive-side call returned end of stream or an
    /// error. Never cleared while the socket is open.
    read_closed: bool,
    /// The `user_data` of the `ReadClosed` in flight, completed once
    /// `read_closed` is set.
    read_closed_op: Option<u64>,
    /// File operations of this slot in Ringkern's completion ring. Its
    /// `Close` waits for them (contract 2).
    ring_ops: u32,
}

/// The [`CompletionBackend`] over mio. See the module documentation.
pub(crate) struct MioBackend {
    poll: Poll,
    events: Events,
    waker: Arc<mio::Waker>,
    /// Set by [`MioWaker::wake`]; see there.
    woken: Arc<AtomicBool>,
    /// A `wait` cleared `woken`; read and cleared by `take_woken`.
    notified: bool,
    limits: Limits,
    slots: Vec<Slot>,
    free: Vec<u32>,
    open: usize,
    /// Slots with new operations or new readiness, to advance.
    dirty: Vec<u32>,
    ready: Vec<Completion>,
    /// Operations submitted whose completion has not been returned.
    in_flight: usize,
    drained: bool,
    /// Ringkern's completion ring, for `Read` and `Write` on block devices;
    /// `None` when `Limits::max_file_ops` is 0.
    #[cfg(all(target_os = "hermit", feature = "ringkern"))]
    ring: Option<KernelRing>,
    /// `Hangup` reads into a staging buffer ([`HANGUP_STAGING`]).
    hangup_staging: bool,
    /// Where a staging `Hangup` reads, [`STAGE_LEN`] bytes once allocated.
    stage_scratch: Box<[u8]>,
    /// The last `wait` returned completions without polling for events.
    skipped_poll: bool,
    /// The iovecs of one `write_from` call, kept for its capacity.
    iov_scratch: Vec<libc::iovec>,
    /// When the send backstop next runs: set [`SEND_BACKSTOP_INTERVAL`]
    /// ahead when a `Send` or `SendV` stops for room and none is set,
    /// cleared when it runs.
    send_backstop_at: Option<Instant>,
    /// Slots whose front send-side operation stopped for room since the
    /// backstop last ran. The walk re-checks each one, so an entry for a
    /// slot that has since completed or closed is dropped there.
    backstop_list: Vec<u32>,
}

pub(super) fn errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

pub(super) fn would_block(e: i32) -> bool {
    e == libc::EAGAIN || e == libc::EWOULDBLOCK
}

/// The pending error of a socket (`SO_ERROR`), which reading clears.
pub(super) fn socket_error(fd: RawFd) -> i32 {
    let mut err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `err` and `len` outlive the call and `len` is `err`'s size.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut err).cast(),
            &mut len,
        )
    };
    if r < 0 { errno() } else { err }
}

pub(super) fn set_linger_zero(fd: RawFd) {
    let linger = crate::sys::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // A failure leaves an ordinary close, with a FIN instead of a reset.
    // SAFETY: `fd` is open and `linger` outlives the call.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            std::mem::size_of::<crate::sys::linger>() as libc::socklen_t,
        );
    }
}

/// Apple sockets: `write_iovecs` uses `writev`, which cannot carry
/// `MSG_NOSIGNAL`, so a write after a reset would raise SIGPIPE without
/// `SO_NOSIGPIPE`.
#[cfg(target_vendor = "apple")]
fn set_nosigpipe(fd: RawFd) {
    let on: libc::c_int = 1;
    // SAFETY: `fd` is open and `on` outlives the call.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&raw const on).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(target_vendor = "apple"))]
fn set_nosigpipe(_fd: RawFd) {}

/// The `int` socket option `name` at `level` on `fd`, at least 0, or a
/// negated errno.
pub(super) fn get_int_opt(fd: RawFd, level: i32, name: i32) -> i32 {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` and `len` outlive the call, and `len` is the size of
    // `value`.
    let rc = unsafe { libc::getsockopt(fd, level, name, (&raw mut value).cast(), &mut len) };
    if rc == 0 { value.max(0) } else { -errno() }
}

/// Set the 64-bit socket option `name` at `level` on `fd` to `value`.
/// Returns 0 or a negated errno.
pub(super) fn set_u64_opt(fd: RawFd, level: i32, name: i32, value: u64) -> i32 {
    // SAFETY: `value` outlives the call, and the length is its size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            std::mem::size_of::<u64>() as libc::socklen_t,
        )
    };
    if rc == 0 { 0 } else { -errno() }
}

/// One datagram from `fd` into `buf` and its source into `addr`: a
/// `recvfrom`, or on Linux, when `segment` is not null, a `recvmsg` that
/// writes the `UDP_GRO` segment size to `segment` (0 when the datagram was
/// not coalesced or the control message was truncated). Returns the
/// call's result.
///
/// # Safety
///
/// `buf` is valid for `len` bytes, `addr` for a `sockaddr_storage`, and
/// `segment` is null or valid for a `u16`.
pub(super) unsafe fn recv_datagram(
    fd: RawFd,
    buf: *mut u8,
    len: u32,
    addr: *mut libc::sockaddr_storage,
    segment: *mut u16,
) -> isize {
    #[cfg(target_os = "linux")]
    if !segment.is_null() {
        let mut control = [0u8; crate::backend::udp_gro::UDP_GRO_CMSG_LEN];
        let mut iov = libc::iovec {
            iov_base: buf.cast(),
            iov_len: len as usize,
        };
        // SAFETY: plain data, filled below.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = addr.cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() as _;
        // SAFETY: every pointer in `msg` is valid for the call, by the
        // caller's promise for `buf` and `addr`.
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        // `socklen_t` on musl, `usize` on glibc.
        #[allow(clippy::unnecessary_cast)]
        let control_len = msg.msg_controllen as usize;
        let size = if n >= 0 && msg.msg_flags & libc::MSG_CTRUNC == 0 && control_len > 0 {
            crate::backend::udp_gro::parse_segment_size(&control[..control_len])
                .and_then(|size| u16::try_from(size).ok())
                .unwrap_or(0)
        } else {
            0
        };
        // SAFETY: the caller's promise for `segment`.
        unsafe { *segment = size };
        return n;
    }
    if !segment.is_null() {
        // SAFETY: the caller's promise for `segment`.
        unsafe { *segment = 0 };
    }
    let mut alen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: the caller's promise for `buf` and `addr`.
    unsafe { libc::recvfrom(fd, buf.cast(), len as usize, 0, addr.cast(), &mut alen) }
}

/// Send one datagram on the socket `fd` now, without waiting:
/// [`CompletionBackend::try_send_to`] on a descriptor the caller has looked
/// up. `fd` is non-blocking.
pub(super) fn send_datagram(
    fd: RawFd,
    data: &[u8],
    peer: &SocketAddr,
    connected: bool,
) -> io::Result<usize> {
    // SAFETY: plain data, filled below.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = crate::backend::socket_addr_to_sockaddr(*peer, &mut addr);
    // Raw calls: mio's `send_to` re-arms the socket's READABLE interest
    // on `WouldBlock` under the poll selector, and `arm` keeps its own
    // record of armed interests, which a re-arm it did not make would
    // leave wrong.
    let send = || {
        // SAFETY: `data` and `addr` outlive the call.
        let n = unsafe {
            if connected {
                // macOS refuses `sendto` with an address on a connected
                // socket (`EISCONN`).
                libc::send(fd, data.as_ptr().cast(), data.len(), 0)
            } else {
                libc::sendto(
                    fd,
                    data.as_ptr().cast(),
                    data.len(),
                    0,
                    (&raw const addr).cast(),
                    len as libc::socklen_t,
                )
            }
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    };
    match send() {
        // A connected socket reports an earlier ICMP port-unreachable
        // once, on the next send, which then sends nothing. The error is
        // cleared, so send again.
        Err(e) if connected && e.raw_os_error() == Some(libc::ECONNREFUSED) => send(),
        other => other,
    }
}

/// Write `iovecs` to the socket `fd` in one call, without raising SIGPIPE when
/// the socket's write side is shut down or the peer has reset it.
///
/// On Linux and Android this is `sendmsg` with `MSG_NOSIGNAL`, so the write
/// fails with `EPIPE` instead. `writev` cannot carry the flag. Elsewhere it is
/// `writev`. Apple sockets are protected with `SO_NOSIGPIPE`, which
/// `register` sets, as std and mio do. Hermit has neither `sendmsg` nor
/// signals. Other Unix targets are not protected.
fn write_iovecs(fd: RawFd, iovecs: &[libc::iovec]) -> isize {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: a zeroed `msghdr` is valid (no name, no control data).
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iovecs.as_ptr() as *mut libc::iovec;
        msg.msg_iovlen = iovecs.len() as _;
        // SAFETY: every iovec points into an operation's buffer, which
        // outlives the call.
        unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        // SAFETY: as above.
        unsafe { libc::writev(fd, iovecs.as_ptr(), iovecs.len() as _) }
    }
}

/// Write the bytes of `iov` after the first `skip`, in one call of at most
/// `IOV_BATCH` slices, built in `batch`. Returns the bytes written and
/// whether the socket took fewer than the call offered, which on a
/// non-blocking socket means it was full. `Err` carries the errno.
///
/// # Safety
///
/// Every slice in `iov` is valid for reads.
unsafe fn write_from(
    fd: RawFd,
    iov: &[libc::iovec],
    mut skip: usize,
    batch: &mut Vec<libc::iovec>,
) -> Result<(usize, bool), i32> {
    batch.clear();
    let mut offered = 0usize;
    for v in iov {
        if batch.len() == IOV_BATCH {
            break;
        }
        if skip >= v.iov_len {
            skip -= v.iov_len;
            continue;
        }
        batch.push(libc::iovec {
            // SAFETY: `skip < iov_len`, so the pointer stays in the slice.
            iov_base: unsafe { (v.iov_base as *mut u8).add(skip) }.cast(),
            iov_len: v.iov_len - skip,
        });
        offered += v.iov_len - skip;
        skip = 0;
    }
    let r = write_iovecs(fd, batch);
    if r < 0 {
        Err(errno())
    } else {
        Ok((r as usize, (r as usize) < offered))
    }
}

impl MioBackend {
    /// Make `Hangup` read into a staging buffer, as on Hermit, so that tests
    /// run that path on any target.
    #[cfg(test)]
    pub(crate) fn stage_hangups(&mut self) {
        self.hangup_staging = true;
    }

    fn slot_token(slot: u32) -> Token {
        Token(FIRST_MANAGED_TOKEN + 1 + slot as usize)
    }

    /// The raw descriptor behind `fd`, for driver tests that reach the
    /// socket themselves; contract 6 forbids the driver to use it.
    #[cfg(test)]
    pub(crate) fn raw_fd(&self, fd: MioFd) -> Option<RawFd> {
        let slot = self.live_slot(fd)?;
        self.slots[slot].sock.as_ref().map(Sock::raw)
    }

    fn live_slot(&self, fd: MioFd) -> Option<usize> {
        let s = self.slots.get(fd.slot as usize)?;
        (s.sock.is_some() && s.generation == fd.generation).then_some(fd.slot as usize)
    }

    fn complete(&mut self, user_data: u64, result: i32) {
        self.ready.push(Completion {
            user_data,
            result,
            flags: 0,
        });
    }

    fn mark_dirty(&mut self, slot: usize) {
        let s = &mut self.slots[slot];
        if !s.dirty {
            s.dirty = true;
            self.dirty.push(slot as u32);
        }
    }

    /// Record one event for a managed slot.
    fn note_event(&mut self, slot: usize, r: Readiness) {
        let s = &mut self.slots[slot];
        if s.sock.is_none() {
            return;
        }
        s.readable |= r.readable || r.read_closed || r.error;
        s.writable |= r.writable || r.write_closed || r.error;
        s.read_closed |= r.read_closed || r.error;
        if MIO_POLL_SELECTOR {
            if r.readable || r.read_closed {
                s.armed_read = false;
            }
            if r.writable || r.write_closed {
                s.armed_write = false;
            }
            // `read_closed && write_closed` is `POLLHUP` on this selector.
            if r.error || (r.read_closed && r.write_closed) {
                s.dropped = true;
                s.armed_read = false;
                s.armed_write = false;
            }
        }
        self.mark_dirty(slot);
    }

    fn advance_dirty(&mut self) {
        let mut dirty = std::mem::take(&mut self.dirty);
        for &slot in &dirty {
            let slot = slot as usize;
            self.slots[slot].dirty = false;
            self.advance(slot);
        }
        dirty.clear();
        // Advancing marks nothing dirty, so `self.dirty` is still empty;
        // the swap keeps the allocation.
        debug_assert!(self.dirty.is_empty());
        self.dirty = dirty;
    }

    /// Once the backstop's deadline has passed, mark every listed slot whose first
    /// send-side operation is a `Send` or `SendV` waiting for room as
    /// writable, so that `advance_dirty` writes again. A retry that takes no
    /// byte and gets `EAGAIN` clears the flag, sets the next deadline and
    /// posts nothing (contract 4).
    fn run_send_backstop(&mut self) {
        match self.send_backstop_at {
            Some(at) if Instant::now() >= at => {}
            _ => return,
        }
        self.send_backstop_at = None;
        let mut list = std::mem::take(&mut self.backstop_list);
        for &slot in &list {
            let slot = slot as usize;
            let s = &mut self.slots[slot];
            s.in_backstop = false;
            let waiting = s.sock.is_some()
                && s.close.is_none()
                && !s.writable
                && !s.connecting
                && s.send
                    .front()
                    .is_some_and(|p| matches!(p.op, Op::Send { .. } | Op::SendV { .. }));
            if waiting {
                s.writable = true;
                self.mark_dirty(slot);
            }
        }
        // A retry that stops for room again lists the slot again.
        list.clear();
        debug_assert!(self.backstop_list.is_empty());
        self.backstop_list = list;
    }

    /// `timeout` bounded by the send backstop's deadline.
    fn bound_by_backstop(&self, timeout: Option<Duration>) -> Option<Duration> {
        let Some(at) = self.send_backstop_at else {
            return timeout;
        };
        let left = at.saturating_duration_since(Instant::now());
        Some(timeout.map_or(left, |t| t.min(left)))
    }

    /// Run every operation on `slot` that can make progress, then arm mio
    /// for the ones that wait.
    fn advance(&mut self, slot: usize) {
        if self.slots[slot].sock.is_none() {
            return;
        }
        // A file's `Close` waits for its operations in the kernel ring,
        // which cannot be cancelled; the reap that ends the last one marks
        // the slot dirty again.
        if self.slots[slot].ring_ops == 0
            && let Some((user_data, reset)) = self.slots[slot].close.take()
        {
            self.close_slot(slot, user_data, reset);
            return;
        }
        if self.slots[slot].close.is_some() {
            return;
        }
        self.run_recv_side(slot);
        self.run_send_side(slot);
        let s = &mut self.slots[slot];
        if s.read_closed
            && let Some(ud) = s.read_closed_op.take()
        {
            self.complete(ud, 0);
        }
        self.arm(slot);
    }

    /// `Close`: cancel the slot's other operations, then close it and
    /// complete (contract 2).
    fn close_slot(&mut self, slot: usize, user_data: u64, reset: bool) {
        let s = &mut self.slots[slot];
        let cancelled: Vec<u64> = s
            .recv
            .drain(..)
            .chain(s.send.drain(..))
            .map(|p| p.user_data)
            .chain(s.read_closed_op.take())
            .collect();
        let sock = s.sock.take();
        s.generation = s.generation.wrapping_add(1);
        let registered = s.registered;
        *s = Slot {
            generation: s.generation,
            in_backstop: s.in_backstop,
            ..Slot::default()
        };
        if let Some(mut sock) = sock {
            if reset {
                set_linger_zero(sock.raw());
            }
            if registered {
                // `NotFound` after the poll selector dropped it.
                let _ = match &mut sock {
                    Sock::Stream(st) => self.poll.registry().deregister(st),
                    Sock::Datagram(u) => self.poll.registry().deregister(u),
                    Sock::File { .. } => Ok(()),
                };
            }
            drop(sock);
        }
        for ud in cancelled {
            self.complete(ud, -libc::ECANCELED);
        }
        self.complete(user_data, 0);
        self.free.push(slot as u32);
        self.open -= 1;
    }

    fn run_recv_side(&mut self, slot: usize) {
        let staging = self.hangup_staging;
        let mut scratch = std::mem::take(&mut self.stage_scratch);
        let s = &mut self.slots[slot];
        let fd = s.sock.as_ref().map_or(-1, Sock::raw);
        // Completions go straight to `ready`, in order: nothing else posts
        // while the slot is borrowed.
        let ready = &mut self.ready;
        while let Some(p) = s.recv.front() {
            let (ud, op) = (p.user_data, p.op);
            // Staged bytes answer a `Hangup` or a `Recv` without a call.
            if let Some(staged) = s.staged.as_mut() {
                let result = match op {
                    Op::Hangup { .. } => 1,
                    Op::Recv { buf, len, .. } => {
                        let n = (len as usize).min(staged.end - staged.start);
                        // SAFETY: `submit`'s caller keeps `buf..buf+len`
                        // valid and unaliased until this completion is
                        // returned, and `n <= len`.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                staged.buf[staged.start..].as_ptr(),
                                buf,
                                n,
                            );
                        }
                        staged.start += n;
                        if staged.start == staged.end {
                            s.staged = None;
                        }
                        n as i32
                    }
                    _ => unreachable!("a datagram socket stages nothing"),
                };
                s.recv.pop_front();
                ready.push(Completion {
                    user_data: ud,
                    result,
                    flags: 0,
                });
                continue;
            }
            // With an error stored, the call runs even without the flag:
            // bytes received before the error complete the operation as
            // usual; when there are none, a `Recv` reports the stored error
            // and a `Hangup` completes with 0.
            if !s.readable && s.pending_error.is_none() {
                break;
            }
            let r = match op {
                Op::Recv { buf, len, .. } => {
                    // SAFETY: `submit`'s caller keeps `buf..buf+len` valid
                    // and unaliased until this completion is returned.
                    unsafe { libc::recv(fd, buf.cast(), len as usize, 0) }
                }
                Op::Hangup { .. } if staging => {
                    // A plain read; the bytes wait in the descriptor's
                    // staging buffer for the next `Recv`.
                    if scratch.is_empty() {
                        scratch = vec![0u8; STAGE_LEN].into_boxed_slice();
                    }
                    // SAFETY: `scratch` holds `STAGE_LEN` bytes.
                    let r = unsafe { libc::recv(fd, scratch.as_mut_ptr().cast(), STAGE_LEN, 0) };
                    if r > 0 {
                        s.staged = Some(Staged {
                            buf: scratch[..r as usize].into(),
                            start: 0,
                            end: r as usize,
                        });
                    }
                    r
                }
                Op::Hangup { .. } => {
                    let mut byte = 0u8;
                    // A peek leaves the bytes for the next `Recv`.
                    // SAFETY: one byte of a local.
                    unsafe { libc::recv(fd, (&raw mut byte).cast(), 1, libc::MSG_PEEK) }
                }
                Op::RecvFrom {
                    buf,
                    len,
                    addr,
                    segment,
                    ..
                } => {
                    // SAFETY: as for `Recv`, for `buf`, `addr` and
                    // `segment`.
                    unsafe { recv_datagram(fd, buf, len, addr, segment) }
                }
                _ => unreachable!("only receive-side operations are queued here"),
            };
            let hangup = matches!(op, Op::Hangup { .. });
            if r == 0 || (r < 0 && !would_block(errno()) && errno() != libc::EINTR) {
                s.read_closed = true;
            }
            let result = if r > 0 {
                // Bytes come before a stored error, which stays stored.
                if hangup { 1 } else { r as i32 }
            } else {
                let e = if r == 0 { 0 } else { errno() };
                if e == libc::EINTR {
                    continue;
                }
                if would_block(e) {
                    s.readable = false;
                }
                if e == 0 || would_block(e) {
                    match s.pending_error {
                        // A `Hangup` leaves the stored error for the `Recv`.
                        Some(_) if hangup => 0,
                        Some(stored) => {
                            s.pending_error = None;
                            -stored
                        }
                        None if would_block(e) => break,
                        // End of stream.
                        None => 0,
                    }
                } else if hangup {
                    // A reset or another error: the peer is gone. Linux
                    // clears the socket's error on the peek, so it is kept
                    // for the next `Recv`.
                    s.pending_error = Some(e);
                    0
                } else {
                    s.pending_error = None;
                    -e
                }
            };
            s.recv.pop_front();
            ready.push(Completion {
                user_data: ud,
                result,
                flags: 0,
            });
        }
        self.stage_scratch = scratch;
    }

    fn run_send_side(&mut self, slot: usize) {
        let s = &mut self.slots[slot];
        let batch = &mut self.iov_scratch;
        let fd = s.sock.as_ref().map_or(-1, Sock::raw);
        // Completions go straight to `ready`, in order: nothing else posts
        // while the slot is borrowed.
        let done = &mut self.ready;
        'ops: while let Some(p) = s.send.front_mut() {
            let ud = p.user_data;
            let result = match p.op {
                Op::Send { .. } | Op::SendV { .. } => {
                    let one;
                    let iov: &[libc::iovec] = match p.op {
                        Op::Send { buf, len, .. } => {
                            one = [libc::iovec {
                                iov_base: buf as *mut libc::c_void,
                                iov_len: len as usize,
                            }];
                            &one
                        }
                        Op::SendV { iov, iovcnt, .. } => {
                            // SAFETY: the iovec array is valid until the
                            // completion is returned (`submit`'s contract).
                            unsafe { std::slice::from_raw_parts(iov, iovcnt as usize) }
                        }
                        _ => unreachable!(),
                    };
                    // Contract 4: write until every byte is taken or the
                    // socket is full; a remainder waits here for writable,
                    // after a progress completion at its first stop and at
                    // each later stop that follows new bytes.
                    let ended = loop {
                        if p.progress == p.total {
                            break Some(p.total as i32);
                        }
                        if !s.writable {
                            break None;
                        }
                        // SAFETY: the slices are the operation's buffers.
                        match unsafe { write_from(fd, iov, p.progress, batch) } {
                            Ok((n, short)) => {
                                p.progress += n;
                                p.waited |= short;
                            }
                            Err(libc::EINTR) => {}
                            Err(e) if would_block(e) => {
                                s.writable = false;
                                break None;
                            }
                            // A `Hangup` peek or a `Writable` probe may have
                            // taken the socket's error, after which a write
                            // fails with `EPIPE`: report the kept error, and
                            // keep it for the next `Recv`.
                            Err(libc::EPIPE) => {
                                break Some(-s.pending_error.unwrap_or(libc::EPIPE));
                            }
                            Err(e) => break Some(-e),
                        }
                    };
                    match ended {
                        Some(result) => result,
                        None => {
                            p.waited = true;
                            if !s.in_backstop {
                                s.in_backstop = true;
                                self.backstop_list.push(slot as u32);
                            }
                            if self.send_backstop_at.is_none() {
                                self.send_backstop_at =
                                    Some(Instant::now() + SEND_BACKSTOP_INTERVAL);
                            }
                            if p.progress > p.reported || !p.posted {
                                p.reported = p.progress;
                                p.posted = true;
                                done.push(Completion {
                                    user_data: ud,
                                    result: p.progress as i32,
                                    flags: F_PROGRESS | F_WAITED,
                                });
                            }
                            break 'ops;
                        }
                    }
                }
                Op::Writable { .. } => {
                    if !s.writable {
                        break;
                    }
                    // The flag says only that no write has seen `EAGAIN`
                    // since registration or the last writable event. Linux
                    // reports POLLOUT above a low-water mark, so the backend
                    // probes with poll(2).
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    // SAFETY: one valid `pollfd` and a zero timeout.
                    let n = unsafe { libc::poll(&mut pfd, 1, 0) };
                    if n < 0 {
                        let e = errno();
                        if e == libc::EINTR {
                            continue;
                        }
                        -e
                    } else if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                        // Reading `SO_ERROR` clears it, so it is kept for
                        // the next `Recv`.
                        let e = match s.pending_error {
                            Some(e) => e,
                            None => {
                                let e = socket_error(fd);
                                if e != 0 {
                                    s.pending_error = Some(e);
                                }
                                e
                            }
                        };
                        if e != 0 { -e } else { -libc::EPIPE }
                    } else if pfd.revents & libc::POLLOUT != 0 {
                        0
                    } else {
                        s.writable = false;
                        break;
                    }
                }
                Op::ShutdownWrite { .. } => {
                    // SAFETY: `fd` is the slot's open socket.
                    if unsafe { libc::shutdown(fd, libc::SHUT_WR) } < 0 {
                        -errno()
                    } else {
                        0
                    }
                }
                Op::Connect { addr, addr_len, .. } => {
                    if !s.connecting {
                        // SAFETY: `addr` is valid for `addr_len` bytes until
                        // the completion is returned.
                        let r = unsafe { libc::connect(fd, addr.cast(), addr_len) };
                        let e = if r < 0 { errno() } else { 0 };
                        if e == libc::EINPROGRESS || e == libc::EINTR {
                            s.connecting = true;
                            s.writable = false;
                            break;
                        }
                        if e == 0 {
                            s.readable = true;
                            s.writable = true;
                        }
                        -e
                    } else {
                        if !s.writable {
                            break;
                        }
                        let e = socket_error(fd);
                        s.connecting = false;
                        s.readable = true;
                        -e
                    }
                }
                _ => unreachable!("only send-side operations are queued here"),
            };
            let flags = if p.waited { F_WAITED } else { 0 };
            s.send.pop_front();
            done.push(Completion {
                user_data: ud,
                result,
                flags,
            });
        }
    }

    /// Register or arm mio for the directions that pending operations on
    /// `slot` wait for. A registration error fails the waiting operations.
    fn arm(&mut self, slot: usize) {
        let s = &mut self.slots[slot];
        // A `ReadClosed` waits for the read-closed event, so the socket must
        // be registered; it is never pending under the poll selector.
        let need_read =
            (!s.recv.is_empty() && !s.readable) || (s.read_closed_op.is_some() && !s.read_closed);
        let need_write = !s.send.is_empty() && !s.writable;
        if !need_read && !need_write {
            return;
        }
        let token = Self::slot_token(slot as u32);
        let registry = self.poll.registry();
        let result = if !MIO_POLL_SELECTOR {
            if s.registered {
                return;
            }
            match s.sock.as_mut() {
                Some(Sock::Stream(st)) => {
                    registry.register(st, token, Interest::READABLE | Interest::WRITABLE)
                }
                Some(Sock::Datagram(u)) => registry.register(u, token, Interest::READABLE),
                _ => return,
            }
        } else {
            if s.registered
                && !s.dropped
                && (s.armed_read || !need_read)
                && (s.armed_write || !need_write)
            {
                return;
            }
            let interest = match (need_read, need_write) {
                (true, true) => Interest::READABLE | Interest::WRITABLE,
                (true, false) => Interest::READABLE,
                _ => Interest::WRITABLE,
            };
            let (registered, dropped) = (s.registered, s.dropped);
            let go = |src: &mut dyn mio::event::Source| {
                if !registered {
                    registry.register(src, token, interest)
                } else if dropped {
                    // mio's record of the old registration must go first;
                    // the selector has removed it, so this is `NotFound`.
                    let _ = registry.deregister(src);
                    registry.register(src, token, interest)
                } else {
                    registry.reregister(src, token, interest)
                }
            };
            match s.sock.as_mut() {
                Some(Sock::Stream(st)) => go(st),
                Some(Sock::Datagram(u)) => go(u),
                _ => return,
            }
        };
        match result {
            Ok(()) => {
                s.registered = true;
                s.dropped = false;
                s.armed_read = need_read;
                s.armed_write = need_write;
            }
            Err(e) => {
                let e = e.raw_os_error().unwrap_or(libc::EIO);
                let failed: Vec<u64> = s
                    .recv
                    .drain(..)
                    .chain(s.send.drain(..))
                    .map(|p| p.user_data)
                    .collect();
                for ud in failed {
                    self.complete(ud, -e);
                }
            }
        }
    }

    fn poll_events(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self.poll.poll(&mut self.events, timeout) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
            Err(e) => return Err(e),
        }
        let events = std::mem::replace(&mut self.events, Events::with_capacity(0));
        for event in events.iter() {
            let token = event.token();
            if token == WAKE_TOKEN {
                continue;
            }
            // The poll selector drops the ring's interest once it fires;
            // `reap_ring` reaps and arms it again.
            #[cfg(all(target_os = "hermit", feature = "ringkern"))]
            if token == RING_TOKEN {
                if let Some(ring) = self.ring.as_mut() {
                    ring.armed = false;
                }
                continue;
            }
            let slot = token.0.wrapping_sub(FIRST_MANAGED_TOKEN + 1);
            if slot < self.slots.len() {
                self.note_event(slot, Readiness::of(event));
            }
        }
        self.events = events;
        self.reap_ring();
        Ok(())
    }

    /// Move the completions waiting in Ringkern's completion ring to
    /// `ready`, and register the ring's descriptor again if the poll
    /// selector dropped its interest. The reap comes first, and the
    /// descriptor stays readable while completions wait, so none is missed.
    #[cfg(all(target_os = "hermit", feature = "ringkern"))]
    fn reap_ring(&mut self) {
        let Some(ring) = self.ring.as_mut() else {
            return;
        };
        if ring.in_flight() == 0 && ring.armed {
            return;
        }
        let mut done = Vec::new();
        // `reap` fails only for arguments this call never passes.
        if ring.in_flight() > 0 {
            let _ = ring.reap(&mut done, false);
        }
        if !ring.armed {
            let fd = ring.fd();
            ring.armed = self
                .poll
                .registry()
                .reregister(
                    &mut mio::hermit::SourceFd(&fd),
                    RING_TOKEN,
                    Interest::READABLE,
                )
                .is_ok();
        }
        for (user_data, result, slot) in done {
            self.complete(user_data, result);
            let s = &mut self.slots[slot as usize];
            s.ring_ops -= 1;
            if s.ring_ops == 0 && s.close.is_some() {
                self.mark_dirty(slot as usize);
            }
        }
    }

    #[cfg(not(all(target_os = "hermit", feature = "ringkern")))]
    fn reap_ring(&mut self) {}

    /// At `drain`: reap the ring's operations into `ready` until none is
    /// in flight or `deadline` has passed, and return how many are left.
    /// The deadline is checked between reaps, and a reap that waits returns
    /// when at least one operation completes; Ringkern fails every ring
    /// operation if one of its NVMe commands times out.
    #[cfg(all(target_os = "hermit", feature = "ringkern"))]
    fn drain_ring(&mut self, deadline: Instant) -> usize {
        let Some(ring) = self.ring.as_mut() else {
            return 0;
        };
        let mut done = Vec::new();
        while ring.in_flight() > 0 && Instant::now() < deadline {
            if ring.reap(&mut done, true).is_err() {
                break;
            }
        }
        let left = ring.in_flight();
        for (user_data, result, _) in done {
            self.complete(user_data, result);
        }
        left
    }

    #[cfg(not(all(target_os = "hermit", feature = "ringkern")))]
    fn drain_ring(&mut self, _deadline: Instant) -> usize {
        0
    }

    /// Submit a `Read` or `Write` on the file in `slot` to Ringkern's
    /// completion ring. `false` when the file does not take ring operations.
    #[cfg(all(target_os = "hermit", feature = "ringkern"))]
    fn submit_ring(&mut self, slot: usize, op: Op<MioFd>, user_data: u64) -> bool {
        let (opcode, offset, addr, len) = match op {
            Op::Read {
                offset, buf, len, ..
            } => (crate::sys::RING_OP_READ, offset, buf as u64, len),
            Op::Write {
                offset, buf, len, ..
            } => (crate::sys::RING_OP_WRITE, offset, buf as u64, len),
            _ => return false,
        };
        let s = &mut self.slots[slot];
        let Some(Sock::File { fd, ring: true }) = &s.sock else {
            return false;
        };
        let Some(ring) = self.ring.as_mut() else {
            return false;
        };
        let sqe = crate::sys::RingSqe {
            opcode,
            fd: fd.as_raw_fd(),
            offset,
            addr,
            len: u64::from(len),
            user_data,
            ..Default::default()
        };
        match ring.submit(sqe, slot as u32) {
            Ok(()) => s.ring_ops += 1,
            Err(e) => self.complete(user_data, -e.raw_os_error().unwrap_or(libc::EIO)),
        }
        true
    }

    /// Move the ready completions to `out`. A progress completion leaves its
    /// operation in flight (contract 4).
    fn collect(&mut self, out: &mut Vec<Completion>) {
        let ended = self
            .ready
            .iter()
            .filter(|c| c.flags & F_PROGRESS == 0)
            .count();
        self.in_flight -= ended;
        out.append(&mut self.ready);
    }
}

impl MioBackend {
    /// Read and clear the pending error (`SO_ERROR`) of the socket `fd`.
    pub(crate) fn take_socket_error(&self, fd: MioFd) -> io::Result<Option<io::Error>> {
        let slot = self
            .live_slot(fd)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
        let Some(sock) = &self.slots[slot].sock else {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        };
        let fd = sock.raw();
        let mut err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `err` and `len` outlive the call and `len` is `err`'s size.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut err).cast(),
                &mut len,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((err != 0).then(|| io::Error::from_raw_os_error(err)))
    }
}

impl CompletionBackend for MioBackend {
    type Fd = MioFd;
    type Waker = MioWaker;

    fn setup(limits: &Limits) -> io::Result<Self> {
        let poll = Poll::new()?;
        let waker = Arc::new(mio::Waker::new(poll.registry(), WAKE_TOKEN)?);
        #[cfg(all(target_os = "hermit", feature = "ringkern"))]
        let ring = if limits.max_file_ops == 0 {
            None
        } else {
            let mut ring = KernelRing::new(limits.max_file_ops)?;
            poll.registry().register(
                &mut mio::hermit::SourceFd(&ring.fd()),
                RING_TOKEN,
                Interest::READABLE,
            )?;
            ring.armed = true;
            Some(ring)
        };
        Ok(MioBackend {
            poll,
            events: Events::with_capacity(1024),
            waker,
            woken: Arc::new(AtomicBool::new(false)),
            notified: false,
            limits: *limits,
            slots: Vec::new(),
            free: Vec::new(),
            open: 0,
            dirty: Vec::new(),
            ready: Vec::new(),
            in_flight: 0,
            drained: false,
            #[cfg(all(target_os = "hermit", feature = "ringkern"))]
            ring,
            hangup_staging: HANGUP_STAGING,
            stage_scratch: Box::default(),
            skipped_poll: false,
            iov_scratch: Vec::new(),
            send_backstop_at: None,
            backstop_list: Vec::new(),
        })
    }

    fn register(&mut self, fd: OwnedFd, kind: FdKind) -> io::Result<MioFd> {
        debug_assert!(!self.drained, "register after drain (contract 8)");
        if self.open >= self.limits.max_fds {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        let sock = match kind {
            FdKind::Stream => {
                let std = std::net::TcpStream::from(fd);
                std.set_nonblocking(true)?;
                set_nosigpipe(std.as_raw_fd());
                Sock::Stream(mio::net::TcpStream::from_std(std))
            }
            FdKind::Datagram => {
                let std = std::net::UdpSocket::from(fd);
                std.set_nonblocking(true)?;
                Sock::Datagram(mio::net::UdpSocket::from_std(std))
            }
            FdKind::File => {
                #[cfg(all(target_os = "hermit", feature = "ringkern"))]
                let ring = self.ring.is_some() && KernelRing::takes(fd.as_raw_fd());
                #[cfg(not(all(target_os = "hermit", feature = "ringkern")))]
                let ring = false;
                Sock::File { fd, ring }
            }
        };
        let slot = match self.free.pop() {
            Some(slot) => slot,
            None => {
                self.slots.push(Slot::default());
                (self.slots.len() - 1) as u32
            }
        };
        let s = &mut self.slots[slot as usize];
        s.sock = Some(sock);
        s.readable = true;
        s.writable = true;
        self.open += 1;
        Ok(MioFd {
            slot,
            generation: s.generation,
        })
    }

    /// True for a block device on Hermit with the `ringkern` feature and a
    /// completion ring; false everywhere else.
    fn file_ops(&mut self, fd: MioFd) -> bool {
        self.live_slot(fd).is_some_and(|slot| {
            matches!(self.slots[slot].sock, Some(Sock::File { ring: true, .. }))
        })
    }

    /// [`Caps::RECV_DONTWAIT`], plus [`Caps::READ_CLOSED`] outside the poll
    /// selector and [`Caps::FILE_OPS`] with Ringkern's completion ring.
    fn caps(&self) -> Caps {
        // Under the poll selector, interest in reading is armed only while a
        // receive waits, and polling for it with bytes waiting would return
        // at once each time, so nothing would report the end.
        let base = if MIO_POLL_SELECTOR {
            Caps::RECV_DONTWAIT
        } else {
            Caps::READ_CLOSED.union(Caps::RECV_DONTWAIT)
        };
        #[cfg(all(target_os = "hermit", feature = "ringkern"))]
        if self.ring.is_some() {
            return Caps::FILE_OPS.union(base);
        }
        base
    }

    unsafe fn submit(&mut self, op: Op<MioFd>, user_data: u64) -> io::Result<()> {
        debug_assert!(!self.drained, "submit after drain (contract 8)");
        if self.in_flight >= self.limits.max_in_flight {
            return Err(io::Error::other("in-flight operation limit exceeded"));
        }
        self.in_flight += 1;
        let Some(fd) = op.fd() else {
            self.complete(user_data, -libc::EINVAL);
            return Ok(());
        };
        let Some(slot) = self.live_slot(fd) else {
            self.complete(user_data, -libc::EBADF);
            return Ok(());
        };
        let s = &mut self.slots[slot];
        if s.close.is_some() {
            // The descriptor is not used after its `Close`.
            self.complete(user_data, -libc::EBADF);
            return Ok(());
        }
        let stream = matches!(s.sock, Some(Sock::Stream(_)));
        let datagram = matches!(s.sock, Some(Sock::Datagram(..)));
        let mut total = 0;
        let recv_side = match op {
            Op::Close { reset, .. } => {
                s.close = Some((user_data, reset));
                self.mark_dirty(slot);
                return Ok(());
            }
            Op::Recv { .. } | Op::Hangup { .. } if stream => true,
            Op::RecvDontWait { buf, len, .. } if stream => {
                let result = if let Some(staged) = s.staged.as_mut() {
                    let n = (len as usize).min(staged.end - staged.start);
                    // SAFETY: `submit`'s caller keeps `buf..buf+len` valid
                    // and unaliased until this completion is returned, and
                    // `n <= len`.
                    unsafe {
                        std::ptr::copy_nonoverlapping(staged.buf[staged.start..].as_ptr(), buf, n);
                    }
                    staged.start += n;
                    if staged.start == staged.end {
                        s.staged = None;
                    }
                    n as i32
                } else {
                    let raw = s.sock.as_ref().map_or(-1, Sock::raw);
                    loop {
                        // SAFETY: `submit`'s caller keeps `buf..buf+len` valid
                        // and unaliased until this completion is returned.
                        let r = unsafe { libc::recv(raw, buf.cast(), len as usize, 0) };
                        if r > 0 {
                            break r as i32;
                        }
                        let e = if r == 0 { 0 } else { errno() };
                        if e == libc::EINTR {
                            continue;
                        }
                        if would_block(e) {
                            s.readable = false;
                            break match s.pending_error.take() {
                                Some(stored) => -stored,
                                None => -libc::EAGAIN,
                            };
                        }
                        s.read_closed = true;
                        break if e == 0 {
                            match s.pending_error.take() {
                                Some(stored) => -stored,
                                None => 0,
                            }
                        } else {
                            s.pending_error = None;
                            -e
                        };
                    }
                };
                if s.read_closed
                    && let Some(ud) = s.read_closed_op.take()
                {
                    self.complete(ud, 0);
                }
                self.complete(user_data, result);
                return Ok(());
            }
            Op::Cancel { target, .. } if stream => {
                let pos = s.recv.iter().position(|p| {
                    p.user_data == target && matches!(p.op, Op::Recv { .. } | Op::Hangup { .. })
                });
                match pos {
                    Some(idx) => {
                        s.recv.remove(idx);
                        self.complete(target, -libc::ECANCELED);
                        self.complete(user_data, 0);
                    }
                    None => self.complete(user_data, -libc::ENOENT),
                }
                return Ok(());
            }
            Op::RecvFrom { .. } if datagram => true,
            Op::Send { len, .. } if stream => {
                total = len as usize;
                false
            }
            Op::SendV { iov, iovcnt, .. } if stream => {
                // SAFETY: the iovec array is valid from `submit` on.
                let iovs = unsafe { std::slice::from_raw_parts(iov, iovcnt as usize) };
                total = iovs.iter().map(|v| v.iov_len).sum();
                false
            }
            Op::Writable { .. } | Op::ShutdownWrite { .. } | Op::Connect { .. } if stream => false,
            Op::SockOpt { level, name, .. } if stream || datagram => {
                let fd = s.sock.as_ref().map_or(-1, Sock::raw);
                let result = get_int_opt(fd, level, name);
                self.complete(user_data, result);
                return Ok(());
            }
            Op::SetSockOpt {
                level, name, value, ..
            } if stream || datagram => {
                let fd = s.sock.as_ref().map_or(-1, Sock::raw);
                let result = set_u64_opt(fd, level, name, value);
                self.complete(user_data, result);
                return Ok(());
            }
            Op::ReadClosed { .. } if stream && !MIO_POLL_SELECTOR => {
                if s.read_closed_op.is_some() {
                    self.complete(user_data, -libc::EBUSY);
                    return Ok(());
                }
                s.read_closed_op = Some(user_data);
                // `advance` completes it if the end has already arrived.
                self.mark_dirty(slot);
                return Ok(());
            }
            Op::Read { .. } | Op::Write { .. } | Op::Fsync { .. } => {
                #[cfg(all(target_os = "hermit", feature = "ringkern"))]
                if self.submit_ring(slot, op, user_data) {
                    return Ok(());
                }
                self.complete(user_data, -libc::EOPNOTSUPP);
                return Ok(());
            }
            _ => {
                self.complete(user_data, -libc::EINVAL);
                return Ok(());
            }
        };
        let p = Pending {
            user_data,
            op,
            progress: 0,
            total,
            reported: 0,
            posted: false,
            waited: false,
        };
        if recv_side {
            s.recv.push_back(p);
        } else {
            s.send.push_back(p);
        }
        self.mark_dirty(slot);
        Ok(())
    }

    fn try_send_to(
        &mut self,
        fd: MioFd,
        data: &[u8],
        peer: &SocketAddr,
        connected: bool,
    ) -> io::Result<usize> {
        let slot = self
            .live_slot(fd)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
        let Some(Sock::Datagram(sock)) = &self.slots[slot].sock else {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        };
        send_datagram(sock.as_raw_fd(), data, peer, connected)
    }

    /// Completions that the operations started here produce at once (a send
    /// to a socket with room) are returned without a poll for events, unless
    /// the previous `wait` returned that way too: a worker that submits on
    /// every pass still polls on every other one.
    fn wait(&mut self, out: &mut Vec<Completion>, timeout: Option<Duration>) -> io::Result<()> {
        debug_assert!(!self.drained, "wait after drain (contract 8)");
        self.advance_dirty();
        if !self.ready.is_empty() && !self.skipped_poll {
            self.skipped_poll = true;
            self.collect(out);
            return Ok(());
        }
        self.skipped_poll = false;
        // A wake made since the last poll may have been erased from the
        // notify descriptor by the reregisters in `advance_dirty` (see
        // `MioWaker`), so the flag decides. This is the last step before
        // the poll: nothing between here and `poll_events` registers.
        let woken = self.woken.swap(false, Ordering::AcqRel);
        self.notified |= woken;
        let timeout = if self.ready.is_empty() && !woken {
            self.bound_by_backstop(timeout)
        } else {
            Some(Duration::ZERO)
        };
        self.poll_events(timeout)?;
        // A wake whose flag this swap clears was made before this `wait`
        // returns, which satisfies `Wake`; the acquire makes the waker's
        // earlier writes visible to the caller. A wake after this swap leaves
        // the flag set for the next wait.
        self.notified |= self.woken.swap(false, Ordering::AcqRel);
        self.run_send_backstop();
        self.advance_dirty();
        self.collect(out);
        Ok(())
    }

    fn poll(&mut self, out: &mut Vec<Completion>) -> io::Result<()> {
        debug_assert!(!self.drained, "poll after drain (contract 8)");
        self.advance_dirty();
        self.poll_events(Some(Duration::ZERO))?;
        self.run_send_backstop();
        self.advance_dirty();
        self.collect(out);
        Ok(())
    }

    fn take_woken(&mut self) -> bool {
        std::mem::take(&mut self.notified)
    }

    fn waker(&self) -> MioWaker {
        MioWaker {
            waker: self.waker.clone(),
            woken: self.woken.clone(),
        }
    }

    /// Cancels every pending operation, `Close` included, with
    /// `-ECANCELED`. A pending `Close` with `reset` sets `SO_LINGER {1, 0}`
    /// on its stream first, so the close at drop resets the peer. Socket
    /// operations make their system calls only inside `wait` and `poll`, so
    /// after `drain` they read and write no driver memory. File operations in
    /// Ringkern's completion ring cannot be cancelled: `drain` reaps them
    /// until `deadline` and returns how many are left, whose buffers the
    /// kernel can still use. The descriptors are closed when the backend is
    /// dropped.
    fn drain(&mut self, out: &mut Vec<Completion>, deadline: Instant) -> io::Result<usize> {
        self.drained = true;
        let mut closes = Vec::new();
        let mut cancelled = Vec::new();
        for s in &mut self.slots {
            cancelled.extend(
                s.recv
                    .drain(..)
                    .chain(s.send.drain(..))
                    .map(|p| p.user_data)
                    .chain(s.read_closed_op.take()),
            );
            if let Some((ud, reset)) = s.close.take() {
                // The descriptor closes when the backend drops; with the
                // linger set, that close resets the peer.
                if reset && let Some(Sock::Stream(st)) = &s.sock {
                    set_linger_zero(st.as_raw_fd());
                }
                closes.push(ud);
            }
        }
        for ud in cancelled.into_iter().chain(closes) {
            self.complete(ud, -libc::ECANCELED);
        }
        let outstanding = self.drain_ring(deadline);
        self.collect(out);
        Ok(outstanding)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::os::fd::FromRawFd;

    use super::*;
    use crate::backend::completion_backend::contract::{Harness, PeerState};

    const DEADLINE: Duration = Duration::from_secs(10);
    const PROMPT: Duration = Duration::from_secs(5);

    /// The far end of a socket registered with the backend.
    pub(crate) enum MioPeer {
        /// `None` once the peer has reset the connection.
        Stream(Option<TcpStream>),
        Datagram {
            sock: UdpSocket,
            to: SocketAddr,
        },
    }

    impl MioPeer {
        fn stream(&mut self) -> &mut TcpStream {
            match self {
                MioPeer::Stream(Some(s)) => s,
                _ => panic!("not an open stream peer"),
            }
        }
    }

    /// Runs the contract suite over loopback sockets on the backend its
    /// `setup` function makes: [`MioBackend`] here, and `UringBackend` in
    /// the `ringline_uring_backend` build. A stream's send buffer and its
    /// peer's receive buffer are [`HARNESS_BUFFER`] (Linux doubles both),
    /// set before the handshake as in [`small_buffered_pair`], so that
    /// [`UNSENDABLE_LEN`] fills them.
    pub(crate) struct LoopbackHarness<B> {
        listener: TcpListener,
        /// The connections that keep each `refusing` port in use.
        held: Vec<(TcpStream, TcpStream)>,
        setup: fn(&Limits) -> io::Result<B>,
    }

    /// The loopback harness on [`MioBackend`].
    pub(crate) type MioHarness = LoopbackHarness<MioBackend>;

    impl<B> LoopbackHarness<B> {
        /// A harness whose backends `setup` makes.
        pub(crate) fn with_setup(setup: fn(&Limits) -> io::Result<B>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            set_int_opt(
                listener.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                HARNESS_BUFFER,
            );
            LoopbackHarness {
                listener,
                held: Vec::new(),
                setup,
            }
        }
    }

    impl LoopbackHarness<MioBackend> {
        pub(crate) fn new() -> MioHarness {
            LoopbackHarness::with_setup(MioBackend::setup)
        }

        /// A harness whose backends stage `Hangup`'s bytes, as on Hermit.
        pub(crate) fn staging() -> MioHarness {
            LoopbackHarness::with_setup(|limits| {
                let mut b = MioBackend::setup(limits)?;
                b.stage_hangups();
                Ok(b)
            })
        }
    }

    /// The send buffer of a [`MioHarness`] stream and the receive buffer of
    /// its peer.
    const HARNESS_BUFFER: libc::c_int = 16 * 1024;

    /// [`Harness::unsendable_len`] for [`MioHarness`]: far more than the
    /// send buffer and the peer's receive buffer hold together, after the
    /// kernel doubles each [`HARNESS_BUFFER`]. A few hundred KiB fill them
    /// (`small_buffered_pair`).
    const UNSENDABLE_LEN: usize = 4 << 20;

    fn sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, u32) {
        // SAFETY: plain data.
        let mut s: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = crate::backend::socket_addr_to_sockaddr(addr, &mut s);
        (s, len)
    }

    /// A new IPv4 stream socket that is neither bound nor connected.
    fn tcp_socket() -> OwnedFd {
        // SAFETY: a new socket, owned by the returned `OwnedFd`.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
        // SAFETY: `fd` is the new socket and nothing else owns it.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    fn set_int_opt(fd: RawFd, level: libc::c_int, name: libc::c_int, value: libc::c_int) {
        // SAFETY: `value` outlives the call.
        let r = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                (&raw const value).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(r, 0, "setsockopt: {}", io::Error::last_os_error());
    }

    /// A loopback port that refuses connections, held by the client end of
    /// an established loopback connection; copied from `refusing_port` in
    /// `ringline/tests/common/mod.rs`, which a unit test cannot import.
    /// Nothing listens on it, and the port stays in use while the returned
    /// streams live, so a port-0 bind is never given it. A bound socket that
    /// never listens does not work: macOS drops a SYN to it instead of
    /// refusing. The client end is bound to `127.0.0.1:0` before it
    /// connects, so that Linux cannot pick the port as the source port of a
    /// later connect to it, which would connect to itself.
    fn refusing_port() -> ((TcpStream, TcpStream), u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = tcp_socket();
        let raw = fd.as_raw_fd();
        let (local, llen) = sockaddr(SocketAddr::from(([127, 0, 0, 1], 0)));
        let (remote, rlen) = sockaddr(listener.local_addr().unwrap());
        // SAFETY: both addresses are valid for their lengths.
        unsafe {
            assert_eq!(libc::bind(raw, (&raw const local).cast(), llen), 0);
            assert_eq!(libc::connect(raw, (&raw const remote).cast(), rlen), 0);
        }
        let client = TcpStream::from(fd);
        let (server, _) = listener.accept().unwrap();
        let port = client.local_addr().unwrap().port();
        ((client, server), port)
    }

    impl<B: CompletionBackend> Harness for LoopbackHarness<B> {
        type B = B;
        type Peer = MioPeer;

        fn limits(&self) -> Limits {
            Limits {
                max_fds: 64,
                max_in_flight: 64,
                max_file_ops: 0,
            }
        }

        fn setup(&mut self) -> B {
            (self.setup)(&self.limits()).unwrap()
        }

        fn full_stream(&mut self, b: &mut B) -> (B::Fd, MioPeer) {
            let client = tcp_socket();
            set_int_opt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                HARNESS_BUFFER,
            );
            let (to, len) = sockaddr(self.listener.local_addr().unwrap());
            // SAFETY: `to` is valid for `len` bytes.
            let r = unsafe { libc::connect(client.as_raw_fd(), (&raw const to).cast(), len) };
            assert_eq!(r, 0, "connect: {}", io::Error::last_os_error());
            let (server, _) = self.listener.accept().unwrap();
            server.set_nonblocking(true).unwrap();
            // Fill it before it is registered (contract 6 covers registered
            // descriptors). Non-blocking, since macOS blocks a `MSG_DONTWAIT`
            // send on a blocking socket.
            // SAFETY: fcntl on a descriptor this function owns.
            unsafe {
                let fl = libc::fcntl(client.as_raw_fd(), libc::F_GETFL);
                libc::fcntl(client.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
            crate::backend::completion_backend::contract::fill_send_buffer(client.as_raw_fd());
            let fd = b.register(client, FdKind::Stream).unwrap();
            (fd, MioPeer::Stream(Some(server)))
        }

        fn stream(&mut self, b: &mut B) -> (B::Fd, MioPeer) {
            let client = tcp_socket();
            set_int_opt(
                client.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                HARNESS_BUFFER,
            );
            let (to, len) = sockaddr(self.listener.local_addr().unwrap());
            // SAFETY: `to` is valid for `len` bytes.
            let r = unsafe { libc::connect(client.as_raw_fd(), (&raw const to).cast(), len) };
            assert_eq!(r, 0, "connect: {}", io::Error::last_os_error());
            let (server, _) = self.listener.accept().unwrap();
            server.set_nonblocking(true).unwrap();
            let fd = b.register(client, FdKind::Stream).unwrap();
            (fd, MioPeer::Stream(Some(server)))
        }

        fn unconnected(&mut self, b: &mut B) -> (B::Fd, libc::sockaddr_storage, u32) {
            let fd = b.register(tcp_socket(), FdKind::Stream).unwrap();
            let (addr, len) = sockaddr(self.listener.local_addr().unwrap());
            (fd, addr, len)
        }

        fn accept(&mut self, _b: &mut B, _fd: B::Fd) -> MioPeer {
            let (server, _) = self.listener.accept().unwrap();
            server.set_nonblocking(true).unwrap();
            MioPeer::Stream(Some(server))
        }

        fn refusing(&mut self, b: &mut B) -> (B::Fd, libc::sockaddr_storage, u32) {
            let (held, port) = refusing_port();
            self.held.push(held);
            let fd = b.register(tcp_socket(), FdKind::Stream).unwrap();
            let (addr, len) = sockaddr(SocketAddr::from(([127, 0, 0, 1], port)));
            (fd, addr, len)
        }

        fn datagram(&mut self, b: &mut B) -> (B::Fd, MioPeer, SocketAddr) {
            let mine = UdpSocket::bind("127.0.0.1:0").unwrap();
            let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
            peer.set_nonblocking(true).unwrap();
            let to = mine.local_addr().unwrap();
            let peer_addr = peer.local_addr().unwrap();
            let fd = b.register(mine.into(), FdKind::Datagram).unwrap();
            (fd, MioPeer::Datagram { sock: peer, to }, peer_addr)
        }

        fn peer_write(&mut self, _b: &mut B, p: &mut MioPeer, data: &[u8]) {
            let s = p.stream();
            let end = Instant::now() + DEADLINE;
            let mut off = 0;
            while off < data.len() {
                match s.write(&data[off..]) {
                    Ok(n) => off += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < end, "the peer could not write");
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("peer write: {e}"),
                }
            }
        }

        fn peer_close(&mut self, _b: &mut B, p: &mut MioPeer) {
            p.stream().shutdown(std::net::Shutdown::Write).unwrap();
        }

        fn peer_reset(&mut self, _b: &mut B, p: &mut MioPeer) {
            set_linger_zero(p.stream().as_raw_fd());
            *p = MioPeer::Stream(None);
        }

        fn peer_read(&mut self, _b: &mut B, p: &mut MioPeer, out: &mut Vec<u8>) -> PeerState {
            let s = p.stream();
            let mut buf = [0u8; 64 * 1024];
            loop {
                match s.read(&mut buf) {
                    Ok(0) => return PeerState::Eof,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return PeerState::Open,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                        return PeerState::Reset;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => panic!("peer read: {e}"),
                }
            }
        }

        fn peer_send_datagram(&mut self, _b: &mut B, p: &mut MioPeer, data: &[u8]) {
            let MioPeer::Datagram { sock, to } = p else {
                panic!("not a datagram peer");
            };
            assert_eq!(sock.send_to(data, *to).unwrap(), data.len());
        }

        fn peer_recv_datagram(&mut self, _b: &mut B, p: &mut MioPeer) -> Option<Vec<u8>> {
            let MioPeer::Datagram { sock, .. } = p else {
                panic!("not a datagram peer");
            };
            let mut buf = [0u8; 2048];
            match sock.recv_from(&mut buf) {
                Ok((n, _)) => Some(buf[..n].to_vec()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
                Err(e) => panic!("peer recv: {e}"),
            }
        }

        fn unsendable_len(&self) -> usize {
            UNSENDABLE_LEN
        }
    }

    contract_tests!(loopback, MioHarness::new());
    contract_tests!(loopback_staging, MioHarness::staging());

    fn limits() -> Limits {
        Limits {
            max_fds: 8,
            max_in_flight: 8,
            max_file_ops: 0,
        }
    }

    /// A final completion for `user_data`: not a progress completion.
    fn is_final(c: &Completion, user_data: u64) -> bool {
        c.user_data == user_data && c.flags & F_PROGRESS == 0
    }

    fn has(out: &[Completion], user_data: u64) -> bool {
        out.iter().any(|c| is_final(c, user_data))
    }

    /// The one final completion for `user_data`.
    fn last(out: &[Completion], user_data: u64) -> Completion {
        let all: Vec<_> = out.iter().filter(|c| is_final(c, user_data)).collect();
        assert_eq!(all.len(), 1, "user_data {user_data} in {out:?}");
        *all[0]
    }

    fn result(out: &[Completion], user_data: u64) -> i32 {
        last(out, user_data).result
    }

    fn flags(out: &[Completion], user_data: u64) -> u32 {
        last(out, user_data).flags
    }

    fn position(out: &[Completion], user_data: u64) -> usize {
        out.iter().position(|c| is_final(c, user_data)).unwrap()
    }

    /// The progress completions in `out`, all for `user_data`, carry
    /// `F_WAITED`, increase, and stay below `len`. Returns how many there
    /// are.
    fn progress_only(out: &[Completion], user_data: u64, len: usize) -> usize {
        let mut last = 0;
        for c in out.iter().filter(|c| c.flags & F_PROGRESS != 0) {
            assert_eq!(c.user_data, user_data, "{out:?}");
            assert_eq!(c.flags, F_PROGRESS | F_WAITED, "{out:?}");
            assert!(c.result > last && (c.result as usize) < len, "{out:?}");
            last = c.result;
        }
        out.iter().filter(|c| c.flags & F_PROGRESS != 0).count()
    }

    /// Wait until `done(out)`, calling `pump` after each wait.
    fn wait_until(
        b: &mut MioBackend,
        out: &mut Vec<Completion>,
        mut pump: impl FnMut(),
        done: impl Fn(&[Completion]) -> bool,
    ) {
        let end = Instant::now() + DEADLINE;
        while !done(out) {
            assert!(Instant::now() < end, "timed out; completions: {out:?}");
            b.wait(out, Some(Duration::from_millis(10))).unwrap();
            pump();
        }
    }

    fn finish(mut b: MioBackend, out: &mut Vec<Completion>) {
        assert_eq!(b.drain(out, Instant::now() + PROMPT).unwrap(), 0);
    }

    /// A loopback connection whose client send buffer and server receive
    /// buffer are 16 KiB (Linux doubles both), so that a few hundred KiB
    /// fill them. Returns the blocking client and server ends.
    ///
    /// The sizes are set before the handshake: on the client before
    /// `connect`, and on the listener, whose receive buffer the accepted
    /// socket inherits and whose size sets the window it advertises. Linux
    /// does not shrink a window it has advertised, so a receive buffer
    /// shrunk after the handshake leaves the sender with a segment size
    /// sized to the first window, larger than the window the receiver
    /// offers afterwards, so it waits on its persist timer, and the
    /// receiver drops what it had already accepted.
    fn small_buffered_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        set_int_opt(
            listener.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            16 * 1024,
        );
        let fd = tcp_socket();
        set_int_opt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, 16 * 1024);
        let (to, len) = sockaddr(listener.local_addr().unwrap());
        // SAFETY: `to` is valid for `len` bytes.
        let r = unsafe { libc::connect(fd.as_raw_fd(), (&raw const to).cast(), len) };
        assert_eq!(r, 0, "connect: {}", io::Error::last_os_error());
        let (server, _) = listener.accept().unwrap();
        (TcpStream::from(fd), server)
    }

    /// [`small_buffered_pair`] with the client registered with `b`.
    fn small_buffered_stream(b: &mut MioBackend) -> (MioFd, TcpStream) {
        let (client, server) = small_buffered_pair();
        let fd = b.register(client.into(), FdKind::Stream).unwrap();
        (fd, server)
    }

    /// A staging `Hangup` (Hermit's path) reads the waiting bytes into the
    /// descriptor's staging buffer and completes with 1; the next `Recv`
    /// returns those bytes alone, without reading what arrived since, and
    /// the one after it reads the socket.
    #[test]
    fn a_staging_hangup_holds_the_bytes_for_the_next_recv() {
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        b.stage_hangups();
        let mut h = MioHarness::new();
        let (fd, mut peer) = h.stream(&mut b);
        peer.stream().write_all(b"abc").unwrap();
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Hangup { fd }, 1).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert_eq!(result(&out, 1), 1);
        assert!(
            b.slots[fd.slot as usize].staged.is_some(),
            "the bytes are staged"
        );
        peer.stream().write_all(b"def").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let mut buf = [0u8; 16];
        // SAFETY: `buf` outlives the backend, which is drained below.
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 16,
                },
                2,
            )
            .unwrap()
        };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        assert_eq!(result(&out, 2), 3);
        assert_eq!(&buf[..3], b"abc");
        assert!(
            b.slots[fd.slot as usize].staged.is_none(),
            "the buffer is freed"
        );
        // SAFETY: as above.
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 16,
                },
                3,
            )
            .unwrap()
        };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 3));
        assert_eq!(result(&out, 3), 3);
        assert_eq!(&buf[..3], b"def");
        finish(b, &mut out);
    }

    /// Submit a `Recv` of `len` bytes into `buf` and wait for it.
    fn recv_now(
        b: &mut MioBackend,
        out: &mut Vec<Completion>,
        fd: MioFd,
        buf: &mut [u8],
        len: u32,
        user_data: u64,
    ) -> i32 {
        // SAFETY: `buf` outlives the wait for the completion below.
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len,
                },
                user_data,
            )
            .unwrap()
        };
        wait_until(b, out, || {}, |o| has(o, user_data));
        result(out, user_data)
    }

    /// A `Recv` shorter than the staged bytes leaves the rest staged; a
    /// `Hangup` then completes with 1 without reading the socket, so bytes
    /// that arrived since stay behind the staged ones.
    #[test]
    fn staged_bytes_survive_a_short_recv_and_a_hangup() {
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        b.stage_hangups();
        let mut h = MioHarness::new();
        let (fd, mut peer) = h.stream(&mut b);
        peer.stream().write_all(b"0123456789").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Hangup { fd }, 1).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert_eq!(result(&out, 1), 1);
        let mut buf = [0u8; 16];
        assert_eq!(recv_now(&mut b, &mut out, fd, &mut buf, 4, 2), 4);
        assert_eq!(&buf[..4], b"0123");
        peer.stream().write_all(b"ABCDEF").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        // SAFETY: as above.
        unsafe { b.submit(Op::Hangup { fd }, 3).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 3));
        assert_eq!(result(&out, 3), 1);
        assert!(b.slots[fd.slot as usize].staged.is_some());
        assert_eq!(recv_now(&mut b, &mut out, fd, &mut buf, 16, 4), 6);
        assert_eq!(&buf[..6], b"456789");
        assert_eq!(recv_now(&mut b, &mut out, fd, &mut buf, 16, 5), 6);
        assert_eq!(&buf[..6], b"ABCDEF");
        finish(b, &mut out);
    }

    /// Bytes staged on a descriptor go with its `Close`: the next stream
    /// registered in the same slot receives only its own bytes.
    #[test]
    fn staged_bytes_do_not_reach_the_slots_next_descriptor() {
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        b.stage_hangups();
        let mut h = MioHarness::new();
        let (fd, mut peer) = h.stream(&mut b);
        peer.stream().write_all(b"old bytes").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        // SAFETY: the operations name no memory.
        unsafe { b.submit(Op::Hangup { fd }, 1).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert!(b.slots[fd.slot as usize].staged.is_some());
        unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        let (next, mut next_peer) = h.stream(&mut b);
        assert_eq!(next.slot, fd.slot, "the slot is reused");
        next_peer.stream().write_all(b"new").unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(recv_now(&mut b, &mut out, next, &mut buf, 16, 3), 3);
        assert_eq!(&buf[..3], b"new");
        finish(b, &mut out);
    }

    /// A graceful `Close` of a stream whose send buffer holds bytes the peer
    /// has not read completes at once: the close does not wait for them.
    /// Only Linux can fail this: macOS returns from a non-blocking
    /// socket's `close` at once even with a linger time set.
    #[test]
    fn close_with_unsent_bytes_completes_at_once() {
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (client, _server) = small_buffered_pair();
        let raw = client.as_raw_fd();
        let fd = b.register(client.into(), FdKind::Stream).unwrap();
        // Fill both buffers; the peer never reads.
        let chunk = [5u8; 4096];
        let mut written = 0;
        loop {
            let iov = [libc::iovec {
                iov_base: chunk.as_ptr() as *mut libc::c_void,
                iov_len: chunk.len(),
            }];
            let r = write_iovecs(raw, &iov);
            if r < 0 {
                assert!(would_block(errno()), "{}", io::Error::last_os_error());
                break;
            }
            written += r as usize;
        }
        assert!(written > 0);
        let start = Instant::now();
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 1).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert_eq!(result(&out, 1), 0);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "the close took {:?}",
            start.elapsed()
        );
        finish(b, &mut out);
    }

    /// Contract 4 against a peer that stops reading: the `Send` stays
    /// pending while the socket is full, after reporting the bytes it wrote
    /// with `F_PROGRESS`, and once the peer reads, completes with its full
    /// length and every byte in order, carrying `F_WAITED`.
    #[test]
    fn a_send_to_a_peer_that_does_not_read_waits_and_is_never_short() {
        let data: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (fd, mut server) = small_buffered_stream(&mut b);
        // SAFETY: `data` outlives the backend, which is drained below.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: data.as_ptr(),
                    len: data.len() as u32,
                },
                1,
            )
            .unwrap();
        }
        // 4 MiB does not fit in the two buffers, so the send must wait. The
        // number of waits bounds the check from above; their duration is
        // not asserted.
        for _ in 0..10 {
            b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        }
        assert!(!has(&out, 1), "completed against a full socket: {out:?}");
        assert!(
            progress_only(&out, 1, data.len()) >= 1,
            "no progress before the wait: {out:?}"
        );
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            server.read_to_end(&mut got).unwrap();
            got
        });
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert_eq!(result(&out, 1), data.len() as i32);
        assert_eq!(flags(&out, 1), F_WAITED, "the send found the socket full");
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        let got = reader.join().unwrap();
        assert_eq!(got.len(), data.len());
        assert!(got == data, "the peer's bytes differ from the send");
        finish(b, &mut out);
    }

    /// A `Send` the socket takes whole completes without `F_WAITED`.
    #[test]
    fn a_send_the_socket_takes_whole_carries_no_f_waited() {
        let data = [9u8; 64];
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (fd, mut server) = small_buffered_stream(&mut b);
        // SAFETY: `data` outlives the backend, which is drained below.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: data.as_ptr(),
                    len: data.len() as u32,
                },
                1,
            )
            .unwrap();
        }
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert_eq!(result(&out, 1), data.len() as i32);
        assert_eq!(flags(&out, 1), 0);
        let mut got = [0u8; 64];
        server.read_exact(&mut got).unwrap();
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        finish(b, &mut out);
    }

    /// A `Send` waiting for room keeps waiting after the peer half-closes,
    /// and completes once the peer reads. A `Recv` armed at the half-close
    /// returns 0. On macOS, poll(2) reports `POLLHUP` for the half-close
    /// while POLLIN is polled, after which mio's poll selector has dropped
    /// the descriptor and the backend must register it again for the
    /// `Send`.
    #[test]
    fn a_send_waiting_for_room_survives_the_peers_half_close() {
        let data = vec![3u8; 4 * 1024 * 1024];
        let mut rbuf = [0u8; 16];
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (fd, mut server) = small_buffered_stream(&mut b);
        // SAFETY: `data` and `rbuf` outlive the backend.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: data.as_ptr(),
                    len: data.len() as u32,
                },
                1,
            )
            .unwrap();
            b.submit(
                Op::Recv {
                    fd,
                    buf: rbuf.as_mut_ptr(),
                    len: 16,
                },
                3,
            )
            .unwrap();
        }
        for _ in 0..5 {
            b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        }
        progress_only(&out, 1, data.len());
        server.shutdown(std::net::Shutdown::Write).unwrap();
        wait_until(&mut b, &mut out, || {}, |o| has(o, 3));
        assert_eq!(result(&out, 3), 0, "the Recv did not see the FIN");
        for _ in 0..5 {
            b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        }
        assert!(!has(&out, 1), "{out:?}");
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            server.read_to_end(&mut got).unwrap();
            got.len()
        });
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert_eq!(result(&out, 1), data.len() as i32);
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        assert_eq!(reader.join().unwrap(), data.len());
        finish(b, &mut out);
    }

    /// A `Send` waiting for room bounds `wait` by the send backstop: a wait
    /// with a 5 s timeout returns about [`SEND_BACKSTOP_INTERVAL`] after the
    /// send stopped, and again one interval later, since a retry that finds
    /// the socket still full sets the next deadline. The retry takes no byte
    /// and so posts no completion.
    #[test]
    fn a_send_waiting_for_room_bounds_the_wait_by_the_backstop() {
        let data = vec![5u8; 8 * 1024 * 1024];
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        // A Unix-domain pair: its room changes only when the peer reads,
        // which this one never does.
        let (ours, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let fd = b.register(OwnedFd::from(ours), FdKind::Stream).unwrap();
        // SAFETY: `data` outlives the backend, which is drained below.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: data.as_ptr(),
                    len: data.len() as u32,
                },
                1,
            )
            .unwrap();
        }
        for _ in 0..5 {
            b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        }
        assert!(!has(&out, 1), "completed against a full socket: {out:?}");
        let seen = out.len();
        for round in 0..2 {
            let start = Instant::now();
            b.wait(&mut out, Some(Duration::from_secs(5))).unwrap();
            let waited = start.elapsed();
            assert!(
                waited < SEND_BACKSTOP_INTERVAL + Duration::from_millis(1500),
                "the wait ran {waited:?}, past the backstop"
            );
            // The retry that ended the first wait set the next deadline a
            // whole interval (1 s) ahead, so the second wait sleeps until it.
            if round == 1 {
                assert!(
                    waited >= Duration::from_millis(500),
                    "the wait ran {waited:?}, short of the backstop interval"
                );
            }
        }
        assert_eq!(out.len(), seen, "a retry that took nothing posted: {out:?}");
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        finish(b, &mut out);
    }

    /// The backstop list holds a slot while its send waits for room, once,
    /// and is empty after the send completes and the backstop runs.
    #[test]
    fn the_backstop_list_holds_only_waiting_slots() {
        let data = vec![5u8; 8 * 1024 * 1024];
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (ours, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let (idle, _idle_peer) = std::os::unix::net::UnixStream::pair().unwrap();
        idle.set_nonblocking(true).unwrap();
        let _idle_fd = b.register(OwnedFd::from(idle), FdKind::Stream).unwrap();
        let fd = b.register(OwnedFd::from(ours), FdKind::Stream).unwrap();
        assert!(b.backstop_list.is_empty());
        // SAFETY: `data` outlives the backend, which is drained below.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: data.as_ptr(),
                    len: data.len() as u32,
                },
                1,
            )
            .unwrap();
        }
        for _ in 0..5 {
            b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        }
        assert_eq!(b.backstop_list.len(), 1, "only the waiting slot is listed");
        // A second stop before the backstop runs: the retry gets `EAGAIN`
        // again, and the slot stays listed once.
        let i = fd.slot as usize;
        b.slots[i].writable = true;
        b.mark_dirty(i);
        b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        assert!(!b.slots[i].writable, "the retry did not stop for room");
        assert_eq!(
            b.backstop_list.len(),
            1,
            "a second stop listed the slot twice"
        );
        // Still waiting after a backstop run: the walk ran (it moved the
        // deadline), and the retry listed the slot once.
        let before = b.send_backstop_at.expect("a deadline is set");
        let end = Instant::now() + Duration::from_secs(5);
        while b.send_backstop_at == Some(before) && Instant::now() < end {
            b.wait(&mut out, Some(Duration::from_secs(5))).unwrap();
        }
        assert!(b.send_backstop_at.expect("a deadline is set") > before);
        assert_eq!(b.backstop_list.len(), 1);
        // Drain the peer so the send completes.
        peer.set_nonblocking(true).unwrap();
        let mut sink = vec![0u8; 1 << 20];
        let end = Instant::now() + Duration::from_secs(20);
        while !has(&out, 1) && Instant::now() < end {
            loop {
                match std::io::Read::read(&mut &peer, &mut sink) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            b.wait(&mut out, Some(Duration::from_millis(20))).unwrap();
        }
        assert!(has(&out, 1), "send did not complete");
        // The backstop runs once more and drops the finished slot.
        b.send_backstop_at = Some(Instant::now());
        b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        assert!(b.backstop_list.is_empty(), "{:?}", b.backstop_list);
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        finish(b, &mut out);
    }

    /// On Linux a Unix-domain peer's `shutdown(SHUT_RD)` makes every write
    /// fail with `EPIPE` and reports no event to the writer, so only the
    /// send backstop ends a `Send` waiting for room. (macOS returns `EAGAIN`
    /// to the write until the peer closes.)
    #[test]
    #[cfg(target_os = "linux")]
    fn a_unix_peers_shut_rd_fails_a_waiting_send_through_the_backstop() {
        let data = vec![6u8; 8 * 1024 * 1024];
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (ours, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let fd = b.register(OwnedFd::from(ours), FdKind::Stream).unwrap();
        // SAFETY: `data` outlives the backend, which is drained below.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: data.as_ptr(),
                    len: data.len() as u32,
                },
                1,
            )
            .unwrap();
        }
        for _ in 0..5 {
            b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        }
        assert!(!has(&out, 1), "completed against a full socket: {out:?}");
        peer.shutdown(std::net::Shutdown::Read).unwrap();
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert_eq!(result(&out, 1), -libc::EPIPE);
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        finish(b, &mut out);
    }

    /// A `Close` cancels a `Send` that waits for room as well as a pending
    /// `Recv`, before it completes.
    #[test]
    fn close_cancels_a_send_waiting_for_room() {
        let data = vec![7u8; 4 * 1024 * 1024];
        let mut buf = [0u8; 16];
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (fd, _server) = small_buffered_stream(&mut b);
        // SAFETY: `data` and `buf` outlive the backend.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: data.as_ptr(),
                    len: data.len() as u32,
                },
                1,
            )
            .unwrap();
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 16,
                },
                2,
            )
            .unwrap();
        }
        for _ in 0..5 {
            b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        }
        progress_only(&out, 1, data.len());
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: true }, 3).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 3));
        assert_eq!(result(&out, 1), -libc::ECANCELED);
        assert_eq!(result(&out, 2), -libc::ECANCELED);
        assert_eq!(result(&out, 3), 0);
        assert!(position(&out, 1) < position(&out, 3));
        assert!(position(&out, 2) < position(&out, 3));
        finish(b, &mut out);
    }

    /// An address whose connect stays in progress, and what keeps it so.
    ///
    /// Linux: a listener with a backlog of 0 that never accepts and whose
    /// accept queue is already full; Linux drops a SYN to such a listener.
    /// Every 127/8 address is local on Linux, so another loopback address
    /// would answer.
    #[cfg(target_os = "linux")]
    fn unanswered_address() -> (SocketAddr, Vec<OwnedFd>) {
        let listener = tcp_socket();
        let (any, any_len) = sockaddr(SocketAddr::from(([127, 0, 0, 1], 0)));
        // SAFETY: `any` is valid for `any_len` bytes.
        unsafe {
            assert_eq!(
                libc::bind(listener.as_raw_fd(), (&raw const any).cast(), any_len),
                0
            );
            assert_eq!(libc::listen(listener.as_raw_fd(), 0), 0);
        }
        let port = TcpListener::from(listener.try_clone().unwrap())
            .local_addr()
            .unwrap()
            .port();
        let target = SocketAddr::from(([127, 0, 0, 1], port));
        let mut held = vec![listener];
        // Fill the accept queue. These connects may complete or stay
        // pending; either is fine.
        for _ in 0..4 {
            let fd = tcp_socket();
            // SAFETY: `fd` is a new socket.
            unsafe {
                let fl = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
            let (a, l) = sockaddr(target);
            // SAFETY: `a` is valid for `l` bytes.
            unsafe { libc::connect(fd.as_raw_fd(), (&raw const a).cast(), l) };
            held.push(fd);
        }
        std::thread::sleep(Duration::from_millis(50));
        (target, held)
    }

    /// An address whose connect stays in progress. macOS configures only
    /// 127.0.0.1 on `lo0` and drops a SYN to another 127/8 address. (A full
    /// accept queue does not work there: macOS answers past the backlog.)
    #[cfg(not(target_os = "linux"))]
    fn unanswered_address() -> (SocketAddr, Vec<OwnedFd>) {
        (SocketAddr::from(([127, 0, 0, 2], 9)), Vec::new())
    }

    /// A `Close` on a socket whose `Connect` is still pending completes the
    /// `Connect` with `-ECANCELED` first. The backend has no connect
    /// timeout; a caller that wants one submits `Close`.
    #[test]
    fn close_on_a_pending_connect_completes_the_connect_with_ecanceled_first() {
        let (target, held) = unanswered_address();
        let (addr, addr_len) = sockaddr(target);
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let fd = b.register(tcp_socket(), FdKind::Stream).unwrap();
        // SAFETY: `addr` outlives the backend.
        unsafe {
            b.submit(
                Op::Connect {
                    fd,
                    addr: &addr,
                    addr_len,
                },
                1,
            )
            .unwrap();
        }
        for _ in 0..10 {
            b.wait(&mut out, Some(Duration::from_millis(10))).unwrap();
        }
        assert!(out.is_empty(), "the connect did not stay pending: {out:?}");
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        assert_eq!(result(&out, 1), -libc::ECANCELED);
        assert_eq!(result(&out, 2), 0);
        assert!(position(&out, 1) < position(&out, 2));
        finish(b, &mut out);
        drop(held);
    }

    /// `Hangup` with bytes waiting completes with 1 without consuming them:
    /// the next `Recv` gets them.
    #[test]
    fn hangup_with_bytes_waiting_completes_with_1_and_leaves_them() {
        let mut buf = [0u8; 16];
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        h.peer_write(&mut b, &mut peer, b"left");
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Hangup { fd }, 1).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert_eq!(result(&out, 1), 1);
        // SAFETY: `buf` outlives the backend.
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 16,
                },
                2,
            )
            .unwrap();
        }
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        assert_eq!(result(&out, 2), 4);
        assert_eq!(&buf[..4], b"left");
        finish(b, &mut out);
    }

    /// A connected datagram socket keeps receiving after an ICMP error, and
    /// the error completes the pending `RecvFrom`. On Linux, poll(2)
    /// reports the error as `POLLERR`, after which mio's poll selector has
    /// dropped the descriptor and the next `RecvFrom` must register it
    /// again; macOS poll(2) reports it as `POLLIN`, so only Linux exercises
    /// that path.
    #[test]
    fn a_connected_datagram_socket_receives_again_after_an_icmp_error() {
        let mut buf = [0u8; 64];
        // SAFETY: plain data.
        let mut src: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        // A port with nothing bound, which answers with ICMP port
        // unreachable. The test does not bind it again.
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let mine = UdpSocket::bind("127.0.0.1:0").unwrap();
        mine.connect(closed_addr).unwrap();
        let mine_addr = mine.local_addr().unwrap();
        // The test reaches the registered socket through a duplicate: to
        // send the probe (macOS refuses `sendto` with an address on a
        // connected socket, `EISCONN`) and to connect it to the peer below.
        let probe = mine.try_clone().unwrap();
        let fd = b.register(mine.into(), FdKind::Datagram).unwrap();
        let recv_from =
            |b: &mut MioBackend, buf: &mut [u8; 64], src: &mut libc::sockaddr_storage, ud| {
                // SAFETY: `buf` and `src` outlive the backend.
                unsafe {
                    b.submit(
                        Op::RecvFrom {
                            fd,
                            buf: buf.as_mut_ptr(),
                            len: 64,
                            addr: src,
                            segment: std::ptr::null_mut(),
                        },
                        ud,
                    )
                    .unwrap();
                }
            };
        recv_from(&mut b, &mut buf, &mut src, 1);
        b.poll(&mut out).unwrap();
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(probe.send(b"probe").unwrap(), 5);
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        assert_eq!(result(&out, 1), -libc::ECONNREFUSED);
        recv_from(&mut b, &mut buf, &mut src, 2);
        b.poll(&mut out).unwrap();
        assert!(!has(&out, 2), "{out:?}");
        // Connect the socket to a fresh peer through the duplicate, so that
        // it accepts the peer's datagram.
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe.connect(peer.local_addr().unwrap()).unwrap();
        peer.send_to(b"again", mine_addr).unwrap();
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        assert_eq!(result(&out, 2), 5);
        assert_eq!(&buf[..5], b"again");
        finish(b, &mut out);
    }

    /// `drain` cancels a `Close` submitted after the last `wait`, with
    /// `-ECANCELED`, and returns 0.
    #[test]
    fn drain_cancels_a_close_not_yet_started() {
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let (fd, _peer) = h.stream(&mut b);
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 1).unwrap() };
        assert_eq!(b.drain(&mut out, Instant::now() + PROMPT).unwrap(), 0);
        assert_eq!(result(&out, 1), -libc::ECANCELED);
        assert_eq!(out.len(), 1, "{out:?}");
    }

    /// `Writable` on a socket that is full, although no operation of the
    /// backend's saw `EAGAIN`, waits until the peer reads and then
    /// completes with 0. The socket is filled through a duplicate, so the
    /// writable flag is still set and only the `poll(POLLOUT)` probe can
    /// tell.
    #[test]
    fn writable_on_a_full_socket_waits_until_the_peer_reads() {
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (client, mut server) = small_buffered_pair();
        server.set_nonblocking(true).unwrap();
        let mut filler = client.try_clone().unwrap();
        filler.set_nonblocking(true).unwrap();
        // Fill until the socket stays without POLLOUT: bytes in flight to
        // the peer free room after the first `EAGAIN`, so fill again after
        // they settle.
        let chunk = [5u8; 4096];
        let mut filled = 0usize;
        let end = Instant::now() + DEADLINE;
        loop {
            loop {
                match filler.write(&chunk) {
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("fill: {e}"),
                }
            }
            std::thread::sleep(Duration::from_millis(20));
            let mut pfd = libc::pollfd {
                fd: filler.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: one valid `pollfd` and a zero timeout.
            unsafe { libc::poll(&mut pfd, 1, 0) };
            if pfd.revents & libc::POLLOUT == 0 {
                break;
            }
            assert!(Instant::now() < end, "the socket never filled");
        }
        let fd = b.register(client.into(), FdKind::Stream).unwrap();
        // SAFETY: the operation names no memory.
        unsafe { b.submit(Op::Writable { fd }, 1).unwrap() };
        for _ in 0..5 {
            b.wait(&mut out, Some(Duration::from_millis(5))).unwrap();
        }
        assert!(
            out.is_empty(),
            "Writable completed on a full socket: {out:?}"
        );
        let mut drained = 0usize;
        let mut sink = [0u8; 64 * 1024];
        wait_until(
            &mut b,
            &mut out,
            || {
                while let Ok(n) = server.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                    drained += n;
                }
            },
            |o| has(o, 1),
        );
        assert_eq!(result(&out, 1), 0);
        assert!(drained > 0 && drained <= filled, "{drained} of {filled}");
        drop(filler);
        finish(b, &mut out);
    }

    /// Wait until poll(2) on `watch`, a duplicate of a registered socket,
    /// reports `POLLERR` or `POLLHUP`. poll(2) reads no socket error.
    fn wait_for_hangup(watch: &TcpStream) {
        let end = Instant::now() + DEADLINE;
        loop {
            let mut pfd = libc::pollfd {
                fd: watch.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid `pollfd`.
            unsafe { libc::poll(&mut pfd, 1, 10) };
            if pfd.revents & (libc::POLLERR | libc::POLLHUP) != 0 {
                return;
            }
            assert!(Instant::now() < end, "no POLLERR or POLLHUP");
        }
    }

    /// A registered stream whose peer wrote `data` and then reset the
    /// connection, once the reset has arrived, and a duplicate of it that
    /// the caller drops after draining the backend.
    fn reset_stream(h: &mut MioHarness, b: &mut MioBackend, data: &[u8]) -> (MioFd, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server.write_all(data).unwrap();
        let watch = client.try_clone().unwrap();
        let fd = b.register(client.into(), FdKind::Stream).unwrap();
        let mut peer = MioPeer::Stream(Some(server));
        h.peer_reset(b, &mut peer);
        wait_for_hangup(&watch);
        (fd, watch)
    }

    fn submit_recv(b: &mut MioBackend, fd: MioFd, buf: &mut [u8; 16], ud: u64) {
        // SAFETY: each caller's `buf` outlives its backend.
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 16,
                },
                ud,
            )
            .unwrap();
        }
    }

    /// Submit `op`, which names no memory, and return its result.
    fn run_op(b: &mut MioBackend, out: &mut Vec<Completion>, op: Op<MioFd>, ud: u64) -> i32 {
        // SAFETY: the callers pass operations that name no memory.
        unsafe { b.submit(op, ud).unwrap() };
        wait_until(b, out, || {}, |o| has(o, ud));
        result(out, ud)
    }

    /// `Writable` on a socket the peer has reset completes with
    /// `-ECONNRESET`. Its probe reads `SO_ERROR`, which clears the error in
    /// the kernel, and the next `Recv` still reports it.
    #[test]
    fn writable_after_a_peer_reset_reports_it_and_leaves_it_for_recv() {
        let mut buf = [0u8; 16];
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let (fd, watch) = reset_stream(&mut h, &mut b, b"");
        assert_eq!(
            run_op(&mut b, &mut out, Op::Writable { fd }, 1),
            -libc::ECONNRESET
        );
        submit_recv(&mut b, fd, &mut buf, 2);
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        assert_eq!(result(&out, 2), -libc::ECONNRESET);
        finish(b, &mut out);
        drop(watch);
    }

    /// Bytes received before a reset come before its error, also when a
    /// `Writable` probe has stored the error: a `Hangup` with the bytes
    /// buffered completes with 1, a `Recv` returns the bytes, and the next
    /// `Recv` the error.
    #[test]
    fn bytes_received_before_a_reset_come_before_its_stored_error() {
        let mut buf = [0u8; 16];
        let mut buf2 = [0u8; 16];
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let (fd, watch) = reset_stream(&mut h, &mut b, b"hello");
        assert_eq!(
            run_op(&mut b, &mut out, Op::Writable { fd }, 1),
            -libc::ECONNRESET
        );
        assert_eq!(run_op(&mut b, &mut out, Op::Hangup { fd }, 2), 1);
        submit_recv(&mut b, fd, &mut buf, 3);
        wait_until(&mut b, &mut out, || {}, |o| has(o, 3));
        assert_eq!(result(&out, 3), 5);
        assert_eq!(&buf[..5], b"hello");
        submit_recv(&mut b, fd, &mut buf2, 4);
        wait_until(&mut b, &mut out, || {}, |o| has(o, 4));
        assert_eq!(result(&out, 4), -libc::ECONNRESET);
        finish(b, &mut out);
        drop(watch);
    }

    /// A `Hangup` after a `Writable` probe stored a reset's error completes
    /// with 0 and leaves the error for the `Recv` after it.
    #[test]
    fn hangup_after_a_stored_error_leaves_it_for_recv() {
        let mut buf = [0u8; 16];
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let (fd, watch) = reset_stream(&mut h, &mut b, b"");
        assert_eq!(
            run_op(&mut b, &mut out, Op::Writable { fd }, 1),
            -libc::ECONNRESET
        );
        assert_eq!(run_op(&mut b, &mut out, Op::Hangup { fd }, 2), 0);
        submit_recv(&mut b, fd, &mut buf, 3);
        wait_until(&mut b, &mut out, || {}, |o| has(o, 3));
        assert_eq!(result(&out, 3), -libc::ECONNRESET);
        finish(b, &mut out);
        drop(watch);
    }

    /// A `Hangup` whose peek takes a peer's reset from the socket leaves it
    /// for the operations that follow: a send reports the reset, not the
    /// `EPIPE` the socket gives once its error has been read, and the next
    /// `Recv` reports it too.
    #[test]
    fn a_send_after_a_hangup_took_a_reset_reports_the_reset() {
        let mut buf = [0u8; 16];
        let data = [7u8; 16];
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let (fd, watch) = reset_stream(&mut h, &mut b, b"");
        assert_eq!(run_op(&mut b, &mut out, Op::Hangup { fd }, 1), 0);
        let op = Op::Send {
            fd,
            buf: data.as_ptr(),
            len: data.len() as u32,
        };
        // SAFETY: `data` outlives the operation, which completes below.
        unsafe { b.submit(op, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        assert_eq!(result(&out, 2), -libc::ECONNRESET);
        submit_recv(&mut b, fd, &mut buf, 3);
        wait_until(&mut b, &mut out, || {}, |o| has(o, 3));
        assert_eq!(result(&out, 3), -libc::ECONNRESET);
        finish(b, &mut out);
        drop(watch);
    }

    /// A reset reported through a `Hangup` reaches the next `Recv` once:
    /// the `Recv` after it completes with 0.
    #[test]
    fn a_stored_reset_error_is_reported_once() {
        let mut buf = [0u8; 16];
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let (fd, watch) = reset_stream(&mut h, &mut b, b"");
        assert_eq!(run_op(&mut b, &mut out, Op::Hangup { fd }, 1), 0);
        submit_recv(&mut b, fd, &mut buf, 2);
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        assert_eq!(result(&out, 2), -libc::ECONNRESET);
        submit_recv(&mut b, fd, &mut buf, 3);
        wait_until(&mut b, &mut out, || {}, |o| has(o, 3));
        assert_eq!(result(&out, 3), 0);
        finish(b, &mut out);
        drop(watch);
    }

    /// `Writable` after the backend's `ShutdownWrite` and the peer's FIN,
    /// with no error on the socket, completes with `-EPIPE`.
    #[test]
    fn writable_after_both_sides_shut_down_completes_with_epipe() {
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let watch = client.try_clone().unwrap();
        let fd = b.register(client.into(), FdKind::Stream).unwrap();
        let mut peer = MioPeer::Stream(Some(server));
        assert_eq!(run_op(&mut b, &mut out, Op::ShutdownWrite { fd }, 1), 0);
        h.peer_close(&mut b, &mut peer);
        wait_for_hangup(&watch);
        assert_eq!(
            run_op(&mut b, &mut out, Op::Writable { fd }, 2),
            -libc::EPIPE
        );
        finish(b, &mut out);
        drop(watch);
        drop(peer);
    }

    /// `take_woken` reports a wake once, after the `wait` that saw it, and
    /// nothing for a `wait` that only timed out.
    #[test]
    fn take_woken_reports_a_wake_once() {
        let mut out = Vec::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        b.wait(&mut out, Some(Duration::from_millis(1))).unwrap();
        assert!(!b.take_woken(), "a wait that timed out is not a wake");
        let w = b.waker();
        std::thread::spawn(move || w.wake()).join().unwrap();
        b.wait(&mut out, Some(Duration::from_secs(5))).unwrap();
        assert!(b.take_woken(), "the wake was not reported");
        assert!(!b.take_woken(), "one wake is reported once");
        finish(b, &mut out);
    }

    /// A waker used after its worker thread has drained and dropped the
    /// backend and exited does nothing, from any thread, however often.
    #[test]
    fn a_waker_used_after_its_worker_exits_is_harmless() {
        let w = std::thread::spawn(|| {
            let mut out = Vec::new();
            let b = MioBackend::setup(&limits()).unwrap();
            let w = b.waker();
            finish(b, &mut out);
            w
        })
        .join()
        .unwrap();
        for _ in 0..10_000 {
            w.wake();
        }
        let w2 = w.clone();
        std::thread::spawn(move || {
            for _ in 0..10_000 {
                w2.wake();
            }
        })
        .join()
        .unwrap();
    }

    /// `SockOpt` reads the option when it runs: a value changed after
    /// `register` is the one returned. Catches a backend that caches the
    /// value at `register`. The test changes the option through a
    /// duplicate it keeps, which contract 6 forbids a driver.
    #[test]
    fn sock_opt_reads_the_value_when_it_runs() {
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let (fd, _peer) = h.stream(&mut b);
        let raw = b.slots[fd.slot as usize].sock.as_ref().unwrap().raw();
        // SAFETY: `raw` is open; the duplicate is owned here.
        let dup = unsafe { OwnedFd::from_raw_fd(libc::dup(raw)) };
        let read = |b: &mut MioBackend, out: &mut Vec<Completion>, ud: u64| {
            let op = Op::SockOpt {
                fd,
                level: libc::SOL_SOCKET,
                name: libc::SO_SNDBUF,
            };
            run_op(b, out, op, ud)
        };
        let before = read(&mut b, &mut out, 1);
        assert!(before > 0, "{before}");
        set_int_opt(
            dup.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            before / 4 + 4096,
        );
        let want = get_int_opt(dup.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF);
        assert_ne!(want, before, "the option did not change");
        assert_eq!(read(&mut b, &mut out, 2), want);
        finish(b, &mut out);
    }

    /// `try_send_to` the peer a datagram socket was connected to sends,
    /// also after the peer's ICMP port-unreachable: macOS refuses
    /// `sendto` with an address on a connected socket (`EISCONN`), and a
    /// connected socket reports the ICMP error once, on the next send,
    /// which sends nothing. Catches a backend that always calls `sendto`
    /// (on macOS) or does not send again after `ECONNREFUSED` (on Linux).
    #[test]
    fn try_send_to_a_connected_peer_sends_after_an_icmp_error() {
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        let gone = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = gone.local_addr().unwrap();
        drop(gone);
        let mine = UdpSocket::bind("127.0.0.1:0").unwrap();
        mine.connect(peer).unwrap();
        let fd = b.register(mine.into(), FdKind::Datagram).unwrap();
        assert_eq!(b.try_send_to(fd, b"one", &peer, true).unwrap(), 3);
        // Let the port-unreachable arrive.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(b.try_send_to(fd, b"two", &peer, true).unwrap(), 3);
        finish(b, &mut out);
    }

    /// `take_socket_error` returns a connected socket's queued ICMP error
    /// (`SO_ERROR`) once.
    #[test]
    fn take_socket_error_returns_a_pending_error_once() {
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = h.setup();
        // A peer whose port refuses: bound, but connected to a decoy, so the
        // port stays held and no other process can take it.
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let decoy = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.connect(decoy.local_addr().unwrap()).unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let mine = UdpSocket::bind("127.0.0.1:0").unwrap();
        mine.connect(peer_addr).unwrap();
        let fd = b.register(mine.into(), FdKind::Datagram).unwrap();
        assert!(b.take_socket_error(fd).unwrap().is_none());
        assert_eq!(b.try_send_to(fd, b"one", &peer_addr, true).unwrap(), 3);
        // Let the port-unreachable arrive.
        std::thread::sleep(Duration::from_millis(100));
        let err = b.take_socket_error(fd).unwrap().expect("a pending error");
        assert_eq!(err.raw_os_error(), Some(libc::ECONNREFUSED));
        assert!(b.take_socket_error(fd).unwrap().is_none(), "cleared");
        finish(b, &mut out);
    }

    /// Beyond `max_in_flight`, `submit` fails, with an error that does not
    /// ask for a retry (contract 1 covers only submissions within limits).
    #[test]
    fn submit_beyond_max_in_flight_fails_without_would_block() {
        let mut bufs = [[0u8; 4]; 9];
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (fd, _peer) = h.stream(&mut b);
        let (rest, last) = bufs.split_at_mut(8);
        for (i, buf) in rest.iter_mut().enumerate() {
            // SAFETY: `bufs` outlives the backend. Eight `Recv`s on one
            // socket break contract 3; this backend runs them in order.
            unsafe {
                b.submit(
                    Op::Recv {
                        fd,
                        buf: buf.as_mut_ptr(),
                        len: 4,
                    },
                    i as u64,
                )
                .unwrap();
            }
        }
        // SAFETY: as above.
        let err = unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: last[0].as_mut_ptr(),
                    len: 4,
                },
                8,
            )
        }
        .unwrap_err();
        assert_ne!(err.kind(), io::ErrorKind::WouldBlock);
        finish(b, &mut out);
        assert_eq!(out.len(), 8);
    }

    /// An operation on a descriptor after its `Close` completed completes
    /// with `-EBADF`, also when a new descriptor has taken its slot.
    #[test]
    fn an_operation_on_a_closed_descriptor_completes_with_ebadf() {
        let mut out = Vec::new();
        let mut h = MioHarness::new();
        let mut b = MioBackend::setup(&limits()).unwrap();
        let (old, _p0) = h.stream(&mut b);
        // SAFETY: the operations name no memory.
        unsafe {
            b.submit(
                Op::Close {
                    fd: old,
                    reset: false,
                },
                1,
            )
            .unwrap()
        };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 1));
        let (new, _p1) = h.stream(&mut b);
        assert_eq!(new.slot, old.slot, "the slot was not reused");
        // SAFETY: as above.
        unsafe { b.submit(Op::Writable { fd: old }, 2).unwrap() };
        wait_until(&mut b, &mut out, || {}, |o| has(o, 2));
        assert_eq!(result(&out, 2), -libc::EBADF);
        finish(b, &mut out);
    }
}
