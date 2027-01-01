//! [`UringBackend`]: the [`CompletionBackend`] on io_uring, which the
//! portable driver runs on in the `ringline_uring_backend` build
//! (`uring_engine_only`).
//!
//! It submits through the io_uring driver's [`Ring`] and engine, so the ring
//! is set up the same way: `SINGLE_ISSUER`, `DEFER_TASKRUN` and
//! `COOP_TASKRUN` (or `SQPOLL`), and `TASKRUN_FLAG` under `defer_recv_arm`
//! without SQPOLL (`engine/uring.rs`). Its core opcodes are in Linux 6.0 or
//! earlier, below the 6.8 floor that launch checks; `SendZc` uses
//! `IORING_OP_SENDMSG_ZC` (6.1), and for a registered memory region
//! `IORING_OP_SEND_ZC` (6.0) or `IORING_OP_SENDMSG_ZC` with
//! `IORING_RECVSEND_FIXED_BUF` (6.15), gated by the fixed-buffer send
//! probe (`backend/uring/fixed_send.rs`).
//!
//! A stream socket is held only in the ring's fixed file table: `register`
//! puts it in the table and closes its process descriptor, so a connection
//! does not count against `RLIMIT_NOFILE` in each worker, and refuses it
//! (`EMFILE`) when the table has no room. Every operation on a stream runs
//! on the ring, through its fixed file. A file goes in the table the same
//! way, and keeps its process descriptor only when the table has no room. A
//! datagram socket keeps its process descriptor, for the `recvfrom` and
//! `sendto` the backend makes itself, and is also put in the table when it
//! has room. The table is sized `Limits::max_fds`, or the soft
//! `RLIMIT_NOFILE` when that is lower, since the kernel refuses a larger
//! one.
//!
//! How each operation runs:
//!
//! - `Recv`: `IORING_OP_RECV`, with `IORING_RECVSEND_POLL_FIRST` after a
//!   receive that left a TCP socket empty (as the io_uring driver does).
//! - `Send`, `SendV`, `SendZc`: `IORING_OP_SEND` or `IORING_OP_SENDMSG` with
//!   `MSG_DONTWAIT` for `Send`/`SendV`. `SendZc` on a non-`AF_UNIX` stream
//!   submits `IORING_OP_SEND_ZC` (one slice) or `IORING_OP_SENDMSG_ZC`
//!   (several slices) with `IORING_RECVSEND_FIXED_BUF` when `region` names a
//!   registered buffer and the fixed-buffer send probe enabled that mode for
//!   the region's page type, and unregistered `IORING_OP_SENDMSG_ZC`
//!   otherwise; on `AF_UNIX` it uses plain `Send`/`SendMsg`, and on `-ENOMEM`
//!   from a zero-copy send it counts `SEND_ZC_ENOMEM` and drains the rest
//!   with plain `Send`s. When a `SendZc` finishes with kernel notifications
//!   still pending, its operation completion carries `F_MORE` (freeing the
//!   send side for the next send) and the backend posts a final `F_NOTIF`
//!   completion once every kernel notification has landed. Any short send or
//!   `-EAGAIN` posts a progress completion, arms a `POLLOUT` poll and sends
//!   the remainder when it fires, so the driver sees no short send
//!   (contract 4). After the peer's FIN a one-shot poll completes at once with
//!   only `POLLRDHUP`; the wait then moves to a multishot poll, which reports
//!   later edges. A send can have room while the socket does not poll writable,
//!   so a send backstop sends again, once a second, for every send still
//!   waiting.
//! - `Writable`: the same `POLLOUT` poll.
//! - `Hangup`: a `POLLIN | POLLRDHUP` poll. When it reports `POLLIN` alone,
//!   bytes are waiting and the `Hangup` completes with 1. Otherwise a 1-byte
//!   `IORING_OP_RECV` with `MSG_PEEK | MSG_DONTWAIT` follows, submitted in
//!   the same `wait`, which completes the `Hangup` with 1 when bytes are
//!   waiting and 0 at the end, and arms the poll again when it finds
//!   neither. An error the peek returns is taken from the socket, so the
//!   backend keeps it: the next `Recv` reports it once no byte is waiting
//!   ahead of it (a `Recv` submitted with a kept error runs with
//!   `MSG_DONTWAIT`), and a send that fails with `EPIPE` meanwhile reports
//!   it instead.
//! - `ReadClosed`: a `POLLRDHUP` poll, which also fires for `POLLERR` and
//!   `POLLHUP`; it completes with 0.
//! - `Connect`: `IORING_OP_CONNECT`.
//! - `ShutdownWrite`, `SockOpt`, `SetSockOpt`: on a stream,
//!   `IORING_OP_FIXED_FD_INSTALL` makes a process descriptor for the
//!   socket, and when the install completes the backend calls `shutdown(2)`
//!   with `SHUT_WR`, `getsockopt(2)` or `setsockopt(2)` on it and closes it.
//!   The install completes when it is submitted; `IORING_OP_SHUTDOWN` would
//!   run on io-wq. At most [`MAX_TEMP_FDS`] installs are open at once; the
//!   rest wait in a queue and are pushed as descriptors are closed. If the
//!   install fails, `ShutdownWrite` falls back to `IORING_OP_SHUTDOWN`. On a
//!   datagram socket, `SockOpt` and `SetSockOpt` make the call on its
//!   descriptor at once. A `Writable` whose poll reports an error reads
//!   `SO_ERROR` through an install too.
//! - `RecvFrom`: a `POLLIN` poll, then `recvfrom` or `recvmsg` (for the
//!   `UDP_GRO` segment size) on the raw descriptor.
//! - `RecvMsgMulti`, `SendDatagram`, `SendMsgDatagram`: `IORING_OP_RECVMSG`
//!   (multishot, selecting from a registered provided buffer ring),
//!   `IORING_OP_SEND`, and `IORING_OP_SENDMSG` on datagram sockets.
//! - `Read`, `Write`, `Fsync`, `UringCmd80`: `IORING_OP_READ`,
//!   `IORING_OP_WRITE` (or `IORING_OP_READ_FIXED`, `IORING_OP_WRITE_FIXED`
//!   when `region` names a registered memory region), `IORING_OP_FSYNC`, and
//!   `IORING_OP_URING_CMD` (with `IORING_URING_CMD_FIXED` when `region` names
//!   a registered memory region); `Cancel` is `IORING_OP_ASYNC_CANCEL` of one
//!   of them.
//! - `OpenAt`, `Statx`, `RenameAt`, `UnlinkAt`, `MkDirAt`: submitted on the
//!   ring (`IORING_OP_OPENAT` into a temporary fixed-file slot followed by
//!   `IORING_OP_FIXED_FD_INSTALL` to yield an `FD_CLOEXEC` process fd,
//!   `IORING_OP_STATX`, `IORING_OP_RENAMEAT`, `IORING_OP_UNLINKAT`,
//!   `IORING_OP_MKDIRAT`). On `drain` or `drop`, any un-reaped fd-bearing
//!   completion (`FixedFdInstall`) is reaped and closed before the ring drops.
//! - `PidfdPoll`, `CancelPidfd`: one-shot `IORING_OP_POLL_ADD(POLLIN)` on a
//!   raw Linux pidfd, and `IORING_OP_ASYNC_CANCEL` of it.
//! - `Close`: completes the descriptor's operations that wait inside the
//!   backend with `-ECANCELED`, cancels its operations in the ring
//!   (`ASYNC_CANCEL` with `FD | ALL`), and once their completions have
//!   arrived removes the descriptor from the file table (and closes the
//!   process descriptor of one that keeps it). On a TCP stream, a reset first
//!   disconnects the socket (`IORING_OP_CONNECT` to `AF_UNSPEC` on the fixed
//!   file), which sends the reset at once. Before Linux 6.13 a removed fixed
//!   file is released only after every earlier request on any fixed file, so
//!   there a graceful close, and a reset close of an `AF_UNIX` stream (where
//!   a disconnect fails), first calls `shutdown(SHUT_RDWR)` to end the
//!   connection, on a descriptor `IORING_OP_FIXED_FD_INSTALL` makes (or as
//!   `IORING_OP_SHUTDOWN` if the install fails). `wait` and `poll` submit
//!   the disconnect or install before they return. The removal and the
//!   `Close`'s completion follow the call. A reset `Close` while a zero-copy send
//!   waits for its notification disconnects first, and cancels the socket's
//!   operations once the disconnect has completed.
//!   A file's `Close` cancels nothing: its reads, writes and fsyncs complete
//!   on the open file first, as on `MioBackend`.
//!
//! A full submission queue never reaches the driver: an operation the
//! engine cannot take waits in an overflow queue, pushed again before each
//! enter (contract 1). The wake is a read of an eventfd, kept armed.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::mio::{
    errno, get_int_opt, recv_datagram, send_datagram, set_u64_opt, socket_error, would_block,
};
use crate::backend::completion_backend::{
    Caps, Completion, CompletionBackend, F_MORE, F_NOTIF, F_PROGRESS, F_WAITED, F_ZC_COPIED,
    FdKind, Limits, Op, Wake, encode_buffer_flag,
};
use crate::backend::uring::abi::cqueue;
use crate::backend::uring::engine::Engine;
use crate::backend::uring::fixed_send;
use crate::backend::uring::ring::{CloseLead, Ring};
use crate::backend::uring::sqe::{self, Sqe};
use crate::buffer::fixed::{FixedBufferRegistry, MemoryRegion, RegionId};
use crate::config::Config;

/// How often a send waiting for room is sent again when no poll has fired
/// (the io_uring driver's send backstop uses the same interval).
const SEND_BACKSTOP_INTERVAL: Duration = Duration::from_secs(1);

/// The longest a `wait` blocks while the overflow queue holds operations the
/// submission queue had no room for, or while a submit the kernel refused is
/// owed.
const OVERFLOW_RETRY: Duration = Duration::from_millis(1);

/// How long `drain` waits for a peer to acknowledge in-flight zero-copy sends
/// cleanly before disconnecting the socket (`IORING_OP_CONNECT` to
/// `AF_UNSPEC`) so its kernel notifications land. Matches the io_uring
/// driver's `ABORT_AFTER`.
const ZC_ABORT_AFTER: Duration = Duration::from_secs(1);

// The tag in bits 56..64 of an SQE's user_data. Bits 0..32 are the index in
// `UringBackend::ops`, and bits 32..56 that entry's generation.
/// The operation's own SQE (the receive, the send, the connect, the poll of a
/// `Hangup` or `RecvFrom`, the file operation).
const TAG_MAIN: u64 = 1;
/// The `POLLOUT` poll of a `Send`, `SendV`, `SendZc`, or `Writable` waiting for room.
const TAG_ROOM: u64 = 2;
/// The read of the wake eventfd.
const TAG_WAKE: u64 = 3;
/// A cancel the backend submitted; its completion is ignored.
const TAG_IGNORE: u64 = 4;
/// A `FIXED_FD_INSTALL` of an operation's socket (`ShutdownWrite`,
/// `SockOpt`, `SetSockOpt`, or a `Writable` reading `SO_ERROR`); its result
/// is a temporary process descriptor, which the backend closes.
const TAG_INSTALL: u64 = 5;
/// A slot's [`Lead`] on the ring (the disconnect, or the `IORING_OP_SHUTDOWN`
/// that replaces a failed install): the index is the slot, the generation
/// the slot's.
const TAG_SLOT: u64 = 6;
/// The `FIXED_FD_INSTALL` of a slot's [`Lead`], encoded as [`TAG_SLOT`] is.
const TAG_SLOT_INSTALL: u64 = 7;

/// The most `FIXED_FD_INSTALL`s of a stream socket a worker has pushed and
/// not yet closed the descriptor of. Each makes a temporary process
/// descriptor; further ones wait in `UringBackend::install_queue`. Launch
/// counts this many descriptors per worker (`nofile_requirement`).
pub(crate) const MAX_TEMP_FDS: usize = 8;

/// The address of a disconnect: `IORING_OP_CONNECT` to `AF_UNSPEC`, which on
/// TCP resets the connection and purges its write queue, as the io_uring
/// driver's abort does (`Ring::submit_abort_close`). A static, so it
/// outlives the operation.
static DISCONNECT_ADDR: libc::sockaddr = libc::sockaddr {
    sa_family: libc::AF_UNSPEC as libc::sa_family_t,
    sa_data: [0; 14],
};

const GEN_MASK: u32 = (1 << 24) - 1;

/// Sentinel `OpEntry::slot` for operations not attached to a registered
/// descriptor slot: descriptorless fs metadata and pidfd operations
/// (`new_detached_op`), and already-completed `Op::SendZc` operations
/// detached from their descriptor slot by `Op::Close` while awaiting `F_NOTIF`.
const DETACHED_SLOT: u32 = u32::MAX;

/// Whether `e` is an already-completed zero-copy send whose only remaining
/// kernel work is pending `F_NOTIF` completions.
fn is_detachable_zc_send(e: &OpEntry) -> bool {
    matches!(
        &e.kind,
        Kind::Send(st)
            if st.op_done
                && !st.sending
                && st.notif_pending > 0
                && e.room == Room::None
                && e.sqes == st.notif_pending
    )
}

fn encode(tag: u64, index: u32, generation: u32) -> u64 {
    (tag << 56) | (u64::from(generation & GEN_MASK) << 32) | u64::from(index)
}

fn decode(ud: u64) -> (u64, u32, u32) {
    (ud >> 56, ud as u32, ((ud >> 32) as u32) & GEN_MASK)
}

fn to_io(e: crate::error::Error) -> io::Error {
    match e {
        crate::error::Error::Io(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

/// A descriptor registered with [`UringBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UringFd {
    slot: u32,
    generation: u32,
}

/// Wakes a [`UringBackend`]'s worker by writing its eventfd.
#[derive(Clone)]
pub(crate) struct UringWaker {
    efd: Arc<OwnedFd>,
}

impl Wake for UringWaker {
    fn wake(&self) {
        let one: u64 = 1;
        // A full counter (`EAGAIN`) already wakes the read. After the worker
        // has exited the eventfd is still open here, and nothing reads it.
        // SAFETY: `one` outlives the call and the descriptor is open.
        unsafe {
            libc::write(self.efd.as_raw_fd(), (&raw const one).cast(), 8);
        }
    }
}

/// The `POLLOUT` poll of an operation waiting for room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Room {
    None,
    OneShot,
    Multi,
}

/// A `Send`, `SendV`, or `SendZc` in progress. Boxed, so `msg` and `cur` stay
/// put while a `SENDMSG` / `SENDMSG_ZC` names them. A finished operation's box
/// goes to `UringBackend::spare_sends` only once none of its SQEs is queued
/// or in the kernel, and is reset to its initial state there
/// (`recycle_send_state`).
struct SendState {
    /// The operation's slices: one for a `Send`, a copy of the driver's
    /// array for a `SendV` or `SendZc`.
    iov: Vec<libc::iovec>,
    /// Whether to send with `SENDMSG` (a `SendV`).
    vectored: bool,
    /// The slices after `progress`, which the in-flight `SENDMSG` names.
    cur: Vec<libc::iovec>,
    msg: libc::msghdr,
    total: usize,
    progress: usize,
    /// The count the last progress completion reported.
    reported: usize,
    /// Whether a progress completion has been posted.
    posted: bool,
    /// Whether the operation has stopped for room (`F_WAITED`).
    waited: bool,
    /// A send SQE is in flight.
    sending: bool,
    /// Stopped for room, with no send in flight.
    waiting: bool,
    /// Listed in `UringBackend::backstop`.
    in_backstop: bool,
    /// `Op::SendZc`: uses `SendMsgZc` (or `SendZcFixed`/`SendMsgZcFixed` when
    /// `fixed_buf` is set), falls back to copying `SendMsg` (or plain `Send`
    /// for one slice, or if `SendMsg` also returns `-ENOMEM`) on `-ENOMEM`,
    /// and delivers `F_MORE` + `F_NOTIF` when kernel notifications are pending.
    zero_copy: bool,
    /// Registered buffer index for a fixed-buffer send (`SendZcFixed` /
    /// `SendMsgZcFixed`). For a user-registered region this is cleared once
    /// pushed so a short send's remainder or an `-EAGAIN` retry goes out
    /// unregistered (surviving an unregister-while-in-flight). For the
    /// worker's own registered send pool (`UringBackend::send_pool_slot`),
    /// which is never unregistered while the worker runs, it is kept across
    /// short sends and cleared only on `-ENOMEM`.
    fixed_buf: Option<u16>,
    /// A copying `SendMsg` returned `-ENOMEM`: the rest of this operation goes
    /// out as plain `Send`s (one slice at a time), which pin no pages.
    plain_send: bool,
    /// The socket refuses zero-copy sends (`AF_UNIX`), or a zero-copy send
    /// returned `-ENOMEM`: send the rest with copying `SendMsg` (or `Send` for
    /// one slice).
    plain_msg: bool,
    /// Byte length passed to the currently in-flight SQE, so a `plain_send`
    /// that completes a whole slice advances to the next slice without marking
    /// the socket full.
    last_send_len: usize,
    /// A `SendMsgZc`, `SendZcFixed` or `SendMsgZcFixed` SQE is in flight and
    /// its main CQE has not arrived yet.
    zc_in_flight: bool,
    /// `IORING_CQE_F_NOTIF` completions awaited from zero-copy send SQEs of
    /// this operation.
    notif_pending: u32,
    /// The operation completion (with `F_MORE`) has been posted, and this
    /// entry now waits only for `notif_pending` to reach 0 to post `F_NOTIF`.
    op_done: bool,
    /// A notification of this operation reported that the kernel copied the
    /// data (`IORING_NOTIF_USAGE_ZC_COPIED`), beyond those owed by
    /// submissions that sent nothing; its `F_NOTIF` completion
    /// carries `F_ZC_COPIED` (#842).
    zc_copied: bool,
    /// Notifications owed by main CQEs with `F_MORE` that sent nothing
    /// (`-EAGAIN`, for example), which report a copy that did not happen; a
    /// copied report consumes one of these first.
    unsent_notifs: u32,
}

/// The largest capacity, in slices, of a `SendState`'s `iov` or `cur` that
/// `UringBackend::spare_sends` keeps; a state with a larger one is freed.
const SPARE_SEND_IOVECS: usize = 64;

impl SendState {
    /// A state with no operation: `iov` and `cur` as given (empty), every
    /// other field zero, `false` or `None`.
    fn initial(iov: Vec<libc::iovec>, cur: Vec<libc::iovec>) -> Self {
        debug_assert!(iov.is_empty() && cur.is_empty());
        SendState {
            iov,
            vectored: false,
            cur,
            // SAFETY: a zeroed `msghdr` is valid (no name, no control).
            msg: unsafe { std::mem::zeroed() },
            total: 0,
            progress: 0,
            reported: 0,
            posted: false,
            waited: false,
            sending: false,
            waiting: false,
            in_backstop: false,
            zero_copy: false,
            fixed_buf: None,
            plain_send: false,
            plain_msg: false,
            last_send_len: 0,
            zc_in_flight: false,
            notif_pending: 0,
            op_done: false,
            zc_copied: false,
            unsent_notifs: 0,
        }
    }

    /// Return a finished state to [`initial`](Self::initial)'s values in
    /// place, keeping the capacity of `iov` and `cur`. The destructuring
    /// names every field, so a field added to the struct must be reset here
    /// too.
    fn reset(&mut self) {
        let SendState {
            iov,
            vectored,
            cur,
            msg,
            total,
            progress,
            reported,
            posted,
            waited,
            sending,
            waiting,
            in_backstop,
            zero_copy,
            fixed_buf,
            plain_send,
            plain_msg,
            last_send_len,
            zc_in_flight,
            notif_pending,
            op_done,
            zc_copied,
            unsent_notifs,
        } = self;
        iov.clear();
        *vectored = false;
        cur.clear();
        // `start_send` writes only these two fields; the rest stay zero.
        msg.msg_iov = std::ptr::null_mut();
        msg.msg_iovlen = 0;
        *total = 0;
        *progress = 0;
        *reported = 0;
        *posted = false;
        *waited = false;
        *sending = false;
        *waiting = false;
        *in_backstop = false;
        *zero_copy = false;
        *fixed_buf = None;
        *plain_send = false;
        *plain_msg = false;
        *last_send_len = 0;
        *zc_in_flight = false;
        *notif_pending = 0;
        *op_done = false;
        *zc_copied = false;
        *unsent_notifs = 0;
    }
}

/// Lifecycle phase of an in-flight [`Op::OpenAt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenPhase {
    /// `IORING_OP_OPENAT` installing into `fixed_slot`.
    Opening,
    /// `IORING_OP_FIXED_FD_INSTALL` installing a process fd from `fixed_slot`.
    Installing,
}

enum Kind {
    Recv {
        buf: *mut u8,
        len: u32,
        dontwait: bool,
        /// Submitted with an error kept in `Slot::pending_error`: the
        /// receive runs with `MSG_DONTWAIT`, and one that takes no byte
        /// completes with that error.
        probe: bool,
    },
    /// `peeking`: the poll fired and the 1-byte `MSG_PEEK` receive that
    /// tells bytes from the end is in flight.
    Hangup {
        peeking: bool,
    },
    ReadClosed,
    /// A stream `Op::Send` whose one `SEND` SQE is in flight, with no
    /// `SendState`. `on_op_cqe` finishes one that wrote all `len` bytes when
    /// no `Close` waits on the descriptor; any other completion first moves
    /// it to `Kind::Send` with the state `start_send` would have left
    /// (`promote_plain_send`). So it is never waiting for room, never has a
    /// room poll, and always has its SQE in flight or queued in `overflow`
    /// while unfinished, which is why the code that looks for a waiting
    /// `Kind::Send` (a close, `drain`, the backstop) need not look for it.
    PlainSend {
        buf: *const u8,
        len: u32,
    },
    Send(Box<SendState>),
    /// `probing`: the poll reported an error and the `FIXED_FD_INSTALL` that
    /// reads `SO_ERROR` is in flight.
    Writable {
        probing: bool,
    },
    Connect,
    /// `shutdown(SHUT_WR)` of a stream, on a process descriptor
    /// `FIXED_FD_INSTALL` makes for the call, or `IORING_OP_SHUTDOWN` when
    /// the install fails.
    Shutdown,
    /// `getsockopt` (`value` is `None`) or `setsockopt` of a stream, on a
    /// process descriptor `FIXED_FD_INSTALL` makes for the call.
    SockOpt {
        level: i32,
        name: i32,
        value: Option<u64>,
    },
    RecvFrom {
        buf: *mut u8,
        len: u32,
        addr: *mut libc::sockaddr_storage,
        segment: *mut u16,
    },
    RecvMsgMulti,
    DatagramSend,
    File,
    OpenAt {
        fixed_slot: u32,
        phase: OpenPhase,
    },
    FsMeta,
    PidfdPoll,
}

struct OpEntry {
    generation: u32,
    /// The driver's user_data.
    user_data: u64,
    slot: u32,
    kind: Kind,
    room: Room,
    /// SQEs of this operation whose final completion has not arrived.
    sqes: u32,
    /// `Op::Cancel` was submitted for this operation.
    cancelled: bool,
    /// The final completion has been posted.
    finished: bool,
}

/// A call on a slot's socket outside any driver operation, whose completion
/// moves the slot's close on. A disconnect is `IORING_OP_CONNECT` to
/// `AF_UNSPEC` on the fixed file. A `shutdown(SHUT_RDWR)` runs on a process
/// descriptor `FIXED_FD_INSTALL` makes for it, which the backend closes at
/// once (`IORING_OP_SHUTDOWN` runs on io-wq); when the install fails, it
/// goes on the ring as `IORING_OP_SHUTDOWN` (`Slot::lead_ring`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lead {
    None,
    /// A disconnect for a reset `Close` (or at `drain`), made before the
    /// slot's operations are cancelled; its completion pushes the cancel.
    Disconnect,
    /// After the slot's operations have ended: the disconnect of a reset
    /// `Close` of a TCP socket, or before Linux 6.13 the
    /// `shutdown(SHUT_RDWR)` of a graceful `Close` or of a reset one of an
    /// `AF_UNIX` socket, on which a disconnect fails. Its completion removes
    /// the file from the table.
    Close,
}

/// A `FIXED_FD_INSTALL` waiting in `UringBackend::install_queue` for the
/// count of temporary descriptors to fall below [`MAX_TEMP_FDS`].
#[derive(Clone, Copy, Debug)]
enum InstallReq {
    /// The install of operation `index` (its generation), for its call.
    Op(u32, u32),
    /// The install of the [`Lead`] of slot `slot` (its generation).
    Lead(usize, u32),
}

struct Slot {
    /// The process descriptor, kept only for a datagram socket, and for a
    /// file the fixed file table had no room for. A stream socket and a
    /// file in the table have none.
    fd: Option<OwnedFd>,
    /// A descriptor is registered in the slot.
    live: bool,
    /// Test builds only, while `UringBackend::keep_test_fds` is set: a
    /// duplicate of a stream's descriptor, which `raw_fd` returns so a test
    /// can act on the socket beside the backend. Closed with the slot.
    #[cfg(test)]
    test_fd: Option<OwnedFd>,
    kind: FdKind,
    generation: u32,
    /// Whether it has an entry in the fixed file table, at its slot index.
    fixed: bool,
    /// A [`Lead`] in flight, counted in `sqes` once pushed; an install
    /// waiting in `UringBackend::install_queue` is not counted.
    lead: Lead,
    /// The lead in flight is its ring operation, not its install.
    lead_ring: bool,
    /// A disconnect has completed on the socket.
    disconnected: bool,
    /// An `AF_UNIX` stream: receives never poll first (see `start_recv`).
    unix: bool,
    /// The last receive left the socket empty.
    recv_drained: bool,
    /// An error taken from the socket by a `Writable`'s `SO_ERROR` read or
    /// a `Hangup`'s peek, kept for the next `Recv`. A send that fails with
    /// `EPIPE` while one is kept reports it instead, and leaves it kept.
    pending_error: Option<i32>,
    /// Operations on the descriptor whose final completion is not posted.
    ops: Vec<u32>,
    /// SQEs naming the descriptor whose completion has not arrived.
    sqes: u32,
    /// A `Close` waiting for `ops` and `sqes` to reach zero.
    close: Option<(u64, bool)>,
}

/// The [`CompletionBackend`] on io_uring. See the module documentation.
pub(crate) struct UringBackend {
    ring: Ring,
    caps: Caps,
    close_lead: CloseLead,
    limits: Limits,
    /// Size of the ring's fixed file table. Past it, a datagram socket or a
    /// file uses its process descriptor, and a stream socket is refused.
    table: u32,
    /// Sparse fixed-buffer table registered on `ring`.
    fixed_buffers: FixedBufferRegistry,
    /// Fixed-buffer slot reserved for this worker's send pool when
    /// `Config::registers_send_pool()` passed the probe and smaps check.
    send_pool_slot: Option<u16>,
    /// Buffer group IDs of provided buffer rings registered on `ring`
    /// (`register_buf_ring`), unregistered on `drain`/`drop` when `kernel_sqes == 0`.
    pbuf_bgids: Vec<u16>,
    /// `Config::fixed_buffer_sends`.
    fixed_buffer_sends: bool,
    #[cfg(test)]
    probe_override: Option<fixed_send::Allowed>,
    #[cfg(test)]
    last_pushed_op: Option<sqe::Op>,
    /// Test builds only: keep a duplicate of each registered stream's
    /// descriptor (`Slot::test_fd`). On by default, for tests that act on a
    /// connection's socket directly; a test of the descriptor count turns it
    /// off.
    #[cfg(test)]
    keep_test_fds: bool,
    slots: Vec<Slot>,
    free_slots: Vec<u32>,
    open: usize,
    ops: Vec<OpEntry>,
    free_ops: Vec<u32>,
    /// Send states of finished operations, none named by an SQE queued or in
    /// the kernel, for reuse (`recycle_send_state`).
    // Boxed because the state goes back into `Kind::Send`, which holds a box:
    // an SQE names `msg`, so its address must not change while `ops` grows.
    #[allow(clippy::vec_box)]
    spare_sends: Vec<Box<SendState>>,
    /// Operations submitted whose final completion is not posted.
    in_flight: usize,
    /// SQEs pushed (or queued in `overflow`) whose final completion has not
    /// arrived, the wake read and cancels included.
    kernel_sqes: usize,
    /// Operations the submission queue had no room for, in order.
    overflow: VecDeque<Sqe>,
    /// Completions posted and not yet collected, in order.
    ready: Vec<Completion>,
    /// How many of `ready` are final completions (neither `F_PROGRESS` nor
    /// `F_MORE`). `post` adds to it and `collect` takes it.
    ready_final: usize,
    cqes: Vec<(u64, i32, u32)>,
    efd: Arc<OwnedFd>,
    wake_buf: Box<u64>,
    wake_armed: bool,
    /// Sends that stopped for room since the backstop last ran, as an
    /// index in `ops` and its generation.
    backstop: Vec<(u32, u32)>,
    backstop_at: Option<Instant>,
    /// Whether the most recently submitted `Op::Recv` pushed an SQE with
    /// `IORING_RECVSEND_POLL_FIRST`. Read by `Driver::arm_recv` for
    /// `metrics::recv_direct::POLL_FIRST`.
    last_recv_poll_first: bool,
    /// A [`Lead`] or a `Hangup`'s peek was pushed while completions were
    /// handled; `wait` and `poll` submit it before they return, so a close's
    /// FIN or reset, or a `Hangup`'s result, does not wait for the next
    /// enter.
    urgent_pushed: bool,
    /// The byte a `Hangup`'s `MSG_PEEK` receive writes. Nothing reads it, so
    /// every peek shares it.
    peek_buf: Box<u8>,
    /// `FIXED_FD_INSTALL`s of stream sockets pushed whose descriptor has
    /// not been closed yet; at most [`MAX_TEMP_FDS`].
    temp_fds: usize,
    /// Installs waiting for `temp_fds` to fall below [`MAX_TEMP_FDS`], in
    /// order.
    install_queue: VecDeque<InstallReq>,
    /// What this backend has added to `metrics::RING_PUSH_RETRIES_PENDING`
    /// (`publish_push_retries`).
    published_push_retries: i64,
    /// When the current run of refused pushes began: set when
    /// `push_retries_pending` turns nonzero, cleared when it returns to 0.
    push_retries_since: Option<Instant>,
    /// Whether the current run of refused pushes has been logged
    /// (`note_push_retries`).
    push_retries_reported: bool,
    /// `Config::worker_index`, for the log line.
    worker_index: usize,
    /// Set when the wake read completes, cleared by `take_woken`.
    woken: bool,
    drained: bool,
}

impl UringBackend {
    /// Create the backend for one worker, with the ring sized and flagged
    /// from `config`.
    pub(crate) fn for_worker(
        config: &Config,
        limits: &Limits,
    ) -> Result<Self, crate::error::Error> {
        Self::for_worker_with_send_pool(config, limits, None)
    }

    /// Create the backend for one worker, with the ring sized and flagged
    /// from `config`, optionally appending `send_pool_region` to the
    /// fixed-buffer table past `max_registered_regions` before registering it.
    pub(crate) fn for_worker_with_send_pool(
        config: &Config,
        limits: &Limits,
        send_pool_region: Option<&MemoryRegion>,
    ) -> Result<Self, crate::error::Error> {
        crate::backend::uring::launch::check_kernel_floor(crate::memlock::KernelVersion::current())?;
        let ring = Ring::setup(config)?;
        // The kernel refuses a table larger than RLIMIT_NOFILE.
        let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: `rl` outlives the call.
        let nofile = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
            rl.rlim_cur
        } else {
            0
        };
        let table = (limits.max_fds as u64).min(nofile).min(u64::from(u32::MAX)) as u32;
        if table > 0 {
            ring.register_files_sparse(table)?;
        }
        let mut fixed_buffers =
            FixedBufferRegistry::new(&config.registered_regions, config.max_registered_regions);
        let send_pool_slot = send_pool_region.map(|r| fixed_buffers.push_send_pool(r));
        ring.register_buffers(&fixed_buffers)?;
        // SAFETY: a new eventfd, owned by the `OwnedFd` below.
        let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if efd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: `efd` is the new descriptor and nothing else owns it.
        let efd = Arc::new(unsafe { OwnedFd::from_raw_fd(efd) });
        let mut caps = Caps::SEND_WAITED
            .union(Caps::FILE_OPS)
            .union(Caps::CANCEL)
            .union(Caps::READ_CLOSED)
            .union(Caps::ZERO_COPY_SENDS)
            .union(Caps::FS_META)
            .union(Caps::PIDFD_POLL)
            .union(Caps::UDP_OPS)
            .union(Caps::NVME)
            .union(Caps::RECV_DONTWAIT);
        if config.defer_recv_arm {
            caps = caps.union(Caps::DEFER_RECV_ARM);
        }
        if config.fixed_buffer_sends {
            caps = caps.union(Caps::FIXED_BUFFER_SENDS);
        }
        let close_lead = ring.close_lead();
        let mut b = UringBackend {
            ring,
            caps,
            close_lead,
            limits: *limits,
            table,
            fixed_buffers,
            send_pool_slot,
            pbuf_bgids: Vec::new(),
            fixed_buffer_sends: config.fixed_buffer_sends,
            #[cfg(test)]
            probe_override: None,
            #[cfg(test)]
            last_pushed_op: None,
            #[cfg(test)]
            keep_test_fds: true,
            slots: Vec::new(),
            free_slots: Vec::new(),
            open: 0,
            ops: Vec::new(),
            free_ops: Vec::new(),
            spare_sends: Vec::new(),
            in_flight: 0,
            kernel_sqes: 0,
            overflow: VecDeque::new(),
            ready: Vec::new(),
            ready_final: 0,
            cqes: Vec::new(),
            efd,
            wake_buf: Box::new(0),
            wake_armed: false,
            backstop: Vec::new(),
            backstop_at: None,
            last_recv_poll_first: false,
            urgent_pushed: false,
            peek_buf: Box::new(0),
            temp_fds: 0,
            install_queue: VecDeque::new(),
            published_push_retries: 0,
            push_retries_since: None,
            push_retries_reported: false,
            worker_index: config.worker_index,
            woken: false,
            drained: false,
        };
        b.arm_wake();
        Ok(b)
    }

    /// Fixed-buffer slot reserved for this worker's send pool, if registered.
    pub(crate) fn send_pool_slot(&self) -> Option<u16> {
        self.send_pool_slot
    }

    /// Whether the most recently submitted `Op::Recv` armed its SQE with
    /// `IORING_RECVSEND_POLL_FIRST`.
    pub(crate) fn last_recv_poll_first(&self) -> bool {
        self.last_recv_poll_first
    }

    /// Whether registered stream descriptor `fd` is an `AF_UNIX` socket.
    pub(crate) fn is_unix(&self, fd: UringFd) -> bool {
        self.live_slot(fd).is_some_and(|s| self.slots[s].unix)
    }

    #[cfg(test)]
    pub(crate) fn fixed_buffers(&self) -> &FixedBufferRegistry {
        &self.fixed_buffers
    }

    #[cfg(test)]
    pub(crate) fn last_pushed_op(&self) -> Option<sqe::Op> {
        self.last_pushed_op
    }

    #[cfg(test)]
    pub(crate) fn clear_last_pushed_op(&mut self) {
        self.last_pushed_op = None;
    }

    /// The process descriptor of `fd`, if it is registered and keeps one
    /// (see `Slot::fd`), or the duplicate a test build keeps of a stream's.
    #[cfg(test)]
    pub(crate) fn raw_fd(&self, fd: UringFd) -> Option<RawFd> {
        let slot = self.live_slot(fd)?;
        let s = &self.slots[slot];
        s.fd.as_ref().or(s.test_fd.as_ref()).map(AsRawFd::as_raw_fd)
    }

    /// Whether streams registered from here on keep a duplicate descriptor
    /// for the test (`Slot::test_fd`).
    #[cfg(test)]
    pub(crate) fn set_keep_test_fds(&mut self, keep: bool) {
        self.keep_test_fds = keep;
    }

    /// Validate that `ptr..ptr + len` lies inside registered region `region`.
    pub(crate) fn validate_region(
        &self,
        region: RegionId,
        ptr: *const u8,
        len: u32,
    ) -> io::Result<()> {
        self.fixed_buffers
            .validate_region_ptr(region, ptr, len)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
    }

    /// Register `region` into slot `slot` of this worker's fixed-buffer table.
    pub(crate) fn register_region(&mut self, slot: u16, region: &MemoryRegion) -> io::Result<()> {
        self.fixed_buffers
            .set_slot(slot, region)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let iov = libc::iovec {
            iov_base: region.ptr() as *mut _,
            iov_len: region.len(),
        };
        // SAFETY: the caller of `Runtime::register_region` guarantees the
        // region outlives the registration; the slot was empty so no SQE
        // references it.
        let r = unsafe { self.ring.register_buffers_update_one(slot, iov) };
        if r.is_err() {
            let _ = self.fixed_buffers.clear_slot(slot);
        }
        r
    }

    /// Clear the table entry, then the kernel slot. Returns `InvalidInput` if
    /// the slot is already empty. Matches `backend/uring`: the kernel keeps a
    /// reference to the old mapped buffer for any already-submitted SQE, and
    /// later submissions naming the cleared slot are refused.
    pub(crate) fn unregister_region(&mut self, slot: u16) -> io::Result<()> {
        self.fixed_buffers
            .clear_slot(slot)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let empty = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        };
        // SAFETY: clearing a slot does not reference any user memory; the
        // caller of `Runtime::unregister_region` guarantees the backing memory
        // stays valid until any in-flight operations complete.
        unsafe { self.ring.register_buffers_update_one(slot, empty) }
    }

    /// Clear `slot` if this worker holds a region in it; a no-op if the slot is
    /// empty (used to roll back a partially failed registration).
    pub(crate) fn release_region(&mut self, slot: u16) -> io::Result<()> {
        if self.fixed_buffers.is_occupied(slot) {
            self.unregister_region(slot)
        } else {
            Ok(())
        }
    }

    /// Register a provided buffer ring for multishot UDP receives on `ring`.
    ///
    /// # Safety
    ///
    /// The caller must keep `provided` alive and unmoved until either this
    /// backend has been drained with 0 outstanding operations (which
    /// unregisters the ring synchronously before the ring fd closes) or this
    /// backend is dropped before any [`Op::RecvMsgMulti`] referencing
    /// `provided` is submitted (closing the `io_uring` fd before `provided` is
    /// unmapped).
    pub(crate) unsafe fn register_buf_ring(
        &mut self,
        provided: &crate::backend::ProvidedBufRing,
    ) -> Result<(), crate::error::Error> {
        self.ring.register_buf_ring(provided)?;
        self.pbuf_bgids.push(provided.bgid());
        Ok(())
    }

    /// Synchronously unregister every provided buffer ring registered on
    /// `ring`, releasing the kernel's pin on the ring pages. Only called when
    /// `kernel_sqes == 0`.
    fn unregister_all_buf_rings(&mut self) {
        debug_assert_eq!(self.kernel_sqes, 0);
        for bgid in self.pbuf_bgids.drain(..) {
            if self.ring.unregister_buf_ring(bgid).is_err() {
                crate::metrics::RING.increment(crate::metrics::ring::SQE_SUBMIT_FAILURES);
            }
        }
    }

    /// Synchronously clear every occupied registered-buffer slot so its
    /// `RLIMIT_MEMLOCK` charge is released immediately instead of waiting for
    /// asynchronous ring teardown. Only called when `kernel_sqes == 0`.
    fn unregister_all_regions(&mut self) {
        debug_assert_eq!(self.kernel_sqes, 0);
        let empty = libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        };
        let count = self.fixed_buffers.iovecs().len();
        for idx in 0..count {
            let slot = idx as u16;
            if self.fixed_buffers.is_occupied(slot) {
                // SAFETY: `kernel_sqes == 0`, so nothing referencing the slot
                // is in flight.
                if unsafe { self.ring.register_buffers_update_one(slot, empty) }.is_ok() {
                    let _ = self.fixed_buffers.clear_slot(slot);
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn force_enter_eagain(&mut self, count: usize) {
        self.ring.force_enter_eagain(count);
    }

    #[cfg(test)]
    pub(crate) fn submit_refused(&self) -> bool {
        self.ring.submit_refused()
    }

    fn fixed_send_allowed(&self) -> fixed_send::Allowed {
        #[cfg(test)]
        if let Some(allowed) = self.probe_override {
            return allowed;
        }
        fixed_send::allowed()
    }

    fn has_zc_send(&self, slot: usize) -> bool {
        self.slots[slot].ops.iter().any(|&i| {
            matches!(
                &self.ops[i as usize].kind,
                Kind::Send(st) if st.notif_pending > 0 || st.zc_in_flight
            )
        })
    }

    fn live_slot(&self, fd: UringFd) -> Option<usize> {
        let s = self.slots.get(fd.slot as usize)?;
        (s.live && s.generation == fd.generation).then_some(fd.slot as usize)
    }

    fn raw(&self, slot: usize) -> RawFd {
        self.slots[slot].fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    fn sqe_fd(&self, slot: usize) -> sqe::Fd {
        if self.slots[slot].fixed {
            sqe::Fd::Fixed(slot as u32)
        } else {
            sqe::Fd::Raw(self.raw(slot))
        }
    }

    /// Push `sqe`, or queue it behind earlier ones the submission queue had
    /// no room for (contract 1).
    ///
    /// # Safety
    ///
    /// The memory `sqe` names stays valid until its completion arrives.
    unsafe fn push(&mut self, sqe: Sqe) {
        self.kernel_sqes += 1;
        // SAFETY: the caller's promise.
        if !self.overflow.is_empty() || unsafe { self.ring.engine.push(&sqe) }.is_err() {
            self.overflow.push_back(sqe);
        }
    }

    /// Push queued operations while the submission queue takes them.
    fn flush_overflow(&mut self) {
        while let Some(sqe) = self.overflow.front() {
            // SAFETY: queued by `push`, whose caller keeps the memory valid.
            if unsafe { self.ring.engine.push(sqe) }.is_err() {
                // Submit what the queue holds, to make room, and try once
                // more; what is left waits for the next enter.
                let _ = self.ring.submit_and_get_events();
                let Some(sqe) = self.overflow.front() else {
                    break;
                };
                // SAFETY: as above.
                if unsafe { self.ring.engine.push(sqe) }.is_err() {
                    return;
                }
            }
            self.overflow.pop_front();
        }
    }

    fn arm_wake(&mut self) {
        if self.wake_armed || self.drained {
            return;
        }
        self.wake_armed = true;
        let buf: *mut u64 = &mut *self.wake_buf;
        let sqe = Sqe::new(
            sqe::Op::Read {
                fd: sqe::Fd::Raw(self.efd.as_raw_fd()),
                buf: buf.cast(),
                len: 8,
                offset: 0,
            },
            encode(TAG_WAKE, 0, 0),
        );
        // SAFETY: `wake_buf` is boxed and outlives the read (or is leaked
        // with it, see `Drop`).
        unsafe { self.push(sqe) };
    }

    /// Reserve a free slot below `self.table` for a direct `IORING_OP_OPENAT`,
    /// without installing an `OwnedFd` in `Slot::fd` (so `live_slot` ignores
    /// it until released).
    fn alloc_fixed_slot(&mut self) -> Option<u32> {
        if self.open >= self.limits.max_fds || self.table == 0 {
            return None;
        }
        let limit = self.table.min(sqe::MAX_FILE_INDEX + 1);
        if let Some(pos) = self.free_slots.iter().rposition(|&s| s < limit) {
            let slot = self.free_slots.swap_remove(pos);
            self.open += 1;
            return Some(slot);
        }
        if (self.slots.len() as u32) < limit {
            let slot = self.slots.len() as u32;
            self.slots.push(Slot {
                fd: None,
                live: false,
                #[cfg(test)]
                test_fd: None,
                kind: FdKind::File,
                generation: 0,
                fixed: false,
                lead: Lead::None,
                lead_ring: false,
                disconnected: false,
                unix: false,
                recv_drained: false,
                pending_error: None,
                ops: Vec::new(),
                sqes: 0,
                close: None,
            });
            self.open += 1;
            return Some(slot);
        }
        None
    }

    /// Release a temporary fixed-file slot reserved by [`alloc_fixed_slot`].
    fn release_fixed_slot(&mut self, slot: u32) {
        let s = &mut self.slots[slot as usize];
        s.generation = s.generation.wrapping_add(1);
        s.fixed = false;
        s.pending_error = None;
        s.recv_drained = false;
        self.free_slots.push(slot);
        self.open -= 1;
    }

    fn new_detached_op(&mut self, user_data: u64, kind: Kind) -> u32 {
        let index = match self.free_ops.pop() {
            Some(i) => i,
            None => {
                self.ops.push(OpEntry {
                    generation: 0,
                    user_data: 0,
                    slot: DETACHED_SLOT,
                    kind: Kind::File,
                    room: Room::None,
                    sqes: 0,
                    cancelled: false,
                    finished: true,
                });
                (self.ops.len() - 1) as u32
            }
        };
        let e = &mut self.ops[index as usize];
        e.generation = e.generation.wrapping_add(1) & GEN_MASK;
        e.user_data = user_data;
        e.slot = DETACHED_SLOT;
        e.kind = kind;
        e.room = Room::None;
        e.sqes = 0;
        e.cancelled = false;
        e.finished = false;
        index
    }

    /// Push an SQE of detached operation `index` (not attached to a registered
    /// descriptor `Slot`).
    ///
    /// # Safety
    ///
    /// As [`push`](Self::push).
    unsafe fn push_detached_op(&mut self, index: u32, tag: u64, op: sqe::Op) {
        #[cfg(test)]
        if tag == TAG_MAIN {
            self.last_pushed_op = Some(op);
        }
        let e = &mut self.ops[index as usize];
        e.sqes += 1;
        let ud = encode(tag, index, e.generation);
        // SAFETY: the caller's promise.
        unsafe { self.push(Sqe::new(op, ud)) };
    }

    fn new_op(&mut self, user_data: u64, slot: usize, kind: Kind) -> u32 {
        let index = match self.free_ops.pop() {
            Some(i) => i,
            None => {
                self.ops.push(OpEntry {
                    generation: 0,
                    user_data: 0,
                    slot: 0,
                    kind: Kind::File,
                    room: Room::None,
                    sqes: 0,
                    cancelled: false,
                    finished: true,
                });
                (self.ops.len() - 1) as u32
            }
        };
        let e = &mut self.ops[index as usize];
        e.generation = e.generation.wrapping_add(1) & GEN_MASK;
        e.user_data = user_data;
        e.slot = slot as u32;
        e.kind = kind;
        e.room = Room::None;
        e.sqes = 0;
        e.cancelled = false;
        e.finished = false;
        self.slots[slot].ops.push(index);
        index
    }

    /// Push an SQE of operation `index` that names its descriptor.
    ///
    /// # Safety
    ///
    /// As [`push`](Self::push).
    unsafe fn push_op(&mut self, index: u32, tag: u64, op: sqe::Op) {
        #[cfg(test)]
        if tag == TAG_MAIN {
            self.last_pushed_op = Some(op);
        }
        let e = &mut self.ops[index as usize];
        e.sqes += 1;
        let ud = encode(tag, index, e.generation);
        let slot = e.slot as usize;
        self.slots[slot].sqes += 1;
        // SAFETY: the caller's promise.
        unsafe { self.push(Sqe::new(op, ud)) };
    }

    /// Move the ready completions to `out`. An operation stays counted in
    /// flight until its final completion is collected (for `SendZc` with
    /// `F_MORE`, its `F_NOTIF` completion), as on `MioBackend`; progress
    /// completions and `SendZc` operation completions carrying `F_MORE` leave
    /// it in flight.
    fn collect(&mut self, out: &mut Vec<Completion>) {
        self.in_flight -= std::mem::take(&mut self.ready_final);
        out.append(&mut self.ready);
    }

    /// Post `c` for the next `collect`, counting it in `ready_final` when it
    /// is an operation's final completion. `UringBackend` never sets
    /// `F_MORE` on `Recv` (no `Caps::RECV_HINTS`), so `F_MORE` appears only
    /// on a `SendZc` operation completion whose `F_NOTIF` completion is
    /// still owed or on a `RecvMsgMulti` completion while the multishot
    /// stays armed.
    #[inline]
    fn post(&mut self, c: Completion) {
        self.ready_final += usize::from(c.flags & (F_PROGRESS | F_MORE) == 0);
        self.ready.push(c);
    }

    fn complete_now(&mut self, user_data: u64, result: i32) {
        self.post(Completion {
            user_data,
            result,
            flags: 0,
        });
    }

    /// Post operation `index`'s final completion.
    fn finish(&mut self, index: u32, result: i32, flags: u32) {
        let e = &mut self.ops[index as usize];
        debug_assert!(!e.finished);
        e.finished = true;
        let (ud, slot) = (e.user_data, e.slot);
        if e.room != Room::None {
            // A room poll still armed (a multishot one stays armed until
            // cancelled) would hold the descriptor's close.
            let target = encode(TAG_ROOM, index, e.generation);
            self.push_cancel(target);
        }
        self.post(Completion {
            user_data: ud,
            result,
            flags,
        });
        if slot != DETACHED_SLOT {
            let slot = slot as usize;
            let ops = &mut self.slots[slot].ops;
            if let Some(pos) = ops.iter().position(|&i| i == index) {
                ops.swap_remove(pos);
            }
            self.maybe_free(index);
            self.try_close(slot);
        } else {
            self.maybe_free(index);
        }
    }

    fn maybe_free(&mut self, index: u32) {
        let e = &mut self.ops[index as usize];
        if e.finished && e.sqes == 0 {
            let kind = std::mem::replace(&mut e.kind, Kind::File);
            self.free_ops.push(index);
            if let Kind::Send(st) = kind {
                self.recycle_send_state(st);
            }
        }
    }

    /// Complete the send operation of `Send`, `SendV` or `SendZc`.
    ///
    /// When kernel zero-copy notifications are still pending
    /// (`notif_pending > 0`), posts the operation completion with `F_MORE` now
    /// so the driver can settle the send and submit the next one on the
    /// socket, and holds the entry until `notif_pending` reaches 0 to post the
    /// final `F_NOTIF` completion.
    fn finish_send_op(&mut self, index: u32, result: i32) {
        let e = &mut self.ops[index as usize];
        let (ud, room, generation) = (e.user_data, e.room, e.generation);
        let Kind::Send(st) = &mut e.kind else {
            unreachable!("finish_send_op on a send")
        };
        if st.op_done {
            return;
        }
        let waited = st.waited;
        if st.notif_pending == 0 {
            let flags = if waited { F_WAITED } else { 0 };
            self.finish(index, result, flags);
        } else {
            st.op_done = true;
            st.waiting = false;
            if room != Room::None {
                let target = encode(TAG_ROOM, index, generation);
                self.push_cancel(target);
            }
            let flags = (if waited { F_WAITED } else { 0 }) | F_MORE;
            self.post(Completion {
                user_data: ud,
                result,
                flags,
            });
        }
    }

    fn push_cancel(&mut self, target: u64) {
        // SAFETY: names no memory.
        unsafe {
            self.push(Sqe::new(
                sqe::Op::Cancel { target },
                encode(TAG_IGNORE, 0, 0),
            ))
        };
    }

    /// Whether operation `index` was cancelled, its descriptor is closing, or
    /// the backend is draining, so that it ends instead of continuing.
    fn ending(&self, index: u32) -> bool {
        let e = &self.ops[index as usize];
        let slot = e.slot;
        self.drained
            || e.cancelled
            || slot == DETACHED_SLOT
            || self.slots[slot as usize].close.is_some()
    }

    /// Send the remainder of `Send`/`SendV`/`SendZc` `index`.
    fn start_send(&mut self, index: u32) {
        let slot = self.ops[index as usize].slot as usize;
        let fd = self.sqe_fd(slot);
        let e = &mut self.ops[index as usize];
        let Kind::Send(st) = &mut e.kind else {
            unreachable!("start_send on a send")
        };
        st.sending = true;
        st.waiting = false;
        let is_send_pool = st.fixed_buf.is_some() && st.fixed_buf == self.send_pool_slot;
        let fixed_buf = if is_send_pool {
            st.fixed_buf
        } else {
            st.fixed_buf.take()
        };
        let op = if let Some(buf_index) = fixed_buf {
            if !is_send_pool {
                crate::metrics::RING.increment(crate::metrics::ring::SEND_FIXED_BUFFER);
            }
            st.zc_in_flight = true;
            if st.iov.len() == 1 && st.progress == 0 {
                let v = st.iov[0];
                st.last_send_len = st.total;
                sqe::Op::SendZcFixed {
                    fd,
                    // SAFETY: `progress == 0` on the first attempt.
                    buf: v.iov_base as *const u8,
                    len: v.iov_len as u32,
                    flags: crate::completion::STREAM_SEND_FLAGS,
                    buf_index,
                }
            } else {
                fill_remaining_iov(&st.iov, st.progress, &mut st.cur);
                st.msg.msg_iov = st.cur.as_mut_ptr();
                st.msg.msg_iovlen = st.cur.len() as _;
                st.last_send_len = st.total - st.progress;
                sqe::Op::SendMsgZcFixed {
                    fd,
                    msg: &raw const st.msg,
                    flags: crate::completion::STREAM_SEND_FLAGS as u32,
                    buf_index,
                }
            }
        } else if st.plain_send {
            let Some((ptr, len)) = first_unsent_slice(&st.iov, st.progress) else {
                st.sending = false;
                let total = st.total as i32;
                self.finish_send_op(index, total);
                return;
            };
            st.last_send_len = len as usize;
            sqe::Op::Send {
                fd,
                buf: ptr,
                len,
                flags: crate::completion::STREAM_SEND_FLAGS,
            }
        } else if st.zero_copy && !st.plain_msg {
            fill_remaining_iov(&st.iov, st.progress, &mut st.cur);
            st.msg.msg_iov = st.cur.as_mut_ptr();
            st.msg.msg_iovlen = st.cur.len() as _;
            st.zc_in_flight = true;
            st.last_send_len = st.total - st.progress;
            sqe::Op::SendMsgZc {
                fd,
                msg: &raw const st.msg,
                flags: crate::completion::STREAM_SEND_FLAGS as u32,
            }
        } else if !st.vectored {
            let v = st.iov[0];
            let rem = v.iov_len - st.progress;
            st.last_send_len = rem;
            sqe::Op::Send {
                fd,
                // SAFETY: `progress < iov_len`.
                buf: unsafe { (v.iov_base as *const u8).add(st.progress) },
                len: rem as u32,
                flags: crate::completion::STREAM_SEND_FLAGS,
            }
        } else {
            fill_remaining_iov(&st.iov, st.progress, &mut st.cur);
            st.msg.msg_iov = st.cur.as_mut_ptr();
            st.msg.msg_iovlen = st.cur.len() as _;
            st.last_send_len = st.total - st.progress;
            sqe::Op::SendMsg {
                fd,
                msg: &raw const st.msg,
                flags: crate::completion::STREAM_SEND_FLAGS as u32,
            }
        };
        // SAFETY: the buffers are the driver's until the final completion (or
        // `F_NOTIF` for `SendZc`), and `msg` and `cur` are in the boxed state,
        // which outlives the SQE.
        unsafe { self.push_op(index, TAG_MAIN, op) };
    }

    /// Arm a `POLLOUT` poll for operation `index`.
    fn arm_room(&mut self, index: u32, multi: bool) {
        let slot = self.ops[index as usize].slot as usize;
        let fd = self.sqe_fd(slot);
        self.ops[index as usize].room = if multi { Room::Multi } else { Room::OneShot };
        // SAFETY: names no memory.
        unsafe {
            self.push_op(
                index,
                TAG_ROOM,
                sqe::Op::PollAdd {
                    fd,
                    mask: libc::POLLOUT as u32,
                    multi,
                },
            )
        };
    }

    /// Send `index` stopped for room after `progress` bytes (contract 4).
    fn stop_for_room(&mut self, index: u32) {
        let e = &mut self.ops[index as usize];
        let (ud, room, generation) = (e.user_data, e.room, e.generation);
        let Kind::Send(st) = &mut e.kind else {
            unreachable!()
        };
        st.waited = true;
        st.waiting = true;
        let mut progress = None;
        if st.progress > st.reported || !st.posted {
            st.reported = st.progress;
            st.posted = true;
            progress = Some(st.progress as i32);
        }
        let list = !st.in_backstop;
        st.in_backstop = true;
        if let Some(p) = progress {
            self.post(Completion {
                user_data: ud,
                result: p,
                flags: F_PROGRESS | F_WAITED,
            });
        }
        if list {
            self.backstop.push((index, generation));
        }
        if self.backstop_at.is_none() {
            self.backstop_at = Some(Instant::now() + SEND_BACKSTOP_INTERVAL);
        }
        if room == Room::None {
            self.arm_room(index, false);
        }
    }

    /// Once the backstop's deadline has passed, send again every send still
    /// waiting for room.
    fn run_backstop(&mut self) {
        match self.backstop_at {
            Some(at) if Instant::now() >= at => {}
            _ => return,
        }
        self.backstop_at = None;
        let list = std::mem::take(&mut self.backstop);
        for (index, generation) in list {
            let e = &mut self.ops[index as usize];
            if e.generation != generation {
                continue;
            }
            let Kind::Send(st) = &mut e.kind else {
                continue;
            };
            st.in_backstop = false;
            if e.finished || st.op_done || !st.waiting {
                continue;
            }
            // A retry that takes no byte stops again, which lists it again
            // and posts nothing new.
            self.start_send(index);
        }
    }

    /// The `timeout` of a `wait`, bounded by the send backstop and, while the
    /// ring has refused a push or a submit, by the retry (`OVERFLOW_RETRY`).
    fn bound(&self, timeout: Option<Duration>) -> Option<Duration> {
        let mut t = timeout;
        if let Some(at) = self.backstop_at {
            let left = at.saturating_duration_since(Instant::now());
            t = Some(t.map_or(left, |t| t.min(left)));
        }
        if self.push_retries_pending() > 0 {
            t = Some(t.map_or(OVERFLOW_RETRY, |t| t.min(OVERFLOW_RETRY)));
        }
        t
    }

    /// What the ring refused and this backend still owes: the operations in
    /// the overflow queue, and one for a submit the kernel refused with SQEs
    /// left queued (`Ring::submit_refused`). The io_uring driver counts its
    /// retry lists the same way (`Driver::push_retries_pending`).
    fn push_retries_pending(&self) -> usize {
        self.overflow.len() + usize::from(self.ring.submit_refused())
    }

    /// Publish `push_retries_pending` to
    /// `metrics::RING_PUSH_RETRIES_PENDING` as a change to this backend's
    /// share, and report a long run of refusals (`note_push_retries`).
    fn publish_push_retries(&mut self) {
        let pending = self.push_retries_pending();
        let delta = pending as i64 - self.published_push_retries;
        if delta != 0 {
            crate::metrics::RING_PUSH_RETRIES_PENDING.add(delta);
            self.published_push_retries = pending as i64;
        }
        self.note_push_retries(pending, Instant::now);
    }

    /// Once pushes have been owed for `PUSH_RETRY_REPORT_AFTER`, log one
    /// line at `warn` per run of refusals, as the io_uring driver does. A
    /// run ends when nothing is owed. `now` is read only while something is
    /// owed. Returns whether it logged.
    fn note_push_retries(&mut self, pending: usize, now: impl FnOnce() -> Instant) -> bool {
        if pending == 0 {
            self.push_retries_since = None;
            self.push_retries_reported = false;
            return false;
        }
        let now = now();
        let since = *self.push_retries_since.get_or_insert(now);
        let owed_for = now.duration_since(since);
        if self.push_retries_reported
            || owed_for < crate::backend::uring::ring::PUSH_RETRY_REPORT_AFTER
        {
            return false;
        }
        self.push_retries_reported = true;
        log::warn!(
            "worker {}: the ring has refused submissions for {:.1} s, \
             {pending} still owed; retrying with waits of up to {} ms \
             (ringline/ring/push_retries_pending, ringline/ring \
             op=push_retry_waits)",
            self.worker_index,
            owed_for.as_secs_f64(),
            OVERFLOW_RETRY.as_millis(),
        );
        true
    }

    /// Withdraw this backend's share of `metrics::RING_PUSH_RETRIES_PENDING`
    /// at worker exit: from `drain`, `Drop`, and the event loop's
    /// `close_ring` when the loop is leaked.
    pub(crate) fn unpublish_push_retries(&mut self) {
        if self.published_push_retries != 0 {
            crate::metrics::RING_PUSH_RETRIES_PENDING.sub(self.published_push_retries);
            self.published_push_retries = 0;
        }
    }

    fn reap(&mut self) {
        let mut cqes = std::mem::take(&mut self.cqes);
        self.ring.reap(&mut cqes);
        if !cqes.is_empty() {
            crate::metrics::RING.add(crate::metrics::ring::CQE_PROCESSED, cqes.len() as u64);
        }
        for &(ud, res, flags) in &cqes {
            self.on_cqe(ud, res, flags);
        }
        cqes.clear();
        self.cqes = cqes;
    }

    fn on_cqe(&mut self, ud: u64, res: i32, flags: u32) {
        let (tag, index, generation) = decode(ud);
        match tag {
            TAG_WAKE => {
                self.kernel_sqes -= 1;
                self.wake_armed = false;
                self.woken = true;
                self.arm_wake();
                return;
            }
            TAG_IGNORE => {
                self.kernel_sqes -= 1;
                return;
            }
            TAG_SLOT | TAG_SLOT_INSTALL => {
                self.kernel_sqes -= 1;
                let install = tag == TAG_SLOT_INSTALL;
                // Closes the install's descriptor before it returns.
                self.on_lead(index as usize, generation, res, install);
                if install {
                    self.temp_fds -= 1;
                    self.pump_installs();
                }
                return;
            }
            TAG_INSTALL => {
                // Closes the install's descriptor before it returns.
                self.on_op_cqe(tag, index, generation, res, flags);
                self.temp_fds -= 1;
                self.pump_installs();
                return;
            }
            TAG_MAIN => {
                if self.finish_direct(index, generation, res, flags) {
                    return;
                }
            }
            TAG_ROOM => {}
            _ => {
                crate::metrics::RING.increment(crate::metrics::ring::CQE_UNKNOWN_TAG);
                debug_assert!(false, "unknown completion tag {tag}");
                return;
            }
        }
        self.on_op_cqe(tag, index, generation, res, flags);
    }

    /// Finish operation `index` at its [`TAG_MAIN`] completion without
    /// [`on_op_cqe`](Self::on_op_cqe), when that completion is the common
    /// one: a `Recv` that read bytes or a `PlainSend` that wrote all `len`
    /// bytes, with the operation's generation, only this SQE, no room poll
    /// and no notification owed, and no `Close` waiting on the descriptor.
    /// Returns whether it finished the operation; when it returns `false` it
    /// has changed nothing, and `on_op_cqe` handles the completion (a stale
    /// one included).
    ///
    /// It does what `on_op_cqe` does for such a completion (`on_main`,
    /// `finish`, `maybe_free`; `try_close` has nothing to do), with one
    /// lookup of the operation and one of the slot. It is a function of its
    /// own, inlined into `on_cqe`, so that these completions do not pay for
    /// `on_op_cqe`'s frame.
    #[inline(always)]
    fn finish_direct(&mut self, index: u32, generation: u32, res: i32, flags: u32) -> bool {
        let Some(e) = self.ops.get_mut(index as usize) else {
            return false;
        };
        if e.generation != generation
            || e.sqes != 1
            || e.finished
            || e.room != Room::None
            || e.slot == DETACHED_SLOT
            || cqueue::more(flags)
        {
            return false;
        }
        let recv = match e.kind {
            Kind::Recv { probe: false, .. } => true,
            Kind::PlainSend { .. } => false,
            _ => return false,
        };
        let direct = match e.kind {
            Kind::PlainSend { len, .. } => res >= 0 && res as u32 == len,
            _ => res > 0,
        };
        let s = &mut self.slots[e.slot as usize];
        if !direct || s.close.is_some() {
            return false;
        }
        if recv {
            s.recv_drained = !cqueue::sock_nonempty(flags);
        }
        s.sqes -= 1;
        if let Some(pos) = s.ops.iter().position(|&i| i == index) {
            s.ops.swap_remove(pos);
        }
        e.sqes = 0;
        e.finished = true;
        // Neither kind owns anything to drop.
        e.kind = Kind::File;
        let user_data = e.user_data;
        self.kernel_sqes -= 1;
        self.free_ops.push(index);
        self.post(Completion {
            user_data,
            result: res,
            flags: 0,
        });
        true
    }

    /// A completion of operation `index`'s SQE tagged `tag` ([`TAG_MAIN`],
    /// [`TAG_ROOM`] or [`TAG_INSTALL`]).
    fn on_op_cqe(&mut self, tag: u64, index: u32, generation: u32, res: i32, flags: u32) {
        // The temporary descriptor a `FIXED_FD_INSTALL` made is closed when
        // this drops, whatever happens to the operation.
        let installed = (tag == TAG_INSTALL && res >= 0).then(|| {
            // SAFETY: `FIXED_FD_INSTALL` returned a new descriptor that
            // nothing else owns.
            unsafe { OwnedFd::from_raw_fd(res) }
        });
        let Some(e) = self.ops.get_mut(index as usize) else {
            return;
        };
        if e.generation != generation {
            debug_assert!(false, "a completion outlived its operation");
            return;
        }
        let more = (tag == TAG_ROOM || tag == TAG_MAIN) && cqueue::more(flags);
        let slot = e.slot;
        if !more {
            e.sqes -= 1;
            self.kernel_sqes -= 1;
            if slot != DETACHED_SLOT {
                self.slots[slot as usize].sqes -= 1;
            }
            if tag == TAG_ROOM {
                e.room = Room::None;
            }
        }
        if e.finished {
            if matches!(
                e.kind,
                Kind::OpenAt {
                    phase: OpenPhase::Installing,
                    ..
                }
            ) && res >= 0
            {
                // SAFETY: `FixedFdInstall` installed this fresh fd and the
                // operation is already finished, so no caller takes ownership.
                unsafe {
                    libc::close(res);
                }
            }
            self.maybe_free(index);
            if slot != DETACHED_SLOT {
                self.try_close(slot as usize);
            }
            return;
        }
        if tag == TAG_ROOM {
            self.on_room(index, res, more);
        } else if tag == TAG_INSTALL {
            self.on_install(index, res, installed);
        } else {
            self.on_main(index, res, flags);
        }
        // An SQE that ended without finishing its operation can be the last
        // one a closing descriptor waited for.
        if slot != DETACHED_SLOT {
            self.try_close(slot as usize);
        }
    }

    fn on_main(&mut self, index: u32, res: i32, flags: u32) {
        let ending = self.ending(index);
        let slot = self.ops[index as usize].slot as usize;
        match &mut self.ops[index as usize].kind {
            Kind::Recv {
                dontwait, probe, ..
            } => {
                let dontwait = *dontwait;
                if std::mem::take(probe) && res <= 0 {
                    // No byte ahead of the kept error: report it, whatever
                    // the socket said after it.
                    if let Some(e) = self.slots[slot].pending_error.take() {
                        self.finish(index, -e, 0);
                        return;
                    }
                }
                if res == -libc::EINTR || (!dontwait && res == -libc::EAGAIN) {
                    if ending {
                        self.finish(index, -libc::ECANCELED, 0);
                    } else {
                        self.start_recv(index);
                    }
                    return;
                }
                let s = &mut self.slots[slot];
                let result = if res > 0 {
                    s.recv_drained = !cqueue::sock_nonempty(flags);
                    res
                } else if res == 0 {
                    match s.pending_error.take() {
                        Some(e) => -e,
                        None => 0,
                    }
                } else {
                    if !(dontwait && res == -libc::EAGAIN) {
                        s.pending_error = None;
                    }
                    res
                };
                self.finish(index, result, 0);
            }
            Kind::Hangup { peeking } => {
                if !*peeking {
                    // The poll fired (or was cancelled).
                    if res < 0 || ending {
                        self.finish(index, if ending { -libc::ECANCELED } else { res }, 0);
                    } else if res & i32::from(libc::POLLIN) != 0
                        && res & i32::from(libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) == 0
                    {
                        // Bytes are waiting (poll(2): `POLLIN` is data to
                        // read; the peer's end sets `POLLRDHUP` and an error
                        // `POLLERR`), so no peek is needed.
                        self.finish(index, 1, 0);
                    } else {
                        self.start_peek(index);
                    }
                    return;
                }
                *peeking = false;
                match res {
                    1.. => self.finish(index, 1, 0),
                    0 => self.finish(index, 0, 0),
                    _ if res == -libc::EAGAIN || res == -libc::EINTR => {
                        // Nothing waiting and no end yet: wait again.
                        if ending {
                            self.finish(index, -libc::ECANCELED, 0);
                        } else if res == -libc::EINTR {
                            self.start_peek(index);
                        } else {
                            self.arm_poll_in(index, (libc::POLLIN | libc::POLLRDHUP) as u32);
                        }
                    }
                    _ if res == -libc::ECANCELED => self.finish(index, res, 0),
                    _ => {
                        // The socket's error, which the peek took from the
                        // socket: keep it for the next `Recv`, which reports
                        // it (`MioBackend`'s peek keeps it the same way).
                        // The peer has reset or the connection failed, with
                        // nothing waiting.
                        let s = &mut self.slots[slot];
                        if s.pending_error.is_none() {
                            s.pending_error = Some(-res);
                        }
                        self.finish(index, 0, 0);
                    }
                }
            }
            // The poll fired: the peer's end or an error.
            Kind::ReadClosed => self.finish(index, res.min(0), 0),
            &mut Kind::PlainSend { buf, len } => {
                self.promote_plain_send(index, buf, len);
                self.on_main(index, res, flags);
            }
            Kind::Send(st) => {
                if cqueue::notif(flags) {
                    st.notif_pending -= 1;
                    if cqueue::zc_copied(res) {
                        if st.unsent_notifs > 0 {
                            st.unsent_notifs -= 1;
                        } else {
                            st.zc_copied = true;
                        }
                    }
                    if st.notif_pending == 0 && st.op_done {
                        let copied = if st.zc_copied { F_ZC_COPIED } else { 0 };
                        self.finish(index, 0, F_NOTIF | copied);
                    }
                    return;
                }
                let was_zc = st.zc_in_flight;
                st.sending = false;
                st.zc_in_flight = false;
                if cqueue::more(flags) {
                    st.notif_pending += 1;
                    if res <= 0 {
                        st.unsent_notifs += 1;
                    }
                }
                // `-ENOMEM` from a zero-copy send (`SendMsgZc` / `SendZcFixed` /
                // `SendMsgZcFixed`): pages do not fit under `RLIMIT_MEMLOCK`.
                // Count it once, clear `fixed_buf`, and resend the rest with
                // copying `SendMsg` (or `Send` for a single slice), which pins
                // no pages. If a copying `SendMsg` also fails with `-ENOMEM`,
                // fall back to per-slice plain `Send`s without counting it as a
                // zero-copy memlock refusal.
                if res == -libc::ENOMEM && !ending {
                    if was_zc && !st.plain_msg && !st.plain_send {
                        crate::metrics::POOL.increment(crate::metrics::pool::SEND_ZC_ENOMEM);
                        st.fixed_buf = None;
                        st.plain_msg = true;
                        self.start_send(index);
                        return;
                    }
                    if !was_zc && st.plain_msg && !st.plain_send {
                        st.plain_send = true;
                        self.start_send(index);
                        return;
                    }
                }
                if res > 0 {
                    st.progress += res as usize;
                }
                let (progress, total, last_send_len, plain_send) =
                    (st.progress, st.total, st.last_send_len, st.plain_send);
                if res > 0 && progress == total {
                    self.finish_send_op(index, total as i32);
                } else if res > 0 && plain_send && res as usize == last_send_len {
                    // The plain-send drain sent this iovec in full; move on to
                    // the next slice without marking the socket full.
                    if ending {
                        self.finish_send_op(index, -libc::ECANCELED);
                    } else {
                        self.start_send(index);
                    }
                } else if res > 0 || res == -libc::EAGAIN || res == -libc::EINTR {
                    if ending {
                        self.finish_send_op(index, -libc::ECANCELED);
                    } else if res == -libc::EINTR {
                        self.start_send(index);
                    } else {
                        if res == -libc::EAGAIN {
                            crate::metrics::POOL.increment(crate::metrics::pool::SEND_EAGAIN);
                        }
                        self.stop_for_room(index);
                    }
                } else {
                    let res = if res == 0 { -libc::EPIPE } else { res };
                    // A `Hangup`'s peek or a `Writable` may have taken the
                    // socket's error (a reset), after which a send fails with
                    // `EPIPE`: report the kept error, as the send would have
                    // had nothing taken it, and keep it for the next `Recv`.
                    let kept = self.slots.get(slot).and_then(|s| s.pending_error);
                    let res = match kept {
                        Some(e) if res == -libc::EPIPE => -e,
                        _ => res,
                    };
                    self.finish_send_op(index, res);
                }
            }
            Kind::Connect
            | Kind::Shutdown
            | Kind::DatagramSend
            | Kind::File
            | Kind::FsMeta
            | Kind::PidfdPoll => self.finish(index, res, 0),
            Kind::RecvMsgMulti => {
                let mut out_flags = 0u32;
                if let Some(bid) = cqueue::buffer_select(flags) {
                    out_flags |= encode_buffer_flag(bid);
                }
                if cqueue::more(flags) {
                    out_flags |= F_MORE;
                    let ud = self.ops[index as usize].user_data;
                    self.post(Completion {
                        user_data: ud,
                        result: res,
                        flags: out_flags,
                    });
                } else {
                    self.finish(index, res, out_flags);
                }
            }
            Kind::OpenAt { fixed_slot, phase } => {
                let fixed_slot = *fixed_slot;
                let phase = *phase;
                match phase {
                    OpenPhase::Opening => {
                        if res < 0 {
                            self.release_fixed_slot(fixed_slot);
                            self.finish(index, res, 0);
                        } else if self.drained {
                            let _ = self.ring.register_files_update(fixed_slot, &[-1]);
                            self.release_fixed_slot(fixed_slot);
                            self.finish(index, -libc::ECANCELED, 0);
                        } else {
                            if let Kind::OpenAt { phase, .. } = &mut self.ops[index as usize].kind {
                                *phase = OpenPhase::Installing;
                            }
                            // SAFETY: names no memory.
                            unsafe {
                                self.push_detached_op(
                                    index,
                                    TAG_MAIN,
                                    sqe::Op::FixedFdInstall { index: fixed_slot },
                                )
                            };
                        }
                    }
                    OpenPhase::Installing => {
                        let _ = self.ring.register_files_update(fixed_slot, &[-1]);
                        self.release_fixed_slot(fixed_slot);
                        if self.drained {
                            if res >= 0 {
                                // SAFETY: `FixedFdInstall` installed this fresh
                                // fd in this process; during drain no caller
                                // takes ownership.
                                unsafe {
                                    libc::close(res);
                                }
                            }
                            self.finish(index, -libc::ECANCELED, 0);
                        } else {
                            self.finish(index, res, 0);
                        }
                    }
                }
            }
            Kind::RecvFrom {
                buf,
                len,
                addr,
                segment,
            } => {
                if res < 0 {
                    self.finish(index, res, 0);
                    return;
                }
                let (buf, len, addr, segment) = (*buf, *len, *addr, *segment);
                let raw = self.raw(slot);
                loop {
                    // SAFETY: the driver keeps the buffers valid until the
                    // final completion.
                    let r = unsafe { recv_datagram(raw, buf, len, addr, segment) };
                    if r >= 0 {
                        self.finish(index, r as i32, 0);
                        return;
                    }
                    let e = errno();
                    if e == libc::EINTR {
                        continue;
                    }
                    if would_block(e) {
                        if ending {
                            self.finish(index, -libc::ECANCELED, 0);
                        } else {
                            self.arm_poll_in(index, libc::POLLIN as u32);
                        }
                    } else {
                        self.finish(index, -e, 0);
                    }
                    return;
                }
            }
            Kind::Writable { .. } | Kind::SockOpt { .. } => {
                unreachable!("a Writable has room polls and an install, a SockOpt an install")
            }
        }
    }

    /// The `FIXED_FD_INSTALL` of operation `index` completed with `res`:
    /// `installed` is the temporary descriptor, closed when it drops.
    fn on_install(&mut self, index: u32, res: i32, installed: Option<OwnedFd>) {
        let slot = self.ops[index as usize].slot as usize;
        match self.ops[index as usize].kind {
            Kind::SockOpt { level, name, value } => {
                let r = match &installed {
                    None => res,
                    Some(fd) => match value {
                        None => get_int_opt(fd.as_raw_fd(), level, name),
                        Some(v) => set_u64_opt(fd.as_raw_fd(), level, name, v),
                    },
                };
                self.finish(index, r, 0);
            }
            Kind::Shutdown => match &installed {
                Some(fd) => {
                    // SAFETY: `fd` is open.
                    let r = if unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_WR) } < 0 {
                        -errno()
                    } else {
                        0
                    };
                    self.finish(index, r, 0);
                }
                // No descriptor (`EMFILE`, say): shut down on the ring.
                None => {
                    // SAFETY: names no memory.
                    unsafe {
                        self.push_op(
                            index,
                            TAG_MAIN,
                            sqe::Op::Shutdown {
                                fd: sqe::Fd::Fixed(slot as u32),
                                how: libc::SHUT_WR,
                            },
                        )
                    };
                }
            },
            Kind::Writable { .. } => {
                let e = match &installed {
                    Some(fd) => socket_error(fd.as_raw_fd()),
                    None => 0,
                };
                let s = &mut self.slots[slot];
                if e > 0 && s.pending_error.is_none() {
                    s.pending_error = Some(e);
                }
                let e = s.pending_error.unwrap_or(e);
                self.finish(index, if e > 0 { -e } else { -libc::EPIPE }, 0);
            }
            _ => debug_assert!(false, "an install for an operation without one"),
        }
    }

    /// Push a `FIXED_FD_INSTALL` of `index`'s socket, for a system call on a
    /// temporary process descriptor (see [`on_install`](Self::on_install)),
    /// or queue it while [`MAX_TEMP_FDS`] are open. A queued operation has
    /// no SQE, so a `Close` or `drain` ends it as one waiting inside the
    /// backend.
    fn push_install(&mut self, index: u32) {
        if self.temp_fds >= MAX_TEMP_FDS {
            let generation = self.ops[index as usize].generation;
            self.install_queue
                .push_back(InstallReq::Op(index, generation));
            return;
        }
        self.temp_fds += 1;
        let slot = self.ops[index as usize].slot;
        // SAFETY: names no memory.
        unsafe { self.push_op(index, TAG_INSTALL, sqe::Op::FixedFdInstall { index: slot }) };
    }

    /// Push the queued installs while fewer than [`MAX_TEMP_FDS`] are open,
    /// skipping those whose operation has ended or whose slot no longer
    /// waits for its lead. Called after each install's descriptor is closed.
    fn pump_installs(&mut self) {
        while self.temp_fds < MAX_TEMP_FDS {
            let Some(req) = self.install_queue.pop_front() else {
                return;
            };
            match req {
                InstallReq::Op(index, generation) => {
                    let e = &self.ops[index as usize];
                    if e.generation != generation || e.finished {
                        continue;
                    }
                    self.push_install(index);
                }
                InstallReq::Lead(slot, generation) => {
                    let s = &self.slots[slot];
                    if s.generation != generation || s.lead == Lead::None || s.lead_ring {
                        continue;
                    }
                    self.push_lead_install(slot);
                }
            }
            // Pushed while completions are handled: submit it in this
            // `wait` or `poll`.
            self.urgent_pushed = true;
        }
    }

    /// Push `Hangup` `index`'s 1-byte `MSG_PEEK | MSG_DONTWAIT` receive,
    /// which completes with the bytes waiting, 0 at the end, `-EAGAIN` with
    /// neither, or the socket's error. It reads no byte from the socket.
    fn start_peek(&mut self, index: u32) {
        let slot = self.ops[index as usize].slot as usize;
        let fd = self.sqe_fd(slot);
        if let Kind::Hangup { peeking } = &mut self.ops[index as usize].kind {
            *peeking = true;
        }
        let buf: *mut u8 = &mut *self.peek_buf;
        self.urgent_pushed = true;
        // SAFETY: `peek_buf` is boxed and outlives the receive (or is leaked
        // with it, see `Drop`).
        unsafe {
            self.push_op(
                index,
                TAG_MAIN,
                sqe::Op::Recv {
                    fd,
                    buf,
                    len: 1,
                    flags: libc::MSG_PEEK | libc::MSG_DONTWAIT,
                    poll_first: false,
                },
            )
        };
    }

    fn on_room(&mut self, index: u32, res: i32, more: bool) {
        let ending = self.ending(index);
        let slot = self.ops[index as usize].slot as usize;
        let room = self.ops[index as usize].room;
        let ready = res < 0
            || res as i16 & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0;
        match &mut self.ops[index as usize].kind {
            Kind::Send(st) => {
                if st.op_done {
                    return;
                }
                if ending {
                    if !st.sending {
                        self.finish_send_op(index, -libc::ECANCELED);
                    }
                    return;
                }
                if ready {
                    if !st.sending && st.waiting {
                        self.start_send(index);
                    }
                } else if room == Room::None && !more {
                    // Only `POLLRDHUP`: the peer has half-closed, and a
                    // one-shot poll would fire at once again. A multishot
                    // poll reports it once and then the edges.
                    self.arm_room(index, true);
                }
            }
            Kind::Writable { probing } => {
                if *probing {
                    // The install that reads the error is in flight; a
                    // multishot poll's later edge changes nothing.
                    return;
                }
                if ending {
                    self.finish(index, -libc::ECANCELED, 0);
                    return;
                }
                if res < 0 {
                    self.finish(index, res, 0);
                    return;
                }
                let revents = res as i16;
                if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                    if let Some(e) = self.slots[slot].pending_error {
                        self.finish(index, -e, 0);
                    } else {
                        // `SO_ERROR`, on a descriptor installed for the call
                        // (`on_install`).
                        *probing = true;
                        self.push_install(index);
                    }
                } else if revents & libc::POLLOUT != 0 {
                    self.finish(index, 0, 0);
                } else if room == Room::None && !more {
                    self.arm_room(index, true);
                }
            }
            _ => debug_assert!(false, "a room poll on an operation without one"),
        }
    }

    fn start_recv(&mut self, index: u32) -> bool {
        let slot = self.ops[index as usize].slot as usize;
        let fd = self.sqe_fd(slot);
        let s = &self.slots[slot];
        let Kind::Recv {
            buf,
            len,
            dontwait,
            probe,
        } = self.ops[index as usize].kind
        else {
            unreachable!()
        };
        let poll_first = !dontwait && !probe && s.recv_drained && !s.unix;
        let flags = if dontwait || probe {
            libc::MSG_DONTWAIT
        } else {
            0
        };
        // SAFETY: the driver keeps `buf` valid until the final completion.
        unsafe {
            self.push_op(
                index,
                TAG_MAIN,
                sqe::Op::Recv {
                    fd,
                    buf,
                    len,
                    flags,
                    poll_first,
                },
            )
        };
        poll_first
    }

    fn arm_poll_in(&mut self, index: u32, mask: u32) {
        let slot = self.ops[index as usize].slot as usize;
        let fd = self.sqe_fd(slot);
        // SAFETY: names no memory.
        unsafe {
            self.push_op(
                index,
                TAG_MAIN,
                sqe::Op::PollAdd {
                    fd,
                    mask,
                    multi: false,
                },
            )
        };
    }

    /// Total SQEs on `slot` belonging to already-completed zero-copy sends
    /// waiting only for their `F_NOTIF` completions.
    fn detachable_zc_sqes(&self, slot: usize) -> u32 {
        self.slots[slot]
            .ops
            .iter()
            .filter_map(|&i| {
                let e = &self.ops[i as usize];
                is_detachable_zc_send(e).then_some(e.sqes)
            })
            .sum()
    }

    /// Close `slot` once its `Close` has been submitted and nothing on it is
    /// left (contract 2), detaching already-completed zero-copy sends that are
    /// waiting only for `F_NOTIF` so closing a socket does not hold its slot
    /// until peer acknowledgement.
    ///
    /// A stream socket has no process descriptor, so the calls a close needs
    /// run first, as a [`Lead::Close`]: a TCP reset's disconnect (unless one
    /// has already run), and before Linux 6.13 the `shutdown(SHUT_RDWR)` of
    /// a graceful close or of a reset of an `AF_UNIX` stream, on which a
    /// disconnect fails. Before 6.13 a file removed from the table is
    /// released only after every earlier request on any fixed file, so the
    /// end of the connection does not wait for the removal. The removal
    /// follows the lead's completion ([`finish_close`](Self::finish_close)).
    fn try_close(&mut self, slot: usize) {
        let s = &self.slots[slot];
        if s.close.is_none() || self.drained || s.lead != Lead::None {
            return;
        }
        if !s.ops.is_empty() || s.sqes != 0 {
            let detachable_sqes = self.detachable_zc_sqes(slot);
            let all_detachable = self.slots[slot]
                .ops
                .iter()
                .all(|&i| is_detachable_zc_send(&self.ops[i as usize]));
            if !all_detachable || self.slots[slot].sqes != detachable_sqes {
                return;
            }
            let detached = std::mem::take(&mut self.slots[slot].ops);
            for i in detached {
                self.ops[i as usize].slot = DETACHED_SLOT;
            }
            self.slots[slot].sqes = 0;
        }
        let s = &self.slots[slot];
        if s.kind == FdKind::Stream && s.fd.is_none() {
            let tcp_reset = matches!(s.close, Some((_, true))) && !s.unix;
            let lead = if tcp_reset {
                !s.disconnected
            } else {
                self.close_lead == CloseLead::Shutdown
            };
            if lead {
                self.push_lead(slot, Lead::Close);
                return;
            }
        }
        self.finish_close(slot);
    }

    /// What `slot`'s `lead` does: a disconnect, or a `shutdown(SHUT_RDWR)`.
    fn lead_disconnects(&self, slot: usize, lead: Lead) -> bool {
        let s = &self.slots[slot];
        lead == Lead::Disconnect
            || (matches!(s.close, Some((_, true))) && !s.unix && !s.disconnected)
    }

    /// Submit the [`Lead`]s, installs and `Hangup` peeks pushed while
    /// completions were handled, and handle what they complete, so a close's
    /// FIN or reset goes out, and a `Hangup` completes, in this `wait` or
    /// `poll`. An install, a peek and a disconnect complete when they are
    /// submitted. An install that fails pushes one ring operation in its
    /// place, a closed install descriptor pushes at most one queued install,
    /// and a peek that finds nothing arms a poll, so this ends. A refused
    /// enter leaves the rest to the next one.
    fn submit_urgent(&mut self) {
        while std::mem::take(&mut self.urgent_pushed) {
            self.flush_overflow();
            if self.ring.submit_and_get_events().is_err() {
                return;
            }
            self.reap();
        }
    }

    /// Push `lead` of `slot`: a disconnect on the ring, or the install of a
    /// descriptor for its `shutdown(SHUT_RDWR)` (queued while
    /// [`MAX_TEMP_FDS`] are open).
    fn push_lead(&mut self, slot: usize, lead: Lead) {
        let disconnects = self.lead_disconnects(slot, lead);
        let s = &mut self.slots[slot];
        debug_assert_eq!(s.lead, Lead::None);
        s.lead = lead;
        s.lead_ring = false;
        if disconnects {
            self.push_lead_ring(slot, disconnect_op(slot));
        } else if self.temp_fds < MAX_TEMP_FDS {
            self.push_lead_install(slot);
        } else {
            let generation = self.slots[slot].generation;
            self.install_queue
                .push_back(InstallReq::Lead(slot, generation));
        }
    }

    /// Push the `FIXED_FD_INSTALL` of `slot`'s lead.
    fn push_lead_install(&mut self, slot: usize) {
        self.temp_fds += 1;
        let s = &mut self.slots[slot];
        s.sqes += 1;
        let ud = encode(TAG_SLOT_INSTALL, slot as u32, s.generation);
        self.urgent_pushed = true;
        // SAFETY: names no memory.
        unsafe { self.push(Sqe::new(sqe::Op::FixedFdInstall { index: slot as u32 }, ud)) };
    }

    /// Push `op`, `slot`'s lead as a ring operation on its fixed file.
    fn push_lead_ring(&mut self, slot: usize, op: sqe::Op) {
        let s = &mut self.slots[slot];
        s.lead_ring = true;
        s.sqes += 1;
        let ud = encode(TAG_SLOT, slot as u32, s.generation);
        self.urgent_pushed = true;
        // SAFETY: a disconnect names `DISCONNECT_ADDR`, a static; a shutdown
        // names no memory.
        unsafe { self.push(Sqe::new(op, ud)) };
    }

    /// The completion of `slot`'s [`Lead`], with result `res`: of its
    /// install when `install` is set, and then closes the installed
    /// descriptor before it returns.
    fn on_lead(&mut self, slot: usize, generation: u32, res: i32, install: bool) {
        // An install's descriptor, closed when this drops.
        let installed = (install && res >= 0).then(|| {
            // SAFETY: `FIXED_FD_INSTALL` returned a new descriptor that
            // nothing else owns.
            unsafe { OwnedFd::from_raw_fd(res) }
        });
        let Some(s) = self.slots.get_mut(slot) else {
            debug_assert!(false, "a lead completion for no slot");
            return;
        };
        if s.generation & GEN_MASK != generation {
            debug_assert!(false, "a lead completion outlived its slot");
            return;
        }
        s.sqes -= 1;
        if install {
            let Some(fd) = installed else {
                // No descriptor (`EMFILE`, say): shut down on the ring.
                self.push_lead_ring(
                    slot,
                    sqe::Op::Shutdown {
                        fd: sqe::Fd::Fixed(slot as u32),
                        how: libc::SHUT_RDWR,
                    },
                );
                return;
            };
            // SAFETY: `fd` is open.
            unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
        }
        let s = &mut self.slots[slot];
        s.lead_ring = false;
        match std::mem::replace(&mut s.lead, Lead::None) {
            Lead::Disconnect => {
                self.slots[slot].disconnected = true;
                // The cancel waited for the disconnect, so it cannot end it.
                if self.slots[slot].sqes > self.detachable_zc_sqes(slot) {
                    let fd = self.sqe_fd(slot);
                    // SAFETY: names no memory.
                    unsafe {
                        self.push(Sqe::new(
                            sqe::Op::CancelFdAll { fd },
                            encode(TAG_IGNORE, 0, 0),
                        ))
                    };
                }
                self.try_close(slot);
            }
            Lead::Close => self.finish_close(slot),
            Lead::None => debug_assert!(false, "a lead completion with no lead"),
        }
    }

    /// Remove `slot`'s file from the table, close its process descriptor if
    /// it keeps one, free the slot and complete its `Close`.
    fn finish_close(&mut self, slot: usize) {
        let Some((user_data, _)) = self.slots[slot].close.take() else {
            return;
        };
        let s = &mut self.slots[slot];
        let fd = s.fd.take();
        #[cfg(test)]
        drop(s.test_fd.take());
        if s.fixed {
            let _ = self.ring.register_files_update(slot as u32, &[-1]);
        }
        drop(fd);
        let s = &mut self.slots[slot];
        s.live = false;
        s.generation = s.generation.wrapping_add(1);
        s.fixed = false;
        s.lead = Lead::None;
        s.lead_ring = false;
        s.disconnected = false;
        s.pending_error = None;
        s.recv_drained = false;
        self.free_slots.push(slot as u32);
        self.open -= 1;
        self.complete_now(user_data, 0);
    }
}

/// The disconnect of `slot`'s fixed file: `IORING_OP_CONNECT` to
/// `AF_UNSPEC`, as the io_uring driver's abort submits it. On TCP the peer
/// reads `ECONNRESET` and the notifications of zero-copy sends land without
/// its acknowledgement (docs/journal/2026-11-abort-close.md). On a
/// Unix-domain socket it fails; a reset `Close` there shuts the socket down
/// before Linux 6.13 ([`Lead::Close`]) and otherwise relies on the removal.
fn disconnect_op(slot: usize) -> sqe::Op {
    sqe::Op::Connect {
        fd: sqe::Fd::Fixed(slot as u32),
        addr: &raw const DISCONNECT_ADDR,
        addrlen: std::mem::size_of::<libc::sockaddr>() as libc::socklen_t,
    }
}

/// Fill `cur` with the slices of `iov` remaining after `progress` bytes.
fn fill_remaining_iov(iov: &[libc::iovec], progress: usize, cur: &mut Vec<libc::iovec>) {
    cur.clear();
    let mut skip = progress;
    for v in iov {
        if skip >= v.iov_len {
            skip -= v.iov_len;
            continue;
        }
        cur.push(libc::iovec {
            // SAFETY: `skip < v.iov_len`.
            iov_base: unsafe { (v.iov_base as *mut u8).add(skip) }.cast(),
            iov_len: v.iov_len - skip,
        });
        skip = 0;
    }
}

/// The first non-empty unsent slice in `iov` after `progress` bytes, capped at
/// `u32::MAX`, for plain-`Send` draining after `-ENOMEM`.
fn first_unsent_slice(iov: &[libc::iovec], progress: usize) -> Option<(*const u8, u32)> {
    let mut skip = progress;
    for v in iov {
        if skip >= v.iov_len {
            skip -= v.iov_len;
            continue;
        }
        let rem = v.iov_len - skip;
        if rem > 0 {
            // SAFETY: `skip < v.iov_len`.
            let ptr = unsafe { (v.iov_base as *const u8).add(skip) };
            return Some((ptr, rem.min(u32::MAX as usize) as u32));
        }
        skip = 0;
    }
    None
}

/// Whether `fd` is an `AF_UNIX` socket.
fn is_unix(fd: RawFd) -> bool {
    // SAFETY: plain data.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `addr` and `len` outlive the call.
    let r = unsafe { libc::getsockname(fd, (&raw mut addr).cast(), &mut len) };
    r == 0 && i32::from(addr.ss_family) == libc::AF_UNIX
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl on an open descriptor.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 || libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

impl CompletionBackend for UringBackend {
    type Fd = UringFd;
    type Waker = UringWaker;

    /// A backend with the default ring configuration, its queues sized from
    /// `limits`: a submission queue of twice `max_in_flight` (64 to 4096
    /// entries) and a completion queue twice that. The driver uses
    /// [`for_worker`](Self::for_worker).
    fn setup(limits: &Limits) -> io::Result<Self> {
        let sq = (2 * limits.max_in_flight.max(1))
            .next_power_of_two()
            .clamp(64, 4096) as u32;
        let config = Config {
            sq_entries: sq,
            cq_entries: 2 * sq,
            ..Config::default()
        };
        UringBackend::for_worker(&config, limits).map_err(to_io)
    }

    /// A stream socket or a file goes into the ring's fixed file table, and
    /// its process descriptor is closed: the ring's reference keeps the
    /// socket or file open, so a connection counts once against
    /// `RLIMIT_NOFILE`, not per worker. A stream socket the table cannot take
    /// is refused (`EMFILE`, or the table update's error). A file it cannot
    /// take keeps its process descriptor and is used through it. A datagram
    /// socket keeps its process descriptor, for `RecvFrom` and `try_send_to`,
    /// and is also put in the table when it has room.
    fn register(&mut self, fd: OwnedFd, kind: FdKind) -> io::Result<UringFd> {
        debug_assert!(!self.drained, "register after drain (contract 8)");
        if self.open >= self.limits.max_fds {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        let raw = fd.as_raw_fd();
        // Keep datagram sockets non-blocking for `Op::RecvFrom` and
        // `try_send_to` (which read/write the raw descriptor); `Caps::UDP_OPS`
        // submits `RecvMsgMulti`, `SendDatagram`, and `SendMsgDatagram` through
        // `sqe_fd(slot)` (fixed file when the table has room, raw otherwise).
        if kind == FdKind::Datagram {
            set_nonblocking(raw)?;
        }
        let unix = kind == FdKind::Stream && is_unix(raw);
        let limit = self.table.min(sqe::MAX_FILE_INDEX + 1);
        // A free slot inside the table, else a new one while the table has
        // room; past the table only a datagram socket or a file.
        let slot = if let Some(pos) = self.free_slots.iter().rposition(|&s| s < limit) {
            self.free_slots.swap_remove(pos)
        } else if (self.slots.len() as u32) < limit || kind != FdKind::Stream {
            match self.free_slots.pop() {
                Some(slot) => slot,
                None => {
                    self.slots.push(Slot {
                        fd: None,
                        live: false,
                        #[cfg(test)]
                        test_fd: None,
                        kind,
                        generation: 0,
                        fixed: false,
                        lead: Lead::None,
                        lead_ring: false,
                        disconnected: false,
                        unix: false,
                        recv_drained: false,
                        pending_error: None,
                        ops: Vec::new(),
                        sqes: 0,
                        close: None,
                    });
                    (self.slots.len() - 1) as u32
                }
            }
        } else {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        };
        let fixed = if slot < limit {
            self.ring.register_files_update(slot, &[raw])
        } else {
            Err(io::Error::from_raw_os_error(libc::EMFILE))
        };
        let fixed = match fixed {
            Ok(()) => true,
            Err(e) if kind == FdKind::Stream => {
                self.free_slots.push(slot);
                return Err(e);
            }
            Err(_) => false,
        };
        #[cfg(test)]
        let test_fd = (self.keep_test_fds && kind == FdKind::Stream)
            .then(|| fd.try_clone().ok())
            .flatten();
        let s = &mut self.slots[slot as usize];
        #[cfg(test)]
        {
            s.test_fd = test_fd;
        }
        // The table holds its own reference: closing the process descriptor
        // leaves the socket or file open.
        s.fd = (!fixed || kind == FdKind::Datagram).then_some(fd);
        s.live = true;
        s.kind = kind;
        s.fixed = fixed;
        s.lead = Lead::None;
        s.lead_ring = false;
        s.disconnected = false;
        s.unix = unix;
        s.recv_drained = false;
        s.pending_error = None;
        self.open += 1;
        Ok(UringFd {
            slot,
            generation: s.generation,
        })
    }

    fn file_ops(&mut self, fd: UringFd) -> bool {
        self.live_slot(fd)
            .is_some_and(|slot| self.slots[slot].kind == FdKind::File)
    }

    /// [`Caps::SEND_WAITED`], [`Caps::FILE_OPS`], [`Caps::CANCEL`],
    /// [`Caps::READ_CLOSED`], [`Caps::ZERO_COPY_SENDS`], [`Caps::FS_META`],
    /// [`Caps::PIDFD_POLL`], [`Caps::UDP_OPS`], [`Caps::NVME`], and
    /// [`Caps::RECV_DONTWAIT`]; with
    /// `defer_recv_arm` configured, also [`Caps::DEFER_RECV_ARM`]; with
    /// `fixed_buffer_sends` configured, also [`Caps::FIXED_BUFFER_SENDS`].
    fn caps(&self) -> Caps {
        self.caps
    }

    /// [`Ring::completion_pending`]: true under SQPOLL, where the ring has no
    /// `TASKRUN_FLAG` to tell.
    fn completion_pending(&self) -> bool {
        !self.ready.is_empty() || self.ring.completion_pending()
    }

    unsafe fn submit(&mut self, op: Op<UringFd>, user_data: u64) -> io::Result<()> {
        debug_assert!(!self.drained, "submit after drain (contract 8)");
        if self.in_flight >= self.limits.max_in_flight {
            return Err(io::Error::other("in-flight operation limit exceeded"));
        }
        self.in_flight += 1;
        match op {
            Op::OpenAt { path, flags, mode } => {
                let Some(fixed_slot) = self.alloc_fixed_slot() else {
                    self.complete_now(user_data, -libc::EMFILE);
                    return Ok(());
                };
                let index = self.new_detached_op(
                    user_data,
                    Kind::OpenAt {
                        fixed_slot,
                        phase: OpenPhase::Opening,
                    },
                );
                // SAFETY: the driver keeps `path` valid until completion.
                unsafe {
                    self.push_detached_op(
                        index,
                        TAG_MAIN,
                        sqe::Op::OpenAt {
                            path,
                            flags,
                            mode,
                            file_index: fixed_slot,
                        },
                    )
                };
                return Ok(());
            }
            Op::Statx {
                path,
                buf,
                nofollow,
            } => {
                let index = self.new_detached_op(user_data, Kind::FsMeta);
                // SAFETY: the driver keeps `path` and `buf` valid until completion.
                unsafe {
                    self.push_detached_op(
                        index,
                        TAG_MAIN,
                        sqe::Op::Statx {
                            path,
                            buf: buf.cast::<libc::statx>(),
                            nofollow,
                        },
                    )
                };
                return Ok(());
            }
            Op::RenameAt { old, new } => {
                let index = self.new_detached_op(user_data, Kind::FsMeta);
                // SAFETY: the driver keeps `old` and `new` valid until completion.
                unsafe {
                    self.push_detached_op(index, TAG_MAIN, sqe::Op::RenameAt { old, new });
                }
                return Ok(());
            }
            Op::UnlinkAt { path, flags } => {
                let index = self.new_detached_op(user_data, Kind::FsMeta);
                // SAFETY: the driver keeps `path` valid until completion.
                unsafe {
                    self.push_detached_op(index, TAG_MAIN, sqe::Op::UnlinkAt { path, flags });
                }
                return Ok(());
            }
            Op::MkDirAt { path, mode } => {
                let index = self.new_detached_op(user_data, Kind::FsMeta);
                // SAFETY: the driver keeps `path` valid until completion.
                unsafe {
                    self.push_detached_op(index, TAG_MAIN, sqe::Op::MkDirAt { path, mode });
                }
                return Ok(());
            }
            Op::PidfdPoll { pidfd } => {
                let index = self.new_detached_op(user_data, Kind::PidfdPoll);
                // SAFETY: names no memory; `Child` keeps `pidfd` open.
                unsafe {
                    self.push_detached_op(
                        index,
                        TAG_MAIN,
                        sqe::Op::PollAdd {
                            fd: sqe::Fd::Raw(pidfd),
                            mask: libc::POLLIN as u32,
                            multi: false,
                        },
                    )
                };
                return Ok(());
            }
            Op::CancelPidfd { target } => {
                let found = self.ops.iter().enumerate().find_map(|(i, e)| {
                    (e.user_data == target && !e.finished && matches!(e.kind, Kind::PidfdPoll))
                        .then_some((i as u32, e.generation))
                });
                match found {
                    Some((i, generation)) => {
                        self.push_cancel(encode(TAG_MAIN, i, generation));
                        self.complete_now(user_data, 0);
                    }
                    None => self.complete_now(user_data, -libc::ENOENT),
                }
                return Ok(());
            }
            _ => {}
        }
        if matches!(op, Op::Recv { .. } | Op::RecvDontWait { .. }) {
            self.last_recv_poll_first = false;
        }
        let Some(slot) = op.fd().and_then(|fd| self.live_slot(fd)) else {
            self.complete_now(user_data, -libc::EBADF);
            return Ok(());
        };
        // The descriptor is not used after its `Close`. A `Cancel` names an
        // operation, not the descriptor, and a file's `Close` waits for its
        // operations, so a cancel after the close is how they end early.
        if self.slots[slot].close.is_some() && !matches!(op, Op::Cancel { .. }) {
            self.complete_now(user_data, -libc::EBADF);
            return Ok(());
        }
        let kind = self.slots[slot].kind;
        let stream = kind == FdKind::Stream;
        let datagram = kind == FdKind::Datagram;
        let file = kind == FdKind::File;
        let raw = self.raw(slot);
        let fd = self.sqe_fd(slot);
        match op {
            Op::Close { reset, .. } => {
                self.slots[slot].close = Some((user_data, reset));
                if file {
                    // A file operation submitted before the `Close` completes
                    // on the open file, as on `MioBackend`; the close waits
                    // for it.
                    self.try_close(slot);
                    return Ok(());
                }
                // Operations waiting inside the backend end here; those in
                // the ring are cancelled and end at their completion.
                let waiting: Vec<u32> = self.slots[slot]
                    .ops
                    .iter()
                    .copied()
                    .filter(|&i| self.ops[i as usize].sqes == 0)
                    .collect();
                for i in waiting {
                    if matches!(self.ops[i as usize].kind, Kind::Send(_)) {
                        self.finish_send_op(i, -libc::ECANCELED);
                    } else {
                        self.finish(i, -libc::ECANCELED, 0);
                    }
                }
                let live_sqes = self.slots[slot].sqes - self.detachable_zc_sqes(slot);
                if live_sqes > 0 {
                    // If a zero-copy send is awaiting its notification on a
                    // reset close, discard the socket's queued bytes now so the
                    // kernel posts `F_NOTIF` instead of waiting for a peer ACK.
                    // The cancel follows the disconnect's completion
                    // (`on_lead`), so it cannot end the disconnect.
                    if stream && reset && self.has_zc_send(slot) {
                        self.push_lead(slot, Lead::Disconnect);
                        return Ok(());
                    }
                    // SAFETY: names no memory.
                    unsafe {
                        self.push(Sqe::new(
                            sqe::Op::CancelFdAll { fd },
                            encode(TAG_IGNORE, 0, 0),
                        ))
                    };
                }
                self.try_close(slot);
            }
            Op::Recv { buf, len, .. } | Op::RecvDontWait { buf, len, .. } if stream => {
                // With a kept error the receive does not wait: the error is
                // reported once no byte is waiting ahead of it.
                let probe = self.slots[slot].pending_error.is_some();
                let index = self.new_op(
                    user_data,
                    slot,
                    Kind::Recv {
                        buf,
                        len,
                        dontwait: matches!(op, Op::RecvDontWait { .. }),
                        probe,
                    },
                );
                self.last_recv_poll_first = self.start_recv(index);
            }
            Op::Hangup { .. } if stream => {
                let index = self.new_op(user_data, slot, Kind::Hangup { peeking: false });
                if self.slots[slot].pending_error.is_some() {
                    // The socket has already failed: no need to wait.
                    self.start_peek(index);
                } else {
                    self.arm_poll_in(index, (libc::POLLIN | libc::POLLRDHUP) as u32);
                }
            }
            Op::ReadClosed { .. } if stream => {
                // `POLLERR` and `POLLHUP` are reported whatever the mask.
                let index = self.new_op(user_data, slot, Kind::ReadClosed);
                self.arm_poll_in(index, libc::POLLRDHUP as u32);
            }
            Op::Send { buf, len, .. } if stream => {
                if len == 0 {
                    self.complete_now(user_data, 0);
                    return Ok(());
                }
                let index = self.new_op(user_data, slot, Kind::PlainSend { buf, len });
                // SAFETY: the driver keeps `buf..buf + len` valid until the
                // final completion.
                unsafe {
                    self.push_op(
                        index,
                        TAG_MAIN,
                        sqe::Op::Send {
                            fd,
                            buf,
                            len,
                            flags: crate::completion::STREAM_SEND_FLAGS,
                        },
                    )
                };
            }
            Op::SendV { iov, iovcnt, .. } if stream => {
                let mut st = self.take_send_state();
                // SAFETY: the iovec array is valid from `submit` on.
                let raw_iov = unsafe { std::slice::from_raw_parts(iov, iovcnt as usize) };
                st.iov.reserve_exact(raw_iov.len());
                st.iov.extend_from_slice(raw_iov);
                self.submit_send(user_data, slot, st, true, false, None);
            }
            Op::SendZc {
                iov,
                iovcnt,
                region,
                ..
            } if stream => {
                // SAFETY: the iovec array is valid from `submit` on.
                let raw_iov = unsafe { std::slice::from_raw_parts(iov, iovcnt as usize) };
                let reg_slot = if region != RegionId::UNREGISTERED {
                    // The region must be registered whatever the slices are.
                    // An empty slice is dropped below, unsent, so it is not
                    // validated against the region.
                    let valid = self.fixed_buffers.is_occupied(region.0)
                        && raw_iov.iter().all(|v| {
                            v.iov_len == 0
                                || u32::try_from(v.iov_len).is_ok_and(|len| {
                                    self.fixed_buffers
                                        .validate_region_ptr(region, v.iov_base as *const u8, len)
                                        .is_ok()
                                })
                        });
                    if !valid {
                        self.complete_now(user_data, -libc::EFAULT);
                        return Ok(());
                    }
                    Some(region.0)
                } else {
                    None
                };
                let mut st = self.take_send_state();
                st.iov
                    .extend(raw_iov.iter().copied().filter(|v| v.iov_len > 0));
                let vectored = st.iov.len() > 1;
                self.submit_send(user_data, slot, st, vectored, true, reg_slot);
            }
            Op::Writable { .. } if stream => {
                let index = self.new_op(user_data, slot, Kind::Writable { probing: false });
                self.arm_room(index, false);
            }
            Op::ShutdownWrite { .. } if stream => {
                // `shutdown(2)` on a descriptor installed for the call
                // (`on_install`): `IORING_OP_SHUTDOWN` runs on io-wq.
                let index = self.new_op(user_data, slot, Kind::Shutdown);
                self.push_install(index);
            }
            Op::Connect { addr, addr_len, .. } if stream => {
                let index = self.new_op(user_data, slot, Kind::Connect);
                // SAFETY: the driver keeps `addr` valid until the completion.
                unsafe {
                    self.push_op(
                        index,
                        TAG_MAIN,
                        sqe::Op::Connect {
                            fd,
                            addr: addr.cast(),
                            addrlen: addr_len,
                        },
                    )
                };
            }
            Op::RecvFrom {
                buf,
                len,
                addr,
                segment,
                ..
            } if datagram => {
                let index = self.new_op(
                    user_data,
                    slot,
                    Kind::RecvFrom {
                        buf,
                        len,
                        addr,
                        segment,
                    },
                );
                self.arm_poll_in(index, libc::POLLIN as u32);
            }
            Op::RecvMsgMulti { msg, buf_group, .. } if datagram => {
                let index = self.new_op(user_data, slot, Kind::RecvMsgMulti);
                // SAFETY: the driver passes a valid `*const libc::msghdr` and
                // keeps it alive until the final completion (without `F_MORE`)
                // arrives.
                unsafe {
                    self.push_op(
                        index,
                        TAG_MAIN,
                        sqe::Op::RecvMsgMulti {
                            fd,
                            msg: msg.cast::<libc::msghdr>(),
                            buf_group,
                        },
                    );
                }
            }
            Op::SendDatagram { buf, len, .. } if datagram => {
                let index = self.new_op(user_data, slot, Kind::DatagramSend);
                // SAFETY: the driver keeps `buf..buf + len` valid until the
                // completion arrives.
                unsafe {
                    self.push_op(
                        index,
                        TAG_MAIN,
                        sqe::Op::Send {
                            fd,
                            buf,
                            len,
                            flags: 0,
                        },
                    );
                }
            }
            Op::SendMsgDatagram { msg, .. } if datagram => {
                let index = self.new_op(user_data, slot, Kind::DatagramSend);
                // SAFETY: the driver passes a valid `*const libc::msghdr` and
                // keeps it and its pointed-to memory valid until the
                // completion arrives.
                unsafe {
                    self.push_op(
                        index,
                        TAG_MAIN,
                        sqe::Op::SendMsg {
                            fd,
                            msg: msg.cast::<libc::msghdr>(),
                            flags: 0,
                        },
                    );
                }
            }
            // A datagram socket keeps its process descriptor; a stream's
            // option is read or set on one installed for the call.
            Op::SockOpt { level, name, .. } if datagram => {
                let r = get_int_opt(raw, level, name);
                self.complete_now(user_data, r);
            }
            Op::SetSockOpt {
                level, name, value, ..
            } if datagram => {
                let r = set_u64_opt(raw, level, name, value);
                self.complete_now(user_data, r);
            }
            Op::SockOpt { level, name, .. } if stream => {
                let kind = Kind::SockOpt {
                    level,
                    name,
                    value: None,
                };
                let index = self.new_op(user_data, slot, kind);
                self.push_install(index);
            }
            Op::SetSockOpt {
                level, name, value, ..
            } if stream => {
                let kind = Kind::SockOpt {
                    level,
                    name,
                    value: Some(value),
                };
                let index = self.new_op(user_data, slot, kind);
                self.push_install(index);
            }
            Op::Read {
                offset,
                buf,
                len,
                region,
                ..
            } if file => {
                let sqe_op = if region != RegionId::UNREGISTERED {
                    if self
                        .fixed_buffers
                        .validate_region_ptr(region, buf, len)
                        .is_err()
                    {
                        self.complete_now(user_data, -libc::EINVAL);
                        return Ok(());
                    }
                    sqe::Op::ReadFixed {
                        fd,
                        buf,
                        len,
                        offset,
                        buf_index: region.0,
                    }
                } else {
                    sqe::Op::Read {
                        fd,
                        buf,
                        len,
                        offset,
                    }
                };
                let index = self.new_op(user_data, slot, Kind::File);
                // SAFETY: the driver keeps `buf` valid until the completion.
                unsafe { self.push_op(index, TAG_MAIN, sqe_op) };
            }
            Op::Write {
                offset,
                buf,
                len,
                region,
                ..
            } if file => {
                let sqe_op = if region != RegionId::UNREGISTERED {
                    if self
                        .fixed_buffers
                        .validate_region_ptr(region, buf, len)
                        .is_err()
                    {
                        self.complete_now(user_data, -libc::EINVAL);
                        return Ok(());
                    }
                    sqe::Op::WriteFixed {
                        fd,
                        buf,
                        len,
                        offset,
                        buf_index: region.0,
                    }
                } else {
                    sqe::Op::Write {
                        fd,
                        buf,
                        len,
                        offset,
                    }
                };
                let index = self.new_op(user_data, slot, Kind::File);
                // SAFETY: as for `Read`.
                unsafe { self.push_op(index, TAG_MAIN, sqe_op) };
            }
            Op::Fsync { .. } if file => {
                let index = self.new_op(user_data, slot, Kind::File);
                // SAFETY: names no memory.
                unsafe { self.push_op(index, TAG_MAIN, sqe::Op::Fsync { fd }) };
            }
            Op::UringCmd80 {
                cmd_op,
                cmd,
                buf_addr,
                buf_len,
                region,
                ..
            } if file => {
                let buf_index = if region != RegionId::UNREGISTERED {
                    if self
                        .fixed_buffers
                        .validate_region_ptr(region, buf_addr as *const u8, buf_len)
                        .is_err()
                    {
                        self.complete_now(user_data, -libc::EINVAL);
                        return Ok(());
                    }
                    Some(region.0)
                } else {
                    None
                };
                // SAFETY: `cmd` points to 80 valid bytes for the duration of
                // `submit`.
                let cmd = unsafe { *cmd };
                let index = self.new_op(user_data, slot, Kind::File);
                // SAFETY: the driver keeps any data buffer referenced by `cmd`
                // valid until the completion arrives.
                unsafe {
                    self.push_op(
                        index,
                        TAG_MAIN,
                        sqe::Op::UringCmd80 {
                            fd,
                            cmd_op,
                            cmd,
                            buf_index,
                        },
                    )
                };
            }
            Op::Cancel { target, .. } if file || stream => {
                let found = self.slots[slot].ops.iter().copied().find(|&i| {
                    let e = &self.ops[i as usize];
                    e.user_data == target
                        && !e.finished
                        && if file {
                            matches!(e.kind, Kind::File)
                        } else {
                            matches!(e.kind, Kind::Recv { .. } | Kind::Hangup { .. })
                        }
                });
                match found {
                    Some(i) => {
                        self.ops[i as usize].cancelled = true;
                        let target = encode(TAG_MAIN, i, self.ops[i as usize].generation);
                        self.push_cancel(target);
                        self.complete_now(user_data, 0);
                    }
                    None => self.complete_now(user_data, -libc::ENOENT),
                }
            }
            _ => self.complete_now(user_data, -libc::EINVAL),
        }
        Ok(())
    }

    fn try_send_to(
        &mut self,
        fd: UringFd,
        data: &[u8],
        peer: &SocketAddr,
        connected: bool,
    ) -> io::Result<usize> {
        let slot = self
            .live_slot(fd)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
        if self.slots[slot].kind != FdKind::Datagram {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        send_datagram(self.raw(slot), data, peer, connected)
    }

    fn wait(&mut self, out: &mut Vec<Completion>, timeout: Option<Duration>) -> io::Result<()> {
        debug_assert!(!self.drained, "wait after drain (contract 8)");
        self.flush_overflow();
        self.run_backstop();
        // This enter submits what was pushed before it (unless the kernel
        // refuses it, or an SQE waits in `overflow`); `submit_urgent` handles
        // only what completions push after it.
        self.urgent_pushed = false;
        let r = if !self.ready.is_empty() {
            self.ring.submit_and_get_events()
        } else {
            let bound = self.bound(timeout);
            if self.push_retries_pending() > 0 && bound.is_some_and(|t| !t.is_zero()) {
                // A blocking wait that starts while a refused push or submit
                // is owed: bounded by its retry (`OVERFLOW_RETRY`), or
                // by the caller's timeout when that is shorter. Counted as
                // the io_uring driver counts a wait set by its push-retry
                // backoff.
                crate::metrics::RING.increment(crate::metrics::ring::PUSH_RETRY_WAITS);
            }
            match bound {
                Some(t) if t.is_zero() => self.ring.submit_and_get_events(),
                Some(t) => self.ring.submit_and_wait_timeout(1, t),
                None => self.ring.submit_and_wait(1),
            }
        };
        self.reap();
        self.run_backstop();
        self.submit_urgent();
        self.publish_push_retries();
        self.collect(out);
        r
    }

    fn poll(&mut self, out: &mut Vec<Completion>) -> io::Result<()> {
        debug_assert!(!self.drained, "poll after drain (contract 8)");
        self.flush_overflow();
        self.urgent_pushed = false;
        let r = self.ring.submit_and_get_events();
        self.reap();
        self.run_backstop();
        self.submit_urgent();
        self.publish_push_retries();
        self.collect(out);
        r
    }

    fn flush(&mut self) -> io::Result<()> {
        debug_assert!(!self.drained, "flush after drain (contract 8)");
        self.flush_overflow();
        let r = self.ring.flush();
        self.publish_push_retries();
        r
    }

    fn take_woken(&mut self) -> bool {
        std::mem::take(&mut self.woken)
    }

    fn waker(&self) -> UringWaker {
        UringWaker {
            efd: self.efd.clone(),
        }
    }

    /// Ends every operation waiting inside the backend with `-ECANCELED`,
    /// cancels those in the ring and reaps their completions until none is
    /// left or `deadline` passes. A pending `Close` completes with
    /// `-ECANCELED`, after disconnecting its stream if `reset` is set (the
    /// cancel follows the disconnect's completion); the sockets and files
    /// close when the backend drops, which closes the ring and its file
    /// table.
    fn drain(&mut self, out: &mut Vec<Completion>, deadline: Instant) -> io::Result<usize> {
        self.drained = true;
        self.unpublish_push_retries();
        let mut zc_deferred = Vec::new();
        for slot in 0..self.slots.len() {
            let waiting: Vec<u32> = self.slots[slot]
                .ops
                .iter()
                .copied()
                .filter(|&i| self.ops[i as usize].sqes == 0)
                .collect();
            for i in waiting {
                if matches!(self.ops[i as usize].kind, Kind::Send(_)) {
                    self.finish_send_op(i, -libc::ECANCELED);
                } else {
                    self.finish(i, -libc::ECANCELED, 0);
                }
            }
            let s = &self.slots[slot];
            if !s.live || s.lead != Lead::None {
                // A lead in flight pushes the cancel or ends the close.
                continue;
            }
            // A reset `Close` still waiting for its ring operations is reset
            // here, as `try_close` would; the cancel follows the disconnect's
            // completion (`on_lead`).
            if s.kind == FdKind::Stream && !s.disconnected && matches!(s.close, Some((_, true))) {
                self.push_lead(slot, Lead::Disconnect);
                continue;
            }
            if self.slots[slot].sqes > 0 {
                if self.slots[slot].kind == FdKind::Stream && self.has_zc_send(slot) {
                    zc_deferred.push(slot);
                }
                let fd = self.sqe_fd(slot);
                // SAFETY: names no memory.
                unsafe {
                    self.push(Sqe::new(
                        sqe::Op::CancelFdAll { fd },
                        encode(TAG_IGNORE, 0, 0),
                    ))
                };
            }
        }
        let detached: Vec<(u32, u32)> = self
            .ops
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                (!e.finished
                    && e.slot == DETACHED_SLOT
                    && e.sqes > 0
                    && !matches!(e.kind, Kind::Send(_)))
                .then_some((i as u32, e.generation))
            })
            .collect();
        for (i, generation) in detached {
            self.push_cancel(encode(TAG_MAIN, i, generation));
        }
        if self.wake_armed {
            self.push_cancel(encode(TAG_WAKE, 0, 0));
        }
        // Give live peers up to `ZC_ABORT_AFTER` (capped at half the drain
        // window) to acknowledge any in-flight zero-copy send cleanly before
        // disconnecting the socket, so replies flushed at graceful shutdown
        // are not truncated with TCP RST.
        let started = Instant::now();
        let abort_at = if deadline <= started {
            started
        } else {
            (started + ZC_ABORT_AFTER).min(started + (deadline - started) / 2)
        };
        let mut ring_err: Option<io::Error> = None;
        loop {
            self.flush_overflow();
            if self.kernel_sqes == 0 {
                break;
            }
            // Submit the cancels and reap what has already completed even
            // when the deadline has passed: a caller that drains with an
            // expired deadline still gets every completion the kernel holds.
            if let Err(e) = self.ring.submit_and_get_events() {
                ring_err = Some(e);
                break;
            }
            let before = self.kernel_sqes;
            self.reap();
            let mut pushed_cancel = false;
            if !zc_deferred.is_empty() {
                let now = Instant::now();
                let mut still_deferred = Vec::new();
                for slot in zc_deferred.drain(..) {
                    let s = &self.slots[slot];
                    if s.sqes == 0 || !s.live || s.lead != Lead::None {
                        continue;
                    }
                    if self.has_zc_send(slot) {
                        if now < abort_at {
                            still_deferred.push(slot);
                            continue;
                        }
                        if !self.slots[slot].disconnected {
                            // Discard the queued bytes so the notifications
                            // land; the cancel follows (`on_lead`).
                            self.push_lead(slot, Lead::Disconnect);
                            pushed_cancel = true;
                            continue;
                        }
                    }
                    let fd = self.sqe_fd(slot);
                    // SAFETY: names no memory.
                    unsafe {
                        self.push(Sqe::new(
                            sqe::Op::CancelFdAll { fd },
                            encode(TAG_IGNORE, 0, 0),
                        ))
                    };
                    pushed_cancel = true;
                }
                zc_deferred = still_deferred;
            }
            if self.kernel_sqes == 0 {
                break;
            }
            if pushed_cancel || self.kernel_sqes < before {
                continue;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait_until = if zc_deferred.is_empty() {
                deadline
            } else {
                abort_at.min(deadline)
            };
            let left = wait_until.saturating_duration_since(now).min(
                if self.push_retries_pending() == 0 {
                    Duration::MAX
                } else {
                    OVERFLOW_RETRY
                },
            );
            if let Err(e) = self.ring.submit_and_wait_timeout(1, left) {
                ring_err = Some(e);
                break;
            }
            self.reap();
        }
        // Final reap without entering the kernel: if the loop above exited at
        // `deadline` or on a ring error while an fd-bearing completion
        // (`FixedFdInstall` for `OpenAt`) was already in the CQ, reaping here
        // closes the installed fd before the ring drops.
        self.reap();
        let closes: Vec<u64> = self
            .slots
            .iter_mut()
            .filter_map(|s| s.close.take().map(|(ud, _)| ud))
            .collect();
        for ud in closes {
            self.complete_now(ud, -libc::ECANCELED);
        }
        if self.kernel_sqes == 0 {
            self.unregister_all_regions();
            self.unregister_all_buf_rings();
        }
        self.collect(out);
        match ring_err {
            Some(e) => Err(e),
            None => Ok(self.in_flight),
        }
    }
}

impl Drop for UringBackend {
    /// Reaps any fd-bearing completions sitting in the CQ before the ring
    /// closes. What the kernel can still write after the ring closes (the wake
    /// buffer, a send's `msghdr`) is leaked while requests remain. When none
    /// remains, any still-registered regions and provided buffer rings are
    /// cleared synchronously so their `RLIMIT_MEMLOCK` charge is released
    /// immediately.
    fn drop(&mut self) {
        self.drained = true;
        self.unpublish_push_retries();
        self.reap();
        if self.kernel_sqes > 0 {
            std::mem::forget(std::mem::replace(&mut self.wake_buf, Box::new(0)));
            std::mem::forget(std::mem::replace(&mut self.peek_buf, Box::new(0)));
            std::mem::forget(std::mem::take(&mut self.ops));
        } else {
            self.unregister_all_regions();
            self.unregister_all_buf_rings();
        }
    }
}

impl UringBackend {
    fn submit_send(
        &mut self,
        user_data: u64,
        slot: usize,
        mut st: Box<SendState>,
        vectored: bool,
        zero_copy: bool,
        region: Option<u16>,
    ) {
        let total: usize = st.iov.iter().map(|v| v.iov_len).sum();
        if total == 0 {
            self.complete_now(user_data, 0);
            self.recycle_send_state(st);
            return;
        }
        let plain_msg = zero_copy && self.slots[slot].unix;
        let slices = st.iov.len();
        let fixed_buf = region.filter(|&r| {
            let is_send_pool = Some(r) == self.send_pool_slot;
            if self.slots[slot].unix || (!is_send_pool && !self.fixed_buffer_sends) {
                return false;
            }
            let modes = self
                .fixed_send_allowed()
                .for_region(self.fixed_buffers.base_pages(r));
            if slices > 1 {
                modes.multi
            } else {
                modes.single
            }
        });
        st.vectored = vectored;
        st.total = total;
        st.zero_copy = zero_copy;
        st.fixed_buf = fixed_buf;
        st.plain_msg = plain_msg;
        let index = self.new_op(user_data, slot, Kind::Send(st));
        self.start_send(index);
    }

    /// Move `Kind::PlainSend` operation `index`, whose `SEND` of `len` bytes
    /// from `buf` has just completed, to `Kind::Send` with the state
    /// `submit_send` and `start_send` give a one-slice `Op::Send` while its
    /// first `SEND` is in flight, so that `on_main` handles the completion
    /// as it handles that state's.
    fn promote_plain_send(&mut self, index: u32, buf: *const u8, len: u32) {
        let mut st = self.take_send_state();
        st.iov.push(libc::iovec {
            iov_base: buf as *mut libc::c_void,
            iov_len: len as usize,
        });
        st.total = len as usize;
        st.sending = true;
        st.last_send_len = len as usize;
        self.ops[index as usize].kind = Kind::Send(st);
    }

    /// A `SendState` in its initial state with empty `iov` and `cur`: one
    /// from `spare_sends`, keeping its vectors' capacity, or a new one.
    fn take_send_state(&mut self) -> Box<SendState> {
        self.spare_sends
            .pop()
            .unwrap_or_else(|| Box::new(SendState::initial(Vec::new(), Vec::new())))
    }

    /// Keep `st`, reset to its initial state, in `spare_sends` for
    /// `take_send_state`. Called only once no SQE of its operation is queued
    /// or in the kernel (`maybe_free`: the operation finished and every SQE,
    /// zero-copy notifications included, has completed), or for a state no
    /// SQE has named. Keeps at most `ops.len()` states, the most operations
    /// that have been in the table at once (zero-copy sends that wait only
    /// for notifications included), and none whose `iov` or `cur` has
    /// capacity beyond [`SPARE_SEND_IOVECS`].
    fn recycle_send_state(&mut self, mut st: Box<SendState>) {
        if self.spare_sends.len() >= self.ops.len()
            || st.iov.capacity() > SPARE_SEND_IOVECS
            || st.cur.capacity() > SPARE_SEND_IOVECS
        {
            return;
        }
        st.reset();
        self.spare_sends.push(st);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::portable::mio::tests::LoopbackHarness;

    /// The backend as production runs it: no test duplicate of a stream's
    /// descriptor, so the contract runs on sockets with no process
    /// descriptor.
    fn setup_without_fds(limits: &Limits) -> io::Result<UringBackend> {
        let mut b = UringBackend::setup(limits)?;
        b.set_keep_test_fds(false);
        Ok(b)
    }

    contract_tests!(loopback, LoopbackHarness::with_setup(setup_without_fds));

    /// The inode of socket `fd`.
    fn socket_inode(fd: RawFd) -> u64 {
        // SAFETY: plain data.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `st` outlives the call.
        assert_eq!(unsafe { libc::fstat(fd, &mut st) }, 0);
        st.st_ino
    }

    /// Whether any descriptor of this process refers to the socket with
    /// inode `ino`. Reading links rather than counting entries keeps it
    /// right while other tests open descriptors.
    fn process_holds_socket(ino: u64) -> bool {
        let want = format!("socket:[{ino}]");
        std::fs::read_dir("/proc/self/fd")
            .expect("read /proc/self/fd")
            .filter_map(Result::ok)
            .any(|e| std::fs::read_link(e.path()).is_ok_and(|l| l.as_os_str() == want.as_str()))
    }

    fn submit_now(b: &mut UringBackend, op: Op<UringFd>, ud: u64) {
        // SAFETY: the operations these tests submit name no memory, or
        // memory that outlives their completion.
        unsafe { b.submit(op, ud) }.expect("submit");
    }

    /// A stream socket keeps no process descriptor once registered, and
    /// socket options, `ShutdownWrite`, `Hangup` and `Close` work on it
    /// through the ring, on TCP and on a Unix-domain socket.
    #[test]
    fn stream_sockets_keep_no_process_descriptor() {
        use crate::backend::completion_backend::contract::Harness;
        use std::os::unix::net::UnixStream;
        let h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = setup_without_fds(&h.limits()).expect("setup");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let tcp_peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (tcp_ours, _) = listener.accept().expect("accept");
        let (unix_ours, unix_peer) = UnixStream::pair().expect("pair");
        let timeout = Some(Duration::from_secs(5));
        tcp_peer.set_read_timeout(timeout).expect("timeout");
        unix_peer.set_read_timeout(timeout).expect("timeout");
        let pairs: Vec<(OwnedFd, Box<dyn std::io::Read>, &str)> = vec![
            (tcp_ours.into(), Box::new(tcp_peer), "tcp"),
            (unix_ours.into(), Box::new(unix_peer), "unix"),
        ];
        let mut out = Vec::new();
        let mut ud = 100;
        for (ours, mut peer, what) in pairs {
            let ino = socket_inode(ours.as_raw_fd());
            let fd = b.register(ours, FdKind::Stream).expect("register");
            assert!(!process_holds_socket(ino), "{what}: a process descriptor");
            assert_eq!(b.raw_fd(fd), None, "{what}");

            ud += 1;
            let get = ud;
            let op = Op::SockOpt {
                fd,
                level: libc::SOL_SOCKET,
                name: libc::SO_SNDBUF,
            };
            submit_now(&mut b, op, get);
            let c = wait_final(&mut b, get, &mut out);
            assert!(c.result > 0, "{what}: SO_SNDBUF {c:?}");

            ud += 1;
            let set = ud;
            let op = Op::SetSockOpt {
                fd,
                level: libc::SOL_SOCKET,
                name: libc::SO_MAX_PACING_RATE,
                value: 1 << 30,
            };
            submit_now(&mut b, op, set);
            assert_eq!(wait_final(&mut b, set, &mut out).result, 0, "{what}");
            // The descriptors installed for the calls are closed.
            assert!(
                !process_holds_socket(ino),
                "{what}: an installed descriptor"
            );

            // No bytes and no end: the `Hangup` waits.
            ud += 1;
            let hangup = ud;
            submit_now(&mut b, Op::Hangup { fd }, hangup);
            b.wait(&mut out, Some(Duration::from_millis(50)))
                .expect("wait");
            assert!(
                !out.iter().any(|c| c.user_data == hangup),
                "{what}: a Hangup completed with nothing to report: {out:?}"
            );

            ud += 1;
            let shut = ud;
            // A `Hangup` is receive-side and `ShutdownWrite` send-side.
            submit_now(&mut b, Op::ShutdownWrite { fd }, shut);
            assert_eq!(wait_final(&mut b, shut, &mut out).result, 0, "{what}");
            let mut buf = [0u8; 8];
            assert_eq!(peer.read(&mut buf).expect("peer read"), 0, "{what}: no FIN");

            // The peer's close ends the `Hangup` with 0.
            drop(peer);
            assert_eq!(wait_final(&mut b, hangup, &mut out).result, 0, "{what}");

            ud += 1;
            let close = ud;
            submit_now(&mut b, Op::Close { fd, reset: false }, close);
            assert_eq!(wait_final(&mut b, close, &mut out).result, 0, "{what}");
        }
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// On a socket with no process descriptor: a `Hangup` reports bytes
    /// with 1; after a peer reset a `Writable` reads the error through an
    /// installed descriptor and the next `Recv` reports it; a reset `Close`
    /// resets the peer.
    #[test]
    fn hangup_writable_and_reset_close_without_a_process_descriptor() {
        use crate::backend::completion_backend::contract::{Harness, PeerState};
        let mut h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = h.setup();
        let mut out = Vec::new();

        // Bytes waiting: 1, and the bytes stay for the `Recv`.
        let (fd, mut peer) = h.stream(&mut b);
        h.peer_write(&mut b, &mut peer, b"abc");
        submit_now(&mut b, Op::Hangup { fd }, 1);
        assert_eq!(wait_final(&mut b, 1, &mut out).result, 1);
        let mut buf = [0u8; 8];
        let op = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: buf.len() as u32,
        };
        submit_now(&mut b, op, 2);
        assert_eq!(wait_final(&mut b, 2, &mut out).result, 3);
        assert_eq!(&buf[..3], b"abc");
        // A reset `Close` resets the peer.
        submit_now(&mut b, Op::Close { fd, reset: true }, 3);
        assert_eq!(wait_final(&mut b, 3, &mut out).result, 0);
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            match h.peer_read(&mut b, &mut peer, &mut got) {
                PeerState::Reset => break,
                state => {
                    assert!(Instant::now() < end, "the peer saw {state:?}, not a reset");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }

        // A peer reset: `Writable` reports it, read through an installed
        // descriptor, and the following `Recv` reports it too.
        let (fd, mut peer) = h.stream(&mut b);
        h.peer_reset(&mut b, &mut peer);
        // Let the reset arrive before the poll, which otherwise reports room.
        std::thread::sleep(Duration::from_millis(50));
        submit_now(&mut b, Op::Writable { fd }, 4);
        assert_eq!(wait_final(&mut b, 4, &mut out).result, -libc::ECONNRESET);
        let op = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: buf.len() as u32,
        };
        submit_now(&mut b, op, 5);
        assert_eq!(wait_final(&mut b, 5, &mut out).result, -libc::ECONNRESET);
        submit_now(&mut b, Op::Close { fd, reset: false }, 6);
        assert_eq!(wait_final(&mut b, 6, &mut out).result, 0);

        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// A `Hangup` whose peek takes a peer's reset from the socket leaves it
    /// for the operations that follow: a send reports the reset, not the
    /// `EPIPE` the socket gives once its error has been read, and the next
    /// `Recv` reports it too.
    #[test]
    fn a_send_after_a_hangup_took_a_reset_reports_the_reset() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = h.setup();
        let mut out = Vec::new();
        let (fd, mut peer) = h.stream(&mut b);
        h.peer_reset(&mut b, &mut peer);
        // Let the reset arrive before the poll.
        std::thread::sleep(Duration::from_millis(50));
        submit_now(&mut b, Op::Hangup { fd }, 1);
        assert_eq!(wait_final(&mut b, 1, &mut out).result, 0, "the end");
        let data = [7u8; 16];
        let op = Op::Send {
            fd,
            buf: data.as_ptr(),
            len: data.len() as u32,
        };
        submit_now(&mut b, op, 2);
        assert_eq!(wait_final(&mut b, 2, &mut out).result, -libc::ECONNRESET);
        let mut buf = [0u8; 8];
        let op = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: buf.len() as u32,
        };
        submit_now(&mut b, op, 3);
        assert_eq!(wait_final(&mut b, 3, &mut out).result, -libc::ECONNRESET);
        submit_now(&mut b, Op::Close { fd, reset: false }, 4);
        assert_eq!(wait_final(&mut b, 4, &mut out).result, 0);
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// A reset `Close` of a Unix-domain stream ends the peer's reading at
    /// once while another connection on the worker has a receive parked.
    /// A disconnect fails on `AF_UNIX`, and before Linux 6.13 the parked
    /// receive keeps the removed file's socket open, so the `Close` shuts
    /// the socket down first there.
    #[test]
    fn a_reset_close_of_a_unix_stream_ends_the_peer_with_a_receive_parked_elsewhere() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let limits = Limits {
            max_fds: 8,
            max_in_flight: 16,
            max_file_ops: 0,
        };
        let mut b = setup_without_fds(&limits).expect("setup");
        let (ours, mut peer) = UnixStream::pair().expect("pair");
        let (other, _other_peer) = UnixStream::pair().expect("pair");
        let fd = b.register(ours.into(), FdKind::Stream).expect("register");
        let other = b.register(other.into(), FdKind::Stream).expect("register");
        let mut out = Vec::new();
        let mut buf = [0u8; 8];
        let op = Op::Recv {
            fd: other,
            buf: buf.as_mut_ptr(),
            len: buf.len() as u32,
        };
        submit_now(&mut b, op, 1);
        b.wait(&mut out, Some(Duration::from_millis(20)))
            .expect("wait");
        assert!(out.is_empty(), "the receive is parked: {out:?}");

        submit_now(&mut b, Op::Close { fd, reset: true }, 2);
        assert_eq!(wait_final(&mut b, 2, &mut out).result, 0);
        peer.set_nonblocking(true).expect("nonblocking");
        let mut got = [0u8; 8];
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            match peer.read(&mut got) {
                Ok(0) => break,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < end,
                        "the peer saw no end of the stream after the reset Close"
                    );
                    b.wait(&mut out, Some(Duration::from_millis(10)))
                        .expect("wait");
                }
                other => panic!("the peer read {other:?}"),
            }
        }
        submit_now(
            &mut b,
            Op::Close {
                fd: other,
                reset: false,
            },
            3,
        );
        assert_eq!(wait_final(&mut b, 3, &mut out).result, 0);
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// At most [`MAX_TEMP_FDS`] installs are open at once: a burst of
    /// `SockOpt`s on more streams than that all complete, with no more than
    /// that many temporary descriptors at once, when the soft
    /// `RLIMIT_NOFILE` leaves room for only a few more.
    #[test]
    fn a_burst_of_socket_options_stays_within_the_temporary_descriptor_cap() {
        const STREAMS: usize = 48;
        let limits = Limits {
            max_fds: 64,
            max_in_flight: 128,
            max_file_ops: 0,
        };
        let mut b = setup_without_fds(&limits).expect("setup");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let mut peers = Vec::new();
        let mut fds = Vec::new();
        for _ in 0..STREAMS {
            peers.push(std::net::TcpStream::connect(addr).unwrap());
            let ours = OwnedFd::from(listener.accept().unwrap().0);
            fds.push(b.register(ours, FdKind::Stream).expect("register"));
        }
        assert_eq!(b.temp_fds, 0);
        for (i, &fd) in fds.iter().enumerate() {
            let op = Op::SockOpt {
                fd,
                level: libc::SOL_SOCKET,
                name: libc::SO_SNDBUF,
            };
            submit_now(&mut b, op, 1 + i as u64);
            assert!(b.temp_fds <= MAX_TEMP_FDS, "{} open", b.temp_fds);
        }
        assert_eq!(b.install_queue.len(), STREAMS - MAX_TEMP_FDS);
        let mut out = Vec::new();
        for i in 0..STREAMS {
            let c = wait_final(&mut b, 1 + i as u64, &mut out);
            assert!(c.result > 0, "SockOpt {i}: {c:?}");
            assert!(b.temp_fds <= MAX_TEMP_FDS, "{} open", b.temp_fds);
        }
        assert_eq!(b.temp_fds, 0);
        assert!(b.install_queue.is_empty());
        for (i, &fd) in fds.iter().enumerate() {
            let ud = 1000 + i as u64;
            submit_now(&mut b, Op::Close { fd, reset: false }, ud);
            wait_final(&mut b, ud, &mut out);
        }
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// A stream socket the fixed file table has no room for is refused; a
    /// datagram socket is kept through its process descriptor; a slot a
    /// `Close` frees takes the next stream.
    #[test]
    fn a_stream_the_table_cannot_take_is_refused() {
        let limits = Limits {
            max_fds: 8,
            max_in_flight: 16,
            max_file_ops: 0,
        };
        let mut b = setup_without_fds(&limits).expect("setup");
        // A table of two slots, as a soft `RLIMIT_NOFILE` of 2 would size it.
        b.table = 2;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let mut peers = Vec::new();
        let accept = |peers: &mut Vec<std::net::TcpStream>| {
            peers.push(std::net::TcpStream::connect(addr).unwrap());
            OwnedFd::from(listener.accept().unwrap().0)
        };
        let first = b
            .register(accept(&mut peers), FdKind::Stream)
            .expect("register");
        let _second = b
            .register(accept(&mut peers), FdKind::Stream)
            .expect("register");
        let err = b
            .register(accept(&mut peers), FdKind::Stream)
            .expect_err("no table slot");
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp");
        let dgram = b
            .register(udp.into(), FdKind::Datagram)
            .expect("a datagram socket past the table");
        assert!(b.raw_fd(dgram).is_some(), "keeps its descriptor");

        let mut out = Vec::new();
        let close = Op::Close {
            fd: first,
            reset: false,
        };
        submit_now(&mut b, close, 1);
        assert_eq!(wait_final(&mut b, 1, &mut out).result, 0);
        let fd = b
            .register(accept(&mut peers), FdKind::Stream)
            .expect("the freed slot");
        assert_eq!(fd.slot, first.slot);
        assert_ne!(fd, first, "a new generation");
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// A backend whose submission queue holds 8 entries, fewer than the
    /// harness's 64 operations in flight, so pushes find the queue full and
    /// the engine submits to make room.
    fn small_sq(limits: &Limits) -> io::Result<UringBackend> {
        let config = Config {
            sq_entries: 8,
            cq_entries: 16,
            ..Config::default()
        };
        UringBackend::for_worker(&config, limits).map_err(to_io)
    }

    contract_tests!(small_sq, LoopbackHarness::with_setup(small_sq));

    /// A `Cancel` submitted after a file's `Close` ends the read the close
    /// waits for, and the close then completes.
    #[test]
    fn a_cancel_after_a_files_close_ends_its_read() {
        use crate::backend::completion_backend::contract::Harness;
        use std::os::unix::ffi::OsStrExt;
        let h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = UringBackend::setup(&h.limits()).expect("setup");
        let path =
            std::env::temp_dir().join(format!("ringline-uring-cancel-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid path string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo");
        // Read-write, so the open does not wait for a writer and a read
        // waits for data.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open the FIFO");
        let _ = std::fs::remove_file(&path);
        let fd = b.register(file.into(), FdKind::File).expect("register");
        let mut buf = [0u8; 8];
        let read = Op::Read {
            fd,
            offset: 0,
            buf: buf.as_mut_ptr(),
            len: 8,
            region: crate::buffer::fixed::RegionId::UNREGISTERED,
        };
        // SAFETY: `buf` outlives the read, which completes below.
        unsafe { b.submit(read, 1) }.expect("read");
        let mut out = Vec::new();
        b.wait(&mut out, Some(Duration::from_millis(50)))
            .expect("wait");
        assert!(out.is_empty(), "the FIFO read waits: {out:?}");
        // SAFETY: the operations name no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 2) }.expect("close");
        unsafe { b.submit(Op::Cancel { fd, target: 1 }, 3) }.expect("cancel");
        let end = Instant::now() + Duration::from_secs(5);
        while out.len() < 3 && Instant::now() < end {
            b.wait(&mut out, Some(Duration::from_millis(100)))
                .expect("wait");
        }
        let result = |ud| out.iter().find(|c| c.user_data == ud).map(|c| c.result);
        assert_eq!(result(3), Some(0), "the cancel found the read: {out:?}");
        assert_eq!(result(1), Some(-libc::ECANCELED), "{out:?}");
        assert_eq!(result(2), Some(0), "{out:?}");
    }

    /// Pushes the ring refuses wait in the overflow queue, and the pushes
    /// after them queue behind them, so `submit` still succeeds (contract 1).
    /// The next wait pushes them, and every receive completes.
    #[test]
    fn pushes_the_ring_refuses_wait_in_the_overflow_queue() {
        use crate::backend::completion_backend::contract::Harness;
        const N: usize = 8;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let mut bufs = [[0u8; 8]; N];
        let (fds, mut peers): (Vec<_>, Vec<_>) = (0..N).map(|_| h.stream(&mut b)).unzip();
        b.ring.force_push_failures(2);
        for (i, (buf, &fd)) in bufs.iter_mut().zip(&fds).enumerate() {
            let op = Op::Recv {
                fd,
                buf: buf.as_mut_ptr(),
                len: 8,
            };
            // SAFETY: `bufs` outlives the backend's use of it: every receive
            // completes below.
            unsafe { b.submit(op, i as u64) }.expect("submit");
        }
        assert_eq!(b.overflow.len(), N, "the refused push and those after it");
        for p in &mut peers {
            h.peer_write(&mut b, p, b"x");
        }
        let mut out = Vec::new();
        let end = Instant::now() + Duration::from_secs(10);
        while out.len() < N && Instant::now() < end {
            b.wait(&mut out, Some(Duration::from_millis(100)))
                .expect("wait");
        }
        assert_eq!(out.len(), N, "{out:?}");
        assert!(out.iter().all(|c| c.result == 1), "{out:?}");
        assert!(b.overflow.is_empty());
    }

    /// Completions reaped from the ring count in `ring::CQE_PROCESSED`, and
    /// an unknown tag in `ring::CQE_UNKNOWN_TAG`, as on the io_uring driver.
    /// A wake read is reported once by `take_woken`.
    #[test]
    fn completions_and_wakes_are_counted() {
        use crate::backend::completion_backend::Wake;
        use crate::backend::completion_backend::contract::Harness;
        use crate::metrics::{RING, ring};
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        let before = RING.value(ring::CQE_PROCESSED).unwrap_or(0);
        let mut buf = [0u8; 8];
        // SAFETY: `buf` outlives the receive, which completes below.
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 8,
                },
                7,
            )
        }
        .expect("submit");
        h.peer_write(&mut b, &mut peer, b"x");
        let mut out = Vec::new();
        assert_eq!(wait_final(&mut b, 7, &mut out).result, 1);
        assert!(
            RING.value(ring::CQE_PROCESSED).unwrap_or(0) > before,
            "the receive's completion was not counted"
        );

        let _ = b.take_woken();
        b.waker().wake();
        let end = Instant::now() + Duration::from_secs(5);
        while !b.woken && Instant::now() < end {
            b.wait(&mut out, Some(Duration::from_millis(10)))
                .expect("wait");
        }
        assert!(b.take_woken(), "the wake was not reported");
        assert!(!b.take_woken(), "one wake is reported once");

        let unknown = RING.value(ring::CQE_UNKNOWN_TAG).unwrap_or(0);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            b.on_cqe(encode(0x7f, 0, 0), 0, 0)
        }));
        assert_eq!(r.is_err(), cfg!(debug_assertions));
        assert!(
            RING.value(ring::CQE_UNKNOWN_TAG).unwrap_or(0) > unknown,
            "the unknown tag was not counted"
        );
    }

    /// Drive a one-slice zero-copy `Send` operation through fabricated
    /// completions: a first submission that sent nothing (`-EAGAIN` with
    /// `IORING_CQE_F_MORE`), a resubmission that sent all of it (with
    /// `F_MORE`), then the two notifications, the first reporting a copy
    /// (`IORING_NOTIF_USAGE_ZC_COPIED`) and the second reporting one when
    /// `second_copied`. Returns the flags of the operation's final `F_NOTIF`
    /// completion.
    ///
    /// The completions are fabricated, as the io_uring driver's tests of the
    /// same accounting dispatch them, since on loopback every notification
    /// reports a copy. No SQE of the operation reaches the kernel: a room
    /// poll is marked armed so that the `-EAGAIN` arms none, and each
    /// submission is counted as `push_op` counts it.
    fn send_after_eagain_final_flags(second_copied: bool) -> u32 {
        use crate::backend::completion_backend::contract::Harness;
        const MORE: u32 = 1 << 1;
        const NOTIF: u32 = 1 << 3;
        const COPIED: i32 = i32::MIN;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let (fd, _peer) = h.stream(&mut b);
        let slot = b.live_slot(fd).expect("a live slot");
        let data = [7u8; 100];
        let mut st = b.take_send_state();
        st.iov.push(libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        });
        st.total = data.len();
        st.zero_copy = true;
        let user_data = 41;
        // Counted in flight as `submit` counts it.
        b.in_flight += 1;
        let index = b.new_op(user_data, slot, Kind::Send(st));
        b.ops[index as usize].room = Room::OneShot;
        let main = encode(TAG_MAIN, index, b.ops[index as usize].generation);
        let pretend_push = |b: &mut UringBackend| {
            let e = &mut b.ops[index as usize];
            e.sqes += 1;
            let Kind::Send(st) = &mut e.kind else {
                unreachable!()
            };
            st.sending = true;
            st.zc_in_flight = true;
            st.last_send_len = st.total - st.progress;
            b.slots[slot].sqes += 1;
            b.kernel_sqes += 1;
        };

        pretend_push(&mut b);
        b.on_cqe(main, -libc::EAGAIN, MORE);
        pretend_push(&mut b);
        b.on_cqe(main, data.len() as i32, MORE);
        b.on_cqe(main, COPIED, NOTIF);
        b.on_cqe(main, if second_copied { COPIED } else { 0 }, NOTIF);

        let mut out = Vec::new();
        b.collect(&mut out);
        let finals: Vec<&Completion> = out
            .iter()
            .filter(|c| c.user_data == user_data && c.flags & F_NOTIF != 0)
            .collect();
        assert_eq!(finals.len(), 1, "one final F_NOTIF completion: {out:?}");
        let flags = finals[0].flags;
        assert!(
            out.iter()
                .any(|c| c.user_data == user_data && c.flags & F_MORE != 0 && c.result == 100),
            "the operation completed with F_MORE: {out:?}"
        );
        b.drain(&mut out, Instant::now() + Duration::from_secs(5))
            .expect("drain");
        flags
    }

    /// The copied report owed by a zero-copy submission that sent nothing
    /// (`-EAGAIN`, `probe-eagain` in `experiments/zc-loopback-bench.rs`,
    /// #842) is absorbed by `unsent_notifs`: when the resubmission's own
    /// notification reports no copy, the operation's `F_NOTIF` carries no
    /// `F_ZC_COPIED`, and the driver leaves the connection on zero-copy.
    #[test]
    fn a_copied_report_owed_by_a_send_that_sent_nothing_is_absorbed() {
        assert_eq!(send_after_eagain_final_flags(false) & F_ZC_COPIED, 0);
    }

    /// Only the one owed report is absorbed: when the resubmission's own
    /// notification reports a copy too, `F_NOTIF` carries `F_ZC_COPIED`.
    #[test]
    fn a_copied_report_beyond_those_owed_is_reported() {
        assert_ne!(send_after_eagain_final_flags(true) & F_ZC_COPIED, 0);
    }

    /// A stream send the kernel refuses with `-EAGAIN` counts in
    /// `pool::SEND_EAGAIN`, as on the io_uring driver.
    #[test]
    fn a_send_refused_with_eagain_counts_send_eagain() {
        use crate::backend::completion_backend::contract::{Harness, fill_send_buffer};
        use crate::metrics::{POOL, pool};
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let (fd, _peer) = h.stream(&mut b);
        let raw = b.raw_fd(fd).expect("raw descriptor");
        // Fill the socket until it takes nothing more; the peer never reads.
        fill_send_buffer(raw);
        // Larger than anything the full socket can take before the peer
        // reads: a send that takes part of it waits for room, and the
        // backstop sends the rest again within a second, into a full socket.
        let data = vec![1u8; 1 << 20];
        let before = POOL.value(pool::SEND_EAGAIN).unwrap_or(0);
        // SAFETY: `data` outlives the send: the drain below ends it.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: data.as_ptr(),
                    len: data.len() as u32,
                },
                9,
            )
        }
        .expect("submit");
        let mut out = Vec::new();
        let end = Instant::now() + Duration::from_secs(5);
        while POOL.value(pool::SEND_EAGAIN).unwrap_or(0) == before && Instant::now() < end {
            b.wait(&mut out, Some(Duration::from_millis(10)))
                .expect("wait");
        }
        assert!(
            POOL.value(pool::SEND_EAGAIN).unwrap_or(0) > before,
            "the refused send was not counted"
        );
        b.drain(&mut out, Instant::now() + Duration::from_secs(5))
            .expect("drain");
    }

    /// Operations waiting in the overflow queue are published in
    /// `RING_PUSH_RETRIES_PENDING`, a wait they bound counts in
    /// `ring::PUSH_RETRY_WAITS`, and the share returns to zero once they are
    /// pushed.
    #[test]
    fn refused_pushes_are_published_and_count_their_waits() {
        use crate::backend::completion_backend::contract::Harness;
        use crate::metrics::{RING, RING_PUSH_RETRIES_PENDING, ring};
        const N: usize = 4;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let mut bufs = [[0u8; 8]; N];
        let (fds, mut peers): (Vec<_>, Vec<_>) = (0..N).map(|_| h.stream(&mut b)).unzip();
        b.ring.force_push_failures(1 << 20);
        for (i, (buf, &fd)) in bufs.iter_mut().zip(&fds).enumerate() {
            let op = Op::Recv {
                fd,
                buf: buf.as_mut_ptr(),
                len: 8,
            };
            // SAFETY: `bufs` outlives the backend's use of it: every receive
            // completes below.
            unsafe { b.submit(op, i as u64) }.expect("submit");
        }
        assert_eq!(b.overflow.len(), N);
        let waits = RING.value(ring::PUSH_RETRY_WAITS).unwrap_or(0);
        let mut out = Vec::new();
        b.wait(&mut out, Some(Duration::from_millis(50)))
            .expect("wait");
        assert_eq!(b.published_push_retries, N as i64);
        assert!(RING_PUSH_RETRIES_PENDING.value() >= N as i64);
        assert!(
            RING.value(ring::PUSH_RETRY_WAITS).unwrap_or(0) > waits,
            "the wait the overflow queue bounded was not counted"
        );

        b.ring.force_push_failures(0);
        for p in &mut peers {
            h.peer_write(&mut b, p, b"x");
        }
        let end = Instant::now() + Duration::from_secs(10);
        while out.len() < N && Instant::now() < end {
            b.wait(&mut out, Some(Duration::from_millis(100)))
                .expect("wait");
        }
        assert_eq!(out.len(), N, "{out:?}");
        assert_eq!(b.published_push_retries, 0);
    }

    /// Pushes owed for `PUSH_RETRY_REPORT_AFTER` are reported once per run
    /// of refusals, as on the io_uring driver.
    #[test]
    fn refusals_lasting_a_second_are_reported_once() {
        use crate::backend::completion_backend::contract::Harness;
        use crate::backend::uring::ring::PUSH_RETRY_REPORT_AFTER;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let t0 = Instant::now();
        let after = PUSH_RETRY_REPORT_AFTER;
        assert!(!b.note_push_retries(1, || t0), "not yet");
        assert!(!b.note_push_retries(1, || t0 + after / 2), "not yet");
        assert!(b.note_push_retries(2, || t0 + after));
        assert!(!b.note_push_retries(2, || t0 + 3 * after), "once per run");
        assert!(!b.note_push_retries(0, || unreachable!("nothing owed reads no clock")));
        assert_eq!(b.push_retries_since, None);
        let t1 = t0 + 4 * after;
        assert!(
            !b.note_push_retries(1, || t1),
            "a new run starts its own second"
        );
        assert!(
            b.note_push_retries(1, || t1 + after),
            "a new run reports again"
        );
    }

    /// While a submit the kernel refused is owed, with the overflow queue
    /// empty, a wait lasts at most `OVERFLOW_RETRY` before the submit is
    /// tried again, whatever its timeout, and is counted.
    #[test]
    fn a_refused_submit_bounds_the_next_wait() {
        use crate::backend::completion_backend::contract::Harness;
        use crate::metrics::{RING, ring};
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        b.flush().expect("submit the wake read");
        let mut buf = [0u8; 8];
        b.force_enter_eagain(1 << 20);
        let op = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: 8,
        };
        // SAFETY: `buf` outlives the receive, which completes below.
        unsafe { b.submit(op, 1) }.expect("submit");
        assert!(b.overflow.is_empty());
        let mut out = Vec::new();
        b.wait(&mut out, None).expect("wait");
        assert!(b.submit_refused());

        let waits = RING.value(ring::PUSH_RETRY_WAITS).unwrap_or(0);
        b.wait(&mut out, None).expect("wait");
        assert!(
            RING.value(ring::PUSH_RETRY_WAITS).unwrap_or(0) > waits,
            "a wait with no timeout did not use the retry's bound"
        );
        let start = Instant::now();
        b.wait(&mut out, Some(Duration::from_secs(20)))
            .expect("wait");
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the wait lasted its whole timeout with a submit owed"
        );
        assert!(out.is_empty(), "{out:?}");

        b.force_enter_eagain(0);
        h.peer_write(&mut b, &mut peer, b"x");
        let c = wait_final(&mut b, 1, &mut out);
        assert_eq!(c.result, 1);
        assert!(!b.submit_refused());
    }

    /// A completion carrying an older generation of a live operation's
    /// entry is not taken for the operation's own, even when the operation
    /// is a `Recv` that the direct path (`finish_direct`) would finish: the
    /// operation stays in flight and nothing is posted for it. A debug build
    /// asserts that no completion outlives its operation, so there the
    /// stale completion panics in `on_op_cqe` instead.
    #[test]
    fn a_completion_with_an_older_generation_does_not_finish_the_operation() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = h.setup();
        let (fd, _peer) = h.stream(&mut b);
        let slot = b.live_slot(fd).expect("the stream is registered");
        let mut buf = [0u8; 64];
        // SAFETY: `buf` lives until the test returns, and the peer sends
        // nothing, so the kernel writes nothing to it.
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 64,
                },
                1,
            )
        }
        .expect("submit Recv");
        let index = *b.slots[slot].ops.last().expect("the receive is listed");
        let generation = b.ops[index as usize].generation;
        assert_eq!(b.ops[index as usize].sqes, 1);
        let stale = encode(TAG_MAIN, index, generation.wrapping_sub(1));
        b.ring.submit_nop_inject(stale, 4).expect("inject");
        let mut out = Vec::new();
        let waited = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for _ in 0..5 {
                b.wait(&mut out, Some(Duration::from_millis(20)))
                    .expect("wait");
            }
        }));
        assert_eq!(
            waited.is_err(),
            cfg!(debug_assertions),
            "a debug build asserts on the stale completion"
        );
        let e = &b.ops[index as usize];
        assert!(
            e.generation == generation && !e.finished && e.sqes == 1,
            "the stale completion finished the receive"
        );
        assert!(
            out.iter().all(|c| c.user_data != 1),
            "a completion was posted for the receive: {out:?}"
        );
        assert_eq!(b.in_flight, 1);
    }

    /// A `Recv` that reads bytes and a one-slice `Send` that writes all its
    /// bytes, the completions `finish_direct` finishes without `on_op_cqe`,
    /// each leave the descriptor with no operation and no SQE, put their
    /// entry on `free_ops`, and post one completion; the receive records
    /// whether it left the socket empty; and a `Close` after them completes.
    #[test]
    fn directly_finished_completions_leave_nothing_on_the_descriptor() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        let slot = b.live_slot(fd).expect("the stream is registered");
        let mut out = Vec::new();
        let payload = b"ping".to_vec();
        // SAFETY: `payload` outlives the send's completion below.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: payload.as_ptr(),
                    len: 4,
                },
                1,
            )
        }
        .expect("submit Send");
        let index = *b.slots[slot].ops.last().expect("the send is listed");
        assert!(matches!(b.ops[index as usize].kind, Kind::PlainSend { .. }));
        let c = wait_final(&mut b, 1, &mut out);
        assert_eq!((c.result, c.flags), (4, 0));
        assert!(b.slots[slot].ops.is_empty() && b.slots[slot].sqes == 0);
        assert!(b.ops[index as usize].finished && b.ops[index as usize].sqes == 0);
        assert!(matches!(b.ops[index as usize].kind, Kind::File));
        assert_eq!(b.free_ops.iter().filter(|&&i| i == index).count(), 1);
        assert_eq!(b.kernel_sqes, usize::from(b.wake_armed));
        assert_eq!(b.in_flight, 0);
        let mut got = Vec::new();
        while got.len() < 4 {
            h.peer_read(&mut b, &mut peer, &mut got);
        }
        assert_eq!(got, payload);

        h.peer_write(&mut b, &mut peer, b"pong");
        let mut buf = [0u8; 64];
        // SAFETY: `buf` outlives the receive's completion below.
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 64,
                },
                2,
            )
        }
        .expect("submit Recv");
        let index = *b.slots[slot].ops.last().expect("the receive is listed");
        let c = wait_final(&mut b, 2, &mut out);
        assert_eq!((c.result, c.flags), (4, 0));
        assert_eq!(&buf[..4], b"pong");
        assert!(b.slots[slot].recv_drained, "the receive emptied the socket");
        assert!(b.slots[slot].ops.is_empty() && b.slots[slot].sqes == 0);
        assert!(b.ops[index as usize].finished && b.ops[index as usize].sqes == 0);
        assert_eq!(b.free_ops.iter().filter(|&&i| i == index).count(), 1);
        assert_eq!(b.in_flight, 0);
        for ud in [1, 2] {
            assert_eq!(
                out.iter().filter(|c| c.user_data == ud).count(),
                1,
                "one completion each: {out:?}"
            );
        }

        h.peer_write(&mut b, &mut peer, b"again");
        // SAFETY: `buf` outlives the receive's completion below.
        unsafe {
            b.submit(
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 2,
                },
                3,
            )
        }
        .expect("submit Recv");
        assert_eq!(wait_final(&mut b, 3, &mut out).result, 2);
        assert!(
            !b.slots[slot].recv_drained,
            "the receive left bytes in the socket"
        );

        // SAFETY: names no memory.
        unsafe { b.submit(Op::Close { fd, reset: false }, 4) }.expect("submit Close");
        assert_eq!(wait_final(&mut b, 4, &mut out).result, 0);
    }

    /// A `Recv` that reads the peer's end while the descriptor keeps an
    /// error reports the error, and takes it: the end is reported only once
    /// the error has been. Here the error is set by hand while the receive
    /// waits, standing in for a `Hangup` peek or a `Writable`'s `SO_ERROR`
    /// that took it from the socket then (a receive submitted with an error
    /// kept is a probe, which `finish_direct` never finishes). The direct
    /// path finishes only a `Recv` that read bytes; one that finished this
    /// completion would report `0` and leave the error for a later
    /// operation.
    #[test]
    fn a_recv_that_reads_the_end_reports_an_error_kept_while_it_waited() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        let slot = b.live_slot(fd).expect("the stream is registered");
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        let op = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: buf.len() as u32,
        };
        submit_now(&mut b, op, 1);
        b.wait(&mut out, Some(Duration::from_millis(20)))
            .expect("wait");
        assert!(out.is_empty(), "the receive waits: {out:?}");
        let index = *b.slots[slot].ops.last().expect("the receive is listed");
        assert!(matches!(
            b.ops[index as usize].kind,
            Kind::Recv { probe: false, .. }
        ));
        b.slots[slot].pending_error = Some(libc::ECONNRESET);
        h.peer_close(&mut b, &mut peer);
        let c = wait_final(&mut b, 1, &mut out);
        assert_eq!(c.result, -libc::ECONNRESET, "{out:?}");
        assert_eq!(b.slots[slot].pending_error, None, "the error was taken");
        assert_eq!(b.in_flight, 0);

        // The end follows the error.
        out.clear();
        submit_now(&mut b, op, 2);
        assert_eq!(wait_final(&mut b, 2, &mut out).result, 0);
        submit_now(&mut b, Op::Close { fd, reset: false }, 3);
        assert_eq!(wait_final(&mut b, 3, &mut out).result, 0);
    }

    /// A `Recv` that fails reports its own error and drops the one the
    /// descriptor kept, which the socket's newer error replaces: the next
    /// `Recv` reports the end, not the kept error. Here the kept error is
    /// set by hand while the receive waits, as in
    /// `a_recv_that_reads_the_end_reports_an_error_kept_while_it_waited`.
    /// The direct path finishes only a `Recv` that read bytes; one that
    /// finished this completion would leave the kept error for the next
    /// `Recv`.
    #[test]
    fn a_failed_recv_drops_an_error_kept_while_it_waited() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        let slot = b.live_slot(fd).expect("the stream is registered");
        let mut out = Vec::new();
        let mut buf = [0u8; 64];
        let op = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: buf.len() as u32,
        };
        submit_now(&mut b, op, 1);
        b.wait(&mut out, Some(Duration::from_millis(20)))
            .expect("wait");
        assert!(out.is_empty(), "the receive waits: {out:?}");
        b.slots[slot].pending_error = Some(libc::EPIPE);
        h.peer_reset(&mut b, &mut peer);
        let c = wait_final(&mut b, 1, &mut out);
        assert_eq!(c.result, -libc::ECONNRESET, "{out:?}");
        assert_eq!(
            b.slots[slot].pending_error, None,
            "the kept error was dropped"
        );

        out.clear();
        submit_now(&mut b, op, 2);
        assert_eq!(wait_final(&mut b, 2, &mut out).result, 0, "the end");
        submit_now(&mut b, Op::Close { fd, reset: false }, 3);
        assert_eq!(wait_final(&mut b, 3, &mut out).result, 0);
    }

    /// A `Close` submitted while a one-slice `Send` or a `Recv` has its SQE
    /// queued completes after the operation does: the operation's completion
    /// closes the descriptor, and the peer reads the sent bytes and then the
    /// end.
    #[test]
    fn a_close_behind_a_queued_send_or_recv_completes_after_it() {
        use crate::backend::completion_backend::contract::{Harness, PeerState};
        for recv in [false, true] {
            let mut h = LoopbackHarness::with_setup(setup_without_fds);
            let mut b = h.setup();
            let (fd, mut peer) = h.stream(&mut b);
            let slot = b.live_slot(fd).expect("the stream is registered");
            let mut out = Vec::new();
            let payload = b"ping".to_vec();
            let mut buf = [0u8; 4];
            let op = if recv {
                h.peer_write(&mut b, &mut peer, b"pong");
                // The bytes must be in the socket before the `Recv` runs, or
                // the close cancels it.
                submit_now(&mut b, Op::Hangup { fd }, 3);
                assert_eq!(wait_final(&mut b, 3, &mut out).result, 1);
                out.clear();
                Op::Recv {
                    fd,
                    buf: buf.as_mut_ptr(),
                    len: 4,
                }
            } else {
                Op::Send {
                    fd,
                    buf: payload.as_ptr(),
                    len: 4,
                }
            };
            // SAFETY: `payload` and `buf` outlive the completion below.
            unsafe { b.submit(op, 1) }.expect("submit the operation");
            // SAFETY: names no memory.
            unsafe { b.submit(Op::Close { fd, reset: false }, 2) }.expect("submit Close");
            let index = *b.slots[slot].ops.last().expect("the operation is listed");
            assert!(
                matches!(
                    b.ops[index as usize].kind,
                    Kind::PlainSend { .. } | Kind::Recv { .. }
                ) && !b.ops[index as usize].finished,
                "the close found the operation unfinished"
            );
            let closed = wait_final(&mut b, 2, &mut out);
            assert_eq!(closed.result, 0, "recv {recv}: {out:?}");
            let order: Vec<(u64, i32)> = out.iter().map(|c| (c.user_data, c.result)).collect();
            assert_eq!(order, [(1, 4), (2, 0)], "recv {recv}");
            assert_eq!(b.in_flight, 0);

            let mut got = Vec::new();
            let end = Instant::now() + Duration::from_secs(10);
            let state = loop {
                let state = h.peer_read(&mut b, &mut peer, &mut got);
                if state != PeerState::Open {
                    break state;
                }
                assert!(Instant::now() < end, "recv {recv}: the peer saw no end");
                std::thread::sleep(Duration::from_millis(1));
            };
            assert_eq!(state, PeerState::Eof, "recv {recv}");
            if recv {
                assert_eq!(&buf, b"pong");
                assert!(got.is_empty());
            } else {
                assert_eq!(got, payload);
            }
        }
    }

    /// A `drain` whose submits the kernel refuses tries them again after at
    /// most `OVERFLOW_RETRY`, so the cancels go out once it accepts them
    /// and the drain ends before its deadline.
    #[test]
    fn drain_retries_a_refused_submit() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let (fd, _peer) = h.stream(&mut b);
        let mut buf = [0u8; 8];
        let op = Op::Recv {
            fd,
            buf: buf.as_mut_ptr(),
            len: 8,
        };
        // SAFETY: `buf` outlives the receive, which `drain` ends below.
        unsafe { b.submit(op, 1) }.expect("submit");
        b.flush().expect("flush");
        b.force_enter_eagain(32);
        let mut out = Vec::new();
        let start = Instant::now();
        let left = b
            .drain(&mut out, start + Duration::from_secs(20))
            .expect("drain");
        assert_eq!(left, 0);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the drain waited out its deadline with a submit owed"
        );
        assert!(
            out.iter()
                .any(|c| c.user_data == 1 && c.result == -libc::ECANCELED),
            "{out:?}"
        );
    }

    fn wait_final(b: &mut UringBackend, ud: u64, out: &mut Vec<Completion>) -> Completion {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(c) = out
                .iter()
                .copied()
                .find(|c| c.user_data == ud && c.flags & (F_PROGRESS | F_NOTIF) == 0)
            {
                return c;
            }
            assert!(
                Instant::now() < end,
                "timed out waiting for op {ud}: {out:?}"
            );
            b.wait(out, Some(Duration::from_millis(50))).expect("wait");
        }
    }

    fn wait_notif(b: &mut UringBackend, ud: u64, out: &mut Vec<Completion>) -> Completion {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(c) = out
                .iter()
                .copied()
                .find(|c| c.user_data == ud && c.flags & F_NOTIF != 0)
            {
                return c;
            }
            assert!(
                Instant::now() < end,
                "timed out waiting for F_NOTIF of op {ud}: {out:?}"
            );
            b.wait(out, Some(Duration::from_millis(50))).expect("wait");
        }
    }

    fn iov_of(slice: &[u8]) -> libc::iovec {
        libc::iovec {
            iov_base: slice.as_ptr() as *mut libc::c_void,
            iov_len: slice.len(),
        }
    }

    fn leaked_region(len: usize, fill: u8, base_pages: bool) -> (&'static mut [u8], MemoryRegion) {
        let slice: &'static mut [u8] = Box::leak(vec![fill; len].into_boxed_slice());
        // SAFETY: leaked, so valid and unmoved for the life of the process.
        let mut region = unsafe { MemoryRegion::new(slice.as_mut_ptr(), len) };
        region.base_pages = base_pages;
        (slice, region)
    }

    #[test]
    fn register_and_unregister_region_roundtrip() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        assert!(b.caps().contains(Caps::FIXED_BUFFER_SENDS));
        assert!(b.caps().contains(Caps::ZERO_COPY_SENDS));
        let single = fixed_send::Modes {
            single: true,
            multi: false,
        };
        b.probe_override = Some(fixed_send::Allowed {
            huge: single,
            base: single,
        });
        let (buf, region) = leaked_region(8192, 0, true);
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        b.register_region(0, &region).expect("register slot 0");
        assert!(b.fixed_buffers.is_occupied(0));

        let (fd, mut peer) = h.stream(&mut b);
        let before = crate::metrics::RING
            .value(crate::metrics::ring::SEND_FIXED_BUFFER)
            .unwrap_or(0);
        let iov = [iov_of(buf)];
        // SAFETY: `buf` is leaked and outlives the send.
        unsafe {
            b.submit(
                Op::SendZc {
                    fd,
                    iov: iov.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(0),
                },
                1,
            )
            .expect("submit SendZc");
        }
        assert!(
            matches!(
                b.last_pushed_op,
                Some(sqe::Op::SendZcFixed { buf_index: 0, .. })
            ),
            "expected SendZcFixed, got {:?}",
            b.last_pushed_op
        );
        let after = crate::metrics::RING
            .value(crate::metrics::ring::SEND_FIXED_BUFFER)
            .unwrap_or(0);
        assert_eq!(after - before, 1, "SEND_FIXED_BUFFER incremented once");

        let mut out = Vec::new();
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(10);
        while got.len() < buf.len() {
            assert!(Instant::now() < end, "peer read timed out");
            h.peer_read(&mut b, &mut peer, &mut got);
            b.poll(&mut out).expect("poll");
        }
        let c = wait_final(&mut b, 1, &mut out);
        assert_eq!(c.result, buf.len() as i32);
        if c.flags & F_MORE != 0 {
            let n = wait_notif(&mut b, 1, &mut out);
            assert_eq!(n.result, 0);
        }
        assert_eq!(got.as_slice(), buf);

        b.unregister_region(0).expect("unregister slot 0");
        assert!(!b.fixed_buffers.is_occupied(0));
        b.register_region(0, &region).expect("re-register slot 0");
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// A region send's empty slice is dropped unsent, and so is not
    /// validated: one outside the region does not fail the send. The portable
    /// driver relies on this when it names a slab entry's iovecs directly: an
    /// empty copy part beside guards of one region has no copy bytes, so its
    /// iovec is `(null, 0)`, outside the region.
    #[test]
    fn region_send_does_not_validate_an_empty_slice() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        let (buf, region) = leaked_region(4096, 0, false);
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        b.register_region(0, &region).expect("register slot 0");
        let outside = vec![0xbbu8; 64];
        let iov = [
            iov_of(&buf[..1024]),
            iov_of(&outside[..0]),
            iov_of(&buf[1024..2048]),
        ];
        // SAFETY: `buf` is leaked and `outside` outlives the send.
        unsafe {
            b.submit(
                Op::SendZc {
                    fd,
                    iov: iov.as_ptr(),
                    iovcnt: 3,
                    region: RegionId(0),
                },
                1,
            )
            .expect("submit SendZc");
        }
        let mut out = Vec::new();
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(10);
        while got.len() < 2048 {
            assert!(Instant::now() < end, "peer read timed out");
            h.peer_read(&mut b, &mut peer, &mut got);
            b.poll(&mut out).expect("poll");
            assert!(
                out.iter().all(|c| c.result >= 0),
                "the send failed: {out:?}"
            );
        }
        let c = wait_final(&mut b, 1, &mut out);
        assert_eq!(c.result, 2048, "the empty slice is skipped, not refused");
        if c.flags & F_MORE != 0 {
            let n = wait_notif(&mut b, 1, &mut out);
            assert_eq!(n.result, 0);
        }
        assert_eq!(got.as_slice(), &buf[..2048]);
        drop(outside);
    }

    #[test]
    fn send_from_unregistered_slot_and_out_of_bounds_fails_with_efault() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let (fd, _peer) = h.stream(&mut b);
        let (buf, region) = leaked_region(4096, 0xaa, false);
        let outside = vec![0xbbu8; 4096];

        // Empty slot 0, out-of-range slot, and multi-slice on empty slot.
        // Then only empty slices, which are not validated against the region,
        // on the empty slot and the out-of-range one: the region is checked
        // all the same.
        let iov = [iov_of(&buf[..1024])];
        let two_iov = [iov_of(&buf[..512]), iov_of(&buf[512..1024])];
        let empty_iov = [iov_of(&buf[..0]), iov_of(&outside[..0])];
        unsafe {
            for (ud, region) in [(7, RegionId(0)), (8, RegionId(999))] {
                b.submit(
                    Op::SendZc {
                        fd,
                        iov: empty_iov.as_ptr(),
                        iovcnt: 2,
                        region,
                    },
                    ud,
                )
                .unwrap();
            }
            b.submit(
                Op::SendZc {
                    fd,
                    iov: iov.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(0),
                },
                1,
            )
            .unwrap();
            b.submit(
                Op::SendZc {
                    fd,
                    iov: iov.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(999),
                },
                2,
            )
            .unwrap();
            b.submit(
                Op::SendZc {
                    fd,
                    iov: two_iov.as_ptr(),
                    iovcnt: 2,
                    region: RegionId(0),
                },
                3,
            )
            .unwrap();
        }
        // Register slot 0, then send from outside it and past its end.
        b.register_region(0, &region).expect("register");
        let outside_iov = [iov_of(&outside[..1024])];
        let past_end_iov = [libc::iovec {
            iov_base: unsafe { buf.as_ptr().add(3072) } as *mut libc::c_void,
            iov_len: 2048,
        }];
        let oob_iov = [iov_of(&buf[..1024]), iov_of(&outside[..1024])];
        unsafe {
            b.submit(
                Op::SendZc {
                    fd,
                    iov: outside_iov.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(0),
                },
                4,
            )
            .unwrap();
            b.submit(
                Op::SendZc {
                    fd,
                    iov: past_end_iov.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(0),
                },
                5,
            )
            .unwrap();
            b.submit(
                Op::SendZc {
                    fd,
                    iov: oob_iov.as_ptr(),
                    iovcnt: 2,
                    region: RegionId(0),
                },
                6,
            )
            .unwrap();
        }
        let mut out = Vec::new();
        b.poll(&mut out).expect("poll");
        for ud in 1..=8 {
            let c = wait_final(&mut b, ud, &mut out);
            assert_eq!(c.result, -libc::EFAULT, "op {ud}: {out:?}");
        }
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    #[test]
    fn unregister_region_while_a_send_is_in_flight_delivers_it_and_refuses_later_sends() {
        use crate::backend::completion_backend::contract::{Harness, fill_send_buffer};
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let single = fixed_send::Modes {
            single: true,
            multi: false,
        };
        b.probe_override = Some(fixed_send::Allowed {
            huge: single,
            base: single,
        });
        let (buf, region) = leaked_region(16384, 0x5a, true);
        b.register_region(0, &region).expect("register");
        let (fd, mut peer) = h.stream(&mut b);
        let filled = fill_send_buffer(b.raw_fd(fd).expect("raw fd"));

        let iov = [iov_of(buf)];
        // SAFETY: `buf` is leaked and outlives the send.
        unsafe {
            b.submit(
                Op::SendZc {
                    fd,
                    iov: iov.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(0),
                },
                1,
            )
            .expect("submit SendZc");
        }
        let mut out = Vec::new();
        b.wait(&mut out, Some(Duration::from_millis(50)))
            .expect("wait");
        assert!(
            !out.iter()
                .any(|c| c.user_data == 1 && c.flags & (F_PROGRESS | F_NOTIF) == 0),
            "send finished before peer drained: {out:?}"
        );

        // Unregistering while the send is in flight clears the slot in the
        // table and ring; the kernel keeps the old mapped buffer alive for the
        // already-submitted SQE, while a later send naming the slot is refused.
        b.unregister_region(0)
            .expect("unregister clears slot while send is in flight");
        let short_iov = [iov_of(&buf[..64])];
        unsafe {
            b.submit(
                Op::SendZc {
                    fd,
                    iov: short_iov.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(0),
                },
                2,
            )
            .expect("submit after unregister");
        }
        let c2 = wait_final(&mut b, 2, &mut out);
        assert_eq!(c2.result, -libc::EFAULT);

        // Drain the peer so the already-in-flight send finishes and its
        // notification lands with all bytes intact.
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(10);
        let total = filled + buf.len();
        while got.len() < total {
            assert!(Instant::now() < end, "peer read timed out");
            h.peer_read(&mut b, &mut peer, &mut got);
            b.poll(&mut out).expect("poll");
        }
        let c = wait_final(&mut b, 1, &mut out);
        assert_eq!(c.result, buf.len() as i32);
        if c.flags & F_MORE != 0 {
            let n = wait_notif(&mut b, 1, &mut out);
            assert_eq!(n.result, 0);
        }
        assert_eq!(&got[filled..], buf);

        // The cleared slot can be registered again.
        b.register_region(0, &region)
            .expect("re-register cleared slot");
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    #[test]
    fn fixed_buffer_send_respects_probe_modes_and_unix_fallback() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let (base_buf, base_reg) = leaked_region(8192, 0x11, true);
        let (huge_buf, huge_reg) = leaked_region(8192, 0x22, false);
        b.register_region(0, &base_reg).expect("register base");
        b.register_region(1, &huge_reg).expect("register huge");

        // Probe enabled only single-guard sends on base-page regions.
        b.probe_override = Some(fixed_send::Allowed {
            huge: fixed_send::Modes::default(),
            base: fixed_send::Modes {
                single: true,
                multi: false,
            },
        });
        let (fd, mut peer) = h.stream(&mut b);
        let mut out: Vec<Completion> = Vec::new();
        let mut got = Vec::new();

        // 1. Single-guard on base-page region -> SendZcFixed.
        let single_base = [iov_of(&base_buf[..1024])];
        unsafe {
            b.submit(
                Op::SendZc {
                    fd,
                    iov: single_base.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(0),
                },
                1,
            )
            .unwrap();
        }
        assert!(matches!(
            b.last_pushed_op,
            Some(sqe::Op::SendZcFixed { buf_index: 0, .. })
        ));
        while !out
            .iter()
            .any(|c| c.user_data == 1 && c.flags & (F_PROGRESS | F_NOTIF) == 0)
        {
            h.peer_read(&mut b, &mut peer, &mut got);
            b.poll(&mut out).unwrap();
        }
        let c1 = wait_final(&mut b, 1, &mut out);
        if c1.flags & F_MORE != 0 {
            while !out
                .iter()
                .any(|c| c.user_data == 1 && c.flags & F_NOTIF != 0)
            {
                h.peer_read(&mut b, &mut peer, &mut got);
                b.poll(&mut out).unwrap();
            }
        }

        // 2. Multi-guard on base-page region with multi=false -> unregistered SendMsgZc.
        let iov = [iov_of(&base_buf[..512]), iov_of(&base_buf[512..1024])];
        unsafe {
            b.submit(
                Op::SendZc {
                    fd,
                    iov: iov.as_ptr(),
                    iovcnt: 2,
                    region: RegionId(0),
                },
                2,
            )
            .unwrap();
        }
        assert!(
            matches!(b.last_pushed_op, Some(sqe::Op::SendMsgZc { .. })),
            "expected unregistered SendMsgZc, got {:?}",
            b.last_pushed_op
        );
        while !out
            .iter()
            .any(|c| c.user_data == 2 && c.flags & (F_PROGRESS | F_NOTIF) == 0)
        {
            h.peer_read(&mut b, &mut peer, &mut got);
            b.poll(&mut out).unwrap();
        }
        let c2 = wait_final(&mut b, 2, &mut out);
        if c2.flags & F_MORE != 0 {
            while !out
                .iter()
                .any(|c| c.user_data == 2 && c.flags & F_NOTIF != 0)
            {
                h.peer_read(&mut b, &mut peer, &mut got);
                b.poll(&mut out).unwrap();
            }
        }

        // 3. Single-guard on non-base-page region with huge=off -> unregistered SendMsgZc.
        let single_huge = [iov_of(&huge_buf[..1024])];
        unsafe {
            b.submit(
                Op::SendZc {
                    fd,
                    iov: single_huge.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(1),
                },
                3,
            )
            .unwrap();
        }
        assert!(
            matches!(b.last_pushed_op, Some(sqe::Op::SendMsgZc { .. })),
            "expected unregistered SendMsgZc, got {:?}",
            b.last_pushed_op
        );
        while !out
            .iter()
            .any(|c| c.user_data == 3 && c.flags & (F_PROGRESS | F_NOTIF) == 0)
        {
            h.peer_read(&mut b, &mut peer, &mut got);
            b.poll(&mut out).unwrap();
        }
        let c3 = wait_final(&mut b, 3, &mut out);
        if c3.flags & F_MORE != 0 {
            while !out
                .iter()
                .any(|c| c.user_data == 3 && c.flags & F_NOTIF != 0)
            {
                h.peer_read(&mut b, &mut peer, &mut got);
                b.poll(&mut out).unwrap();
            }
        }

        // 4. Multi-guard on base-page region with multi=true -> SendMsgZcFixed.
        let all = fixed_send::Modes {
            single: true,
            multi: true,
        };
        b.probe_override = Some(fixed_send::Allowed {
            huge: all,
            base: all,
        });
        let (fd_multi, mut peer_multi) = h.stream(&mut b);
        let mut got_multi = Vec::new();
        unsafe {
            b.submit(
                Op::SendZc {
                    fd: fd_multi,
                    iov: iov.as_ptr(),
                    iovcnt: 2,
                    region: RegionId(0),
                },
                4,
            )
            .unwrap();
        }
        assert!(
            matches!(
                b.last_pushed_op,
                Some(sqe::Op::SendMsgZcFixed { buf_index: 0, .. })
            ),
            "expected SendMsgZcFixed, got {:?}",
            b.last_pushed_op
        );
        let c_multi = loop {
            if let Some(pos) = out
                .iter()
                .position(|c| c.user_data == 4 && c.flags & (F_PROGRESS | F_NOTIF) == 0)
            {
                break out.remove(pos);
            }
            h.peer_read(&mut b, &mut peer_multi, &mut got_multi);
            b.poll(&mut out).unwrap();
        };
        if c_multi.result == 1024 {
            while got_multi.len() < 1024 {
                h.peer_read(&mut b, &mut peer_multi, &mut got_multi);
                b.poll(&mut out).unwrap();
            }
            if c_multi.flags & F_MORE != 0 {
                let n = wait_notif(&mut b, 4, &mut out);
                assert_eq!(n.result, 0);
            }
            assert_eq!(&got_multi[..], &base_buf[..1024]);
        } else {
            // Kernels before Linux 6.15 lack IORING_RECVSEND_FIXED_BUF on
            // SENDMSG_ZC and reject the forced submission with EINVAL.
            let before_6_15 = crate::memlock::KernelVersion::current()
                .is_some_and(|k| (k.major, k.minor) < (6, 15));
            assert!(
                before_6_15 && c_multi.result == -libc::EINVAL,
                "unexpected SendMsgZcFixed result: {}",
                c_multi.result
            );
        }

        // 5. Unix-domain stream socket -> always plain Send even with probe enabled.
        let mut pair = [0i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    pair.as_mut_ptr(),
                )
            },
            0
        );
        let u0 = unsafe { OwnedFd::from_raw_fd(pair[0]) };
        let _u1 = unsafe { OwnedFd::from_raw_fd(pair[1]) };
        let ufd = b.register(u0, FdKind::Stream).expect("register unix");
        let unix_iov = [iov_of(&base_buf[..256])];
        unsafe {
            b.submit(
                Op::SendZc {
                    fd: ufd,
                    iov: unix_iov.as_ptr(),
                    iovcnt: 1,
                    region: RegionId(0),
                },
                5,
            )
            .unwrap();
        }
        assert!(
            matches!(b.last_pushed_op, Some(sqe::Op::Send { .. })),
            "unix stream must use plain Send, got {:?}",
            b.last_pushed_op
        );
        let c5 = wait_final(&mut b, 5, &mut out);
        assert_eq!(c5.result, 256);
        assert_eq!(c5.flags & F_MORE, 0, "unix plain Send owes no F_NOTIF");

        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// An unconnected `AF_UNIX` stream socket (as `connect_unix` registers
    /// before submitting `Op::Connect`) is detected as Unix at registration so
    /// zero-copy sends and `POLL_FIRST` receives stay off on it.
    #[test]
    fn unconnected_unix_stream_is_detected_as_unix() {
        use crate::backend::completion_backend::contract::Harness;
        let h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = UringBackend::setup(&h.limits()).expect("setup");
        let fd = crate::backend::portable::driver::connect_unix_socket().expect("unix socket");
        let ufd = b.register(fd, FdKind::Stream).expect("register unix");
        assert!(
            b.is_unix(ufd),
            "unconnected AF_UNIX socket must set unix=true"
        );
        let mut out = Vec::new();
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    #[test]
    fn fixed_buffer_read_and_write_use_fixed_opcodes_and_refuse_out_of_region() {
        use crate::backend::completion_backend::contract::Harness;
        let h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = UringBackend::setup(&h.limits()).expect("setup");
        let (buf, region) = leaked_region(8192, 0, false);
        buf[..4096].fill(0x6b);
        b.register_region(0, &region).expect("register");

        let path =
            std::env::temp_dir().join(format!("ringline-uring-fixed-rw-{}", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .expect("open temp file");
        let _ = std::fs::remove_file(&path);
        let fd = b
            .register(file.into(), FdKind::File)
            .expect("register file");

        let mut out = Vec::new();
        unsafe {
            b.submit(
                Op::Write {
                    fd,
                    offset: 0,
                    buf: buf.as_ptr(),
                    len: 4096,
                    region: RegionId(0),
                },
                1,
            )
            .unwrap();
        }
        assert!(matches!(
            b.last_pushed_op,
            Some(sqe::Op::WriteFixed { buf_index: 0, .. })
        ));
        assert_eq!(wait_final(&mut b, 1, &mut out).result, 4096);

        unsafe {
            b.submit(
                Op::Read {
                    fd,
                    offset: 0,
                    buf: buf.as_mut_ptr().add(4096),
                    len: 4096,
                    region: RegionId(0),
                },
                2,
            )
            .unwrap();
        }
        assert!(matches!(
            b.last_pushed_op,
            Some(sqe::Op::ReadFixed { buf_index: 0, .. })
        ));
        assert_eq!(wait_final(&mut b, 2, &mut out).result, 4096);
        assert!(buf[4096..].iter().all(|&x| x == 0x6b));

        // Pointer outside the registered region and unregistered slot fail with EINVAL.
        let outside = vec![0u8; 4096];
        unsafe {
            b.submit(
                Op::Write {
                    fd,
                    offset: 0,
                    buf: outside.as_ptr(),
                    len: 4096,
                    region: RegionId(0),
                },
                3,
            )
            .unwrap();
            b.submit(
                Op::Read {
                    fd,
                    offset: 0,
                    buf: buf.as_mut_ptr(),
                    len: 4096,
                    region: RegionId(1),
                },
                4,
            )
            .unwrap();
        }
        assert_eq!(wait_final(&mut b, 3, &mut out).result, -libc::EINVAL);
        assert_eq!(wait_final(&mut b, 4, &mut out).result, -libc::EINVAL);
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    #[test]
    fn drain_unregisters_occupied_regions_on_exit() {
        use crate::backend::completion_backend::contract::Harness;
        let h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = UringBackend::setup(&h.limits()).expect("setup");
        let (_buf, region) = leaked_region(4096, 0x33, false);
        b.register_region(0, &region).expect("register");
        assert!(b.fixed_buffers.is_occupied(0));

        let mut out = Vec::new();
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
        assert!(
            !b.fixed_buffers.is_occupied(0),
            "drain must synchronously unregister occupied regions on worker exit"
        );
    }

    /// A zero-copy send's operation completion carries `F_MORE`, and its
    /// `F_NOTIF` lands once the peer has read the payload, with the send
    /// counted in flight and its state held until then.
    ///
    /// On loopback the kernel now and then posts the notification before
    /// the peer reads, reporting that it copied the payload (`F_ZC_COPIED`;
    /// 2 of 30 runs on Linux 7.2, RINGLINE-221).
    /// Such an attempt checks everything but the notification's order and
    /// the test tries again on a new connection, until one whose
    /// notification waited for the peer. An early notification that does
    /// not report a copy fails the test.
    #[test]
    fn zero_copy_send_delivers_f_more_before_peer_reads_and_f_notif_after() {
        const ATTEMPTS: usize = 50;
        for _ in 0..ATTEMPTS {
            if zero_copy_send_attempt() {
                return;
            }
        }
        panic!(
            "in each of {ATTEMPTS} attempts the notification reported a copy and \
             arrived before the peer read"
        );
    }

    /// One attempt of
    /// `zero_copy_send_delivers_f_more_before_peer_reads_and_f_notif_after`:
    /// returns `false` when the notification arrived before the peer read,
    /// reporting a copy, and `true` otherwise.
    fn zero_copy_send_attempt() -> bool {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        assert!(b.caps().contains(Caps::ZERO_COPY_SENDS));
        let (fd, mut peer) = h.stream(&mut b);

        // 16 KiB fits in the harness's socket buffer so SendMsgZc completes its
        // operation immediately while the peer has not read yet, holding the
        // skb until the peer reads and frees it.
        let payload: Vec<u8> = (0..16384usize).map(|i| (i % 251) as u8).collect();
        let iov = [iov_of(&payload[..4096]), iov_of(&payload[4096..])];
        // SAFETY: `payload` outlives the send and its F_NOTIF completion below.
        unsafe {
            b.submit(
                Op::SendZc {
                    fd,
                    iov: iov.as_ptr(),
                    iovcnt: 2,
                    region: RegionId::UNREGISTERED,
                },
                1,
            )
            .expect("submit SendZc");
        }
        assert!(
            matches!(b.last_pushed_op, Some(sqe::Op::SendMsgZc { .. })),
            "expected SendMsgZc, got {:?}",
            b.last_pushed_op
        );

        let mut out = Vec::new();
        let op = wait_final(&mut b, 1, &mut out);
        assert_eq!(op.result, payload.len() as i32);
        let fell_back = matches!(
            b.last_pushed_op,
            Some(sqe::Op::Send { .. } | sqe::Op::SendMsg { .. })
        ) && (op.flags & F_MORE == 0);
        let mut early = None;
        if !fell_back {
            assert_ne!(
                op.flags & F_MORE,
                0,
                "zero-copy send operation completion must carry F_MORE: {op:?}"
            );
            assert_eq!(
                b.in_flight, 1,
                "op stays counted in flight until F_NOTIF lands"
            );
            assert!(
                b.spare_sends.is_empty(),
                "the send state is not reused while a notification is owed"
            );

            // Before the peer reads, F_NOTIF lands only with a copy reported.
            b.wait(&mut out, Some(Duration::from_millis(20)))
                .expect("wait");
            early = out
                .iter()
                .copied()
                .find(|c| c.user_data == 1 && c.flags & F_NOTIF != 0);
            if let Some(notif) = early {
                assert_ne!(
                    notif.flags & F_ZC_COPIED,
                    0,
                    "F_NOTIF arrived before peer read the zero-copy payload: {out:?}"
                );
                assert_eq!(notif.result, 0);
                assert_eq!(b.in_flight, 0, "the notification ended the send");
            }
        } else {
            assert_eq!(b.in_flight, 0);
        }

        // Peer drains all bytes; F_NOTIF then lands and clears in_flight.
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(10);
        while got.len() < payload.len() {
            assert!(Instant::now() < end, "peer read timed out");
            h.peer_read(&mut b, &mut peer, &mut got);
            b.poll(&mut out).expect("poll");
        }
        assert_eq!(got, payload);
        if !fell_back && early.is_none() {
            let notif = wait_notif(&mut b, 1, &mut out);
            assert_eq!(notif.result, 0);
        }
        assert_eq!(b.in_flight, 0);
        assert_eq!(
            b.spare_sends.len(),
            1,
            "the send state is kept once no SQE of the send is in the kernel"
        );
        assert_initial(&b.spare_sends[0]);

        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
        early.is_none()
    }

    /// Asserts that a kept send state holds nothing of its last operation.
    fn assert_initial(st: &SendState) {
        assert!(st.iov.is_empty() && st.cur.is_empty());
        assert!(st.msg.msg_iov.is_null() && st.msg.msg_iovlen == 0);
        assert!(st.msg.msg_name.is_null() && st.msg.msg_namelen == 0);
        assert!(st.msg.msg_control.is_null() && st.msg.msg_controllen == 0);
        assert_eq!(st.msg.msg_flags, 0);
        assert_eq!((st.total, st.progress, st.reported), (0, 0, 0));
        assert!(!st.vectored && !st.sending && !st.waiting && !st.waited);
        assert!(!st.posted && !st.in_backstop && !st.op_done);
        assert!(!st.zero_copy && st.fixed_buf.is_none());
        assert!(!st.plain_send && !st.plain_msg && !st.zc_in_flight);
        assert_eq!((st.last_send_len, st.notif_pending), (0, 0));
    }

    /// Every state in use at once is kept when its operation finishes, also
    /// when there are more of them than descriptors, as with zero-copy sends
    /// that wait only for their notifications. The operations are entered in
    /// the op table and finished without the kernel, which decides when a
    /// notification arrives.
    #[test]
    fn more_send_states_than_descriptors_are_kept() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = h.setup();
        let (fd, _peer) = h.stream(&mut b);
        let slot = b.live_slot(fd).expect("the stream is registered");
        let sends = b.slots.len() + 4;
        let ops: Vec<u32> = (0..sends as u64)
            .map(|ud| {
                let st = b.take_send_state();
                b.in_flight += 1;
                b.new_op(ud, slot, Kind::Send(st))
            })
            .collect();
        assert!(b.spare_sends.is_empty());
        for index in ops {
            b.finish(index, 0, 0);
        }
        assert_eq!(b.spare_sends.len(), sends);

        let mut out = Vec::new();
        b.poll(&mut out).expect("poll");
        assert_eq!(b.in_flight, 0);
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// The state of a send that stopped for room is kept reset.
    #[test]
    fn state_of_a_send_that_stopped_for_room_is_reset() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        let mut out: Vec<Completion> = Vec::new();
        let payload: Vec<u8> = (0..h.unsendable_len()).map(|i| (i % 251) as u8).collect();
        // SAFETY: `payload` outlives the send's completion below.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: payload.as_ptr(),
                    len: payload.len() as u32,
                },
                1,
            )
        }
        .expect("submit Send");
        let end = Instant::now() + Duration::from_secs(30);
        while !out.iter().any(|c| c.flags & F_WAITED != 0) {
            assert!(Instant::now() < end, "the send did not stop: {out:?}");
            b.wait(&mut out, Some(Duration::from_millis(10)))
                .expect("wait");
        }
        let mut got = Vec::new();
        while got.len() < payload.len() || b.spare_sends.is_empty() {
            assert!(Instant::now() < end, "{} bytes read", got.len());
            if got.len() < payload.len() {
                h.peer_read(&mut b, &mut peer, &mut got);
            }
            b.wait(&mut out, Some(Duration::from_millis(1)))
                .expect("wait");
        }
        assert!(got == payload, "the bytes differ");
        assert_eq!(b.spare_sends.len(), 1);
        assert_initial(&b.spare_sends[0]);

        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// A finished send's state goes to `spare_sends` reset, the next
    /// `SendV` takes it, a one-slice `Send` that completes in full neither
    /// takes nor returns one, and the bytes of all three sends reach the
    /// peer in order.
    #[test]
    fn finished_send_state_is_reset_and_reused() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(setup_without_fds);
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        let mut out = Vec::new();
        let first: Vec<u8> = (0..1000usize).map(|i| (i % 251) as u8).collect();
        let second: Vec<u8> = (0..700usize).map(|i| (i % 13) as u8).collect();
        let third: Vec<u8> = (0..500usize).map(|i| (i % 7) as u8).collect();
        let iov = [iov_of(&first[..300]), iov_of(&first[300..])];
        let iov2 = [iov_of(&second[..200]), iov_of(&second[200..])];
        // SAFETY: `first` and `iov` outlive the send's completion below.
        unsafe {
            b.submit(
                Op::SendV {
                    fd,
                    iov: iov.as_ptr(),
                    iovcnt: 2,
                },
                1,
            )
        }
        .expect("submit SendV");
        assert_eq!(wait_final(&mut b, 1, &mut out).result, 1000);
        assert_eq!(b.spare_sends.len(), 1, "the finished SendV's state is kept");
        let kept: *const SendState = &*b.spare_sends[0];
        assert_initial(&b.spare_sends[0]);
        assert!(
            b.spare_sends[0].iov.capacity() >= 2,
            "the slices' capacity is kept"
        );
        // SAFETY: `second` and `iov2` outlive the send's completion below.
        unsafe {
            b.submit(
                Op::SendV {
                    fd,
                    iov: iov2.as_ptr(),
                    iovcnt: 2,
                },
                2,
            )
        }
        .expect("submit SendV");
        assert!(b.spare_sends.is_empty(), "the SendV took the kept state");
        assert_eq!(wait_final(&mut b, 2, &mut out).result, 700);
        assert_eq!(b.spare_sends.len(), 1);
        assert!(
            std::ptr::eq(&*b.spare_sends[0], kept),
            "the same box came back"
        );
        // SAFETY: `third` outlives the send's completion below.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: third.as_ptr(),
                    len: third.len() as u32,
                },
                3,
            )
        }
        .expect("submit Send");
        assert_eq!(b.spare_sends.len(), 1, "a one-slice Send takes no state");
        assert_eq!(wait_final(&mut b, 3, &mut out).result, 500);
        assert_eq!(b.spare_sends.len(), 1, "and returns none");

        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(10);
        let len = first.len() + second.len() + third.len();
        while got.len() < len {
            assert!(Instant::now() < end, "peer read timed out");
            h.peer_read(&mut b, &mut peer, &mut got);
            b.poll(&mut out).expect("poll");
        }
        assert_eq!(&got[..first.len()], &first[..]);
        assert_eq!(&got[first.len()..first.len() + second.len()], &second[..]);
        assert_eq!(&got[first.len() + second.len()..], &third[..]);

        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    #[test]
    fn graceful_close_while_f_notif_pending_frees_slot_and_delivers_f_notif() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(|_| {
            UringBackend::setup(&Limits {
                max_fds: 2,
                max_in_flight: 16,
                max_file_ops: 0,
            })
        });
        let mut b = h.setup();
        let payload: Vec<u8> = (0..16384usize).map(|i| (i % 251) as u8).collect();
        let iov = [iov_of(&payload[..4096]), iov_of(&payload[4096..])];
        let mut out = Vec::new();
        let mut peers = Vec::new();
        let mut awaited_notifs = Vec::new();

        // Open, zero-copy send, and gracefully close 4 connections sequentially
        // with `max_fds = 2` before any peer reads. Each close must release its
        // slot and fd immediately rather than holding them until F_NOTIF lands.
        for i in 0..4u64 {
            let send_ud = 10 + i;
            let close_ud = 100 + i;
            let (fd, peer) = h.stream(&mut b);
            // SAFETY: `payload` outlives every send and its F_NOTIF below.
            unsafe {
                b.submit(
                    Op::SendZc {
                        fd,
                        iov: iov.as_ptr(),
                        iovcnt: 2,
                        region: RegionId::UNREGISTERED,
                    },
                    send_ud,
                )
                .expect("submit SendZc");
            }
            let op = wait_final(&mut b, send_ud, &mut out);
            assert_eq!(op.result, payload.len() as i32);
            if op.flags & F_MORE != 0 {
                awaited_notifs.push(send_ud);
            }
            // SAFETY: Op::Close names no memory.
            unsafe {
                b.submit(Op::Close { fd, reset: false }, close_ud)
                    .expect("submit Close");
            }
            let closed = wait_final(&mut b, close_ud, &mut out);
            assert_eq!(closed.result, 0);
            assert_eq!(
                b.open, 0,
                "graceful close must release descriptor slot immediately"
            );
            peers.push(peer);
        }

        // Now every peer drains its payload; every detached F_NOTIF lands cleanly.
        for mut peer in peers {
            let mut got = Vec::new();
            let end = Instant::now() + Duration::from_secs(10);
            while got.len() < payload.len() {
                assert!(Instant::now() < end, "peer read timed out");
                h.peer_read(&mut b, &mut peer, &mut got);
                b.poll(&mut out).expect("poll");
            }
            assert_eq!(got, payload);
        }
        for send_ud in awaited_notifs {
            let notif = wait_notif(&mut b, send_ud, &mut out);
            assert_eq!(notif.result, 0);
        }
        assert_eq!(b.in_flight, 0);
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// `flush` submits queued SQEs to the kernel without blocking or
    /// collecting completions, so a peer receives a queued `Op::Send` before
    /// `wait` or `poll` runs.
    #[test]
    fn flush_submits_queued_send_before_wait() {
        use crate::backend::completion_backend::contract::Harness;
        let mut h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = h.setup();
        let (fd, mut peer) = h.stream(&mut b);
        let payload = b"flushed mid-pass";
        // SAFETY: `payload` is `'static` and outlives the send below.
        unsafe {
            b.submit(
                Op::Send {
                    fd,
                    buf: payload.as_ptr(),
                    len: payload.len() as u32,
                },
                42,
            )
            .expect("submit Send");
        }
        b.flush().expect("flush");
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_secs(5);
        while got.len() < payload.len() {
            assert!(
                Instant::now() < end,
                "peer did not receive bytes after flush: got {got:?}"
            );
            h.peer_read(&mut b, &mut peer, &mut got);
            if got.len() < payload.len() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(got, payload);
        let mut out = Vec::new();
        let c = wait_final(&mut b, 42, &mut out);
        assert_eq!(c.result, payload.len() as i32);
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    fn fds_on(path: &std::path::Path) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .expect("read /proc/self/fd")
            .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
            .filter(|target| target == path)
            .count()
    }

    #[test]
    fn fs_metadata_ops_run_on_the_ring_with_cloexec_open() {
        use crate::backend::completion_backend::contract::Harness;
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = UringBackend::setup(&h.limits()).expect("setup");
        assert!(b.caps().contains(Caps::FS_META));

        let dir =
            std::env::temp_dir().join(format!("ringline-uring-fs-meta-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let c_dir = CString::new(dir.as_os_str().as_bytes()).unwrap();
        let mut out = Vec::new();

        // MkDirAt
        unsafe {
            b.submit(
                Op::MkDirAt {
                    path: c_dir.as_ptr(),
                    mode: 0o755,
                },
                1,
            )
            .expect("submit MkDirAt");
        }
        assert!(matches!(b.last_pushed_op, Some(sqe::Op::MkDirAt { .. })));
        assert_eq!(wait_final(&mut b, 1, &mut out).result, 0);
        assert!(dir.is_dir());

        // OpenAt (create) -> FixedFdInstall with FD_CLOEXEC
        let file_a = dir.join("a.txt");
        let c_a = CString::new(file_a.as_os_str().as_bytes()).unwrap();
        unsafe {
            b.submit(
                Op::OpenAt {
                    path: c_a.as_ptr(),
                    flags: libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC,
                    mode: 0o600,
                },
                2,
            )
            .expect("submit OpenAt");
        }
        assert!(matches!(b.last_pushed_op, Some(sqe::Op::OpenAt { .. })));
        let c2 = wait_final(&mut b, 2, &mut out);
        assert!(c2.result >= 0, "OpenAt failed: {c2:?}");
        let opened = unsafe { OwnedFd::from_raw_fd(c2.result) };
        let fd_flags = unsafe { libc::fcntl(opened.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(
            fd_flags & libc::FD_CLOEXEC,
            0,
            "FixedFdInstall must set FD_CLOEXEC"
        );
        drop(opened);
        assert_eq!(fds_on(&file_a), 0, "no extra fd left open");

        // OpenAt missing path -> -ENOENT
        let missing = dir.join("missing");
        let c_missing = CString::new(missing.as_os_str().as_bytes()).unwrap();
        unsafe {
            b.submit(
                Op::OpenAt {
                    path: c_missing.as_ptr(),
                    flags: libc::O_RDONLY,
                    mode: 0,
                },
                3,
            )
            .expect("submit OpenAt missing");
        }
        assert_eq!(wait_final(&mut b, 3, &mut out).result, -libc::ENOENT);

        // Statx (follow + nofollow on a symlink)
        std::fs::write(&file_a, b"metadata").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&file_a, &link).unwrap();
        let c_link = CString::new(link.as_os_str().as_bytes()).unwrap();
        let mut stx_follow: libc::statx = unsafe { std::mem::zeroed() };
        let mut stx_nofollow: libc::statx = unsafe { std::mem::zeroed() };
        unsafe {
            b.submit(
                Op::Statx {
                    path: c_link.as_ptr(),
                    buf: (&raw mut stx_follow).cast(),
                    nofollow: false,
                },
                4,
            )
            .expect("submit Statx follow");
            b.submit(
                Op::Statx {
                    path: c_link.as_ptr(),
                    buf: (&raw mut stx_nofollow).cast(),
                    nofollow: true,
                },
                5,
            )
            .expect("submit Statx nofollow");
        }
        assert!(matches!(b.last_pushed_op, Some(sqe::Op::Statx { .. })));
        assert_eq!(wait_final(&mut b, 4, &mut out).result, 0);
        assert_eq!(wait_final(&mut b, 5, &mut out).result, 0);
        assert_eq!(stx_follow.stx_size, 8);
        assert_eq!(
            stx_follow.stx_mode & libc::S_IFMT as u16,
            libc::S_IFREG as u16
        );
        assert_eq!(
            stx_nofollow.stx_mode & libc::S_IFMT as u16,
            libc::S_IFLNK as u16
        );

        // RenameAt
        let file_b = dir.join("b.txt");
        let c_b = CString::new(file_b.as_os_str().as_bytes()).unwrap();
        unsafe {
            b.submit(
                Op::RenameAt {
                    old: c_a.as_ptr(),
                    new: c_b.as_ptr(),
                },
                6,
            )
            .expect("submit RenameAt");
        }
        assert!(matches!(b.last_pushed_op, Some(sqe::Op::RenameAt { .. })));
        assert_eq!(wait_final(&mut b, 6, &mut out).result, 0);
        assert!(!file_a.exists() && file_b.exists());

        // UnlinkAt (link + file + dir)
        unsafe {
            b.submit(
                Op::UnlinkAt {
                    path: c_link.as_ptr(),
                    flags: 0,
                },
                7,
            )
            .expect("submit UnlinkAt link");
            b.submit(
                Op::UnlinkAt {
                    path: c_b.as_ptr(),
                    flags: 0,
                },
                8,
            )
            .expect("submit UnlinkAt file");
        }
        assert!(matches!(b.last_pushed_op, Some(sqe::Op::UnlinkAt { .. })));
        assert_eq!(wait_final(&mut b, 7, &mut out).result, 0);
        assert_eq!(wait_final(&mut b, 8, &mut out).result, 0);
        assert!(!file_b.exists());

        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(b.open, 0, "temporary fixed-file slots released");
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    #[test]
    fn pidfd_poll_completes_on_exit_and_cancel_ends_it_early() {
        use crate::backend::completion_backend::contract::Harness;
        let h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = UringBackend::setup(&h.limits()).expect("setup");
        assert!(b.caps().contains(Caps::PIDFD_POLL));

        let mut sleeper = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = sleeper.id();
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        assert!(raw >= 0, "pidfd_open: {}", io::Error::last_os_error());
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw as i32) };

        let mut out = Vec::new();
        // Submit poll, cancel it early, and confirm cancellation.
        unsafe {
            b.submit(
                Op::PidfdPoll {
                    pidfd: pidfd.as_raw_fd(),
                },
                1,
            )
            .expect("submit PidfdPoll");
        }
        assert!(matches!(b.last_pushed_op, Some(sqe::Op::PollAdd { .. })));
        b.wait(&mut out, Some(Duration::from_millis(20)))
            .expect("wait");
        assert!(out.is_empty(), "sleep 30 should still be running: {out:?}");
        unsafe {
            b.submit(Op::CancelPidfd { target: 1 }, 2)
                .expect("submit CancelPidfd");
        }
        assert_eq!(wait_final(&mut b, 2, &mut out).result, 0);
        assert_eq!(wait_final(&mut b, 1, &mut out).result, -libc::ECANCELED);

        // Submit a second poll, kill the child, and observe readiness.
        unsafe {
            b.submit(
                Op::PidfdPoll {
                    pidfd: pidfd.as_raw_fd(),
                },
                3,
            )
            .expect("submit second PidfdPoll");
        }
        sleeper.kill().expect("kill");
        let c3 = wait_final(&mut b, 3, &mut out);
        assert!(c3.result >= 0, "pidfd poll failed: {c3:?}");
        let _ = sleeper.wait();
        drop(pidfd);

        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }

    /// Drive an `Op::OpenAt` until its `FixedFdInstall` CQE has landed in the
    /// ring's CQ — with the fresh fd already installed in `/proc/self/fd` —
    /// without letting `UringBackend` reap it yet.
    fn stage_unreaped_openat_install(
        b: &mut UringBackend,
        path: &std::path::Path,
    ) -> std::ffi::CString {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: caller keeps `c_path` alive until after `b` drops.
        unsafe {
            b.submit(
                Op::OpenAt {
                    path: c_path.as_ptr(),
                    flags: libc::O_RDONLY,
                    mode: 0,
                },
                1,
            )
            .expect("submit OpenAt");
        }
        // Step 1: submit and reap `OpenAt`, which pushes `FixedFdInstall`.
        b.flush_overflow();
        b.ring.submit_and_wait(1).expect("submit OpenAt");
        b.reap();
        assert!(
            matches!(b.last_pushed_op, Some(sqe::Op::FixedFdInstall { .. })),
            "expected FixedFdInstall pushed after OpenAt, got {:?}",
            b.last_pushed_op
        );
        // Step 2: submit `FixedFdInstall` and wait for its CQE in the kernel
        // without calling `b.reap()`, so the fd is installed in `/proc/self/fd`
        // and its CQE is sitting un-reaped in the CQ.
        b.flush_overflow();
        b.ring.submit_and_wait(1).expect("submit FixedFdInstall");
        assert_eq!(
            fds_on(path),
            1,
            "FixedFdInstall must have installed an open fd in /proc/self/fd"
        );
        c_path
    }

    /// Worker exit (`drain`) with a completed fd-bearing `FixedFdInstall` CQE
    /// in the CQ reaps and closes the installed fd instead of returning or
    /// leaking it.
    #[test]
    fn drain_reaps_and_closes_fd_bearing_openat_completion() {
        use crate::backend::completion_backend::contract::Harness;
        let path = std::env::temp_dir().join(format!(
            "ringline-uring-drain-fd-reap-{}",
            std::process::id()
        ));
        std::fs::write(&path, b"reap me").unwrap();

        let h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = UringBackend::setup(&h.limits()).expect("setup");
        let _c_path = stage_unreaped_openat_install(&mut b, &path);

        let mut out = Vec::new();
        assert_eq!(b.drain(&mut out, Instant::now()).expect("drain"), 0);
        drop(b);

        let c = out
            .iter()
            .find(|c| c.user_data == 1)
            .expect("drained completion");
        assert_eq!(
            c.result,
            -libc::ECANCELED,
            "drain must close the fd and report -ECANCELED, not return a raw fd: {c:?}"
        );
        let leaked = fds_on(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(leaked, 0, "drain leaked an open fd from FixedFdInstall");
    }

    /// Dropping `UringBackend` with an un-reaped fd-bearing `FixedFdInstall`
    /// completion sitting in the CQ reaps and closes the fd before the ring
    /// drops.
    #[test]
    fn drop_reaps_and_closes_unreaped_fd_bearing_completion_without_drain() {
        use crate::backend::completion_backend::contract::Harness;
        let path = std::env::temp_dir().join(format!(
            "ringline-uring-drop-fd-reap-{}",
            std::process::id()
        ));
        std::fs::write(&path, b"reap on drop").unwrap();

        let h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = UringBackend::setup(&h.limits()).expect("setup");
        let _c_path = stage_unreaped_openat_install(&mut b, &path);
        drop(b);

        let leaked = fds_on(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(leaked, 0, "drop leaked an open fd from FixedFdInstall");
    }

    /// `Op::RecvMsgMulti` with a provided buffer ring and `Op::SendMsgDatagram`
    /// / `Op::SendDatagram` round-trip datagrams, report `F_MORE` and
    /// `F_BUFFER` (`completion_buffer_id`), and terminate with `-ENOBUFS`
    /// (without `F_MORE`) when the provided ring empties.
    #[test]
    fn udp_multishot_recvmsg_and_datagram_send_roundtrip_and_enobufs() {
        use crate::backend::ProvidedBufRing;
        use crate::backend::completion_backend::{completion_buffer_id, contract::Harness};
        use crate::backend::uring::abi::RecvMsgOut;

        let mut pbuf = ProvidedBufRing::new(42, 4, 2048).expect("provided buf ring");
        let h = LoopbackHarness::with_setup(UringBackend::setup);
        let mut b = UringBackend::setup(&h.limits()).expect("setup");
        assert!(b.caps().contains(Caps::UDP_OPS));
        // SAFETY: `pbuf` outlives `b`, which is drained and dropped first.
        unsafe {
            b.register_buf_ring(&pbuf).expect("register_buf_ring");
        }

        let rx_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind rx");
        let rx_addr = rx_std.local_addr().expect("rx addr");
        let tx_std = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind tx");
        tx_std.connect(rx_addr).expect("connect tx");
        let tx_addr = tx_std.local_addr().expect("tx addr");

        let rx_fd = b
            .register(rx_std.into(), FdKind::Datagram)
            .expect("register rx");
        let tx_fd = b
            .register(tx_std.into(), FdKind::Datagram)
            .expect("register tx");

        let mut recv_msghdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
        recv_msghdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as u32;
        recv_msghdr.msg_controllen = 0;

        unsafe {
            b.submit(
                Op::RecvMsgMulti {
                    fd: rx_fd,
                    msg: (&*recv_msghdr as *const libc::msghdr).cast::<libc::c_void>(),
                    buf_group: 42,
                },
                100,
            )
            .expect("submit RecvMsgMulti");
        }

        // Send 2 datagrams via connected `SendDatagram` and 3 via `SendMsgDatagram`
        // to exhaust the 4-entry provided ring and trigger `-ENOBUFS` on the 5th.
        let mut out = Vec::new();
        let payloads = [b"one!", b"two!", b"thr!", b"fou!", b"fiv!"];
        for (i, payload) in payloads.iter().enumerate().take(2) {
            unsafe {
                b.submit(
                    Op::SendDatagram {
                        fd: tx_fd,
                        buf: payload.as_ptr(),
                        len: payload.len() as u32,
                    },
                    200 + i as u64,
                )
                .expect("submit SendDatagram");
            }
            let c = wait_final(&mut b, 200 + i as u64, &mut out);
            assert_eq!(c.result, payload.len() as i32);
        }

        let mut addr_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let addr_len = crate::backend::socket_addr_to_sockaddr(rx_addr, &mut addr_storage);
        for (i, payload) in payloads.iter().enumerate().skip(2) {
            let mut iov = libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = &mut addr_storage as *mut _ as *mut libc::c_void;
            msg.msg_namelen = addr_len;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            unsafe {
                b.submit(
                    Op::SendMsgDatagram {
                        fd: tx_fd,
                        msg: (&msg as *const libc::msghdr).cast::<libc::c_void>(),
                    },
                    200 + i as u64,
                )
                .expect("submit SendMsgDatagram");
            }
            let c = wait_final(&mut b, 200 + i as u64, &mut out);
            assert_eq!(c.result, payload.len() as i32);
        }

        // Wait until we see 4 datagrams and the `-ENOBUFS` termination (no `F_MORE`).
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = Vec::new();
        let mut saw_enobufs = false;
        while !saw_enobufs {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for ENOBUFS; got {received:?}"
            );
            for c in out.drain(..) {
                if c.user_data != 100 {
                    continue;
                }
                if c.result == -libc::ENOBUFS {
                    assert_eq!(c.flags & F_MORE, 0, "ENOBUFS must end the multishot");
                    saw_enobufs = true;
                } else {
                    assert!(c.result > 0, "unexpected recvmsg result: {c:?}");
                    assert_ne!(c.flags & F_MORE, 0, "expected F_MORE on datagram: {c:?}");
                    let bid = completion_buffer_id(c.flags).expect("expected F_BUFFER");
                    pbuf.on_handout();
                    let (ptr, _) = pbuf.get_buffer(bid);
                    let raw = unsafe { std::slice::from_raw_parts(ptr, c.result as usize) };
                    let parsed = RecvMsgOut::parse(raw, &recv_msghdr).expect("parse RecvMsgOut");
                    assert!(!parsed.is_payload_truncated());
                    let mut src: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                    let name = parsed.name_data();
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            name.as_ptr(),
                            &mut src as *mut _ as *mut u8,
                            name.len(),
                        );
                    }
                    let peer =
                        crate::backend::sockaddr_to_socket_addr(&src, name.len() as u32).unwrap();
                    assert_eq!(peer, tx_addr);
                    received.push((bid, parsed.payload_data().to_vec()));
                }
            }
            if !saw_enobufs {
                b.wait(&mut out, Some(Duration::from_millis(50)))
                    .expect("wait");
            }
        }

        assert_eq!(received.len(), 4);
        assert_eq!(pbuf.free(), 0);
        let bids: Vec<u16> = received.iter().map(|(bid, _)| *bid).collect();
        pbuf.replenish_batch(&bids);
        assert_eq!(pbuf.free(), 4);

        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
        drop(b);
        drop(pbuf);
    }

    /// `Op::UringCmd80` pushes `sqe::Op::UringCmd80` with `buf_index: Some(id)`
    /// for a buffer inside a registered region, `buf_index: None` for
    /// `RegionId::UNREGISTERED`, and completes immediately with `-EINVAL`
    /// without pushing when a buffer lies outside the named region.
    #[test]
    fn uring_cmd80_sets_fixed_buf_index_and_rejects_out_of_region() {
        let backing: &'static mut crate::buf::AlignedBuf =
            Box::leak(Box::new(crate::buf::AlignedBuf::zeroed(8192, 4096)));
        let base = backing.as_mut_ptr();
        // SAFETY: `backing` is leaked and unmoved for the test's life.
        let region = unsafe { MemoryRegion::new(base, 8192) };
        let config = Config {
            sq_entries: 64,
            cq_entries: 128,
            registered_regions: vec![region],
            max_registered_regions: 4,
            ..Config::default()
        };
        let limits = Limits {
            max_fds: 8,
            max_in_flight: 16,
            max_file_ops: 8,
        };
        let mut b = UringBackend::for_worker(&config, &limits).expect("for_worker");
        assert!(b.caps().contains(Caps::NVME));

        let path = std::env::temp_dir().join(format!(
            "ringline_uring_cmd80_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("temp file");
        let _ = std::fs::remove_file(&path);
        let fd = b.register(file.into(), FdKind::File).expect("register");

        let mut out = Vec::new();
        let cmd = crate::nvme::NvmeUringCmd::read(1, 0, 1, base as u64, 4096).to_bytes();

        // Registered region: `buf_index = Some(0)`.
        b.clear_last_pushed_op();
        unsafe {
            b.submit(
                Op::UringCmd80 {
                    fd,
                    cmd_op: crate::nvme::NVME_URING_CMD_IO,
                    cmd: &raw const cmd,
                    buf_addr: base as u64,
                    buf_len: 4096,
                    region: RegionId(0),
                },
                1,
            )
            .expect("submit registered");
        }
        assert!(matches!(
            b.last_pushed_op(),
            Some(sqe::Op::UringCmd80 {
                cmd_op: crate::nvme::NVME_URING_CMD_IO,
                buf_index: Some(0),
                ..
            })
        ));
        let c = wait_final(&mut b, 1, &mut out);
        assert!(c.result < 0, "regular file refuses URING_CMD: {c:?}");

        // Unregistered: `buf_index = None`.
        b.clear_last_pushed_op();
        unsafe {
            b.submit(
                Op::UringCmd80 {
                    fd,
                    cmd_op: crate::nvme::NVME_URING_CMD_IO,
                    cmd: &raw const cmd,
                    buf_addr: base as u64,
                    buf_len: 4096,
                    region: RegionId::UNREGISTERED,
                },
                2,
            )
            .expect("submit unregistered");
        }
        assert!(matches!(
            b.last_pushed_op(),
            Some(sqe::Op::UringCmd80 {
                cmd_op: crate::nvme::NVME_URING_CMD_IO,
                buf_index: None,
                ..
            })
        ));
        let c = wait_final(&mut b, 2, &mut out);
        assert!(c.result < 0, "regular file refuses URING_CMD: {c:?}");

        // Out-of-region buffer: immediate `-EINVAL`, nothing pushed.
        let outside = crate::buf::AlignedBuf::zeroed(4096, 4096);
        let bad_cmd =
            crate::nvme::NvmeUringCmd::read(1, 0, 1, outside.as_ptr() as u64, 4096).to_bytes();
        b.clear_last_pushed_op();
        unsafe {
            b.submit(
                Op::UringCmd80 {
                    fd,
                    cmd_op: crate::nvme::NVME_URING_CMD_IO,
                    cmd: &raw const bad_cmd,
                    buf_addr: outside.as_ptr() as u64,
                    buf_len: 4096,
                    region: RegionId(0),
                },
                3,
            )
            .expect("submit out-of-region");
        }
        assert!(b.last_pushed_op().is_none(), "nothing pushed on bad region");
        let c = wait_final(&mut b, 3, &mut out);
        assert_eq!(c.result, -libc::EINVAL);

        unsafe {
            b.submit(Op::Close { fd, reset: false }, 4)
                .expect("submit close");
        }
        let c = wait_final(&mut b, 4, &mut out);
        assert_eq!(c.result, 0);
        assert_eq!(
            b.drain(&mut out, Instant::now() + Duration::from_secs(5))
                .expect("drain"),
            0
        );
    }
}
