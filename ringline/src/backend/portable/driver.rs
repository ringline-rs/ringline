//! Mio backend driver — owns per-worker I/O state.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
#[cfg(test)]
use std::os::fd::RawFd;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use bytes::BytesMut;

use crate::accumulator::AccumulatorTable;
use crate::backend::completion_backend::{Caps, CompletionBackend, FdKind, Limits, Op};
use crate::backend::portable::{BackendFd, PortableBackend};
use crate::buffer::send_copy::{SendCopyPool, SlotReservation};
use crate::config::Config;
use crate::connection::{ConnectionTable, Lifecycle, WriteHalf};
use crate::disk_io_pool::DiskIoPool;
#[cfg(test)]
use crate::driver_ops::DriverOps;
use crate::handler::{ConnSendState, DriverCtx};
use crate::runtime::send_completion::SendId;

/// The kind of operation a completion's `user_data` names, in its top 8
/// bits. Bits 32 to 55 carry the connection index and bits 0 to 31 the
/// payload: the `Driver::recv_slots` index for [`UD_RECV`], the
/// `Driver::send_slots` index for [`UD_SEND`], the `Driver::connect_slots`
/// index for [`UD_CONNECT`], the connection's generation
/// for [`UD_HANGUP`], [`UD_WRITABLE`], [`UD_SHUTDOWN`] and [`UD_SOCKOPT`],
/// the UDP socket's index for [`UD_UDP_RECV`] (connection index 0), and the
/// `Driver::disk_slots` index for [`UD_DISK`].
pub(crate) const UD_RECV: u8 = 1;
/// See [`UD_RECV`].
pub(crate) const UD_HANGUP: u8 = 2;
/// See [`UD_RECV`].
pub(crate) const UD_WRITABLE: u8 = 3;
/// See [`UD_RECV`]. The payload is unused.
pub(crate) const UD_CLOSE: u8 = 4;
/// See [`UD_RECV`]: a `Send`, `SendV`, or `SendZc`.
pub(crate) const UD_SEND: u8 = 5;
/// See [`UD_RECV`]: a `ShutdownWrite`.
pub(crate) const UD_SHUTDOWN: u8 = 6;
/// See [`UD_RECV`]: a `Connect`. The payload is the `Driver::connect_slots`
/// index.
pub(crate) const UD_CONNECT: u8 = 7;
/// See [`UD_RECV`]: a UDP socket's receive (`RecvMsgMulti` on `UringBackend`,
/// `RecvFrom` elsewhere).
pub(crate) const UD_UDP_RECV: u8 = 8;
/// See [`UD_RECV`]: the `SockOpt` or `SetSockOpt` of a `SockOptFuture`.
pub(crate) const UD_SOCKOPT: u8 = 9;
/// See [`UD_RECV`]: a `Read` or `Write` on a file the backend runs
/// operations on.
pub(crate) const UD_DISK: u8 = 10;
/// See [`UD_RECV`]: the `Close` of a file registered with the backend, or
/// of a UDP socket at exit. Nothing waits on it.
pub(crate) const UD_FILE_CLOSE: u8 = 11;
/// See [`UD_RECV`]: a `Cancel` of a [`UD_DISK`] or `UD_NVME` operation
/// (`Driver::cancel_backend_disk`, and at exit
/// `Driver::drain_backend_disk_at_exit`), of a process exit wait's poll
/// (`Driver::cancel_pidfd_poll`), or of the `Recv` or `Hangup` a failed
/// send's connection has in flight (`Driver::begin_abort_drain`). Nothing
/// waits on it.
pub(crate) const UD_CANCEL: u8 = 12;
/// See [`UD_RECV`]: the receive a TLS connection's close discards
/// (`CloseDrain`). The connection index and payload are the closed
/// connection's index and generation.
pub(crate) const UD_CLOSE_DRAIN: u8 = 13;
/// See [`UD_RECV`]: an established TLS connection's `ReadClosed`
/// (`Driver::submit_read_closed`). Payload = connection generation.
pub(crate) const UD_READ_CLOSED: u8 = 14;
/// See [`UD_RECV`]: an fs metadata operation (`OpenAt`, `Statx`, `RenameAt`,
/// `UnlinkAt`, `MkDirAt`) in flight on `UringBackend`. Payload =
/// `Driver::fs_meta_slots` index.
#[cfg(uring_engine_only)]
pub(crate) const UD_FS_META: u8 = 15;
/// See [`UD_RECV`]: a `PidfdPoll` in flight on `UringBackend`. Payload =
/// `WaitFuture` sequence number (`Executor::next_pidfd_seq`).
#[cfg(uring_engine_only)]
pub(crate) const UD_PIDFD: u8 = 16;
/// See [`UD_RECV`]: a UDP `SendDatagram` or `SendMsgDatagram` in flight on
/// `UringBackend`. Connection index = UDP socket index; payload =
/// `encode_udp_send_payload(slot_idx, pool_slot)`.
#[cfg(uring_engine_only)]
pub(crate) const UD_UDP_SEND: u8 = 17;
/// See [`UD_RECV`]: an NVMe passthrough command (`Op::UringCmd80`) in flight on
/// `UringBackend`. Connection index = NVMe device slot index; payload =
/// `(seq << 16) | slab_idx`.
#[cfg(uring_engine_only)]
pub(crate) const UD_NVME: u8 = 18;
/// See [`UD_RECV`]: the `Close` of an NVMe device on `UringBackend`. Payload =
/// NVMe device slot index, released from `Driver::nvme_devices` on completion.
#[cfg(uring_engine_only)]
pub(crate) const UD_NVME_CLOSE: u8 = 19;

/// An fsync held in `Driver::write_orders` until earlier writes on the same
/// file complete (#905).
#[cfg(not(uring_engine_only))]
pub(crate) type HeldFsync = crate::disk_io_pool::HeldRequest;

/// An fsync held in `Driver::write_orders` until earlier writes on the same
/// file complete (#905): either a disk-I/O pool closure or an `Op::Fsync` for
/// `UringBackend`.
#[cfg(uring_engine_only)]
pub(crate) enum HeldFsync {
    Pool(crate::disk_io_pool::HeldRequest),
    Backend {
        key: crate::runtime::DiskIoKey,
        fd: BackendFd,
        order: crate::disk_order::OrderKey,
    },
}

/// Kind of an in-flight fs metadata operation on `UringBackend`.
#[cfg(uring_engine_only)]
pub(crate) enum FsMetaOp {
    Open {
        kind: crate::fs::FileKind,
        file_index: u16,
    },
    Statx {
        /// Heap-allocated via `Box::into_raw`; reclaimed only after the
        /// completion arrives (or after `backend.drain` returns `Ok(0)`).
        buf: *mut libc::statx,
    },
    PathOnly,
}

/// Memory and accounting for one in-flight fs metadata operation on
/// `UringBackend` (`UD_FS_META`). Raw pointers are allocated via
/// `CString::into_raw` / `Box::into_raw` so moving the slot vector never
/// invalidates pointers held by the kernel, and reclaimed only after
/// completion (or after `backend.drain` returns `Ok(0)`).
#[cfg(uring_engine_only)]
pub(crate) struct InFlightFsMeta {
    pub(crate) key: crate::runtime::DiskIoKey,
    pub(crate) op: FsMetaOp,
    pub(crate) path: *mut libc::c_char,
    pub(crate) path2: *mut libc::c_char,
}

#[cfg(uring_engine_only)]
impl InFlightFsMeta {
    /// Reclaim the heap allocations owned by this entry after the kernel has
    /// finished with them.
    pub(crate) fn reclaim(self) {
        if !self.path.is_null() {
            // SAFETY: allocated with `CString::into_raw` and the operation has
            // completed (or `backend.drain` returned 0 outstanding).
            drop(unsafe { std::ffi::CString::from_raw(self.path) });
        }
        if !self.path2.is_null() {
            // SAFETY: as above.
            drop(unsafe { std::ffi::CString::from_raw(self.path2) });
        }
        if let FsMetaOp::Statx { buf } = self.op
            && !buf.is_null()
        {
            // SAFETY: allocated with `Box::into_raw` and the operation has
            // completed (or `backend.drain` returned 0 outstanding).
            drop(unsafe { Box::from_raw(buf) });
        }
    }
}

pub(crate) use crate::backend::CLOSE_DRAIN_BYTES;

/// How long the portable driver waits for the receive before a TLS
/// connection's `Close` (`CloseDrain`) before it closes the descriptor
/// anyway, cancelling the receive. The io_uring driver waits for nothing: its
/// receive takes only what is queued (`MSG_DONTWAIT`). Here the receive can
/// have to wait for the `Hangup` or `Recv` the connection had in flight, so
/// it gets this long; a peer that sent nothing holds the descriptor, not the
/// connection's slot, for this long.
pub(crate) const CLOSE_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(10);

/// A forward that `Driver::forward_take_accumulated` ended because the sink
/// refused its bytes; the error is in `forward_done` for the future.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ForwardRefused;

/// A closed TLS connection's descriptor, held after its slot was released
/// until one receive into `Driver::close_drain_buf` has read what the peer
/// left queued, at most [`CLOSE_DRAIN_BYTES`], or until `deadline`
/// ([`CLOSE_DRAIN_TIMEOUT`]); then its `Close` is submitted. Without it a
/// clean peer close (close_notify, then FIN) followed by a task that returns
/// without reading ends in an RST, which discards the task's own
/// close_notify and any unsent response (RINGLINE-57).
pub(crate) struct CloseDrain {
    pub(crate) fd: BackendFd,
    pub(crate) conn_index: u32,
    pub(crate) generation: u32,
    pub(crate) deadline: std::time::Instant,
    /// The connection had a `Hangup` or `Recv` in flight at its close, so
    /// the drain's receive waits for that completion (contract 3: one
    /// receive-side operation at a time). A `Hangup` that reports bytes
    /// submits it; a `Recv` that read was the drain's receive.
    pub(crate) waiting: bool,
}

/// `Close` payload of a descriptor a [`CloseDrain`] held, so its completion
/// releases its place in `Driver::drains_outstanding`.
pub(crate) const CLOSE_PAYLOAD_DRAIN: u32 = 1;

/// The [`CloseDrain`]s in flight. Every deadline is its begin time plus
/// [`CLOSE_DRAIN_TIMEOUT`], so the queue is in deadline order; each entry is
/// also indexed by its connection's index and generation, so a burst of N
/// closes costs O(N), not O(N²).
#[derive(Default)]
pub(crate) struct CloseDrains {
    /// In deadline order. `None` for a drain that ended before its deadline;
    /// none is at the front.
    queue: VecDeque<Option<CloseDrain>>,
    /// The sequence number of `queue[0]`.
    head: u64,
    /// `(conn_index, generation)` → the sequence number of its entry.
    index: std::collections::HashMap<(u32, u32), u64>,
}

impl CloseDrains {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.index.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    fn push(&mut self, drain: CloseDrain) {
        let seq = self.head + self.queue.len() as u64;
        self.index.insert((drain.conn_index, drain.generation), seq);
        self.queue.push_back(Some(drain));
    }

    pub(crate) fn get_mut(&mut self, conn_index: u32, generation: u32) -> Option<&mut CloseDrain> {
        let seq = *self.index.get(&(conn_index, generation))?;
        self.queue[(seq - self.head) as usize].as_mut()
    }

    fn remove(&mut self, conn_index: u32, generation: u32) -> Option<CloseDrain> {
        let seq = self.index.remove(&(conn_index, generation))?;
        let drain = self.queue[(seq - self.head) as usize].take();
        self.trim();
        drain
    }

    /// Remove and return the front drain if its deadline has passed by
    /// `now`, or any drain with `now` `None`.
    fn pop_due(&mut self, now: Option<std::time::Instant>) -> Option<CloseDrain> {
        let front = self.queue.front()?.as_ref()?;
        if now.is_some_and(|now| now < front.deadline) {
            return None;
        }
        let (conn_index, generation) = (front.conn_index, front.generation);
        self.remove(conn_index, generation)
    }

    #[inline]
    fn next_deadline(&self) -> Option<std::time::Instant> {
        self.queue.front()?.as_ref().map(|d| d.deadline)
    }

    /// The first drain in deadline order.
    #[cfg(test)]
    pub(crate) fn first(&self) -> Option<&CloseDrain> {
        self.queue.front()?.as_ref()
    }

    fn trim(&mut self) {
        while matches!(self.queue.front(), Some(None)) {
            self.queue.pop_front();
            self.head += 1;
        }
    }
}

/// The most queued entries one `SendV` carries.
pub(crate) const MAX_SEND_IOVECS: usize = 1024;

/// The largest capacity, in elements, of an `entries` or `iov` vector that
/// `Driver::spare_send_vecs` keeps for reuse; a larger one is freed when its
/// send completes.
pub(crate) const SPARE_SEND_VEC_CAP: usize = 64;

/// The most bytes one `Send` or `SendV` carries: a completion reports the
/// length as an `i32`. An entry longer than this goes out in several
/// operations. `Driver::max_send_bytes` holds it; a unit test lowers that
/// to reach the path.
const MAX_SEND_BYTES: usize = 1 << 30;

/// The `user_data` of an operation the driver submits to its backend.
pub(crate) fn encode_user_data(tag: u8, conn_index: u32, payload: u32) -> u64 {
    debug_assert!(conn_index < 1 << 24);
    (tag as u64) << 56 | ((conn_index as u64) & 0xFF_FFFF) << 32 | payload as u64
}

/// The tag, connection index and payload of [`encode_user_data`].
pub(crate) fn decode_user_data(user_data: u64) -> (u8, u32, u32) {
    (
        (user_data >> 56) as u8,
        ((user_data >> 32) & 0xFF_FFFF) as u32,
        user_data as u32,
    )
}

/// The receive-side operation a backend connection has in flight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RecvArm {
    #[default]
    Idle,
    /// A `Recv` into the connection's buffer (a plaintext connection's
    /// accumulator buffer, or a TLS connection's ciphertext buffer), whose
    /// entry `Driver::recv_slots` holds at `slot` until the completion.
    Recv { slot: u32 },
    /// A `Hangup`, armed while no reader waits so that a peer that leaves is
    /// seen.
    Hangup,
}

/// The send-side operation a backend connection has in flight. A stream
/// has at most one (contract 3 in `completion_backend`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SendSide {
    #[default]
    Idle,
    /// A `Send`, `SendV`, or `SendZc` of the entries `Driver::send_slots` holds
    /// at `slot` until the completion.
    Send { slot: u32 },
    /// A `Writable`, for a `writable` future.
    Writable,
    /// A `ShutdownWrite`.
    Shutdown,
    /// The `Connect` of an outbound connection, whose entry
    /// `Driver::connect_slots` holds at `slot` until the completion. No
    /// receive is armed and nothing is sent until it completes.
    Connect { slot: u32 },
}

/// Per-connection state of a stream registered with the worker's
/// backend ([`PortableBackend`]): an accepted stream (`Driver::attach_recv_stream`), or an
/// outbound one from its `Connect` on (`DriverCtx::start_connect`). The
/// backend connects it, receives on it, writes to it and reads its
/// `SO_SNDBUF` (`SendHalf::send_buffer_size`).
#[derive(Default)]
pub(crate) struct BackendConn {
    /// The backend's descriptor. `None` once `finish_close` has submitted
    /// the `Close`.
    pub(crate) fd: Option<BackendFd>,
    /// A TLS connection: its `Recv` writes ciphertext where its TLS engine
    /// says (`crate::tls::tls_recv_arm`), not into the accumulator.
    pub(crate) tls: bool,
    pub(crate) arm: RecvArm,
    /// Bytes of the stream in the buffer an armed `Recv` holds, received
    /// before it was armed. `Driver::recv_buffered` counts them.
    pub(crate) held: usize,
    /// A `Hangup` completed with bytes waiting in the socket. No `Hangup` is
    /// armed again until a `Recv` has returned, since it would complete at
    /// once.
    pub(crate) data_waiting: bool,
    /// The parser's `NeedAtLeast` value from the reader's last park, used
    /// by a `Recv` armed later, when a `Hangup` reports bytes.
    pub(crate) need: Option<usize>,
    /// On `Driver::recv_idle`.
    pub(crate) idle_queued: bool,
    /// The send-side operation in flight.
    pub(crate) send: SendSide,
    /// `shutdown_write` found nothing queued: a `ShutdownWrite` goes out
    /// before any send queued after it (`Driver::submit_sends`).
    pub(crate) shutdown_due: bool,
    /// The result of the last `Writable`, kept for the task that was the
    /// connection's `writable_task` when it completed.
    pub(crate) writable_event: Option<(u32, i32)>,
    /// A send failed: no close_notify is queued at the close, since it
    /// would fail the same way.
    pub(crate) send_failed: bool,
    /// The close_notify was queued at the close (`Driver::queue_close_notify`).
    pub(crate) close_notify_queued: bool,
    /// A parked reader's `Recv` is deferred past the next wait
    /// (`Driver::deferred_recv_arms`); no `Hangup` is armed meanwhile.
    pub(crate) recv_deferred: bool,
    /// A TLS connection's `ReadClosed` is in flight
    /// (`Driver::submit_read_closed`).
    pub(crate) read_closed_armed: bool,
    /// A TLS connection's `ReadClosed` completed: the peer's FIN or reset
    /// has arrived. Its `Recv` is then armed after each completion, with no
    /// reader, until it reads the end (`Driver::tls_rearms`).
    pub(crate) peer_end: bool,
}

/// A `Send` or `SendV` in flight and the entries it writes. Kept apart from
/// the connection so that a connection closed with a send in flight releases
/// its slot while the bytes stay here until the completion.
pub(crate) struct InFlightSend {
    pub(crate) conn_index: u32,
    pub(crate) generation: u32,
    /// The entries, in queue order. Their ids and permits are taken out when
    /// they settle on a progress completion (`Driver::progress_send`) or
    /// when the connection is torn down first
    /// (`Driver::fail_in_flight_sends`). Their bytes stay until the final
    /// completion, since the operation names them.
    pub(crate) entries: SendEntries,
    /// Entries at the front of `entries` that have settled on a progress
    /// completion.
    pub(crate) settled: usize,
    /// Bytes of the settled entries.
    pub(crate) settled_bytes: usize,
    /// Bytes the backend has reported written, by its last progress
    /// completion; 0 before one.
    pub(crate) written: usize,
    /// The slices the operation names, into `entries`' buffers. Empty for
    /// `SendEntries::One`, whose `Op::Send` names its one slice directly, or
    /// whose `Op::SendZc` names its slab entry's iovecs.
    pub(crate) iov: Vec<libc::iovec>,
    /// Bytes the operation writes.
    pub(crate) total: usize,
    /// The last entry has bytes after this operation's; it goes back to the
    /// front of the queue when the operation completes.
    pub(crate) partial: bool,
    /// The send waited for room in the socket and its entries are marked
    /// (`Driver::mark_stopped`): it was still in flight after a backend wait
    /// that followed its submission, or a completion of it, progress or
    /// final, carried `F_WAITED`.
    pub(crate) waited: bool,
    /// `Driver::send_slab` entry for an in-flight `Op::SendZc` (including
    /// while awaiting `F_NOTIF` after the operation completion).
    #[cfg(uring_engine_only)]
    pub(crate) zc_slab: Option<u16>,
    /// Pool slots held by a copying `SendV` run of two or more slots while in
    /// flight, for `TLS_ZC_POOL::COPY_RUN_AT_CHECK` / `COPY_RUN_AT_REFUSAL`.
    #[cfg(uring_engine_only)]
    pub(crate) copy_run_slots: u8,
}

/// The entries of an [`InFlightSend`].
pub(crate) enum SendEntries {
    /// One entry sent whole or in part as one `Op::Send`, or one
    /// `SendExtra::ZeroCopy` entry sent whole from its start as one
    /// `Op::SendZc` naming the slab entry's iovecs, with no `iov` vector:
    /// the common send, which then takes no vector from
    /// `Driver::spare_send_vecs`.
    One(PendingSend),
    /// The entries of a send taken from a queue of several, or one
    /// `SendExtra::ZeroCopy` entry that an earlier operation started or one
    /// operation cannot carry whole. The operation's slices are in
    /// `InFlightSend::iov`.
    Many(Vec<PendingSend>),
}

impl SendEntries {
    pub(crate) fn as_slice(&self) -> &[PendingSend] {
        match self {
            SendEntries::One(e) => std::slice::from_ref(e),
            SendEntries::Many(v) => v,
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [PendingSend] {
        match self {
            SendEntries::One(e) => std::slice::from_mut(e),
            SendEntries::Many(v) => v,
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            SendEntries::One(_) => 1,
            SendEntries::Many(v) => v.len(),
        }
    }
}

/// A `Recv` in flight and the buffer it writes into. Kept apart from the
/// connection so that a connection closed with a `Recv` in flight releases
/// its slot while the buffer stays here until the completion.
pub(crate) struct InFlightRecv {
    pub(crate) conn_index: u32,
    pub(crate) generation: u32,
    pub(crate) buf: RecvBuf,
}

/// Initial wait before retrying an `AF_UNIX` `Connect` refused with `EAGAIN`
/// by a full listener backlog. Matches `backend::uring::driver::PUSH_RETRY_BACKOFF_MIN`.
pub(crate) const CONNECT_RETRY_BACKOFF_MIN: std::time::Duration =
    std::time::Duration::from_micros(50);

/// Maximum wait between `AF_UNIX` full-backlog `Connect` retries. Matches
/// `backend::uring::driver::PUSH_RETRY_BACKOFF_MAX`.
pub(crate) const CONNECT_RETRY_BACKOFF_MAX: std::time::Duration =
    std::time::Duration::from_millis(10);

/// A `Connect` in flight. Kept apart from the connection, as a `Recv`'s
/// buffer is, so that the address it names stays put until the completion
/// even when the connection's slot is reused first.
pub(crate) struct InFlightConnect {
    pub(crate) conn_index: u32,
    pub(crate) generation: u32,
    /// The address the operation names. Boxed: `Driver::connect_slots` can
    /// grow while the operation is in flight.
    pub(crate) addr: Box<libc::sockaddr_storage>,
    /// The address length passed to `Op::Connect`. Kept alongside `addr` so
    /// an `AF_UNIX` full-backlog retry resubmits the exact address and length
    /// (an abstract name cannot be rebuilt from `PeerAddr`).
    pub(crate) addr_len: u32,
}

/// An outbound `AF_UNIX` connect with a timeout that a full listener backlog
/// refused with `EAGAIN`, waiting to resubmit `Op::Connect` until its connect
/// deadline (`AsyncEventLoop::retry_connects`).
pub(crate) struct ConnectRetry {
    pub(crate) conn_index: u32,
    pub(crate) generation: u32,
    /// When to submit `Op::Connect` again; bounds the worker's wait
    /// (`Driver::next_connect_retry`). `None` while the retried `Op::Connect`
    /// is in flight on the backend.
    pub(crate) next_at: Option<std::time::Instant>,
    /// The wait after the next `EAGAIN`.
    pub(crate) delay: std::time::Duration,
    /// The address and length held while waiting (`next_at` is `Some`); moved
    /// back into `InFlightConnect` when `Op::Connect` is resubmitted.
    pub(crate) addr: Option<(Box<libc::sockaddr_storage>, u32)>,
}

/// The buffer an in-flight `Recv` writes into.
pub(crate) enum RecvBuf {
    /// A plaintext connection's buffer, detached from its accumulator
    /// (`AccumulatorTable::detach_for_recv`).
    Accumulator(BytesMut),
    /// A TLS connection's receive (`crate::tls::tls_recv_arm`): the buffer
    /// it owns with the buffered engine, `None` with the unbuffered engine,
    /// which receives into the connection's own ciphertext buffer. If the
    /// connection's TLS state is dropped while the receive is in flight,
    /// that buffer's allocation moves here (`Driver::release_tls_state`).
    Tls(Option<Vec<u8>>),
}

#[cfg(test)]
impl RecvBuf {
    /// The accumulator buffer of a plaintext connection's `Recv`.
    pub(crate) fn accumulator(&self) -> &BytesMut {
        match self {
            RecvBuf::Accumulator(buf) => buf,
            RecvBuf::Tls(_) => panic!("a TLS receive"),
        }
    }
}

/// Extra backing for a `PendingSend` on `UringBackend` (`uring_engine_only`)
/// when the bytes do not live in `PendingSend::data`.
#[cfg(uring_engine_only)]
pub(crate) enum SendExtra {
    /// Single `SendCopyPool` slot from `SendBuilder` copy-only or
    /// small-gather. The slot is released when the send completes, fails, or
    /// is discarded — never during `progress_send` while the backend still
    /// references `ptr`.
    PoolSlot {
        slot: u16,
        ptr: *const u8,
        len: usize,
    },
    /// Zero-copy send held in `Driver::send_slab` at `slab_idx`. `region`
    /// names the registered region when guard-only from one region, or
    /// `RegionId::UNREGISTERED` otherwise.
    ZeroCopy {
        slab_idx: u16,
        region: crate::buffer::fixed::RegionId,
        total: usize,
    },
    /// A `SendCopyPool` slot whose ownership moved into `Driver::send_slab` as
    /// part of a coalesced TLS zero-copy run (`allocate_coalesced`). Only
    /// lives inside `InFlightSend::entries` so `byte_len` stays accurate for
    /// `progress_send`. Neither `settle_entries` (a successful completion)
    /// nor `release_pool_slot_entries` (a failed or stale one) releases the
    /// slot: the slab does once the `F_NOTIF` completions have arrived
    /// (`send_slab.release`).
    SlabOwned { len: usize },
}

/// One queued send: the bytes, and how far into them earlier operations
/// have written, for an entry longer than [`MAX_SEND_BYTES`].
///
/// `send_id` names the awaited send this entry settles. It settles once the
/// backend reports the entry's last byte written, by a progress completion
/// or the final completion of the operation that carries it. The result is
/// the length the send's caller passed, which under TLS is the plaintext
/// length, not `data.len()`. A logical send that queues several entries
/// carries its id on the last.
///
/// `permit` is a `send_backpressured` entry's copy-pool admission. It is held
/// unfilled for the entry's whole life and released when the entry completes
/// or is discarded — never dropped (`SlotReservation`'s `Drop`
/// debug-asserts that).
pub(crate) struct PendingSend {
    pub(crate) data: Vec<u8>,
    #[cfg(uring_engine_only)]
    pub(crate) extra: Option<SendExtra>,
    pub(crate) offset: usize,
    pub(crate) send_id: Option<(SendId, u32)>,
    pub(crate) permit: Option<SlotReservation>,
    /// The entry was queued or in flight when a send on its connection
    /// waited for room (`Driver::mark_stopped`), and its id went on
    /// `Driver::room_waited_sends`.
    pub(crate) waited_for_room: bool,
}

impl PendingSend {
    /// Byte length of this entry's payload.
    pub(crate) fn byte_len(&self) -> usize {
        #[cfg(uring_engine_only)]
        match self.extra {
            Some(SendExtra::PoolSlot { len, .. }) => return len,
            Some(SendExtra::ZeroCopy { total, .. }) => return total,
            Some(SendExtra::SlabOwned { len }) => return len,
            None => {}
        }
        self.data.len()
    }

    /// The start and length of the bytes no operation has written yet, and
    /// whether they lie in a `SendExtra::PoolSlot`. Not for a
    /// `SendExtra::ZeroCopy` or `SendExtra::SlabOwned` entry.
    pub(crate) fn unsent(&self) -> (*const u8, usize, bool) {
        #[cfg(uring_engine_only)]
        match self.extra {
            Some(SendExtra::PoolSlot { ptr, len, .. }) => {
                return (
                    // SAFETY: `self.offset <= len` inside the pool slot.
                    unsafe { ptr.add(self.offset) },
                    len - self.offset,
                    true,
                );
            }
            Some(SendExtra::ZeroCopy { .. } | SendExtra::SlabOwned { .. }) => unreachable!(),
            None => {}
        }
        let rest = &self.data[self.offset..];
        (rest.as_ptr(), rest.len(), false)
    }

    /// A fire-and-forget send: it settles nothing.
    pub(crate) fn plain(data: Vec<u8>) -> Self {
        Self {
            data,
            #[cfg(uring_engine_only)]
            extra: None,
            offset: 0,
            send_id: None,
            permit: None,
            waited_for_room: false,
        }
    }

    /// An awaited send, settling `id` with `len` once its last byte is
    /// written.
    pub(crate) fn awaited(data: Vec<u8>, id: SendId, len: u32) -> Self {
        Self {
            data,
            #[cfg(uring_engine_only)]
            extra: None,
            offset: 0,
            send_id: Some((id, len)),
            permit: None,
            waited_for_room: false,
        }
    }

    /// A bounded (`send_backpressured`) send holding its admission permit.
    ///
    /// Built by `DriverCtx::send_bounded`; the permit is released (and `id`
    /// completed) by [`Driver::complete_send`],
    /// [`Driver::clear_pending_sends`] or [`Driver::fail_in_flight_sends`],
    /// never by dropping the entry.
    pub(crate) fn bounded(data: Vec<u8>, id: SendId, len: u32, permit: SlotReservation) -> Self {
        Self {
            data,
            #[cfg(uring_engine_only)]
            extra: None,
            offset: 0,
            send_id: Some((id, len)),
            permit: Some(permit),
            waited_for_room: false,
        }
    }

    /// A send backed by one `SendCopyPool` slot (from `SendBuilder` copy-only
    /// or small-gather).
    #[cfg(uring_engine_only)]
    pub(crate) fn pool_slot(
        slot: u16,
        ptr: *const u8,
        len: usize,
        send_id: Option<(SendId, u32)>,
    ) -> Self {
        Self {
            data: Vec::new(),
            extra: Some(SendExtra::PoolSlot { slot, ptr, len }),
            offset: 0,
            send_id,
            permit: None,
            waited_for_room: false,
        }
    }

    /// A zero-copy send held in `Driver::send_slab` at `slab_idx`.
    #[cfg(uring_engine_only)]
    pub(crate) fn zero_copy(
        slab_idx: u16,
        region: crate::buffer::fixed::RegionId,
        total: usize,
        send_id: Option<(SendId, u32)>,
    ) -> Self {
        Self {
            data: Vec::new(),
            extra: Some(SendExtra::ZeroCopy {
                slab_idx,
                region,
                total,
            }),
            offset: 0,
            send_id,
            permit: None,
            waited_for_room: false,
        }
    }
}

/// A settled forward's record: the source's generation when it settled,
/// how it ended, and the sends it queued, which settlement moves here from
/// `Driver::forward_sends` for the future to collect.
pub(crate) type ForwardRecord = (u32, ForwardDone, Option<ForwardSends>);

/// How a forward ended, as the event loop records it for the future. The
/// count is the forward's completed sends (`ForwardSends::completed`), which
/// the future reads once every send it queued has settled.
pub(crate) enum ForwardDone {
    /// The forward takes no more bytes: `Ok` when it took `len` or the
    /// source's read half ended cleanly, or the error that ended it.
    Settled(Result<(), io::Error>),
    /// The source was torn down. The future resolves `Err` if the source
    /// recorded a receive error for its generation, and `Ok` otherwise.
    SourceClosed,
}

/// An in-flight `forward_to_conn` on the portable driver, indexed by source.
///
/// Each chunk the source receives goes to the sink as an awaited send
/// ([`ForwardSends`]), so all that survives between reads is where the bytes
/// are going and how many are left.
pub(crate) struct MioForwardState {
    pub(crate) sink_index: u32,
    /// Sink generation at the start. Slots recycle; a forward that kept
    /// writing to a reused index would deliver this stream to another peer.
    pub(crate) sink_generation: u32,
    /// Bytes the caller asked to forward.
    pub(crate) len: u64,
    /// Bytes taken from the source and queued on the sink so far.
    pub(crate) taken: u64,
}

impl MioForwardState {
    /// A forward of `len` bytes into `sink_index` that has taken nothing yet.
    pub(crate) fn new(sink_index: u32, sink_generation: u32, len: u64) -> Self {
        Self {
            sink_index,
            sink_generation,
            len,
            taken: 0,
        }
    }
}

/// The sends a `forward_to_conn` queued on its sink, indexed by source.
///
/// Every chunk is an awaited send whose id the forward's task owns, so a
/// completion wakes the task, and the future counts the bytes whose sends
/// completed, as the io_uring driver's forward does. It outlives
/// [`MioForwardState`]: a forward that took its last chunk waits here for
/// that chunk's send before it resolves.
pub(crate) struct ForwardSends {
    /// The source's generation when the forward started.
    pub(crate) generation: u32,
    /// The task that owns the send ids: the forward's, at its last poll.
    pub(crate) task_id: u32,
    pub(crate) sink_index: u32,
    pub(crate) sink_generation: u32,
    /// Sends not yet collected, in queue order, with their lengths.
    pub(crate) pending: VecDeque<(SendId, u32)>,
    /// Bytes whose sends completed, before any send failed.
    pub(crate) completed: u64,
    /// The first failed send's error: `EPIPE` when the sink's slot was
    /// released, otherwise the send's own.
    pub(crate) failed: Option<io::Error>,
}

impl ForwardSends {
    pub(crate) fn new(
        generation: u32,
        task_id: u32,
        sink_index: u32,
        sink_generation: u32,
    ) -> Self {
        Self {
            generation,
            task_id,
            sink_index,
            sink_generation,
            pending: VecDeque::new(),
            completed: 0,
            failed: None,
        }
    }

    /// Take the results of the sends at the front that have settled.
    /// `sink_generation_now` is the sink slot's current generation: a send
    /// failed by the slot's release reports `EPIPE`, as on io_uring.
    pub(crate) fn collect(
        &mut self,
        executor: &mut crate::runtime::Executor,
        sink_generation_now: u32,
    ) {
        while let Some(&(id, len)) = self.pending.front() {
            match executor.take_send_result(id) {
                None => break,
                Some(Ok(_)) => {
                    if self.failed.is_none() {
                        self.completed += u64::from(len);
                    }
                }
                Some(Err(e)) => {
                    if self.failed.is_none() {
                        self.failed = Some(if sink_generation_now != self.sink_generation {
                            io::Error::from_raw_os_error(libc::EPIPE)
                        } else {
                            e
                        });
                    }
                }
            }
            self.pending.pop_front();
        }
    }

    /// Make `task_id` the owner of every send not yet collected, and of the
    /// sends `forward_queue` queues until the next call. The future calls
    /// this on every poll, as `SendCompletion` sets its owner on every poll:
    /// when a connection task that last polled exits, `remove_task` takes its
    /// sends' owner away, and a later task can have the same id, so comparing
    /// ids cannot tell whether the owner is still set.
    pub(crate) fn claim(&mut self, executor: &mut crate::runtime::Executor, task_id: u32) {
        self.task_id = task_id;
        for &(id, _) in &self.pending {
            executor.set_send_owner(id, task_id);
        }
    }

    /// Give up on the sends not yet collected: they still go out, and their
    /// results are discarded.
    pub(crate) fn cancel(self, executor: &mut crate::runtime::Executor) {
        for (id, _) in self.pending {
            executor.cancel_send(id);
        }
    }
}

/// Clone an `io::Error` well enough to hand the same failure to several
/// waiters. `io::Error` is not `Clone`, and failing a queue of sends has to
/// give every discarded id an equivalent error: the OS errno is preserved
/// where there is one (so `raw_os_error()`/`kind()` match the original),
/// otherwise the kind and message are.
pub(crate) fn clone_io_error(e: &io::Error) -> io::Error {
    match e.raw_os_error() {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::new(e.kind(), e.to_string()),
    }
}

/// Discard every entry in one connection's send queue, releasing each
/// bounded entry's copy-pool permit and failing each awaited send with
/// `err()`.
///
/// The field-wise form of [`Driver::clear_pending_sends`], so callers that
/// hold a `DriverCtx` (or a live borrow of another `Driver` field) can use
/// it too. A `PendingSend` must never be dropped any other way: its
/// [`SlotReservation`] cannot release itself and debug-asserts on drop.
pub(crate) fn clear_pending_sends_into(
    queue: &mut VecDeque<PendingSend>,
    pool: &mut SendCopyPool,
    #[cfg(uring_engine_only)] send_slab: &mut crate::buffer::send_slab::InFlightSendSlab,
    completions: &mut VecDeque<(SendId, io::Result<u32>)>,
    capacity_released: &mut bool,
    err: impl Fn() -> io::Error,
) {
    while let Some(entry) = queue.pop_front() {
        if let Some(permit) = entry.permit {
            pool.release_reservation(permit);
            *capacity_released = true;
        }
        #[cfg(uring_engine_only)]
        match entry.extra {
            Some(SendExtra::PoolSlot { slot, .. }) => {
                pool.release(slot);
                *capacity_released = true;
            }
            Some(SendExtra::ZeroCopy { slab_idx, .. }) => {
                send_slab.mark_awaiting_notifications(slab_idx);
                if send_slab.should_release(slab_idx) {
                    for ps in send_slab.release(slab_idx) {
                        pool.release(ps);
                        *capacity_released = true;
                    }
                }
            }
            Some(SendExtra::SlabOwned { .. }) | None => {}
        }
        if let Some((id, _len)) = entry.send_id {
            completions.push_back((id, Err(err())));
        }
    }
}

/// Whether connection `idx` has bytes the backend has not yet taken, or a
/// write shutdown that has not gone out: entries in `queue`, or a `Send`,
/// `SendV` or `ShutdownWrite` in flight or due.
pub(crate) fn sends_outstanding(queue: &VecDeque<PendingSend>, conn: &BackendConn) -> bool {
    !queue.is_empty()
        || conn.shutdown_due
        || matches!(conn.send, SendSide::Send { .. } | SendSide::Shutdown)
}

/// The bounds a worker's backend is set up with. A connection has at most
/// one receive-side operation, one send-side operation and its `Close` in
/// flight; a closed connection's operations can still be in flight while its
/// slot holds the next connection, whose descriptor is registered before the
/// old one's `Close` has run. A closed TLS connection's descriptor can also
/// be held for its `CloseDrain` (`Driver::drains_outstanding`).
///
/// A connection also has at most one `SockOpt` and one `ReadClosed` in
/// flight. A UDP socket has one receive (`RecvMsgMulti` on `UringBackend`,
/// `RecvFrom` elsewhere), up to `udp_send_slots` concurrent async sends on
/// `UringBackend`, and, at exit, its `Close`. A file registered with the
/// backend has its `Read`s and `Write`s, bounded by its subsystem's
/// `max_commands_in_flight`, and its `Close`; a closed file's operations can
/// still be in flight while its slot holds the next file. On `UringBackend`,
/// NVMe passthrough adds `max_devices` descriptors and closes plus
/// `2 * max_commands_in_flight` slots for in-flight commands and cancels.
fn backend_limits(config: &Config) -> Limits {
    let max_connections = config.max_connections as usize;
    let drain_cap = crate::backend::close_drain_cap(config.max_connections);
    let udp = config.udp_bind.len();
    let max_files: usize = [
        config.fs.as_ref().map(|f| f.max_files),
        config.direct_io.as_ref().map(|d| d.max_files),
    ]
    .into_iter()
    .flatten()
    .map(usize::from)
    .sum();
    let max_file_ops: usize = [
        config.fs.as_ref().map(|f| f.max_commands_in_flight),
        config.direct_io.as_ref().map(|d| d.max_commands_in_flight),
    ]
    .into_iter()
    .flatten()
    .map(usize::from)
    .sum();
    // Per connection slot: the live occupant's five operations (receive
    // side, send side, `SockOpt`, `ReadClosed`, and an in-flight `Cancel` for
    // an abort drain) and a closed occupant's five (the four plus its `Close`).
    // Besides those, at most `drain_cap` descriptors a `CloseDrain` holds or
    // held whose `Close` has not completed (`Driver::drains_outstanding`), five
    // operations each: the receive side (the connection's last one, then the
    // drain's), a send still writing the close_notify, a `SockOpt`, a
    // `ReadClosed`, and the `Close`.
    // On `UringBackend`, each `send_slab_slots` entry (up to `u32::MAX` bytes)
    // splits into at most `ceil(u32::MAX / MAX_SEND_BYTES)` sequential
    // `Op::SendZc` operations, each of which can await `F_NOTIF` after its
    // operation completion freed the connection's send-side slot.
    #[cfg(uring_engine_only)]
    let zc_notifs = (u32::MAX as usize).div_ceil(MAX_SEND_BYTES) * config.send_slab_slots as usize;
    #[cfg(not(uring_engine_only))]
    let zc_notifs = 0;
    // Headroom on `UringBackend` for concurrent `PidfdPoll` and `CancelPidfd`
    // operations (not bounded by `max_connections`), plus per-socket concurrent
    // async UDP sends (`udp_send_slots`).
    #[cfg(uring_engine_only)]
    let pidfd_ops = 128;
    #[cfg(not(uring_engine_only))]
    let pidfd_ops = 0;
    #[cfg(uring_engine_only)]
    let udp_send_ops = udp * config.udp_send_slots as usize;
    #[cfg(not(uring_engine_only))]
    let udp_send_ops = 0;
    #[cfg(uring_engine_only)]
    let nvme_devices = config
        .nvme
        .as_ref()
        .map_or(0, |n| usize::from(n.max_devices));
    #[cfg(not(uring_engine_only))]
    let nvme_devices = 0;
    #[cfg(uring_engine_only)]
    let nvme_ops = config
        .nvme
        .as_ref()
        .map_or(0, |n| usize::from(n.max_commands_in_flight));
    #[cfg(not(uring_engine_only))]
    let nvme_ops = 0;
    Limits {
        max_fds: 2 * max_connections + drain_cap + udp + 2 * max_files + nvme_devices,
        max_in_flight: 10 * max_connections
            + 5 * drain_cap
            + 2 * udp
            + udp_send_ops
            + max_file_ops
            + 2 * max_files
            + 2 * nvme_ops
            + nvme_devices
            + zc_notifs
            + pidfd_ops,
        max_file_ops,
    }
}

/// A failed send's connection reading its socket before its read half ends
/// (`Driver::abort_drains`).
pub(crate) struct AbortDrain {
    pub(crate) generation: u32,
    /// The send's error, which the reader gets once the reading ends.
    pub(crate) err: io::Error,
    /// An [`Op::RecvDontWait`] has been armed. Until one has, a failure of
    /// the receive in flight at the abort (after its cancel) or a cancelled
    /// `Hangup` is followed by one; after, a failed receive ends the reading.
    pub(crate) dontwait_armed: bool,
    /// Bytes the reading may still take before it ends
    /// ([`ABORT_DRAIN_BUDGET`] at the abort).
    pub(crate) remaining: usize,
}

/// The most a failed send's reading of the socket takes before the read
/// half ends with the send's error. After a peer reset nothing more arrives,
/// so the reading ends within what the socket held; a peer that is still
/// sending would otherwise keep it going up to `recv_accumulator_max`.
pub(crate) const ABORT_DRAIN_BUDGET: usize = 1 << 20;

/// The receive buffer of a UDP socket's `RecvFrom`: the largest datagram,
/// and a GRO-coalesced one.
#[cfg(not(uring_engine_only))]
const UDP_RECV_LEN: usize = 1 << 16;

/// Size of the per-slot control-message buffer used for `UDP_SEGMENT` cmsgs.
/// `CMSG_SPACE(sizeof(u16))` on x86-64 is 24; 32 covers any cmsg alignment.
#[cfg(uring_engine_only)]
pub(crate) const UDP_GSO_CMSG_LEN: usize = 32;

/// Pack a UDP send slot index and copy-pool slot into a 32-bit completion payload.
#[cfg(uring_engine_only)]
#[inline]
pub(crate) fn encode_udp_send_payload(slot_idx: u16, pool_slot: u16) -> u32 {
    ((slot_idx as u32) << 16) | (pool_slot as u32)
}

/// Inverse of [`encode_udp_send_payload`]: returns `(slot_idx, pool_slot)`.
#[cfg(uring_engine_only)]
#[inline]
pub(crate) fn decode_udp_send_payload(payload: u32) -> (u16, u16) {
    ((payload >> 16) as u16, (payload & 0xFFFF) as u16)
}

/// The largest UDP payload a single datagram, or the whole of a GSO send, can
/// carry: the 16-bit length of an IPv4 packet less its 20-byte header and the
/// 8-byte UDP header, or of an IPv6 payload less the UDP header.
#[cfg(uring_engine_only)]
pub(crate) fn udp_max_payload(peer: &SocketAddr) -> usize {
    match peer {
        SocketAddr::V4(_) => 65_535 - 20 - 8,
        // A dual-stack socket sends to an IPv4-mapped peer over IPv4.
        SocketAddr::V6(a) if a.ip().to_ipv4_mapped().is_some() => 65_535 - 20 - 8,
        SocketAddr::V6(_) => 65_535 - 8,
    }
}

/// One in-flight UDP send slot on `UringBackend`. Owns the pinned
/// `sockaddr` + `iovec` + `msghdr` + `UDP_SEGMENT` cmsg buffer referenced by
/// a single datagram send operation; returned to the freelist once the
/// completion arrives.
#[cfg(uring_engine_only)]
pub(crate) struct UdpSendSlot {
    pub(crate) send_addr: Box<libc::sockaddr_storage>,
    #[allow(dead_code)] // referenced via raw pointer in send_msghdr
    pub(crate) send_iov: Box<libc::iovec>,
    pub(crate) send_msghdr: Box<libc::msghdr>,
    pub(crate) send_cmsg_buf: Box<[u8; UDP_GSO_CMSG_LEN]>,
    /// Whether this slot's datagram has already been resent once after an
    /// earlier datagram's `ECONNREFUSED` on a connected socket.
    pub(crate) resent: bool,
    /// Whether the datagram goes to the peer the socket is connected to.
    pub(crate) to_connected_peer: bool,
    /// Whether this send used `Op::SendDatagram` (connected fast path, no GSO)
    /// rather than `Op::SendMsgDatagram`.
    pub(crate) fast_path: bool,
    /// Buffer address and length for `Op::SendDatagram`, kept for a single
    /// `ECONNREFUSED` retry.
    pub(crate) fast_buf: (usize, u32),
}

pub(crate) use crate::backend::udp_drain::{UDP_LOG_INTERVAL, UDP_RECV_RETRY};

/// A bound UDP socket registered with the worker's backend, and the memory
/// its receive and send operations name. Boxed, so the addresses stay put while
/// operations are in flight.
pub(crate) struct UdpSocketState {
    pub(crate) fd: BackendFd,
    /// The address the socket was connected to (`udp_bind_connected`).
    pub(crate) peer: Option<SocketAddr>,
    #[cfg(not(uring_engine_only))]
    buf: Box<[u8]>,
    #[cfg(not(uring_engine_only))]
    addr: Box<libc::sockaddr_storage>,
    #[cfg(not(uring_engine_only))]
    segment: Box<u16>,
    /// `msghdr` template for `Op::RecvMsgMulti`. Must stay heap-stable for the
    /// lifetime of the multishot receive.
    #[cfg(uring_engine_only)]
    pub(crate) recv_msghdr: Box<libc::msghdr>,
    /// First send completion errno recorded since the last report (`send_to`
    /// or `take_error`); cleared when reported.
    #[cfg(uring_engine_only)]
    pub(crate) send_error: Option<i32>,
    /// Pre-allocated per-SQE send slots and stack freelist.
    #[cfg(uring_engine_only)]
    pub(crate) send_slots: Box<[UdpSendSlot]>,
    #[cfg(uring_engine_only)]
    pub(crate) send_freelist: Vec<u16>,
    /// A `RecvFrom` (mio/Ringkern) or `RecvMsgMulti` (`UringBackend`) is in
    /// flight.
    pub(crate) armed: bool,
    /// Receive errors since the last datagram or the last delay after a
    /// `Stop` error (`udp_drain_action` in the event loop).
    pub(crate) errors: u32,
    /// When to arm the next receive, after an error for which
    /// `udp_drain_action` returns `Stop` or a refused submit; `None` when it
    /// is armed or due at once.
    retry_at: Option<std::time::Instant>,
    /// When a receive failure was last logged (`udp_log_due`).
    logged_at: Option<std::time::Instant>,
}

#[cfg(uring_engine_only)]
impl UdpSocketState {
    /// Sends currently in flight on this socket.
    pub(crate) fn sends_in_flight(&self) -> usize {
        self.send_slots.len() - self.send_freelist.len()
    }
}

/// The state of a connection's `SockOptFuture` (`send_buffer_size`,
/// `set_max_pacing_rate`; [`UD_SOCKOPT`]): the `SockOpt` or `SetSockOpt` in
/// flight for `generation`, the task to wake with its result, and the
/// result until that task takes it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SockOptState {
    pub(crate) generation: u32,
    /// The request in flight, or the last one.
    pub(crate) req: crate::driver_ops::SockOptReq,
    pub(crate) in_flight: bool,
    pub(crate) task: Option<u32>,
    pub(crate) result: Option<i32>,
}

/// The longest worker exit waits for disk-I/O operations already running,
/// the same bound the io_uring exit drain uses.
const DISK_IO_EXIT_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// Per-worker portable driver state.
///
/// `backend` is declared first so it drops before `send_copy_pool`,
/// `send_slab`, `send_slots`, `recv_slots`, `close_drain_buf`, `udp_sockets`,
/// and `udp_provided_bufs`: on `UringBackend` the ring unregisters the send
/// pool and provided buffer rings and closes before any backing memory is
/// unmapped.
pub(crate) struct Driver {
    /// The worker's backend: every connection's stream, every UDP socket
    /// and, where it runs their operations (`Caps::FILE_OPS`), a duplicate
    /// of each opened file's descriptor.
    pub(crate) backend: PortableBackend,
    pub(crate) connections: ConnectionTable,
    pub(crate) accumulators: AccumulatorTable,
    /// Per-connection receive arrival log (`recv::arrival`).
    pub(crate) arrival: Vec<crate::recv::arrival::ArrivalLog>,
    /// The current batch, whose time the arrival logs record. A batch begins
    /// after the backend's wait returns.
    pub(crate) recv_batch: crate::recv::arrival::BatchClock,
    pub(crate) send_copy_pool: SendCopyPool,
    pub(crate) send_queues: Vec<ConnSendState>,
    pub(crate) accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
    /// Where this worker counts the connections it takes from `accept_rx`.
    pub(crate) accept_state: Option<Arc<crate::acceptor::AcceptState>>,
    /// This worker's index into `accept_state`.
    pub(crate) worker_index: usize,
    pub(crate) wake_handle: crate::wakeup::WakeFd,
    /// Set by a disk-I/O pool thread that woke the worker, cleared by
    /// `drain_channels` before it reads the responses, so a burst of
    /// completions wakes the worker once (`disk_io_pool::wake_coalesced`).
    pub(crate) disk_io_wake_pending: Arc<AtomicBool>,
    pub(crate) shutdown_flag: Arc<AtomicBool>,
    pub(crate) shutdown_local: bool,
    /// Handles task panics caught on this worker, under the runtime's policy.
    pub(crate) panic_reporter: crate::task_panic::PanicReporter,
    #[cfg(test)]
    pub(crate) test_fault: Option<std::sync::Arc<crate::config::TestFault>>,
    /// Added to the count `backend.drain` returns in `Drop`, standing in for
    /// a backend that leaves operations outstanding at worker exit.
    #[cfg(test)]
    pub(crate) drain_outstanding_extra: usize,
    pub(crate) tls_table: Option<crate::tls::TlsTable>,
    /// `Connect` operations in flight, indexed by the slot their
    /// `user_data` carries; `connect_slots_free` lists the empty slots.
    pub(crate) connect_slots: Vec<Option<InFlightConnect>>,
    pub(crate) connect_slots_free: Vec<u32>,
    /// Per connection: its `SockOptFuture` operation.
    pub(crate) sock_opts: Vec<SockOptState>,
    /// Per connection: its stream's state on the backend.
    pub(crate) backend_conns: Vec<BackendConn>,
    /// `Recv` operations in flight, indexed by the slot their `user_data`
    /// carries; `recv_slots_free` lists the empty slots.
    pub(crate) recv_slots: Vec<Option<InFlightRecv>>,
    pub(crate) recv_slots_free: Vec<u32>,
    /// Backend connections whose receive side became idle in this
    /// iteration. Before the next wait, `arm_hangups` arms a `Hangup` on
    /// each that is still idle: a reader that parks in the same iteration
    /// arms a `Recv` instead.
    pub(crate) recv_idle: Vec<u32>,
    /// `Config::recv_direct_region`: the size of an idle connection's
    /// receive buffer.
    pub(crate) recv_direct_region: usize,
    /// Resolver response channels.
    pub(crate) resolve_rx: Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
    /// This worker's region control messages (`Runtime::register_region`),
    /// on `UringBackend` and the Ringkern backend.
    #[cfg(any(
        uring_engine_only,
        all(target_os = "hermit", feature = "ringkern-backend")
    ))]
    pub(crate) region_rx: Option<crate::region_registry::RegionControlRx>,
    /// Slab of in-flight zero-copy sends (and their guards/pool slots), held
    /// until `F_NOTIF` arrives from `UringBackend`.
    #[cfg(uring_engine_only)]
    pub(crate) send_slab: crate::buffer::send_slab::InFlightSendSlab,
    /// `Config::send_zc_threshold`, for zero-copy sends on `UringBackend`.
    #[cfg(uring_engine_only)]
    pub(crate) send_zc_threshold: u32,
    /// `Config::zero_copy_hold_cap`, for zero-copy sends on `UringBackend`.
    #[cfg(uring_engine_only)]
    pub(crate) zero_copy_hold_cap: usize,
    /// `Config::zero_copy_copied_fallback`: whether a copied report sets
    /// `ConnSendState::zc_copied` on `UringBackend` (#842).
    #[cfg(uring_engine_only)]
    pub(crate) zero_copy_copied_fallback: bool,
    /// Bytes already detached from the accumulator by a zero-copy
    /// `forward_recv_buf` during the current `with_data`, `with_data_result`
    /// or `try_with_data` closure. The delivery path subtracts this from what
    /// the closure reports consuming, because the forward already removed
    /// those bytes, and clears it (`DriverIo::take_forward_zc_consumed`).
    /// Only a forward made inside the connection's own reader closure sets
    /// it, so it is zero outside one, unless that closure unwound.
    /// `finish_close` clears it with the slot.
    #[cfg(uring_engine_only)]
    pub(crate) forward_zc_consumed: Vec<u32>,
    /// Per-connection: the bytes the last whole-accumulator
    /// `forward_recv_buf` detached. The slice the reader closure was given
    /// points into them, and a forward that is copied (below
    /// `send_zc_threshold`, or encrypted on TLS) drops its guard before the
    /// closure returns. This handle keeps them allocated until a delivery
    /// path reads a non-zero `forward_zc_consumed` after the closure returns,
    /// or until `finish_close` releases the slot.
    #[cfg(uring_engine_only)]
    pub(crate) forward_zc_held: Vec<Option<bytes::Bytes>>,
    /// Per-connection: a `forward_recv_buf` of the whole accumulator has
    /// queued a send, so `forward_recv_over_cap` can hold its receive.
    #[cfg(uring_engine_only)]
    pub(crate) forwards_recv_buf: Vec<bool>,
    /// Per-connection: `arm_recv` found `forward_recv_over_cap` true and
    /// armed no `Recv`, so the peer's window closes.
    #[cfg(uring_engine_only)]
    pub(crate) forward_recv_held: Vec<bool>,
    /// The connections with `forward_recv_held` set, rechecked each loop
    /// iteration (`resume_forward_recvs`).
    #[cfg(uring_engine_only)]
    pub(crate) forward_recv_held_conns: Vec<u32>,
    /// `Config::tls_send_zc_threshold`, for coalesced TLS zero-copy runs on
    /// `UringBackend`; 0 when off.
    #[cfg(uring_engine_only)]
    pub(crate) tls_send_zc_threshold: u32,
    /// Fixed-buffer index of this worker's registered send pool when
    /// `tls_send_zc_registered` passed the probe and smaps check.
    #[cfg(uring_engine_only)]
    pub(crate) tls_zc_fixed_buf: Option<u16>,
    /// Pool slots currently in flight in copying `SendV` runs of two or more
    /// slots, for `TLS_ZC_POOL` accounting.
    #[cfg(uring_engine_only)]
    pub(crate) copy_run_slots: usize,
    /// Scratch chunks for receive-path TLS output and `serve_sealed`.
    #[cfg(uring_engine_only)]
    pub(crate) tls_out_scratch: Vec<crate::tls::backend_portable_uring::PoolChunk>,
    /// Scratch bytes for receive-path TLS output held when the pool is full.
    #[cfg(uring_engine_only)]
    pub(crate) tls_held_scratch: Vec<u8>,
    /// Scratch for the chunks an application-data TLS send seals
    /// (`DriverCtx::send_inner`), kept so that a send allocates no vector for
    /// them. Empty between sends, unless a panic was caught while sealing;
    /// the next TLS send then releases what is left.
    #[cfg(uring_engine_only)]
    pub(crate) tls_send_chunks: Vec<crate::tls::backend_portable_uring::PoolChunk>,
    /// Connections whose `ConnSendState::sealed` was created or grew since the
    /// last [`sync_sealed`](Self::sync_sealed).
    #[cfg(uring_engine_only)]
    pub(crate) sealed_dirty: Vec<u32>,
    /// Total bytes held in `ConnSendState::sealed` across this worker.
    #[cfg(uring_engine_only)]
    pub(crate) sealed_bytes: usize,
    /// Sealed tickets taken outside `wake_capacity_if_released`, for
    /// [`sync_sealed`](Self::sync_sealed) to remove.
    #[cfg(uring_engine_only)]
    pub(crate) sealed_gone: Vec<SendId>,
    /// Closes that proceeded with a bare FIN while sealed TLS output waited
    /// (`SendAdmissionCounters::bare_fin_closes`).
    #[cfg(uring_engine_only)]
    pub(crate) bare_fin_closes: u64,
    pub(crate) resolve_tx: Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
    pub(crate) resolver: Option<Arc<crate::resolver::ResolverPool>>,
    /// Spawner response channels.
    pub(crate) spawn_rx: Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
    pub(crate) spawn_tx: Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
    pub(crate) spawner: Option<Arc<crate::spawner::SpawnerPool>>,
    /// Blocking pool channels.
    pub(crate) blocking_rx: Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
    pub(crate) blocking_tx: Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
    pub(crate) blocking_pool: Option<Arc<crate::blocking::BlockingPool>>,

    // ── mio-specific state ───────────────────────────────────────────
    /// Per connection: sends not yet submitted, in order. `DriverCtx::send`
    /// and the TLS paths push here; `submit_sends` moves a batch into one
    /// `Send` or `SendV` whenever the connection has no send-side operation
    /// in flight.
    pub(crate) queued_sends: Vec<VecDeque<PendingSend>>,
    /// `Send` and `SendV` operations in flight, indexed by the slot their
    /// `user_data` carries; `send_slots_free` lists the empty slots.
    pub(crate) send_slots: Vec<Option<InFlightSend>>,
    pub(crate) send_slots_free: Vec<u32>,
    /// Empty `entries` and `iov` vectors of completed sends, which
    /// `submit_sends` reuses so that a send allocates neither
    /// (`keep_send_vecs`). At most `send_slots.len()` pairs, and only
    /// vectors with capacity for at most [`SPARE_SEND_VEC_CAP`] elements.
    pub(crate) spare_send_vecs: Vec<(Vec<PendingSend>, Vec<libc::iovec>)>,
    /// `send_slots` entries submitted since the last backend wait. After the
    /// next wait, those still in flight waited for room
    /// (`note_sends_waited`), unless `infer_send_waits` is off; one that
    /// completed in the wait reports it with `F_WAITED`.
    pub(crate) sends_submitted: Vec<u32>,
    /// Whether `note_sends_waited` marks a send still in flight after the
    /// wait that followed its submission as one that waited for room: set
    /// when the backend does not report `Caps::SEND_WAITED` (contract 7).
    /// Off, only `F_WAITED` marks a send.
    pub(crate) infer_send_waits: bool,
    /// The most bytes one `Send` or `SendV` carries: [`MAX_SEND_BYTES`],
    /// which a unit test lowers.
    pub(crate) max_send_bytes: usize,
    /// Connection indices that may have a send-side operation to submit, so
    /// the pass before each wait (`submit_dirty_sends`) touches only those
    /// instead of scanning all slots. Invariant: `queued_sends[i]`
    /// non-empty, or a write shutdown due, ⇒ `sends_dirty_flag[i]` set (and
    /// `i` present in `sends_dirty`), except while a send-side operation is
    /// in flight, whose completion marks the connection again.
    pub(crate) sends_dirty: Vec<u32>,
    pub(crate) sends_dirty_flag: Vec<bool>,
    /// TLS output the receive path produced, for `queue_send`. Kept for its
    /// capacity.
    #[cfg(not(uring_engine_only))]
    pub(crate) tls_out: Vec<Vec<u8>>,
    /// Number of connections with an armed connect deadline — lets the
    /// per-loop timeout sweep skip the scan entirely in the common case.
    pub(crate) connect_pending: u32,
    /// Per-connection connect timeout deadline (None if no timeout or not connecting).
    pub(crate) connect_deadlines: Vec<Option<std::time::Instant>>,
    /// No later than the earliest of `connect_deadlines`: lowered when a
    /// deadline is armed (and reset first when none was armed), and set to
    /// the exact minimum by the scan in the event loop's
    /// `fire_expired_timers`. A connect that completes or
    /// closes leaves it as it was, so it can be earlier than every armed
    /// deadline; the wait it bounds then ends early, and that pass's scan
    /// corrects it.
    pub(crate) connect_deadline_min: Option<std::time::Instant>,
    /// Unix connects with a timeout that a full listener backlog refused with
    /// `EAGAIN`, retried until their connect deadline
    /// (`AsyncEventLoop::retry_connects`).
    pub(crate) connect_retries: Vec<ConnectRetry>,
    /// TLS handshakes in progress and their deadlines.
    pub(crate) handshake_deadlines: crate::tls::handshake_deadline::HandshakeDeadlines,
    /// Whether to set TCP_NODELAY on outbound connections.
    pub(crate) tcp_nodelay: bool,
    /// Connections whose teardown has been requested (`close_pending`),
    /// awaiting executor cleanup and slot release by the event loop's
    /// `drain_pending_closes`. An entry stays here until its sends have
    /// completed (`close_waits_for_sends`) or its close deadline has passed, so
    /// a response queued before the close is still delivered (io_uring's
    /// `try_finalize_close` defers the same way). Deferring the release also
    /// (a) lets `Executor::remove_connection` run first (stale parked
    /// futures and waiter flags used to survive into the slot's next
    /// occupant), and (b) closes the reuse window between a task closing a
    /// connection and its own post-poll cleanup.
    pub(crate) pending_closes: Vec<u32>,
    /// Per connection index: a failed send whose connection's socket is
    /// read before its read half ends (`AsyncEventLoop::abort_connection`).
    /// The reader gets the error once the receive that reads the socket
    /// completes, and a close the task requests meanwhile
    /// (`drain_pending_closes`) waits for it. An entry whose generation is not
    /// the connection's is stale.
    pub(crate) abort_drains: Vec<Option<AbortDrain>>,
    /// Closed TLS connections whose `Close` waits for a receive that
    /// discards what the peer left queued (`CloseDrain`).
    pub(crate) close_drains: CloseDrains,
    /// Descriptors a `CloseDrain` holds or held whose `Close` has not
    /// completed. At most `close_drain_cap(max_connections)`; a close
    /// beyond that closes at once, so `backend_limits` and the launch's
    /// RLIMIT_NOFILE requirement hold.
    pub(crate) drains_outstanding: usize,
    /// The buffer every `CloseDrain` receive writes into, [`CLOSE_DRAIN_BYTES`]
    /// long once the first is submitted. Nothing reads it, so the receives
    /// share it; it is never reallocated while one is in flight.
    pub(crate) close_drain_buf: Vec<u8>,
    /// Per-connection `forward_to_conn` state, indexed by the **source**.
    pub(crate) forward_conn: Vec<Option<MioForwardState>>,
    /// Terminal result of a forward, set by the event loop and consumed by
    /// the future (see [`ForwardRecord`]). A record stays here until its
    /// future takes it, which waits for the forward's sends to settle, so
    /// it can outlive its source connection.
    pub(crate) forward_done: Vec<Option<ForwardRecord>>,
    /// Records that a later connection's settled forward on the same slot
    /// moved out of `forward_done`, with their slot index. Their futures
    /// find them by slot and generation (`forward_record_mut`,
    /// `take_forward_record`) and take them when they resolve or are
    /// dropped, so each forward resolves with its own count and error.
    pub(crate) forward_done_displaced: Vec<(u32, ForwardRecord)>,
    /// The sends of the running forward from each source (see
    /// [`ForwardSends`]).
    pub(crate) forward_sends: Vec<Option<ForwardSends>>,
    /// Reverse index, sink → source, so a sink's teardown can fail the forward
    /// that feeds it instead of leaving its future parked forever.
    pub(crate) forward_feeder: Vec<Option<u32>>,
    /// Sources held because their sink hit `forward_hold_cap`: the source's
    /// `Recv` is not armed (`arm_recv`). Nothing reports the sink draining,
    /// so the loop keeps the list and `drain_forward_resumes` resumes each
    /// source once its sink has.
    pub(crate) forward_resume: Vec<u32>,
    /// Membership flag for `forward_resume` (no duplicate entries).
    pub(crate) forward_resume_flag: Vec<bool>,
    /// Per connection index: is a [`RecvHalf`](crate::RecvHalf) currently out?
    pub(crate) recv_half_taken: Vec<bool>,
    /// Per connection index: is a [`SendHalf`](crate::SendHalf) currently out?
    /// The write-side twin of `recv_half_taken`; see the io_uring driver.
    pub(crate) send_half_taken: Vec<bool>,
    /// Queued sends allowed on a sink before its source stops reading, and,
    /// on `UringBackend`, the send slab entries at which a connection that
    /// used `forward_recv_buf` stops receiving while the slab is over half
    /// used (`Config::forward_hold_cap`).
    pub(crate) forward_hold_cap: usize,
    /// Results of bounded (`send_backpressured`) sends, in completion order
    /// and keyed by the id the submitting future holds. Not per-connection:
    /// a [`SendId`] is unique on the worker, and the consumer
    /// (`Executor::complete_send`) looks entries up by id.
    ///
    /// Produced here by [`Driver::complete_send`] (`Ok(len)` when the
    /// backend reports the entry's last byte written) and
    /// [`Driver::clear_pending_sends`] and [`Driver::fail_in_flight_sends`]
    /// (`Err` when the entry is discarded); drained by the event loop's
    /// `drain_send_completions`. The driver never touches the `Executor`
    /// itself.
    pub(crate) settled_sends: VecDeque<(SendId, io::Result<u32>)>,
    /// Awaited sends queued or in flight on a connection whose send waited
    /// for room (`mark_stopped`), for the event loop to mark in the
    /// executor's completion table before it next polls a task
    /// (`SendCompletion::waited_for_room`).
    pub(crate) room_waited_sends: Vec<SendId>,
    /// Set whenever a copy-pool permit goes back to the pool, so the event
    /// loop can call `Executor::wake_send_capacity` once per iteration
    /// instead of once per released permit. The event loop clears it.
    pub(crate) capacity_released: bool,
    /// Keep each connection's `room_waited` and `send_waited`, and set
    /// `capacity_released` when a connection's queue drains: the worker's
    /// order is `SendAdmissionOrder::Budget`, which reads them
    /// (`send_idle`). Off under `Strict`.
    pub(crate) track_room_waits: bool,
    /// Bound UDP sockets (one per `config.udp_bind` address).
    pub(crate) udp_sockets: Vec<UdpSocketState>,
    /// Whether UDP GRO was requested; when set, each receive asks for the
    /// `UDP_GRO` segment size (Linux only).
    pub(crate) udp_gro: bool,
    /// Per-socket provided buffer rings for multishot UDP `recvmsg` on
    /// `UringBackend`. Declared after `backend` so `backend` drops and closes
    /// the io_uring fd before these rings are unmapped.
    #[cfg(uring_engine_only)]
    pub(crate) udp_provided_bufs: Vec<crate::backend::ProvidedBufRing>,
    /// `(udp_index, bid)` pairs queued for return to their provided buffer
    /// rings before the next backend wait.
    #[cfg(uring_engine_only)]
    pub(crate) udp_pending_replenish: Vec<(u32, u16)>,
    /// UDP socket indices whose multishot receive ended with `ENOBUFS` and
    /// wait for a buffer to return before re-arming.
    #[cfg(uring_engine_only)]
    pub(crate) udp_awaiting_buffers: Vec<u32>,
    /// Timestamp captured once at the start of each completion batch for
    /// `UdpRecvHalf::recv_batch_timed`.
    #[cfg(uring_engine_only)]
    pub(crate) udp_batch_recv_at: std::time::Instant,

    // ── Disk I/O pool state ─────────���───────────────────────────────
    /// Disk I/O response channel (worker-local receive end).
    pub(crate) disk_io_rx: Option<crossbeam_channel::Receiver<crate::disk_io_pool::DiskIoResponse>>,
    /// Disk I/O response channel (worker-local send end, passed into requests).
    pub(crate) disk_io_tx: Option<crossbeam_channel::Sender<crate::disk_io_pool::DiskIoResponse>>,
    /// Shared disk I/O pool.
    pub(crate) disk_io_pool: Option<Arc<DiskIoPool>>,
    /// Keys of operations submitted to the disk-I/O pool whose response has
    /// not been drained yet.
    pub(crate) disk_io_in_flight:
        std::collections::HashMap<crate::runtime::DiskIoKey, crate::disk_io_pool::PoolSubsystem>,
    /// Entries of `disk_io_in_flight` per subsystem, indexed by
    /// `PoolSubsystem`.
    pub(crate) disk_io_counts: [u16; 2],
    /// Each subsystem's `max_commands_in_flight`, indexed by `PoolSubsystem`;
    /// `None` when it is not configured. A submit at the bound fails.
    pub(crate) disk_io_limits: [Option<u16>; 2],
    /// The keys in `disk_io_in_flight` whose request reads or writes through
    /// a buffer address: `fs::read_into` and `fs::write_from`. Worker exit
    /// waits for these.
    pub(crate) disk_io_borrowing: std::collections::HashSet<crate::runtime::DiskIoKey>,
    /// The fs writes per file, and the fsyncs held until the writes submitted
    /// before them complete (#905). A held fsync is in `disk_io_in_flight`; at
    /// worker exit it is dropped with the driver, unsent.
    pub(crate) write_orders: crate::disk_order::WriteOrders<HeldFsync>,
    /// Set by [`drain_disk_io_at_exit`](Self::drain_disk_io_at_exit) when an
    /// operation was still running at its bound. A pool thread can still use
    /// the operation's buffer, so the worker leaks its event loop (#856).
    pub(crate) disk_io_outstanding: bool,
    /// The disk-I/O key of each `Read`, `Write`, or `Fsync` in flight on the
    /// backend ([`UD_DISK`]), and the file it runs on, indexed by the slot its
    /// `user_data` carries: a key is a full `u64` and does not fit beside
    /// the tag. `disk_slots_free` lists the empty slots.
    pub(crate) disk_slots: Vec<Option<(crate::runtime::DiskIoKey, BackendFd)>>,
    pub(crate) disk_slots_free: Vec<u32>,
    /// In-flight fs metadata operations (`UD_FS_META`) on `UringBackend`,
    /// indexed by the slot carried in `user_data`.
    #[cfg(uring_engine_only)]
    pub(crate) fs_meta_slots: Vec<Option<InFlightFsMeta>>,
    #[cfg(uring_engine_only)]
    pub(crate) fs_meta_slots_free: Vec<u32>,
    /// Backend file descriptors whose `Op::Close` is deferred until held
    /// `Op::Fsync`s in `write_orders` for that file have been submitted.
    #[cfg(uring_engine_only)]
    pub(crate) deferred_file_closes:
        std::collections::HashMap<crate::disk_order::OrderKey, BackendFd>,
    /// Whether the backend can run file operations (`Caps::FILE_OPS`); when
    /// set, each opened file is offered to it.
    pub(crate) backend_files: bool,
    /// `Config::defer_recv_arm`, where the backend supports it
    /// (`Caps::DEFER_RECV_ARM`).
    pub(crate) defer_recv_arm: bool,
    /// Receives `arm_reader` deferred under `defer_recv_arm`, as
    /// `(conn_index, generation, need)`. The event loop arms them after its
    /// next wait, or before it when the wait would block
    /// (`AsyncEventLoop::arm_deferred_recvs`).
    pub(crate) deferred_recv_arms: Vec<(u32, u32, Option<usize>)>,

    // ── Filesystem file management ──────────────────────────────────
    /// Filesystem file table (allocates file slots and generations).
    pub(crate) fs_files: Option<crate::fs::FsFileTable>,
    /// Filesystem fds, indexed by file slot. Each operation queued on the
    /// disk-I/O pool holds a clone, so closing a file leaves its fd open until
    /// those operations finish.
    pub(crate) fs_fds: Vec<Option<Arc<OwnedFd>>>,
    /// Per fs file slot: the backend's descriptor for a duplicate of the
    /// file's fd, when the backend runs the file's reads and writes
    /// (`CompletionBackend::file_ops`).
    pub(crate) fs_backend_fds: Vec<Option<BackendFd>>,
    /// Pending opens of fs and direct I/O files: maps disk-I/O key → (kind,
    /// file_index). On completion, the opened fd (`DiskIoResponse::opened`)
    /// is stored in the kind's fd vector (`fs_fds` or `direct_io_fds`). On
    /// failure, the file slot is released. If the open was abandoned
    /// (`Executor::take_abandoned_open` returns true), the fd is dropped and
    /// the slot released instead.
    pub(crate) pending_fs_opens:
        std::collections::HashMap<crate::runtime::DiskIoKey, (crate::fs::FileKind, u16)>,

    // ── Direct I/O file management ──────────────────────────────────
    /// Direct I/O file table, in the same form as `fs_files`.
    pub(crate) direct_io_files: Option<crate::fs::FsFileTable>,
    /// Direct I/O fds, indexed by file slot, shared with queued pool
    /// operations as `fs_fds` is.
    pub(crate) direct_io_fds: Vec<Option<Arc<OwnedFd>>>,
    /// As `fs_backend_fds`, for direct I/O files.
    pub(crate) direct_io_backend_fds: Vec<Option<BackendFd>>,

    // ── NVMe passthrough management (`UringBackend`) ────────────────
    /// NVMe device table (allocates device slots and generations).
    #[cfg(uring_engine_only)]
    pub(crate) nvme_devices: Option<crate::nvme::NvmeDeviceTable>,
    /// Per NVMe device slot: the backend descriptor registered with
    /// `UringBackend`, kept until `UD_NVME_CLOSE` completes so in-flight
    /// commands can still be cancelled after `close_nvme_device`.
    #[cfg(uring_engine_only)]
    pub(crate) nvme_backend_fds: Vec<Option<BackendFd>>,
    /// Slab tracking in-flight NVMe commands (`UD_NVME`).
    #[cfg(uring_engine_only)]
    pub(crate) nvme_cmd_slab: Option<crate::nvme::NvmeCmdSlab>,
    /// Wrapping sequence number mixed into `UD_NVME` payloads so a reused
    /// slab slot's `user_data` never matches a stale completion.
    #[cfg(uring_engine_only)]
    pub(crate) nvme_op_seq: u16,
}

impl Driver {
    /// At worker exit: first cancel, where the backend can, and wait for the
    /// reads and writes in flight on the backend (`drain_backend_disk_at_exit`,
    /// up to its own bound). Then
    /// tell the disk-I/O pool to answer the requests it has
    /// not started with `-ECANCELED`, then wait up to [`DISK_IO_EXIT_BOUND`]
    /// for the started ones that use a caller's buffer (`disk_io_borrowing`).
    /// Any other request uses only memory its closure owns, which outlives
    /// the worker. Responses are dropped: no task is polled again. Sets
    /// `disk_io_outstanding` if one is still running at the bound.
    pub(crate) fn drain_disk_io_at_exit(&mut self) {
        self.drain_backend_disk_at_exit();
        let Some(pool) = self.disk_io_pool.as_ref() else {
            return;
        };
        let mut wait: std::collections::HashSet<crate::runtime::DiskIoKey> = {
            let mut state = pool.state.lock().unwrap_or_else(|e| e.into_inner());
            state.abandon = true;
            state
                .running
                .iter()
                .filter(|key| self.disk_io_borrowing.contains(key))
                .copied()
                .collect()
        };
        if let Some(rx) = self.disk_io_rx.as_ref() {
            let deadline = std::time::Instant::now() + DISK_IO_EXIT_BOUND;
            while !wait.is_empty() {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                match rx.recv_timeout(left) {
                    Ok(response) => {
                        wait.remove(&response.key);
                    }
                    Err(_) => break,
                }
            }
        }
        self.disk_io_outstanding |= !wait.is_empty();
    }

    /// Whether any NVMe command is still in flight on `UringBackend`.
    #[inline]
    fn has_nvme_in_flight(&self) -> bool {
        #[cfg(uring_engine_only)]
        {
            self.nvme_cmd_slab
                .as_ref()
                .is_some_and(|s| s.has_in_flight())
        }
        #[cfg(not(uring_engine_only))]
        {
            false
        }
    }

    /// At worker exit: cancel the backend's reads, writes and NVMe commands in
    /// flight ([`UD_DISK`], `UD_NVME`) where it can (`Caps::CANCEL`), then wait
    /// for them, since they use a caller's buffer, until none is left or
    /// [`DISK_IO_EXIT_BOUND`] has passed. Every other completion that
    /// arrives meanwhile is dropped: no task is polled again. Sets
    /// `disk_io_outstanding` if one is still running.
    fn drain_backend_disk_at_exit(&mut self) {
        if self.backend.caps().contains(Caps::CANCEL) {
            let in_flight: Vec<(u32, BackendFd)> = self
                .disk_slots
                .iter()
                .enumerate()
                .filter_map(|(slot, d)| d.map(|(_, fd)| (slot as u32, fd)))
                .collect();
            for (slot, fd) in in_flight {
                self.cancel_disk_slot(slot, fd);
            }
            #[cfg(uring_engine_only)]
            if let Some(slab) = self.nvme_cmd_slab.as_ref() {
                let nvme_in_flight: Vec<(BackendFd, u64)> = slab
                    .in_flight_entries()
                    .filter_map(|(dev_idx, ud)| {
                        self.nvme_backend_fds
                            .get(dev_idx as usize)
                            .and_then(|f| *f)
                            .map(|fd| (fd, ud))
                    })
                    .collect();
                for (fd, target) in nvme_in_flight {
                    // SAFETY: the operation names no memory.
                    let _ = unsafe {
                        self.backend
                            .submit(Op::Cancel { fd, target }, encode_user_data(UD_CANCEL, 0, 0))
                    };
                }
            }
        }
        let deadline = std::time::Instant::now() + DISK_IO_EXIT_BOUND;
        let mut done = Vec::new();
        while self.disk_slots_free.len() < self.disk_slots.len() || self.has_nvme_in_flight() {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            done.clear();
            let wait_res = self.backend.wait(&mut done, Some(left));
            for c in &done {
                let (tag, _, slot) = decode_user_data(c.user_data);
                if tag == UD_DISK
                    && let Some(key) = self.take_disk_slot(slot)
                {
                    self.disk_io_borrowing.remove(&key);
                    self.disk_io_in_flight.remove(&key);
                }
                #[cfg(uring_engine_only)]
                if tag == UD_FS_META {
                    self.discard_fs_meta_at_exit(slot, c.result);
                }
                #[cfg(uring_engine_only)]
                if tag == UD_NVME {
                    let slab_idx = (slot & 0xFFFF) as u16;
                    if let Some(slab) = self.nvme_cmd_slab.as_mut()
                        && slab.key_for(slab_idx, c.user_data).is_some()
                    {
                        let device_index = slab.release(slab_idx);
                        if let Some(devices) = self.nvme_devices.as_mut()
                            && let Some(dev) = devices.get_mut(device_index)
                        {
                            dev.in_flight = dev.in_flight.saturating_sub(1);
                        }
                    }
                }
                #[cfg(uring_engine_only)]
                if tag == UD_NVME_CLOSE {
                    let idx = slot as u16;
                    if let Some(s) = self.nvme_backend_fds.get_mut(idx as usize) {
                        *s = None;
                    }
                    if let Some(devices) = self.nvme_devices.as_mut() {
                        devices.release(idx);
                    }
                }
            }
            if wait_res.is_err() {
                break;
            }
        }
        self.disk_io_outstanding |=
            self.disk_slots_free.len() < self.disk_slots.len() || self.has_nvme_in_flight();
    }

    /// Reclaim any `UD_FS_META` completions in `done`, closing fds installed by
    /// `Op::OpenAt` so exit and error paths that drop a completion batch never
    /// leak them.
    #[cfg(uring_engine_only)]
    pub(crate) fn discard_fs_meta_completions(
        &mut self,
        done: &[crate::backend::completion_backend::Completion],
    ) {
        for c in done {
            let (tag, _, slot) = decode_user_data(c.user_data);
            if tag == UD_FS_META {
                self.discard_fs_meta_at_exit(slot, c.result);
            }
        }
    }

    /// Reclaim a completed `UD_FS_META` slot at worker exit, closing any fd
    /// installed by an `Op::OpenAt` so nothing leaks.
    #[cfg(uring_engine_only)]
    pub(crate) fn discard_fs_meta_at_exit(&mut self, slot: u32, result: i32) {
        let Some(meta) = self
            .fs_meta_slots
            .get_mut(slot as usize)
            .and_then(Option::take)
        else {
            return;
        };
        self.fs_meta_slots_free.push(slot);
        if matches!(meta.op, FsMetaOp::Open { .. }) && result >= 0 {
            // SAFETY: `Op::OpenAt` installed this fresh process fd and the
            // worker is exiting so no task will take ownership.
            unsafe {
                libc::close(result);
            }
        }
        if let Some(subsystem) = self.disk_io_in_flight.remove(&meta.key) {
            self.disk_io_counts[subsystem as usize] -= 1;
        }
        meta.reclaim();
    }

    /// Submit a one-shot `POLLIN` poll on a child's `pidfd` via `UringBackend`.
    #[cfg(uring_engine_only)]
    pub(crate) fn submit_pidfd_poll(
        &mut self,
        pidfd: std::os::fd::RawFd,
        seq: u32,
    ) -> io::Result<()> {
        let ud = encode_user_data(UD_PIDFD, 0, seq);
        // SAFETY: names no memory; `Child` keeps `pidfd` open.
        unsafe { self.backend.submit(Op::PidfdPoll { pidfd }, ud) }
    }

    /// Best-effort cancel of an in-flight `PidfdPoll` for `seq`.
    #[cfg(uring_engine_only)]
    pub(crate) fn cancel_pidfd_poll(&mut self, seq: u32) {
        let target = encode_user_data(UD_PIDFD, 0, seq);
        // SAFETY: names no memory.
        let _ = unsafe {
            self.backend.submit(
                Op::CancelPidfd { target },
                encode_user_data(UD_CANCEL, 0, 0),
            )
        };
    }

    /// Free `disk_slots[slot]` and return the key it held.
    pub(crate) fn take_disk_slot(&mut self, slot: u32) -> Option<crate::runtime::DiskIoKey> {
        let (key, _) = self.disk_slots.get_mut(slot as usize)?.take()?;
        self.disk_slots_free.push(slot);
        Some(key)
    }

    /// Ask the backend to end the file operation `key` early, when it runs
    /// there and the backend can cancel (`Caps::CANCEL`). Its completion
    /// still arrives, with `-ECANCELED` or its own result. For a future
    /// dropped before its operation completed (`fs::park_buffer`).
    pub(crate) fn cancel_backend_disk(&mut self, key: crate::runtime::DiskIoKey) {
        if !self.backend.caps().contains(Caps::CANCEL) {
            return;
        }
        if let Some((slot, fd)) = self
            .disk_slots
            .iter()
            .enumerate()
            .find_map(|(slot, d)| d.filter(|(k, _)| *k == key).map(|(_, fd)| (slot, fd)))
        {
            self.cancel_disk_slot(slot as u32, fd);
        } else {
            #[cfg(uring_engine_only)]
            if let Some((device_index, target)) = self
                .nvme_cmd_slab
                .as_ref()
                .and_then(|slab| slab.find_by_key(key))
                && let Some(fd) = self
                    .nvme_backend_fds
                    .get(device_index as usize)
                    .and_then(|f| *f)
            {
                // SAFETY: the operation names no memory.
                let _ = unsafe {
                    self.backend
                        .submit(Op::Cancel { fd, target }, encode_user_data(UD_CANCEL, 0, 0))
                };
            }
        }
    }

    /// Submit a `Cancel` of the file operation in `disk_slots[slot]`, on `fd`.
    fn cancel_disk_slot(&mut self, slot: u32, fd: BackendFd) {
        let target = encode_user_data(UD_DISK, 0, slot);
        // SAFETY: the operation names no memory.
        let _ = unsafe {
            self.backend
                .submit(Op::Cancel { fd, target }, encode_user_data(UD_CANCEL, 0, 0))
        };
    }

    /// Register and unregister the regions other threads asked for
    /// (`Runtime::register_region`) with the backend's ring, and acknowledge
    /// each.
    #[cfg(any(
        uring_engine_only,
        all(target_os = "hermit", feature = "ringkern-backend")
    ))]
    pub(crate) fn drain_region_control(&mut self) {
        use crate::region_registry::RegionControlMsg;
        let Some(rx) = self.region_rx.take() else {
            return;
        };
        while let Ok(msg) = rx.try_recv() {
            match msg {
                RegionControlMsg::Register { slot, region, ack } => {
                    let _ = ack.send(self.backend.register_region(slot, &region));
                }
                #[cfg(uring_engine_only)]
                RegionControlMsg::Unregister { slot, ack } => {
                    let _ = ack.send(self.backend.unregister_region(slot));
                }
                #[cfg(uring_engine_only)]
                RegionControlMsg::Release { slot, ack } => {
                    let _ = ack.send(self.backend.release_region(slot));
                }
                #[cfg(all(target_os = "hermit", feature = "ringkern-backend"))]
                RegionControlMsg::Unregister { slot, ack }
                | RegionControlMsg::Release { slot, ack } => {
                    self.backend.unregister_region(slot);
                    let _ = ack.send(Ok(()));
                }
            }
        }
        self.region_rx = Some(rx);
    }

    /// Whether `idx`'s stream is registered with the backend.
    pub(crate) fn has_stream(&self, idx: usize) -> bool {
        self.backend_conns[idx].fd.is_some()
    }

    /// Arm UDP socket `idx`'s receive (`RecvMsgMulti` on `UringBackend`,
    /// `RecvFrom` elsewhere), unless one is already in flight.
    pub(crate) fn arm_udp_recv(&mut self, idx: usize) {
        if idx >= self.udp_sockets.len() || self.udp_sockets[idx].armed {
            return;
        }
        #[cfg(uring_engine_only)]
        let op = {
            let bgid = self.udp_provided_bufs[idx].bgid();
            // Reset msg_namelen in case the kernel cleared it during teardown.
            self.udp_sockets[idx].recv_msghdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as u32;
            let u = &self.udp_sockets[idx];
            Op::RecvMsgMulti {
                fd: u.fd,
                msg: (&*u.recv_msghdr as *const libc::msghdr).cast::<libc::c_void>(),
                buf_group: bgid,
            }
        };
        #[cfg(not(uring_engine_only))]
        let op = {
            let gro = self.udp_gro;
            let u = &mut self.udp_sockets[idx];
            Op::RecvFrom {
                fd: u.fd,
                buf: u.buf.as_mut_ptr(),
                len: u.buf.len() as u32,
                addr: &mut *u.addr,
                segment: if gro {
                    &mut *u.segment
                } else {
                    std::ptr::null_mut()
                },
            }
        };
        // SAFETY: the buffers / `recv_msghdr` are boxed in `udp_sockets`,
        // which keeps them until the worker exits, and `Driver::drop` drains
        // the backend before they drop (or leaks them if drain timed out).
        match unsafe {
            self.backend
                .submit(op, encode_user_data(UD_UDP_RECV, 0, idx as u32))
        } {
            Ok(()) => self.udp_sockets[idx].armed = true,
            Err(e) => {
                self.udp_sockets[idx].retry_at = Some(std::time::Instant::now() + UDP_RECV_RETRY);
                if self.udp_log_due(idx) {
                    log::warn!("UDP socket {idx}: receive not armed: {e}");
                }
            }
        }
    }

    /// Handle the end of UDP socket `idx`'s multishot receive on `UringBackend`.
    #[cfg(uring_engine_only)]
    pub(crate) fn on_udp_recv_ended(&mut self, idx: usize, errno: i32) {
        use crate::backend::udp_drain::{DrainAction, udp_drain_action};
        match errno {
            libc::ECANCELED | libc::EBADF => {}
            0 => {
                if let Some(sock) = self.udp_sockets.get_mut(idx) {
                    sock.errors = 0;
                }
                self.arm_udp_recv(idx);
            }
            libc::ENOBUFS => {
                crate::metrics::POOL.increment(crate::metrics::pool::BUFFER_RING_EMPTY);
                self.udp_awaiting_buffers.push(idx as u32);
            }
            _ => {
                if idx >= self.udp_sockets.len() {
                    return;
                }
                let e = io::Error::from_raw_os_error(errno);
                let errors = self.udp_sockets[idx].errors;
                match udp_drain_action(&e, errors) {
                    DrainAction::Retry | DrainAction::Skip => {
                        self.udp_sockets[idx].errors = errors + 1;
                        self.arm_udp_recv(idx);
                    }
                    DrainAction::Stop => {
                        self.udp_sockets[idx].errors = 0;
                        self.udp_sockets[idx].retry_at =
                            Some(std::time::Instant::now() + UDP_RECV_RETRY);
                        if self.udp_log_due(idx) {
                            log::warn!(
                                "udp socket {idx}: receive ended, next receive in {} ms: {e}",
                                UDP_RECV_RETRY.as_millis()
                            );
                        }
                        crate::metrics::UDP.increment(crate::metrics::udp::RECV_DELAYED);
                    }
                }
            }
        }
    }

    /// Return consumed UDP buffers to their provided buffer rings, and re-arm
    /// any socket waiting for a buffer once its ring has one free.
    #[cfg(uring_engine_only)]
    pub(crate) fn return_udp_buffers(&mut self) {
        for (udp_index, bid) in self.udp_pending_replenish.drain(..) {
            self.udp_provided_bufs[udp_index as usize].replenish_batch(&[bid]);
        }
        let mut awaiting = std::mem::take(&mut self.udp_awaiting_buffers);
        awaiting.retain(|&udp_index| {
            let free = self.udp_provided_bufs[udp_index as usize].free() > 0;
            if free {
                self.arm_udp_recv(udp_index as usize);
            }
            !free
        });
        awaiting.append(&mut self.udp_awaiting_buffers);
        self.udp_awaiting_buffers = awaiting;
    }

    /// Record the errno of a UDP send that failed in its completion, unless
    /// an earlier failure on the socket has not been reported yet.
    #[cfg(uring_engine_only)]
    pub(crate) fn store_udp_send_error(&mut self, udp_index: u32, errno: i32) {
        if let Some(sock) = self.udp_sockets.get_mut(udp_index as usize)
            && sock.send_error.is_none()
        {
            sock.send_error = Some(errno);
        }
    }

    /// Take the error [`store_udp_send_error`](Self::store_udp_send_error)
    /// recorded on socket `udp_index`.
    #[cfg(uring_engine_only)]
    pub(crate) fn take_udp_send_error(&mut self, udp_index: u32) -> Option<io::Error> {
        self.udp_sockets
            .get_mut(udp_index as usize)?
            .send_error
            .take()
            .map(io::Error::from_raw_os_error)
    }

    /// Whether any UDP socket has an async send currently in flight.
    #[cfg(uring_engine_only)]
    pub(crate) fn udp_sends_in_flight(&self) -> bool {
        self.udp_sockets.iter().any(|s| s.sends_in_flight() > 0)
    }

    /// Send a UDP datagram asynchronously through the send copy pool and
    /// `UringBackend`, with optional `UDP_SEGMENT` GSO segmentation.
    #[cfg(uring_engine_only)]
    pub(crate) fn udp_send_to(
        &mut self,
        udp_index: u32,
        peer: SocketAddr,
        data: &[u8],
        gso_segment_size: Option<u16>,
    ) -> Result<(), crate::error::UdpSendError> {
        let idx = udp_index as usize;
        if idx >= self.udp_sockets.len() {
            return Err(crate::error::UdpSendError::Io(io::Error::other(
                "invalid UDP socket index",
            )));
        }

        if let Some(err) = self.take_udp_send_error(udp_index) {
            return Err(crate::error::UdpSendError::Io(err));
        }

        if data.len() > udp_max_payload(&peer) {
            return Err(crate::error::UdpSendError::Io(
                io::Error::from_raw_os_error(libc::EMSGSIZE),
            ));
        }

        let slot_size = self.send_copy_pool.slot_size() as usize;
        if data.len() > slot_size {
            return Err(crate::error::UdpSendError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "datagram size {} exceeds send_copy_slot_size {}",
                    data.len(),
                    slot_size
                ),
            )));
        }
        if let Some(seg) = gso_segment_size
            && (seg == 0 || (seg as usize) > data.len())
        {
            return Err(crate::error::UdpSendError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "GSO segment size {} invalid for {}-byte buffer",
                    seg,
                    data.len()
                ),
            )));
        }

        let slot_idx = self.udp_sockets[idx]
            .send_freelist
            .pop()
            .ok_or(crate::error::UdpSendError::PoolExhausted)?;

        let owner = crate::buffer::send_copy::SlotOwner::NONE;
        let (pool_slot, ptr, len) = match self.send_copy_pool.copy_in(owner, data) {
            Some(v) => v,
            None => {
                self.udp_sockets[idx].send_freelist.push(slot_idx);
                return Err(crate::error::UdpSendError::PoolExhausted);
            }
        };

        let fd = self.udp_sockets[idx].fd;
        let to_connected_peer = self.udp_sockets[idx].peer.is_some_and(|p| p == peer);
        let use_send_fast_path = gso_segment_size.is_none() && to_connected_peer;

        let slot = &mut self.udp_sockets[idx].send_slots[slot_idx as usize];
        slot.resent = false;
        slot.to_connected_peer = to_connected_peer;
        slot.fast_path = use_send_fast_path;

        let payload = encode_udp_send_payload(slot_idx, pool_slot);
        let ud = encode_user_data(UD_UDP_SEND, udp_index, payload);

        let op = if use_send_fast_path {
            slot.fast_buf = (ptr as usize, len);
            Op::SendDatagram { fd, buf: ptr, len }
        } else {
            let addr_len = crate::backend::socket_addr_to_sockaddr(peer, &mut slot.send_addr);
            slot.send_iov.iov_base = ptr as *mut libc::c_void;
            slot.send_iov.iov_len = len as usize;
            slot.send_msghdr.msg_namelen = addr_len;
            if let Some(seg_size) = gso_segment_size {
                let cmsg_total = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) };
                debug_assert!(
                    (cmsg_total as usize) <= UDP_GSO_CMSG_LEN,
                    "UDP_GSO_CMSG_LEN too small for cmsg_space"
                );
                let buf = slot.send_cmsg_buf.as_mut_ptr();
                // SAFETY: `slot.send_cmsg_buf` is boxed in `UdpSendSlot` and
                // stays valid until the send completion arrives.
                unsafe {
                    std::ptr::write_bytes(buf, 0, UDP_GSO_CMSG_LEN);
                    slot.send_msghdr.msg_control = buf as *mut libc::c_void;
                    slot.send_msghdr.msg_controllen = cmsg_total as _;
                    let cmsg = libc::CMSG_FIRSTHDR(&*slot.send_msghdr);
                    (*cmsg).cmsg_level = libc::IPPROTO_UDP;
                    (*cmsg).cmsg_type = libc::UDP_SEGMENT;
                    (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
                    let data_ptr = libc::CMSG_DATA(cmsg) as *mut u16;
                    std::ptr::write_unaligned(data_ptr, seg_size);
                }
            } else {
                slot.send_msghdr.msg_controllen = 0;
            }
            Op::SendMsgDatagram {
                fd,
                msg: (&*slot.send_msghdr as *const libc::msghdr).cast::<libc::c_void>(),
            }
        };

        // SAFETY: `pool_slot` and `slot` remain pinned and untouched until the
        // `UD_UDP_SEND` completion arrives (or `Driver::drop` drains/leaks).
        match unsafe { self.backend.submit(op, ud) } {
            Ok(()) => Ok(()),
            Err(_) => {
                self.send_copy_pool.release(pool_slot);
                self.udp_sockets[idx].send_freelist.push(slot_idx);
                Err(crate::error::UdpSendError::SubmissionQueueFull)
            }
        }
    }

    /// Whether a failed receive on UDP socket `idx` should be logged: at
    /// most one line per [`UDP_LOG_INTERVAL`] per socket, since a socket
    /// failing on every receive fails every [`UDP_RECV_RETRY`].
    pub(crate) fn udp_log_due(&mut self, idx: usize) -> bool {
        let now = std::time::Instant::now();
        let u = &mut self.udp_sockets[idx];
        if u.logged_at.is_some_and(|at| now < at + UDP_LOG_INTERVAL) {
            return false;
        }
        u.logged_at = Some(now);
        true
    }

    /// Arm UDP socket `idx`'s next `RecvFrom` at `at` instead of now.
    #[cfg(not(uring_engine_only))]
    pub(crate) fn retry_udp_recv_at(&mut self, idx: usize, at: std::time::Instant) {
        self.udp_sockets[idx].retry_at = Some(at);
    }

    /// The earliest `retry_udp_recv_at` time, which bounds the wait.
    #[inline]
    pub(crate) fn next_udp_retry(&self) -> Option<std::time::Instant> {
        self.udp_sockets.iter().filter_map(|u| u.retry_at).min()
    }

    /// Arm the receive (`RecvMsgMulti` on `UringBackend`, `RecvFrom`
    /// elsewhere) of each UDP socket whose retry time is at or before `now`.
    pub(crate) fn arm_due_udp_recvs(&mut self, now: std::time::Instant) {
        for idx in 0..self.udp_sockets.len() {
            if self.udp_sockets[idx].retry_at.is_some_and(|at| at <= now) {
                self.udp_sockets[idx].retry_at = None;
                self.arm_udp_recv(idx);
            }
        }
    }

    /// UDP socket `idx`'s `RecvFrom` completed with `result`: the datagram,
    /// its source and its GRO segment size, or `None` after an error or
    /// for a source address of an unknown family. Leaves the socket
    /// unarmed.
    #[cfg(not(uring_engine_only))]
    pub(crate) fn take_udp_datagram(
        &mut self,
        idx: usize,
        result: i32,
    ) -> Option<(Vec<u8>, SocketAddr, u16)> {
        let u = &mut self.udp_sockets[idx];
        u.armed = false;
        if result < 0 {
            return None;
        }
        let len = match i32::from(u.addr.ss_family) {
            libc::AF_INET => std::mem::size_of::<libc::sockaddr_in>(),
            libc::AF_INET6 => std::mem::size_of::<libc::sockaddr_in6>(),
            _ => return None,
        };
        let peer = crate::backend::sockaddr_to_socket_addr(&u.addr, len as libc::socklen_t)?;
        let segment = if self.udp_gro { *u.segment } else { 0 };
        Some((u.buf[..result as usize].to_vec(), peer, segment))
    }

    /// Close the UDP sockets at exit: no task receives or sends on them
    /// again, and the port is free once the backend runs the `Close`s.
    pub(crate) fn close_udp_sockets(&mut self) {
        for u in &self.udp_sockets {
            // SAFETY: the operation names no memory.
            let _ = unsafe {
                self.backend.submit(
                    Op::Close {
                        fd: u.fd,
                        reset: false,
                    },
                    encode_user_data(UD_FILE_CLOSE, 0, 0),
                )
            };
        }
    }

    /// Offer the file `(kind, index)`, whose open returned `fd`, to the
    /// backend, which runs its reads and writes when it can
    /// (`CompletionBackend::file_ops`). It takes a duplicate: `fd` stays the
    /// driver's, for the operations the disk-I/O pool runs.
    pub(crate) fn offer_file_to_backend(
        &mut self,
        kind: crate::fs::FileKind,
        index: u16,
        fd: &OwnedFd,
    ) -> io::Result<()> {
        if !self.backend_files {
            return Ok(());
        }
        // `dup`, not `OwnedFd::try_clone`: Hermit's `fcntl` has no
        // `F_DUPFD_CLOEXEC`. `dup` leaves `FD_CLOEXEC` clear, which matters
        // only where a process can spawn children: `Caps::FILE_OPS` is set on
        // Hermit, and by `UringBackend` on Linux; in that build the driver
        // takes the duplicate with `F_DUPFD_CLOEXEC`.
        #[cfg(not(uring_engine_only))]
        // SAFETY: `fd` is open for the call.
        let raw = unsafe { libc::dup(std::os::fd::AsRawFd::as_raw_fd(fd)) };
        #[cfg(uring_engine_only)]
        // SAFETY: `fd` is open for the call.
        let raw = unsafe {
            libc::fcntl(
                std::os::fd::AsRawFd::as_raw_fd(fd),
                libc::F_DUPFD_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dup` or `fcntl` returned a new descriptor that nothing
        // else owns.
        let dup = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) };
        let mio_fd = self.backend.register(dup, FdKind::File)?;
        if !self.backend.file_ops(mio_fd) {
            // SAFETY: the operation names no memory.
            let _ = unsafe {
                self.backend.submit(
                    Op::Close {
                        fd: mio_fd,
                        reset: false,
                    },
                    encode_user_data(UD_FILE_CLOSE, 0, 0),
                )
            };
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "backend does not support file operations for this descriptor",
            ));
        }
        let fds = match kind {
            crate::fs::FileKind::Fs => &mut self.fs_backend_fds,
            crate::fs::FileKind::DirectIo => &mut self.direct_io_backend_fds,
        };
        fds[index as usize] = Some(mio_fd);
        Ok(())
    }

    /// Bytes the connection holds that no consumer has taken: the
    /// accumulator, and the bytes an armed `Recv`'s buffer holds
    /// (`BackendConn::held`). The arrival log takes the first unread stream offset as
    /// `delivered - recv_buffered`.
    pub(crate) fn recv_buffered(&self, conn_index: u32) -> usize {
        self.accumulators.len(conn_index) + self.backend_conns[conn_index as usize].held
    }

    /// Bytes a consumer can take now: the accumulator, without the bytes an
    /// armed `Recv`'s buffer holds (`BackendConn::held`).
    pub(crate) fn recv_readable(&self, conn_index: u32) -> usize {
        self.accumulators.len(conn_index)
    }

    /// Record `n` bytes delivered to the connection in the current batch.
    /// Runs before the bytes are placed anywhere.
    pub(crate) fn record_arrival(&mut self, conn_index: u32, n: usize) {
        if n == 0 {
            return;
        }
        self.arrival_trim_if_due(conn_index);
        self.arrival_add(conn_index, n);
    }

    /// Step 1 of a record: trim the arrival log if it is due, using the
    /// current `delivered` and `recv_buffered`.
    pub(crate) fn arrival_trim_if_due(&mut self, conn_index: u32) {
        if self.arrival[conn_index as usize].trim_due() {
            let unread = self.arrival[conn_index as usize]
                .delivered()
                .saturating_sub(self.recv_buffered(conn_index) as u64);
            self.arrival[conn_index as usize].trim(unread);
        }
    }

    /// Start recording a TLS feed: step 1 of a record, then the
    /// `recv_buffered` count the feed's plaintext is measured against.
    pub(crate) fn arrival_feed_start(&mut self, conn_index: u32) -> usize {
        self.arrival_trim_if_due(conn_index);
        self.recv_buffered(conn_index)
    }

    /// Finish recording a TLS feed: add the growth of `recv_buffered` since
    /// [`arrival_feed_start`](Self::arrival_feed_start) returned `before`,
    /// which is the plaintext the feed delivered.
    pub(crate) fn arrival_feed_end(&mut self, conn_index: u32, before: usize) {
        let plaintext = self.recv_buffered(conn_index).saturating_sub(before);
        self.arrival_add(conn_index, plaintext);
    }

    /// Step 2 of a record: add `n` bytes at the current batch's time.
    pub(crate) fn arrival_add(&mut self, conn_index: u32, n: usize) {
        self.arrival[conn_index as usize].add(n as u64, &mut self.recv_batch);
    }

    /// Create a new mio-backed driver.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: &Config,
        accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
        wake_fd: crate::wakeup::WakeFd,
        shutdown_flag: Arc<AtomicBool>,
        resolve_rx: Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
        resolve_tx: Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
        resolver: Option<Arc<crate::resolver::ResolverPool>>,
        spawn_rx: Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
        spawn_tx: Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
        spawner: Option<Arc<crate::spawner::SpawnerPool>>,
        blocking_rx: Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
        blocking_tx: Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
        blocking_pool: Option<Arc<crate::blocking::BlockingPool>>,
        disk_io_rx: Option<crossbeam_channel::Receiver<crate::disk_io_pool::DiskIoResponse>>,
        disk_io_tx: Option<crossbeam_channel::Sender<crate::disk_io_pool::DiskIoResponse>>,
        disk_io_pool: Option<Arc<DiskIoPool>>,
    ) -> Result<Self, crate::error::Error> {
        let max_conn = config.max_connections as usize;
        // Allocate UDP provided buffer rings before `backend` so on any early
        // `?` return `backend` drops (closing the `io_uring` fd before any
        // `RecvMsgMulti` was ever submitted) before these rings are unmapped.
        #[cfg(uring_engine_only)]
        let udp_provided_bufs: Vec<crate::backend::ProvidedBufRing> = (0..config.udp_bind.len())
            .map(|i| {
                crate::backend::ProvidedBufRing::new(
                    config.udp_recv_buffer.bgid + i as u16,
                    config.udp_recv_buffer.ring_size,
                    config.udp_recv_buffer.buffer_size,
                )
            })
            .collect::<io::Result<Vec<_>>>()?;
        #[cfg(uring_engine_only)]
        let (send_copy_pool, mut backend, tls_zc_fixed_buf) = {
            let mut pool;
            let mut send_pool_region = None;
            let mut pool_log_info: Option<(usize, bool, bool, u64)> = None;
            if config.registers_send_pool() {
                let huge = config.tls_send_zc_pool_huge_pages;
                pool = if huge {
                    SendCopyPool::new_huge(config.send_copy_count, config.send_copy_slot_size)
                } else {
                    SendCopyPool::new(config.send_copy_count, config.send_copy_slot_size)
                };
                let mut region = pool.registration_region(huge);
                if huge || config.prefault_buffers {
                    pool.prefault();
                }
                let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap_or_default();
                region.base_pages =
                    crate::backend::uring::fixed_send::in_base_pages_by(&smaps, &region);
                let anon_huge_kib =
                    crate::smaps::anon_huge_kib_in(&smaps, region.ptr() as usize, region.len());
                let modes =
                    crate::backend::uring::fixed_send::allowed().for_region(region.base_pages);
                pool_log_info = Some((region.len(), huge, region.base_pages, anon_huge_kib));
                if modes.multi {
                    send_pool_region = Some(region);
                }
            } else {
                pool = SendCopyPool::new(config.send_copy_count, config.send_copy_slot_size);
                if config.prefault_buffers {
                    pool.prefault();
                } else {
                    pool.no_huge_pages();
                }
            }
            if config.send_admission_order.lets_pass() {
                pool.track_passing();
            }
            let backend = crate::backend::portable::new_backend_with_send_pool(
                config,
                &backend_limits(config),
                send_pool_region.as_ref(),
            )?;
            let tls_zc_fixed_buf = backend.send_pool_slot();
            if let Some((len, huge, base_pages, anon_huge_kib)) = pool_log_info {
                let names = match tls_zc_fixed_buf {
                    Some(slot) => format!("yes, registered buffer {slot}"),
                    None => format!(
                        "no: the probe did not pass a fixed SENDMSG_ZC for {} ({}); the pool is \
                         not registered and runs are sent from plain iovecs",
                        if base_pages {
                            "base pages"
                        } else {
                            "memory not in base pages"
                        },
                        crate::backend::uring::fixed_send::describe(
                            &crate::backend::uring::fixed_send::probe_once().for_region(base_pages)
                        )
                    ),
                };
                let line = format!(
                    "send pool for TLS zero-copy runs: {len} bytes, {} requested, \
                     base_pages={base_pages}, AnonHugePages={anon_huge_kib} kB; runs name the \
                     pool: {names}",
                    if huge { "huge pages" } else { "base pages" },
                );
                if tls_zc_fixed_buf.is_some() {
                    log::info!("{line}");
                } else {
                    log::warn!("{line}");
                }
            }
            (pool, backend, tls_zc_fixed_buf)
        };
        #[cfg(not(uring_engine_only))]
        let mut backend = crate::backend::portable::new_backend(config, &backend_limits(config))?;
        // Wakes from other threads end this worker's `wait` from here on,
        // and one made before now is delivered.
        wake_fd.install(backend.waker());
        let infer_send_waits = !backend.caps().contains(Caps::SEND_WAITED);

        let tls_table = {
            let server_config = config.tls.as_ref().map(|t| t.rustls_config().clone());
            let client_config = config
                .tls_client
                .as_ref()
                .map(|t| t.rustls_config().clone());
            let listener_configs: Vec<_> = config
                .listener_tls
                .iter()
                .map(|slot| slot.as_ref().map(|t| t.rustls_config().clone()))
                .collect();
            // Any per-listener config counts — see the io_uring driver.
            if server_config.is_some()
                || client_config.is_some()
                || listener_configs.iter().any(|c| c.is_some())
            {
                Some(crate::tls::TlsTable::with_listener_configs(
                    config.max_connections,
                    server_config,
                    client_config,
                    listener_configs,
                ))
            } else {
                None
            }
        };

        #[cfg(uring_engine_only)]
        for udp_bufs in &udp_provided_bufs {
            // SAFETY: `udp_provided_bufs` outlives `backend` both on early
            // error (declared before `backend`, with no `RecvMsgMulti` yet
            // submitted) and in `Driver` (declared after `backend`, which
            // drains and unregisters on normal drop or leaks on timeout).
            unsafe {
                backend.register_buf_ring(udp_bufs)?;
            }
        }

        // Bind UDP sockets and register them with the backend.
        //
        // We can't use `std::net::UdpSocket::bind` here because it binds
        // before we get a chance to set `SO_REUSEPORT`, which the io_uring
        // backend already enables and which is required for multi-worker
        // setups (each worker creates its own socket bound to the same
        // address).
        let mut udp_sockets = Vec::with_capacity(config.udp_bind.len());
        for (i, addr) in config.udp_bind.iter().enumerate() {
            let std_socket =
                bind_udp_with_reuseport(*addr, config.udp_gro, config.take_udp_reserved(i))
                    .map_err(|e| io::Error::new(e.kind(), format!("UDP bind {addr}: {e}")))?;
            // A connected bind: the kernel then delivers only datagrams from
            // `peer`, as on io_uring. On `UringBackend`, non-GSO sends to
            // `peer` use `Op::SendDatagram` while receives still use
            // `Op::RecvMsgMulti` (keeping `UDP_GRO` segment sizes and
            // `MSG_TRUNC`). Elsewhere a send to `peer` tells the backend so
            // (`try_send_to`'s `connected`), and the backend sends without an
            // address.
            let peer = config.udp_connect_peers.get(i).copied().flatten();
            if let Some(peer) = peer {
                std_socket.connect(peer).map_err(|e| {
                    io::Error::new(e.kind(), format!("UDP connect {addr} -> {peer}: {e}"))
                })?;
            }
            let fd = backend.register(std_socket.into(), FdKind::Datagram)?;
            #[cfg(not(uring_engine_only))]
            {
                // SAFETY: plain data, written by each `RecvFrom`.
                let addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                udp_sockets.push(UdpSocketState {
                    fd,
                    peer,
                    buf: vec![0u8; UDP_RECV_LEN].into_boxed_slice(),
                    addr: Box::new(addr),
                    segment: Box::new(0),
                    armed: false,
                    errors: 0,
                    retry_at: None,
                    logged_at: None,
                });
            }
            #[cfg(uring_engine_only)]
            {
                let mut recv_msghdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
                recv_msghdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as u32;
                recv_msghdr.msg_controllen = if config.udp_gro {
                    crate::backend::udp_gro::UDP_GRO_CMSG_LEN
                } else {
                    0
                };
                recv_msghdr.msg_iov = std::ptr::null_mut();
                recv_msghdr.msg_iovlen = 0;

                let send_slots_count = config.udp_send_slots;
                let mut slots: Vec<UdpSendSlot> = Vec::with_capacity(send_slots_count as usize);
                for _ in 0..send_slots_count {
                    let mut send_addr: Box<libc::sockaddr_storage> =
                        Box::new(unsafe { std::mem::zeroed() });
                    let mut send_iov = Box::new(libc::iovec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    });
                    let mut send_msghdr: Box<libc::msghdr> =
                        Box::new(unsafe { std::mem::zeroed() });
                    let mut send_cmsg_buf: Box<[u8; UDP_GSO_CMSG_LEN]> =
                        Box::new([0u8; UDP_GSO_CMSG_LEN]);

                    send_msghdr.msg_name = &mut *send_addr as *mut _ as *mut libc::c_void;
                    send_msghdr.msg_iov = &mut *send_iov as *mut libc::iovec;
                    send_msghdr.msg_iovlen = 1;
                    send_msghdr.msg_control = send_cmsg_buf.as_mut_ptr() as *mut libc::c_void;
                    send_msghdr.msg_controllen = 0;

                    slots.push(UdpSendSlot {
                        send_addr,
                        send_iov,
                        send_msghdr,
                        send_cmsg_buf,
                        resent: false,
                        to_connected_peer: false,
                        fast_path: false,
                        fast_buf: (0, 0),
                    });
                }
                let send_freelist: Vec<u16> = (0..send_slots_count).rev().collect();
                udp_sockets.push(UdpSocketState {
                    fd,
                    peer,
                    recv_msghdr,
                    send_error: None,
                    send_slots: slots.into_boxed_slice(),
                    send_freelist,
                    armed: false,
                    errors: 0,
                    retry_at: None,
                    logged_at: None,
                });
            }
        }
        let backend_files = backend.caps().contains(Caps::FILE_OPS);
        let defer_recv_arm = config.defer_recv_arm && backend.caps().contains(Caps::DEFER_RECV_ARM);

        let mut accumulators = AccumulatorTable::new_with_max(
            config.max_connections,
            config.recv_accumulator_capacity,
            config.recv_accumulator_max,
        );
        accumulators.set_direct_pool_max(config.recv_direct_pool_max);

        #[cfg(not(uring_engine_only))]
        let send_copy_pool = {
            let mut pool = SendCopyPool::new(config.send_copy_count, config.send_copy_slot_size);
            // Built on the pinned worker thread, so the pages stay local to
            // it. mio has no provided recv ring; the send pool is the only
            // pre-allocated buffer memory here.
            if config.prefault_buffers {
                pool.prefault();
            } else {
                pool.no_huge_pages();
            }
            if config.send_admission_order.lets_pass() {
                pool.track_passing();
            }
            pool
        };

        Ok(Driver {
            backend,
            connections: ConnectionTable::new(config.max_connections),
            accumulators,
            arrival: (0..config.max_connections)
                .map(|_| crate::recv::arrival::ArrivalLog::default())
                .collect(),
            recv_batch: crate::recv::arrival::BatchClock::new(),
            send_copy_pool,
            send_queues: (0..max_conn).map(|_| ConnSendState::new()).collect(),
            accept_rx,
            accept_state: config.accept_state.clone(),
            worker_index: config.worker_index,
            // Handed to worker-pool threads (disk I/O, resolver, spawner) so
            // their completion wakes reach this worker.
            wake_handle: wake_fd,
            disk_io_wake_pending: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            test_fault: config.test_fault.clone(),
            #[cfg(test)]
            drain_outstanding_extra: 0,
            panic_reporter: crate::task_panic::PanicReporter::new(
                config.task_panic_policy,
                shutdown_flag.clone(),
                config.runtime_shutdown.clone(),
            ),
            shutdown_flag,
            shutdown_local: false,
            tls_table,
            connect_slots: Vec::new(),
            connect_slots_free: Vec::new(),
            backend_conns: (0..max_conn).map(|_| BackendConn::default()).collect(),
            sock_opts: vec![SockOptState::default(); max_conn],
            recv_slots: Vec::new(),
            recv_slots_free: Vec::new(),
            recv_idle: Vec::new(),
            recv_direct_region: config.recv_direct_region,
            resolve_rx,
            #[cfg(any(
                uring_engine_only,
                all(target_os = "hermit", feature = "ringkern-backend")
            ))]
            region_rx: None,
            #[cfg(uring_engine_only)]
            send_slab: crate::buffer::send_slab::InFlightSendSlab::new(config.send_slab_slots),
            #[cfg(uring_engine_only)]
            send_zc_threshold: config.send_zc_threshold,
            #[cfg(uring_engine_only)]
            zero_copy_hold_cap: config.zero_copy_hold_cap,
            #[cfg(uring_engine_only)]
            zero_copy_copied_fallback: config.zero_copy_copied_fallback,
            #[cfg(uring_engine_only)]
            forward_zc_consumed: vec![0; config.max_connections as usize],
            #[cfg(uring_engine_only)]
            forward_zc_held: vec![None; config.max_connections as usize],
            #[cfg(uring_engine_only)]
            forwards_recv_buf: vec![false; config.max_connections as usize],
            #[cfg(uring_engine_only)]
            forward_recv_held: vec![false; config.max_connections as usize],
            #[cfg(uring_engine_only)]
            forward_recv_held_conns: Vec::new(),
            #[cfg(uring_engine_only)]
            tls_send_zc_threshold: config.tls_send_zc_threshold,
            #[cfg(uring_engine_only)]
            tls_zc_fixed_buf,
            #[cfg(uring_engine_only)]
            copy_run_slots: 0,
            #[cfg(uring_engine_only)]
            tls_out_scratch: Vec::new(),
            #[cfg(uring_engine_only)]
            tls_held_scratch: Vec::new(),
            #[cfg(uring_engine_only)]
            tls_send_chunks: Vec::new(),
            #[cfg(uring_engine_only)]
            sealed_dirty: Vec::new(),
            #[cfg(uring_engine_only)]
            sealed_bytes: 0,
            #[cfg(uring_engine_only)]
            sealed_gone: Vec::new(),
            #[cfg(uring_engine_only)]
            bare_fin_closes: 0,
            resolve_tx,
            resolver,
            spawn_rx,
            spawn_tx,
            spawner,
            blocking_rx,
            blocking_tx,
            blocking_pool,
            pending_closes: Vec::new(),
            abort_drains: (0..max_conn).map(|_| None).collect(),
            close_drains: CloseDrains::default(),
            drains_outstanding: 0,
            close_drain_buf: Vec::new(),
            queued_sends: (0..max_conn).map(|_| VecDeque::new()).collect(),
            send_slots: Vec::new(),
            send_slots_free: Vec::new(),
            spare_send_vecs: Vec::new(),
            sends_submitted: Vec::new(),
            infer_send_waits,
            max_send_bytes: MAX_SEND_BYTES,
            sends_dirty: Vec::new(),
            sends_dirty_flag: vec![false; max_conn],
            #[cfg(not(uring_engine_only))]
            tls_out: Vec::new(),
            connect_pending: 0,
            connect_deadlines: vec![None; max_conn],
            connect_deadline_min: None,
            connect_retries: Vec::new(),
            handshake_deadlines: crate::tls::handshake_deadline::HandshakeDeadlines::new(
                config.tls_handshake_timeout,
                config.max_connections,
            ),
            tcp_nodelay: config.tcp_nodelay,
            forward_conn: (0..max_conn).map(|_| None).collect(),
            forward_done: (0..max_conn).map(|_| None).collect(),
            forward_sends: (0..max_conn).map(|_| None).collect(),
            forward_done_displaced: Vec::new(),
            forward_feeder: vec![None; max_conn],
            forward_resume: Vec::new(),
            forward_resume_flag: vec![false; max_conn],
            recv_half_taken: vec![false; max_conn],
            send_half_taken: vec![false; max_conn],
            forward_hold_cap: config.forward_hold_cap,
            settled_sends: VecDeque::new(),
            room_waited_sends: Vec::new(),
            capacity_released: false,
            track_room_waits: config.send_admission_order.lets_pass(),
            udp_sockets,
            udp_gro: config.udp_gro,
            #[cfg(uring_engine_only)]
            udp_provided_bufs,
            #[cfg(uring_engine_only)]
            udp_pending_replenish: Vec::new(),
            #[cfg(uring_engine_only)]
            udp_awaiting_buffers: Vec::new(),
            #[cfg(uring_engine_only)]
            udp_batch_recv_at: std::time::Instant::now(),
            disk_io_rx,
            disk_io_tx,
            disk_io_pool,
            disk_io_in_flight: std::collections::HashMap::new(),
            disk_io_counts: [0; 2],
            disk_io_limits: [
                config.fs.as_ref().map(|f| f.max_commands_in_flight),
                config.direct_io.as_ref().map(|d| d.max_commands_in_flight),
            ],
            disk_io_borrowing: std::collections::HashSet::new(),
            write_orders: crate::disk_order::WriteOrders::default(),
            disk_io_outstanding: false,
            disk_slots: Vec::new(),
            disk_slots_free: Vec::new(),
            #[cfg(uring_engine_only)]
            fs_meta_slots: Vec::new(),
            #[cfg(uring_engine_only)]
            fs_meta_slots_free: Vec::new(),
            #[cfg(uring_engine_only)]
            deferred_file_closes: std::collections::HashMap::new(),
            backend_files,
            defer_recv_arm,
            deferred_recv_arms: Vec::new(),
            fs_files: config
                .fs
                .as_ref()
                .map(|fs| crate::fs::FsFileTable::new(fs.max_files)),
            fs_fds: config
                .fs
                .as_ref()
                .map(|fs| vec![None; fs.max_files as usize])
                .unwrap_or_default(),
            fs_backend_fds: vec![None; config.fs.as_ref().map_or(0, |fs| fs.max_files as usize)],
            pending_fs_opens: std::collections::HashMap::new(),
            direct_io_files: config
                .direct_io
                .as_ref()
                .map(|d| crate::fs::FsFileTable::new(d.max_files)),
            direct_io_fds: config
                .direct_io
                .as_ref()
                .map(|d| vec![None; d.max_files as usize])
                .unwrap_or_default(),
            direct_io_backend_fds: vec![
                None;
                config
                    .direct_io
                    .as_ref()
                    .map_or(0, |d| d.max_files as usize)
            ],
            #[cfg(uring_engine_only)]
            nvme_devices: config
                .nvme
                .as_ref()
                .map(|n| crate::nvme::NvmeDeviceTable::new(n.max_devices)),
            #[cfg(uring_engine_only)]
            nvme_backend_fds: vec![
                None;
                config.nvme.as_ref().map_or(0, |n| n.max_devices as usize)
            ],
            #[cfg(uring_engine_only)]
            nvme_cmd_slab: config
                .nvme
                .as_ref()
                .map(|n| crate::nvme::NvmeCmdSlab::new(n.max_commands_in_flight)),
            #[cfg(uring_engine_only)]
            nvme_op_seq: 0,
        })
    }

    /// Create a `DriverCtx` borrow for issuing operations.
    pub(crate) fn make_ctx(&mut self) -> DriverCtx<'_> {
        let tls_ptr = self
            .tls_table
            .as_mut()
            .map(|t| t as *mut _)
            .unwrap_or_default();

        DriverCtx {
            core: crate::driver_ops::DriverCore {
                connections: &mut self.connections,
                send_copy_pool: &mut self.send_copy_pool,
                tls_table: tls_ptr,
                shutdown_requested: &mut self.shutdown_local,
                tcp_nodelay: self.tcp_nodelay,
                send_queues: &mut self.send_queues,
                settled_sends: &mut self.settled_sends,
                capacity_released: &mut self.capacity_released,
                fs_files: &mut self.fs_files,
                direct_io_files: &mut self.direct_io_files,
                ticket_waiting: false,
            },
            connect_slots: &mut self.connect_slots,
            connect_slots_free: &mut self.connect_slots_free,
            queued_sends: &mut self.queued_sends,
            sends_dirty: &mut self.sends_dirty,
            sends_dirty_flag: &mut self.sends_dirty_flag,
            connect_pending: &mut self.connect_pending,
            pending_closes: &mut self.pending_closes,
            backend_conns: &mut self.backend_conns,
            backend: &mut self.backend,
            #[cfg(uring_engine_only)]
            send_slab: &mut self.send_slab,
            #[cfg(uring_engine_only)]
            send_zc_threshold: self.send_zc_threshold,
            #[cfg(uring_engine_only)]
            zero_copy_hold_cap: self.zero_copy_hold_cap,
            #[cfg(uring_engine_only)]
            parts_id_carried: false,
            #[cfg(uring_engine_only)]
            sealed_dirty: &mut self.sealed_dirty,
            #[cfg(uring_engine_only)]
            sealed_bytes: &mut self.sealed_bytes,
            #[cfg(uring_engine_only)]
            tls_send_chunks: &mut self.tls_send_chunks,
            connect_deadlines: &mut self.connect_deadlines,
            connect_deadline_min: &mut self.connect_deadline_min,
            disk_io_pool: &self.disk_io_pool,
            disk_io_tx: &self.disk_io_tx,
            wake_handle: self.wake_handle,
            disk_io_wake_pending: &self.disk_io_wake_pending,
            disk_io_in_flight: &mut self.disk_io_in_flight,
            disk_io_counts: &mut self.disk_io_counts,
            disk_io_limits: self.disk_io_limits,
            disk_io_borrowing: &mut self.disk_io_borrowing,
            write_orders: &mut self.write_orders,
            fs_fds: &mut self.fs_fds,
            pending_fs_opens: &mut self.pending_fs_opens,
            direct_io_fds: &mut self.direct_io_fds,
            disk_slots: &mut self.disk_slots,
            disk_slots_free: &mut self.disk_slots_free,
            #[cfg(uring_engine_only)]
            fs_meta_slots: &mut self.fs_meta_slots,
            #[cfg(uring_engine_only)]
            fs_meta_slots_free: &mut self.fs_meta_slots_free,
            #[cfg(uring_engine_only)]
            deferred_file_closes: &mut self.deferred_file_closes,
            fs_backend_fds: &mut self.fs_backend_fds,
            direct_io_backend_fds: &mut self.direct_io_backend_fds,
            #[cfg(uring_engine_only)]
            nvme_devices: &mut self.nvme_devices,
            #[cfg(uring_engine_only)]
            nvme_backend_fds: &mut self.nvme_backend_fds,
            #[cfg(uring_engine_only)]
            nvme_cmd_slab: &mut self.nvme_cmd_slab,
            #[cfg(uring_engine_only)]
            nvme_op_seq: &mut self.nvme_op_seq,
        }
    }

    /// Register `fd`, accepted connection `conn_index`'s stream, with the
    /// backend, which receives on it and writes to it from here on; `tls` says
    /// whether the connection is a TLS one. The connection starts with its
    /// receive side idle, so a `Hangup` is armed before the next wait unless a
    /// receive is armed first: by a reader that parks, or, on a TLS
    /// connection, by the caller once its TLS state exists, for the
    /// handshake.
    pub(crate) fn attach_recv_stream(
        &mut self,
        conn_index: u32,
        fd: OwnedFd,
        tls: bool,
    ) -> io::Result<()> {
        let mio_fd = self.backend.register(fd, FdKind::Stream)?;
        let idx = conn_index as usize;
        self.backend_conns[idx] = BackendConn {
            fd: Some(mio_fd),
            tls,
            ..BackendConn::default()
        };
        self.queue_recv_idle(conn_index);
        // Anything queued before the stream was registered goes out now.
        if !self.queued_sends[idx].is_empty() {
            self.mark_send_dirty(idx);
        }
        Ok(())
    }

    /// Whether `conn_index`'s stream is registered with the backend.
    #[cfg(test)]
    pub(crate) fn recv_on_backend(&self, conn_index: u32) -> bool {
        self.backend_conns
            .get(conn_index as usize)
            .is_some_and(|c| c.fd.is_some())
    }

    /// Whether `conn_index` receives directly into its accumulator: a
    /// plaintext connection on the backend.
    pub(crate) fn recv_direct(&self, conn_index: u32) -> bool {
        self.backend_conns
            .get(conn_index as usize)
            .is_some_and(|c| c.fd.is_some() && !c.tls)
            && !self.tls_table.as_ref().is_some_and(|t| t.has(conn_index))
    }

    /// Whether a TLS connection's `Recv` is armed again after each
    /// completion with no reader, rather than through a `Hangup`: before its
    /// handshake completes, when no task reads it yet, and once its
    /// `ReadClosed` has reported the peer's FIN or reset (`peer_end`), until
    /// a receive reads the end.
    pub(crate) fn tls_rearms(&self, conn_index: u32) -> bool {
        let state = &self.backend_conns[conn_index as usize];
        state.tls
            && self
                .connections
                .get(conn_index)
                .is_some_and(|c| !c.established || state.peer_end)
    }

    /// Submit an established TLS connection's `ReadClosed`, once, when the
    /// backend implements it ([`Caps::READ_CLOSED`]). Its completion at the
    /// peer's FIN or reset arms the receive with no reader, so the
    /// close_notify ahead of the FIN is read and `peer_closed` turns true
    /// while the connection is idle (RINGLINE-57). Before it, the connection
    /// receives only for a parked read or a forward.
    pub(crate) fn submit_read_closed(&mut self, conn_index: u32) {
        let idx = conn_index as usize;
        if !self.backend.caps().contains(Caps::READ_CLOSED) {
            return;
        }
        let state = &self.backend_conns[idx];
        let Some(fd) = state.fd else {
            return;
        };
        if !state.tls || state.read_closed_armed || state.peer_end {
            return;
        }
        let generation = self.connections.generation(conn_index);
        let user_data = encode_user_data(UD_READ_CLOSED, conn_index, generation);
        // SAFETY: the operation names no memory.
        match unsafe { self.backend.submit(Op::ReadClosed { fd }, user_data) } {
            Ok(()) => self.backend_conns[idx].read_closed_armed = true,
            Err(e) => {
                debug_assert!(false, "ReadClosed refused: {e}");
                log::warn!("connection {conn_index}: ReadClosed refused: {e}");
            }
        }
    }

    /// The raw descriptor of connection `idx`'s stream, if it has one.
    #[cfg(test)]
    pub(crate) fn stream_fd(&self, idx: usize) -> Option<RawFd> {
        self.backend.raw_fd(self.backend_conns[idx].fd?)
    }

    /// Put `conn_index` on `recv_idle`, once.
    pub(crate) fn queue_recv_idle(&mut self, conn_index: u32) {
        let state = &mut self.backend_conns[conn_index as usize];
        if !state.idle_queued {
            state.idle_queued = true;
            self.recv_idle.push(conn_index);
        }
    }

    /// Arm a `Hangup` on every connection on `recv_idle` whose receive side
    /// is still idle. Called before the wait.
    pub(crate) fn arm_hangups(&mut self) {
        if self.recv_idle.is_empty() || crate::r203_mut(6) {
            return;
        }
        let idle = std::mem::take(&mut self.recv_idle);
        for &conn_index in &idle {
            let state = &mut self.backend_conns[conn_index as usize];
            if std::mem::take(&mut state.idle_queued) {
                self.arm_hangup(conn_index);
            }
        }
        let mut idle = idle;
        idle.clear();
        if self.recv_idle.is_empty() {
            self.recv_idle = idle;
        }
    }

    /// Arm a `Hangup` on `conn_index` if it is a backend connection that is
    /// open, still receiving, has nothing armed, and has no bytes reported
    /// waiting.
    fn arm_hangup(&mut self, conn_index: u32) {
        let idx = conn_index as usize;
        let state = &self.backend_conns[idx];
        let Some(fd) = state.fd else {
            return;
        };
        if state.arm != RecvArm::Idle || state.data_waiting || state.recv_deferred {
            return;
        }
        let Some(cs) = self.connections.get(conn_index) else {
            return;
        };
        if !matches!(cs.lifecycle, Lifecycle::Open) || cs.recv_finished() {
            return;
        }
        let user_data = encode_user_data(UD_HANGUP, conn_index, cs.generation);
        // SAFETY: the operation names no memory.
        match unsafe { self.backend.submit(Op::Hangup { fd }, user_data) } {
            Ok(()) => self.backend_conns[idx].arm = RecvArm::Hangup,
            // Over the limits the backend was set up with, which
            // `backend_limits` sizes for every connection: the peer's
            // leaving is then seen at the next read.
            Err(e) => {
                debug_assert!(false, "Hangup refused: {e}");
                log::warn!("connection {conn_index}: Hangup refused: {e}");
            }
        }
    }

    /// Arm a `Recv` on `conn_index` into its accumulator's buffer, if it is
    /// a backend connection that is open, still receiving and has nothing
    /// armed, and no forward from it is held at `forward_hold_cap`
    /// (`forward_to_conn`'s sink, or on `UringBackend` its own
    /// `forward_recv_buf` sends: `forward_recv_over_cap`). `need`
    /// is the parser's `NeedAtLeast` value, if it returned one: the buffer
    /// is grown to hold the rest of the message when it is at least
    /// `recv_direct_region` (`AccumulatorTable::detach_for_recv`). With a
    /// `Hangup` in flight nothing is armed now; its completion arms the
    /// `Recv` with this `need`.
    ///
    /// Returns the error to report to the connection's reader when the
    /// connection was closed instead: the accumulator is at
    /// `recv_accumulator_max`, or the backend refused the operation. The
    /// caller hands it to `Executor::fail_recv` and wakes the reader.
    pub(crate) fn arm_recv(&mut self, conn_index: u32, need: Option<usize>) -> Option<io::Error> {
        let idx = conn_index as usize;
        let state = &mut self.backend_conns[idx];
        let fd = state.fd?;
        state.need = need;
        if state.arm != RecvArm::Idle {
            return None;
        }
        let cs = self.connections.get(conn_index)?;
        if !matches!(cs.lifecycle, Lifecycle::Open) || cs.recv_finished() {
            return None;
        }
        let generation = cs.generation;
        // A connection whose `forward_recv_buf` sends to a peer that does not
        // read hold `forward_hold_cap` send slab entries receives no more, so
        // the peer's window closes. `resume_forward_recvs` arms the receive
        // when that changes.
        #[cfg(uring_engine_only)]
        if self.forwards_recv_buf[idx] && self.forward_recv_over_cap(conn_index) {
            if !self.forward_recv_held[idx] {
                self.forward_recv_held[idx] = true;
                self.forward_recv_held_conns.push(conn_index);
            }
            return None;
        }
        // A sink at `forward_hold_cap` holds its source: the bytes stay in
        // the socket and the peer's window closes. `drain_forward_resumes`
        // arms the receive once the sink drains.
        if self.forward_conn[idx].is_some() && self.forward_sink_full(conn_index) {
            self.mark_forward_resume(conn_index);
            return None;
        }
        let (buf, ptr, len, held, known) = if self.backend_conns[idx].tls {
            // The TLS engine says where ciphertext goes: behind the
            // unprocessed bytes of its own buffer (unbuffered engine), or
            // into a free buffer of the table's (buffered engine).
            let Some(target) = self
                .tls_table
                .as_mut()
                .and_then(|t| crate::tls::tls_recv_arm(t, conn_index, self.recv_direct_region))
            else {
                return Some(self.abort_recv(
                    conn_index,
                    io::Error::new(
                        io::ErrorKind::QuotaExceeded,
                        "TLS receive buffer full before the record was read",
                    ),
                ));
            };
            (RecvBuf::Tls(target.buf), target.ptr, target.len, 0, false)
        } else {
            let Some((mut buf, len, known)) =
                self.accumulators
                    .detach_for_recv(conn_index, self.recv_direct_region, need)
            else {
                return Some(self.abort_recv(conn_index, crate::accumulator::recv_cap_exceeded()));
            };
            let held = buf.len();
            // SAFETY: `len` bytes are reserved behind the buffer's length.
            let ptr = unsafe { buf.as_mut_ptr().add(held) };
            (RecvBuf::Accumulator(buf), ptr, len, held, known)
        };
        debug_assert!(
            len > 0,
            "a Recv of 0 bytes would read as the end of the stream"
        );
        let slot = match self.recv_slots_free.pop() {
            Some(slot) => slot,
            None => {
                self.recv_slots.push(None);
                (self.recv_slots.len() - 1) as u32
            }
        };
        let user_data = encode_user_data(UD_RECV, conn_index, slot);
        let op = Op::Recv {
            fd,
            buf: ptr,
            len: len as u32,
        };
        // SAFETY: `ptr..ptr + len` is the spare capacity of `buf`, which
        // `recv_slots[slot]` owns, or room the TLS engine reserved and does
        // not move until `recv_done` or `take_in_flight` (which moves the
        // allocation into the slot); nothing touches it until the
        // completion, and the worker drains the backend before the driver
        // drops.
        match unsafe { self.backend.submit(op, user_data) } {
            Ok(()) => {
                self.recv_slots[slot as usize] = Some(InFlightRecv {
                    conn_index,
                    generation,
                    buf,
                });
                let state = &mut self.backend_conns[idx];
                state.arm = RecvArm::Recv { slot };
                state.held = held;
                crate::metrics::RECV_DIRECT.increment(crate::metrics::recv_direct::ARMED);
                if known {
                    crate::metrics::RECV_DIRECT
                        .increment(crate::metrics::recv_direct::KNOWN_LENGTH);
                }
                #[cfg(uring_engine_only)]
                if self.backend.last_recv_poll_first() {
                    crate::metrics::RECV_DIRECT.increment(crate::metrics::recv_direct::POLL_FIRST);
                }
                None
            }
            Err(e) => {
                self.cancel_recv_buf(conn_index, buf);
                self.recv_slots_free.push(slot);
                Some(self.abort_recv(conn_index, e))
            }
        }
    }

    /// Whether `conn_index` is reading its socket after a send failed
    /// (`abort_drains`, `ConnectionState::abort_draining`).
    pub(crate) fn abort_drain_pending(&self, conn_index: u32) -> bool {
        self.connections
            .get(conn_index)
            .is_some_and(|cs| cs.abort_draining)
    }

    /// Start or continue reading `conn_index`'s socket after a send failed.
    /// A receive or hangup in flight, which may be waiting for bytes that
    /// never come, is cancelled; its completion returns whatever it read or
    /// triggers a non-blocking receive. With nothing in flight, an
    /// [`Op::RecvDontWait`] into the accumulator returns what the socket has
    /// queued, or `-EAGAIN`.
    ///
    /// Returns `false`, having changed nothing, when no operation was
    /// cancelled or armed: the backend lacks [`Caps::RECV_DONTWAIT`], the
    /// connection is not a direct plaintext stream, the submit failed, or the
    /// accumulator is at `recv_accumulator_max`. The caller then ends the
    /// read at once.
    pub(crate) fn begin_abort_drain(&mut self, conn_index: u32) -> bool {
        if !self.backend.caps().contains(Caps::RECV_DONTWAIT) {
            return false;
        }
        if !self.recv_direct(conn_index) {
            return false;
        }
        let Some(cs) = self.connections.get(conn_index) else {
            return false;
        };
        let generation = cs.generation;
        let idx = conn_index as usize;
        let Some(fd) = self.backend_conns[idx].fd else {
            return false;
        };
        match self.backend_conns[idx].arm {
            RecvArm::Recv { slot } => {
                let target = encode_user_data(UD_RECV, conn_index, slot);
                // SAFETY: names no memory.
                unsafe {
                    self.backend
                        .submit(Op::Cancel { fd, target }, encode_user_data(UD_CANCEL, 0, 0))
                }
                .is_ok()
            }
            RecvArm::Hangup => {
                let target = encode_user_data(UD_HANGUP, conn_index, generation);
                // SAFETY: names no memory.
                unsafe {
                    self.backend
                        .submit(Op::Cancel { fd, target }, encode_user_data(UD_CANCEL, 0, 0))
                }
                .is_ok()
            }
            RecvArm::Idle => {
                let Some((mut buf, len, _known)) =
                    self.accumulators
                        .detach_for_recv(conn_index, self.recv_direct_region, None)
                else {
                    return false;
                };
                let held = buf.len();
                // SAFETY: `len` bytes are reserved behind the buffer's length.
                let ptr = unsafe { buf.as_mut_ptr().add(held) };
                let slot = match self.recv_slots_free.pop() {
                    Some(slot) => slot,
                    None => {
                        self.recv_slots.push(None);
                        (self.recv_slots.len() - 1) as u32
                    }
                };
                let user_data = encode_user_data(UD_RECV, conn_index, slot);
                let op = Op::RecvDontWait {
                    fd,
                    buf: ptr,
                    len: len as u32,
                };
                // SAFETY: `ptr..ptr + len` is the spare capacity of `buf`,
                // owned by `recv_slots[slot]` until its completion arrives.
                if unsafe { self.backend.submit(op, user_data) }.is_err() {
                    // SAFETY: nothing was submitted, so nothing was written.
                    unsafe { self.accumulators.attach_received(conn_index, buf, 0) };
                    self.recv_slots_free.push(slot);
                    return false;
                }
                self.recv_slots[slot as usize] = Some(InFlightRecv {
                    conn_index,
                    generation,
                    buf: RecvBuf::Accumulator(buf),
                });
                let state = &mut self.backend_conns[idx];
                state.arm = RecvArm::Recv { slot };
                state.held = held;
                state.recv_deferred = false;
                crate::metrics::RECV_DIRECT.increment(crate::metrics::recv_direct::ARMED);
                true
            }
        }
    }

    /// Give back the buffer of a `Recv` on live connection `conn_index` that
    /// wrote nothing the connection keeps: an accumulator buffer goes back
    /// to the accumulator, and a TLS receive ends in its engine
    /// (`crate::tls::tls_recv_cancel`).
    pub(crate) fn cancel_recv_buf(&mut self, conn_index: u32, buf: RecvBuf) {
        match buf {
            // SAFETY: no received bytes are kept.
            RecvBuf::Accumulator(buf) => unsafe {
                self.accumulators.attach_received(conn_index, buf, 0)
            },
            RecvBuf::Tls(buf) => {
                if let Some(t) = self.tls_table.as_mut() {
                    crate::tls::tls_recv_cancel(t, conn_index, buf);
                }
            }
        }
    }

    /// Drop `conn_index`'s TLS state. If a `Recv` into its ciphertext
    /// buffer is in flight, the buffer's allocation moves to the receive's
    /// `recv_slots` entry first, so it is freed when the receive completes
    /// rather than while the backend may still write into it.
    pub(crate) fn release_tls_state(&mut self, conn_index: u32) {
        let Some(tls_table) = self.tls_table.as_mut() else {
            return;
        };
        if let Some(allocation) = crate::tls::tls_take_recv_allocation(tls_table, conn_index) {
            let entry = match self.backend_conns[conn_index as usize].arm {
                RecvArm::Recv { slot } => self.recv_slots[slot as usize].as_mut(),
                _ => None,
            };
            match entry {
                Some(InFlightRecv {
                    buf: RecvBuf::Tls(held @ None),
                    ..
                }) => *held = Some(allocation),
                // No receive owns it, so nothing writes into it.
                _ => {
                    debug_assert!(false, "an in-flight TLS receive with no Recv entry");
                    drop(allocation);
                }
            }
        }
        tls_table.remove(conn_index);
    }

    /// Close `conn_index` because its receive cannot be armed, returning
    /// `err` for its reader. `read` is set first, so the close reads as a
    /// failure and not as the peer's close.
    fn abort_recv(&mut self, conn_index: u32, err: io::Error) -> io::Error {
        if let Some(cs) = self.connections.get_mut(conn_index) {
            cs.read = crate::connection::ReadHalf::Error;
        }
        self.close_connection(conn_index);
        err
    }

    /// Ask the backend to report when backend connection `conn_index` can
    /// take more bytes, with a `Writable`, for a `writable` future. Returns
    /// whether a `Writable` is in flight afterwards: false for a connection
    /// with no stream on the backend, or with another send-side operation in
    /// flight (contract 3), whose completion marks the connection for the
    /// pass that submits.
    pub(crate) fn want_writable(&mut self, conn_index: u32) -> bool {
        let idx = conn_index as usize;
        let state = &self.backend_conns[idx];
        let Some(fd) = state.fd else {
            return false;
        };
        match state.send {
            SendSide::Writable => return true,
            SendSide::Idle => {}
            _ => return false,
        }
        let generation = self.connections.generation(conn_index);
        let user_data = encode_user_data(UD_WRITABLE, conn_index, generation);
        // SAFETY: the operation names no memory.
        match unsafe { self.backend.submit(Op::Writable { fd }, user_data) } {
            Ok(()) => {
                self.backend_conns[idx].send = SendSide::Writable;
                true
            }
            // Over the backend's limits, which `backend_limits` sizes for
            // every connection.
            Err(e) => {
                debug_assert!(false, "Writable refused: {e}");
                log::warn!("connection {conn_index}: Writable refused: {e}");
                false
            }
        }
    }

    /// Clear both half flags for a slot being recycled.
    ///
    /// Called at the slot's recycle point. Named to match
    /// `uring::driver::Driver::clear_conn_claims`.
    pub(crate) fn clear_conn_claims(&mut self, conn_index: u32) {
        if let Some(taken) = self.recv_half_taken.get_mut(conn_index as usize) {
            *taken = false;
        }
        if let Some(taken) = self.send_half_taken.get_mut(conn_index as usize) {
            *taken = false;
        }
    }

    /// Close a connection the application asked to close (`ConnCtx::close`, a
    /// normal last-half drop, or its task finishing). A TLS connection first
    /// queues its close_notify behind any queued sends, so the peer can tell
    /// the close from a truncation. A close the backend makes after a receive
    /// error, a reset, a failed send, or a panicking handler goes through
    /// [`close_connection`](Self::close_connection) and sends no alert; an
    /// encryption failure closes through `DriverCtx::close`, which queues one
    /// while the write half is open and bounds the drain.
    pub(crate) fn close_connection_graceful(&mut self, conn_index: u32) {
        // A split bounded send between pieces: shut the write half first, so
        // no close_notify follows the queued prefix of its message
        // (`ConnSendState::truncate_split_open`).
        let generation = self.connections.generation(conn_index);
        if self.send_queues[conn_index as usize].truncate_split_open(generation) {
            crate::driver_ops::DriverOps::shutdown_write(
                &mut self.make_ctx(),
                crate::handler::ConnId::new(conn_index, generation),
            );
        }
        if self
            .connections
            .get(conn_index)
            .is_some_and(|c| !c.close_requested())
        {
            self.queue_close_notify(conn_index);
        }
        self.close_connection(conn_index);
    }

    /// Request teardown of a connection without queueing a TLS close_notify.
    /// The only place (with `DriverCtx::close`) that sets `Lifecycle::Closing`
    /// on this backend — see the invariant on `Lifecycle::Closing`.
    ///
    /// Teardown itself (socket, buffers, executor state, slot release)
    /// happens in the event loop's `drain_pending_closes`, which has
    /// Executor access and defers until the connection's sends have
    /// completed. Marking `Closing` here makes the call idempotent.
    pub(crate) fn close_connection(&mut self, conn_index: u32) {
        let idx = conn_index as usize;
        // A split bounded send between pieces: shut the write half first, so
        // no close_notify follows the queued prefix of its message
        // (`ConnSendState::truncate_split_open`).
        let generation = self.connections.generation(conn_index);
        if self.send_queues[idx].truncate_split_open(generation) {
            crate::driver_ops::DriverOps::shutdown_write(
                &mut self.make_ctx(),
                crate::handler::ConnId::new(conn_index, generation),
            );
        }

        let established = if let Some(conn) = self.connections.get_mut(conn_index) {
            if conn.close_requested() {
                return; // already closing
            }
            conn.lifecycle = Lifecycle::Closing;
            conn.established
        } else {
            return;
        };
        self.send_queues[idx].close_pending = true;
        // Before its handshake (or connect) completes, a connection drains its
        // queue, so the peer receives the rest of the handshake flight and any
        // alert, but only until the close deadline: a peer that stopped
        // reading would otherwise hold the slot while the flight waits for
        // room. `drain_pending_closes` stops waiting once it passes.
        if !established {
            self.send_queues[idx].close_notify_deadline =
                Some(std::time::Instant::now() + crate::handler::CLOSE_NOTIFY_TIMEOUT);
        }
        self.pending_closes.push(conn_index);
    }

    /// A bound on the earliest connect deadline (`arm_connect_timeout`), if
    /// a connect has one: `connect_deadline_min`, which is never later than
    /// it and may be earlier.
    #[inline]
    pub(crate) fn next_connect_deadline(&self) -> Option<std::time::Instant> {
        if self.connect_pending == 0 {
            return None;
        }
        self.connect_deadline_min
    }

    /// Earliest scheduled resubmit of an `AF_UNIX` connect that a full
    /// listener backlog refused with `EAGAIN` (`connect_retries`).
    #[inline]
    pub(crate) fn next_connect_retry(&self) -> Option<std::time::Instant> {
        self.connect_retries.iter().filter_map(|r| r.next_at).min()
    }

    /// Schedule the next `Op::Connect` submission for `conn_index` after
    /// `EAGAIN` at `now`: after `CONNECT_RETRY_BACKOFF_MIN` the first time,
    /// doubling up to `CONNECT_RETRY_BACKOFF_MAX` each time after.
    pub(crate) fn schedule_connect_retry(
        &mut self,
        conn_index: u32,
        generation: u32,
        addr: Box<libc::sockaddr_storage>,
        addr_len: u32,
        now: std::time::Instant,
    ) {
        let pos = self
            .connect_retries
            .iter()
            .position(|r| r.conn_index == conn_index && r.generation == generation)
            .unwrap_or_else(|| {
                self.connect_retries.push(ConnectRetry {
                    conn_index,
                    generation,
                    next_at: None,
                    delay: CONNECT_RETRY_BACKOFF_MIN,
                    addr: None,
                });
                self.connect_retries.len() - 1
            });
        let entry = &mut self.connect_retries[pos];
        entry.next_at = Some(now + entry.delay);
        entry.delay = (entry.delay * 2).min(CONNECT_RETRY_BACKOFF_MAX);
        entry.addr = Some((addr, addr_len));
    }

    /// The earliest close deadline (`close_notify_deadline`) among the
    /// connections whose close waits for its sends (`pending_closes`):
    /// `drain_pending_closes` stops waiting once it passes.
    #[inline]
    pub(crate) fn next_close_deadline(&self) -> Option<std::time::Instant> {
        self.pending_closes
            .iter()
            .filter_map(|&i| self.send_queues[i as usize].close_notify_deadline)
            .min()
    }

    /// `abort`: fail the connection's queued and in-flight sends with
    /// `ConnectionAborted`, returning their copy-pool permits, and request
    /// its close. `submit_sends` submits nothing more for it, and
    /// `finish_close` closes it with a reset, which discards the data queued
    /// in the socket, also on a connection still connecting. Returns `false`,
    /// having done nothing, when the connection is gone or was aborted
    /// already. The caller (`ConnCtx::abort`) has failed the reader and the
    /// sends waiting for capacity.
    pub(crate) fn abort(&mut self, conn_index: u32) -> bool {
        let idx = conn_index as usize;
        if self.connections.get(conn_index).is_none() || self.send_queues[idx].aborted {
            return false;
        }
        // An abort ends a failed send's reading of the socket: the close
        // proceeds with reset and the reader gets the abort's error, not the
        // send's. A drain receive that completes later is stale.
        if let Some(conn) = self.connections.get_mut(conn_index) {
            conn.abort_draining = false;
        }
        self.abort_drains[idx] = None;
        self.send_queues[idx].aborted = true;
        #[cfg(uring_engine_only)]
        if self.take_sealed(conn_index).is_some_and(|s| s.close_notify) {
            self.drop_retained_close_notify_flag(conn_index);
        }
        self.fail_in_flight_sends(idx, crate::handler::aborted_error);
        self.clear_pending_sends(idx, crate::handler::aborted_error);
        // Does nothing for a connection already closing, which is on
        // `pending_closes` until `finish_close`.
        self.close_connection(conn_index);
        true
    }

    /// Count every connection still open out of `CONNECTIONS_ACTIVE` and
    /// into `conn::CLOSED`, at worker exit. Both counters follow
    /// `established`, as in `finish_close`. The worker then drops the event
    /// loop, which closes each socket: queued sends that
    /// `send_queued_at_exit` could not write are not written, and no
    /// close_notify is sent.
    pub(crate) fn count_out_open_connections(&mut self) {
        for idx in 0..self.connections.max_slots() {
            if self.connections.get(idx).is_some_and(|c| c.established) {
                crate::metrics::CONNECTIONS.increment(crate::metrics::conn::CLOSED);
                crate::metrics::CONNECTIONS_ACTIVE.decrement();
            }
        }
    }

    /// Hold `fd`, the descriptor of TLS connection `conn_index` (with
    /// `generation`) that `finish_close` is closing, for a `CloseDrain`.
    /// With no receive-side operation in flight (`waiting` false) the
    /// drain's receive goes now; otherwise that operation's completion
    /// decides (`close_drain_completed`).
    fn begin_close_drain(
        &mut self,
        fd: BackendFd,
        conn_index: u32,
        generation: u32,
        waiting: bool,
    ) {
        self.drains_outstanding += 1;
        self.close_drains.push(CloseDrain {
            fd,
            conn_index,
            generation,
            deadline: std::time::Instant::now() + CLOSE_DRAIN_TIMEOUT,
            waiting,
        });
        if !waiting && !self.submit_close_drain_recv(fd, conn_index, generation) {
            self.end_close_drain(conn_index, generation);
        }
    }

    /// Submit a `CloseDrain`'s receive of at most [`CLOSE_DRAIN_BYTES`] into
    /// `close_drain_buf`. Returns whether the backend took it.
    fn submit_close_drain_recv(&mut self, fd: BackendFd, conn_index: u32, generation: u32) -> bool {
        if self.close_drain_buf.is_empty() {
            self.close_drain_buf = vec![0; CLOSE_DRAIN_BYTES];
        }
        let op = Op::Recv {
            fd,
            buf: self.close_drain_buf.as_mut_ptr(),
            len: CLOSE_DRAIN_BYTES as u32,
        };
        let user_data = encode_user_data(UD_CLOSE_DRAIN, conn_index, generation);
        // SAFETY: `close_drain_buf` is never reallocated once allocated, and
        // the driver drains the backend before it drops. Nothing reads the
        // buffer, so concurrent drain receives may write it.
        match unsafe { self.backend.submit(op, user_data) } {
            Ok(()) => true,
            Err(e) => {
                debug_assert!(false, "CloseDrain Recv refused: {e}");
                log::warn!("connection {conn_index}: CloseDrain Recv refused: {e}");
                false
            }
        }
    }

    /// End the drain of `conn_index` with `generation`: submit its
    /// descriptor's graceful `Close`. A receive still in flight completes
    /// with `-ECANCELED` and finds no entry.
    fn end_close_drain(&mut self, conn_index: u32, generation: u32) {
        if let Some(drain) = self.close_drains.remove(conn_index, generation) {
            self.submit_drain_close(drain);
        }
    }

    fn submit_drain_close(&mut self, drain: CloseDrain) {
        let user_data = encode_user_data(UD_CLOSE, drain.conn_index, CLOSE_PAYLOAD_DRAIN);
        // SAFETY: the operation names no memory.
        if let Err(e) = unsafe {
            self.backend.submit(
                Op::Close {
                    fd: drain.fd,
                    reset: false,
                },
                user_data,
            )
        } {
            debug_assert!(false, "Close refused: {e}");
            log::warn!("connection {}: Close refused: {e}", drain.conn_index);
            self.drains_outstanding -= 1;
        }
    }

    /// The `Close` of a descriptor a `CloseDrain` held completed.
    pub(crate) fn drain_close_completed(&mut self) {
        debug_assert!(self.drains_outstanding > 0);
        self.drains_outstanding = self.drains_outstanding.saturating_sub(1);
    }

    /// A receive-side completion for connection `conn_index` with
    /// `generation` whose slot is gone: the drain's own receive
    /// ([`UD_CLOSE_DRAIN`], `drain_recv`), or the `Hangup` or `Recv` the
    /// connection had in flight at its close. A `Hangup` that completed
    /// (any result `>= 0`) submits the drain's receive, since a backend may
    /// report the peer's end with bytes still queued ahead of it
    /// (`RingkernBackend` reports `0` whenever `POLLRDHUP` is set); with
    /// nothing queued the receive returns `0` at once. Anything else ends
    /// the drain. Does nothing when no drain waits on the connection.
    pub(crate) fn close_drain_completed(
        &mut self,
        conn_index: u32,
        generation: u32,
        hangup: bool,
        drain_recv: bool,
        result: i32,
    ) {
        let Some(drain) = self.close_drains.get_mut(conn_index, generation) else {
            return;
        };
        // The connection's own operation completes while the drain waits on
        // it; the drain's receive, only after.
        if drain_recv == drain.waiting {
            return;
        }
        if hangup && result >= 0 {
            drain.waiting = false;
            let fd = drain.fd;
            if self.submit_close_drain_recv(fd, conn_index, generation) {
                return;
            }
        }
        self.end_close_drain(conn_index, generation);
    }

    /// End every `CloseDrain` whose deadline has passed by `now`.
    pub(crate) fn expire_close_drains(&mut self, now: std::time::Instant) {
        while let Some(drain) = self.close_drains.pop_due(Some(now)) {
            self.submit_drain_close(drain);
        }
    }

    /// End every `CloseDrain` by submitting its descriptor's `Close`, for
    /// `close_ring` when the event loop is leaked. On a normal exit
    /// `Driver::drop` cancels a drain's receive (`backend.drain`) and the
    /// backend closes the descriptor when it drops.
    pub(crate) fn end_close_drains(&mut self) {
        while let Some(drain) = self.close_drains.pop_due(None) {
            self.submit_drain_close(drain);
        }
    }

    /// The earliest `CloseDrain` deadline, which bounds the worker's wait.
    #[inline]
    pub(crate) fn next_close_drain_deadline(&self) -> Option<std::time::Instant> {
        self.close_drains.next_deadline()
    }

    /// Tear down a closed connection's driver-side state: the `Close` on
    /// the backend, buffer cleanup and slot release. Called by the event
    /// loop's `drain_pending_closes` after `Executor::remove_connection`,
    /// once the connection's sends have completed or its close deadline has
    /// passed.
    ///
    /// The `Close` resets the connection when the close abandons sends (the
    /// deadline passed with bytes still queued or in flight, and no
    /// close_notify queued) or after `abort`: the peer then sees a reset,
    /// not a FIN behind a truncated stream. Otherwise it is graceful, which
    /// includes a close_notify left unwritten at the deadline.
    pub(crate) fn finish_close(&mut self, conn_index: u32) {
        let idx = conn_index as usize;

        let aborted = std::mem::take(&mut self.send_queues[idx].aborted);
        self.send_queues[idx].app_closed = false;
        self.abort_drains[idx] = None;
        // When a close_notify was queued (graceful close or fatal encrypt
        // close), dropping unwritten bytes at the deadline closes with a FIN
        // rather than a reset so bytes already in the socket's send buffer
        // still reach the peer (matching `backend/uring`'s
        // `force_finalize_close`). Before handshake completion, no alert is
        // queued, so a deadline pass with unwritten bytes closes with a reset.
        let abandoned =
            self.close_waits_for_sends(idx) && !self.backend_conns[idx].close_notify_queued;
        // Sends that did not go: the close deadline passed first, or the
        // stream is gone. A send in flight keeps its bytes in `send_slots`
        // until the `Close` below cancels it.
        let closed_err = || {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed before the send reached the socket",
            )
        };
        self.fail_in_flight_sends(idx, closed_err);
        self.clear_pending_sends(idx, closed_err);
        #[cfg(uring_engine_only)]
        let _ = self.take_sealed(conn_index);

        // Before `backend_conns` is reset below: a `Recv` in flight keeps
        // its buffer.
        self.release_tls_state(conn_index);

        // The backend completes the operations in flight with `-ECANCELED`,
        // a `Connect` among them, then closes the descriptor. A `Recv`'s
        // buffer stays in `recv_slots`, a `Send`'s bytes in `send_slots` and
        // a `Connect`'s address in `connect_slots`, until the completion.
        //
        // A graceful close of an established TLS connection whose read half
        // has not ended reads what the peer left queued first (`CloseDrain`).
        let drain = !(aborted || abandoned)
            && self.backend_conns[idx].tls
            && self.connections.get(conn_index).is_some_and(|c| {
                c.established && matches!(c.read, crate::connection::ReadHalf::Open)
            })
            && self.drains_outstanding
                < crate::backend::close_drain_cap(self.connections.max_slots());
        let generation = self.connections.generation(conn_index);
        let conn = std::mem::take(&mut self.backend_conns[idx]);
        if let Some(fd) = conn.fd
            && drain
        {
            self.begin_close_drain(fd, conn_index, generation, conn.arm != RecvArm::Idle);
        } else if let Some(fd) = conn.fd {
            let user_data = encode_user_data(UD_CLOSE, conn_index, 0);
            let reset = aborted || abandoned;
            // SAFETY: the operation names no memory.
            if let Err(e) = unsafe { self.backend.submit(Op::Close { fd, reset }, user_data) } {
                debug_assert!(false, "Close refused: {e}");
                log::warn!("connection {conn_index}: Close refused: {e}");
            }
        }

        let was_established = self
            .connections
            .get(conn_index)
            .map(|c| c.established)
            .unwrap_or(false);

        if self.connect_deadlines[idx].take().is_some() {
            self.connect_pending -= 1;
        }
        self.connect_retries.retain(|r| r.conn_index != conn_index);
        self.accumulators.release(conn_index);
        #[cfg(uring_engine_only)]
        {
            self.forward_zc_consumed[idx] = 0;
            self.forward_zc_held[idx] = None;
            self.forwards_recv_buf[idx] = false;
            self.forward_recv_held[idx] = false;
        }
        self.arrival[idx].release();

        self.send_queues[idx].queue.clear();
        self.send_queues[idx].in_flight = false;
        self.send_queues[idx].close_pending = false;
        self.send_queues[idx].close_notify_deadline = None;
        self.send_queues[idx].writable_task = None;
        #[cfg(uring_engine_only)]
        {
            self.send_queues[idx].zc_copied = false;
            self.send_queues[idx].zc_copied_reported = false;
        }
        if self.track_room_waits {
            let state = &mut self.send_queues[idx];
            state.room_waited = false;
            state.send_waited = false;
            state.waited_entries = 0;
        }

        // The future dropped at teardown may have owned a half, whose `Drop`
        // queues an orphan that finds a changed generation. Clear the flags
        // before the slot is reused, or its next occupant inherits them.
        self.clear_conn_claims(conn_index);

        if self.connections.get(conn_index).is_some() {
            self.connections.release(conn_index);
        }

        // Both counters follow `established` (`metrics::conn::CLOSED`,
        // `CONNECTIONS_ACTIVE`): a connection never counted in is neither a
        // close nor a decrement.
        if was_established {
            crate::metrics::CONNECTIONS.increment(crate::metrics::conn::CLOSED);
            crate::metrics::CONNECTIONS_ACTIVE.decrement();
        }
    }

    /// Queue `conn_index`'s TLS close_notify behind its sends: a TLS
    /// connection whose write half is open, that was not aborted, whose sends
    /// have not failed, and whose alert is not queued already. Returns
    /// whether an alert was queued (or held in `sealed` on `uring_engine_only`).
    ///
    /// No deadline is armed here: an application close drains without a
    /// deadline, as for a plaintext connection. `DriverCtx::close` (a fatal
    /// encrypt error) and a close before handshake completion arm
    /// `close_notify_deadline` themselves.
    ///
    /// No alert once a write shutdown has been requested: the FIN went out
    /// behind the last send, and a write after it fails with `EPIPE`.
    pub(crate) fn queue_close_notify(&mut self, conn_index: u32) -> bool {
        let idx = conn_index as usize;
        let state = &self.backend_conns[idx];
        if state.fd.is_none()
            || state.close_notify_queued
            || state.send_failed
            || self.send_queues[idx].aborted
            || !self
                .connections
                .get(conn_index)
                .is_some_and(|c| matches!(c.write, WriteHalf::Open))
        {
            return false;
        }
        #[cfg(not(uring_engine_only))]
        {
            let Some(tls_table) = self.tls_table.as_mut().filter(|t| t.has(conn_index)) else {
                return false;
            };
            let Some(alert) = crate::tls::backend_mio::close_notify_mio(tls_table, conn_index)
            else {
                return false;
            };
            self.backend_conns[idx].close_notify_queued = true;
            self.queue_send(idx, PendingSend::plain(alert));
        }
        #[cfg(uring_engine_only)]
        {
            let generation = self.connections.generation(conn_index);
            let hold = self.sealed_waiting(conn_index);
            let mut chunks = Vec::new();
            let mut held = Vec::new();
            match self.tls_table.as_mut() {
                Some(tls) if tls.has(conn_index) => {
                    tls.send_close_notify_queued(
                        conn_index,
                        generation,
                        &mut self.send_copy_pool,
                        &mut crate::tls::backend_portable_uring::TlsOutput {
                            chunks: &mut chunks,
                            held: &mut held,
                            hold,
                        },
                    );
                }
                _ => return false,
            }
            let queued_any = !chunks.is_empty();
            for chunk in chunks {
                self.queue_send(
                    idx,
                    PendingSend::pool_slot(chunk.slot, chunk.ptr, chunk.len as usize, None),
                );
            }
            let alert = self
                .tls_table
                .as_ref()
                .is_some_and(|t| t.close_notify_sent(conn_index));
            let held_any = if !held.is_empty() {
                if self.hold_sealed(conn_index, &held, alert, false) {
                    true
                } else {
                    if alert {
                        self.drop_retained_close_notify_flag(conn_index);
                    }
                    false
                }
            } else {
                false
            };
            if !queued_any && !held_any {
                return false;
            }
            self.backend_conns[idx].close_notify_queued = true;
        }
        true
    }

    /// Whether `conn_index` has sealed TLS output waiting for pool slots.
    #[cfg(uring_engine_only)]
    pub(crate) fn sealed_waiting(&self, conn_index: u32) -> bool {
        self.send_queues
            .get(conn_index as usize)
            .is_some_and(|s| s.sealed.is_some())
    }

    /// Append `bytes` to `conn_index`'s sealed output, creating it if absent,
    /// and record the change for [`sync_sealed`](Self::sync_sealed).
    #[cfg(uring_engine_only)]
    pub(crate) fn hold_sealed(
        &mut self,
        conn_index: u32,
        bytes: &[u8],
        close_notify: bool,
        receive: bool,
    ) -> bool {
        crate::handler::hold_sealed(
            &mut self.send_queues[conn_index as usize],
            &self.send_copy_pool,
            &mut self.sealed_dirty,
            &mut self.sealed_bytes,
            conn_index,
            bytes,
            close_notify,
            receive,
        )
    }

    /// Take `conn_index`'s sealed output, recording its ticket for
    /// [`sync_sealed`](Self::sync_sealed) to remove.
    #[cfg(uring_engine_only)]
    pub(crate) fn take_sealed(&mut self, conn_index: u32) -> Option<crate::handler::SealedOutput> {
        let sealed = self.send_queues[conn_index as usize].sealed.take()?;
        self.sealed_bytes -= sealed.bytes.len();
        if let Some(ticket) = sealed.ticket {
            self.sealed_gone.push(ticket);
        }
        Some(sealed)
    }

    /// Drop `conn_index`'s sealed output at a close that goes ahead with a
    /// bare FIN.
    #[cfg(uring_engine_only)]
    pub(crate) fn drop_sealed(&mut self, conn_index: u32) {
        let Some(sealed) = self.take_sealed(conn_index) else {
            return;
        };
        self.bare_fin_closes += 1;
        if sealed.close_notify {
            self.drop_retained_close_notify_flag(conn_index);
        }
    }

    /// Queue `conn_index`'s sealed output as pool-backed sends, all or none.
    /// Returns `true` when queued; the caller removes its ticket.
    #[cfg(uring_engine_only)]
    pub(crate) fn serve_sealed(&mut self, conn_index: u32) -> bool {
        let Some(sealed) = self.send_queues[conn_index as usize].sealed.as_ref() else {
            return false;
        };
        let generation = self.connections.generation(conn_index);
        let mut chunks = std::mem::take(&mut self.tls_out_scratch);
        let placed = match self.tls_table.as_mut() {
            Some(tls) => tls.place_sealed(
                conn_index,
                generation,
                &mut self.send_copy_pool,
                &sealed.bytes,
                &mut chunks,
            ),
            None => false,
        };
        if placed {
            self.sealed_bytes -= sealed.bytes.len();
            self.send_queues[conn_index as usize].sealed = None;
            let idx = conn_index as usize;
            for chunk in chunks.drain(..) {
                self.queue_send(
                    idx,
                    PendingSend::pool_slot(chunk.slot, chunk.ptr, chunk.len as usize, None),
                );
            }
        }
        self.tls_out_scratch = chunks;
        placed
    }

    /// Bring the executor's sealed tickets up to date with `sealed_dirty` and
    /// `sealed_gone`.
    #[cfg(uring_engine_only)]
    pub(crate) fn sync_sealed(&mut self, executor: &mut crate::runtime::Executor) {
        if !self.sealed_gone.is_empty() && !crate::r203_mut(9) {
            for ticket in self.sealed_gone.drain(..) {
                executor.remove_sealed_ticket(ticket);
            }
        }
        if self.sealed_dirty.is_empty() {
            return;
        }
        let slot_size = self.send_copy_pool.slot_size() as usize;
        let mut dirty = std::mem::take(&mut self.sealed_dirty);
        for conn_index in dirty.drain(..) {
            let generation = self.connections.generation(conn_index);
            let Some(sealed) = self.send_queues[conn_index as usize].sealed.as_mut() else {
                continue;
            };
            sealed.dirty = false;
            let need = sealed.bytes.len().div_ceil(slot_size);
            match sealed.ticket {
                Some(ticket) => executor.set_sealed_need(ticket, need),
                None => {
                    sealed.ticket = Some(executor.push_sealed_ticket(
                        conn_index,
                        generation,
                        need,
                        sealed.receive,
                    ));
                }
            }
        }
        self.sealed_dirty = dirty;
    }

    /// Place `conn_index`'s sealed output when closing after its sends have
    /// drained, or drop it behind a bare FIN if the pool cannot cover it.
    #[cfg(uring_engine_only)]
    pub(crate) fn place_sealed_at_close(&mut self, conn_index: u32) -> bool {
        let Some(sealed) = self.send_queues[conn_index as usize].sealed.as_ref() else {
            return false;
        };
        let ticket = sealed.ticket;
        if self.serve_sealed(conn_index) {
            if let Some(ticket) = ticket {
                self.sealed_gone.push(ticket);
            }
            return true;
        }
        self.drop_sealed(conn_index);
        false
    }

    #[cfg(uring_engine_only)]
    pub(crate) fn drop_retained_close_notify_flag(&mut self, conn_index: u32) {
        crate::metrics::POOL.increment(crate::metrics::pool::CLOSE_NOTIFY_DROPPED);
        self.backend_conns[conn_index as usize].close_notify_queued = false;
        if let Some(tls) = self.tls_table.as_mut() {
            tls.close_notify_dropped(conn_index);
        }
    }

    /// Drop every queued send for `idx`, failing each awaited send with
    /// `err()` and returning each bounded entry's copy-pool permit. Sends in
    /// flight are [`fail_in_flight_sends`](Self::fail_in_flight_sends)'.
    ///
    /// The only sanctioned way to discard a queued `PendingSend`: a plain
    /// `queued_sends[idx].clear()` would drop a live [`SlotReservation`]
    /// (debug-assert) and strand the `send_backpressured` future that owns
    /// the entry's id. `err` is a closure because `io::Error` is not
    /// `Clone` and one call may have to fail several ids — see
    /// [`clone_io_error`].
    ///
    /// Callers pass the write error where there is one
    /// (`EventLoop::fail_connection_on_send_error`) and `ConnectionAborted`
    /// at the slot-reuse sites, at `abort`, and when teardown finds bytes
    /// queued with no error.
    pub(crate) fn clear_pending_sends(&mut self, idx: usize, err: impl Fn() -> io::Error) {
        clear_pending_sends_into(
            &mut self.queued_sends[idx],
            &mut self.send_copy_pool,
            #[cfg(uring_engine_only)]
            &mut self.send_slab,
            &mut self.settled_sends,
            &mut self.capacity_released,
            err,
        );
    }

    /// Fail the awaited sends of the `Send`, `SendV`, or `SendZc` in flight on
    /// `idx`, if any, with `err()`, and return their copy-pool permits. Entries that a
    /// progress completion already settled keep their `Ok` and are skipped.
    /// The entries' bytes stay in `send_slots` until the operation's final
    /// completion, since the backend may still write them; that completion
    /// then finds the connection's `send` changed and drops them.
    pub(crate) fn fail_in_flight_sends(&mut self, idx: usize, err: impl Fn() -> io::Error) {
        let SendSide::Send { slot } = self.backend_conns[idx].send else {
            return;
        };
        let Some(in_flight) = self.send_slots[slot as usize].as_mut() else {
            debug_assert!(false, "a send in flight with no send_slots entry");
            return;
        };
        for entry in in_flight.entries.as_mut_slice() {
            if let Some(permit) = entry.permit.take() {
                self.send_copy_pool.release_reservation(permit);
                self.capacity_released = true;
            }
            if let Some((id, _len)) = entry.send_id.take() {
                self.settled_sends.push_back((id, Err(err())));
            }
        }
    }

    /// Why the sink of `source`'s forward takes no more of its bytes, if it
    /// does not: the sink is gone, its slot was recycled, it was aborted or
    /// a close was requested on it (a failed write requests one without
    /// setting `aborted`), all `EPIPE`; its write half is shut down, with the
    /// refusal a send gets there (`write_shutdown_refusal`, which names a
    /// split send that stopped between pieces); or a split bounded send on
    /// it is between pieces (`split_refusal`), since the chunk would land
    /// between them.
    pub(crate) fn forward_refusal(&self, source: u32) -> Option<io::Error> {
        let epipe = || io::Error::from_raw_os_error(libc::EPIPE);
        let Some(st) = self.forward_conn[source as usize].as_ref() else {
            return Some(epipe());
        };
        let (sink, sink_gen) = (st.sink_index, st.sink_generation);
        if self.connections.generation(sink) != sink_gen
            || !self.has_stream(sink as usize)
            || self.send_queues[sink as usize].aborted
        {
            return Some(epipe());
        }
        let Some(c) = self.connections.get(sink) else {
            return Some(epipe());
        };
        if let Some(e) = self.send_queues[sink as usize].write_shutdown_refusal(c.write, sink_gen) {
            return Some(e);
        }
        if c.close_requested() {
            return Some(epipe());
        }
        self.send_queues[sink as usize].split_refusal(sink_gen)
    }

    /// Queue forwarded bytes on the sink, or refuse them, which fails the
    /// forward, for a reason `forward_refusal` gives. The event loop checks
    /// the refusal before it takes the bytes from the source
    /// (`forward_take_accumulated`); the tests push directly.
    #[cfg(test)]
    pub(crate) fn forward_push(
        &mut self,
        executor: &mut crate::runtime::Executor,
        source: u32,
        chunk: bytes::Bytes,
    ) -> Result<(), io::Error> {
        if let Some(e) = self.forward_refusal(source) {
            return Err(e);
        }
        self.forward_queue(executor, source, chunk);
        Ok(())
    }

    /// Queue `chunk` on the sink of `source`'s forward as an awaited send,
    /// which `forward_refusal` has allowed. The forward's future collects
    /// its result (`ForwardSends`).
    ///
    /// On `UringBackend` a chunk of at least `send_zc_threshold` bytes goes
    /// out zero-copy, under a guard that holds `chunk` until the kernel
    /// releases it, unless the sink's zero-copy sends were reported copied
    /// (`zc_copied`), the sink holds `zero_copy_hold_cap` send slab
    /// entries with the slab over half used, or the send cannot be submitted
    /// (the slab has no free entry).
    /// Every other chunk is copied into the queued send.
    fn forward_queue(
        &mut self,
        executor: &mut crate::runtime::Executor,
        source: u32,
        chunk: bytes::Bytes,
    ) {
        let Some(st) = self.forward_conn[source as usize].as_mut() else {
            return;
        };
        let (sink, sink_gen) = (st.sink_index, st.sink_generation);
        let len = chunk.len() as u64;
        st.taken += len;
        let generation = self.connections.generation(source);
        let sink_generation_now = self.connections.generation(sink);
        let sends = self.forward_sends[source as usize].get_or_insert_with(|| {
            let task = crate::runtime::CURRENT_TASK_ID.with(|c| c.get());
            ForwardSends::new(generation, task, sink, sink_gen)
        });
        // The task that created or last polled the future. If it has exited
        // since, the chunk is owned by its id until the future's next poll
        // claims it (`ForwardSends::claim`) or a later connection task with
        // that id exits; until then its completion wakes whatever task has
        // that id, if any. A future not yet polled since it changed tasks
        // waits for nothing, and its first poll collects the result.
        let task_id = sends.task_id;
        // Take the results of the sends that settled, so a future that is
        // not polled while its forward runs holds a `pending` element and a
        // send-table entry only for the sends still queued or in flight,
        // which `forward_sink_full` bounds, rather than one per chunk.
        sends.collect(executor, sink_generation_now);
        // At most `len` (a `usize`) per forward, and each chunk at most one
        // accumulator's worth, which `recv_accumulator_max` bounds below
        // `u32::MAX`.
        let chunk_len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
        let id = executor.register_send_for(sink, task_id);
        if let Some(sends) = self.forward_sends[source as usize].as_mut() {
            sends.pending.push_back((id, chunk_len));
        }
        #[cfg(uring_engine_only)]
        if self.forward_queue_zero_copy(sink, sink_gen, &chunk, id) {
            return;
        }
        self.queue_send(
            sink as usize,
            PendingSend::awaited(Vec::from(chunk), id, chunk_len),
        );
    }

    /// Queue `chunk` on `sink` zero-copy, settling `id` when its send
    /// completes, as `forward_queue` describes. False, with nothing queued,
    /// if it is to be copied instead.
    #[cfg(uring_engine_only)]
    fn forward_queue_zero_copy(
        &mut self,
        sink: u32,
        sink_generation: u32,
        chunk: &bytes::Bytes,
        id: SendId,
    ) -> bool {
        // Below the threshold, and on a connection whose zero-copy sends
        // the kernel reported copying, `SendBuilder` would gather the chunk
        // into a pool slot ahead of bounded sends waiting for one; the
        // queued copy takes no slot.
        let threshold = self.send_zc_threshold;
        if self.send_queues[sink as usize].zc_copied
            || (threshold > 0 && (chunk.len() as u64) < u64::from(threshold))
        {
            return false;
        }
        let token = crate::handler::ConnId::new(sink, sink_generation);
        let mut ctx = self.make_ctx();
        if ctx.zero_copy_over_cap(token) {
            return false;
        }
        // Any refusal left (the send slab full, or a guard it cannot place)
        // copies the chunk.
        ctx.send_parts_awaited(token, id)
            .guard(crate::guard::GuardBox::new(
                super::conn_io::AccumulatorGuard(chunk.clone()),
            ))
            .submit()
            .is_ok()
    }

    /// Take `n` bytes from the front of `source`'s accumulator for a
    /// forward. On `UringBackend` they are detached (`take_frozen`), so a
    /// zero-copy send can hold them without a copy; elsewhere they are
    /// copied, once, into the buffer the queued send writes from.
    fn take_forward_chunk(&mut self, source: u32, n: usize) -> bytes::Bytes {
        #[cfg(uring_engine_only)]
        {
            let frozen = self.accumulators.take_frozen(source);
            let chunk = frozen.slice(..n);
            if n < frozen.len() {
                self.accumulators.put_back(source, frozen.slice(n..));
            }
            self.accumulators.note_consumed(source, n);
            chunk
        }
        #[cfg(not(uring_engine_only))]
        {
            let chunk = bytes::Bytes::from(self.accumulators.data(source)[..n].to_vec());
            self.accumulators.consume(source, n);
            chunk
        }
    }

    /// Move what the accumulator is holding into a running forward, up to its
    /// remaining length, and settle the forward if that satisfies it.
    ///
    /// Two cases need this. A forward starts after the handler parsed a
    /// length header, so the body bytes that arrived with the header are
    /// already in the accumulator and are the front of the forward. And every
    /// later byte reaches the accumulator first: a plaintext source's `Recv`
    /// writes there, and a TLS source's plaintext goes there through
    /// `feed_tls_received_mio` (or `backend_portable_uring::feed_tls_received`
    /// under `uring_engine_only`).
    ///
    /// Returns the settled result if the forward ended here, so the caller can
    /// wake the waiting task.
    pub(crate) fn forward_take_accumulated(
        &mut self,
        executor: &mut crate::runtime::Executor,
        source: u32,
    ) -> Option<Result<(), ForwardRefused>> {
        let st = self.forward_conn[source as usize].as_ref()?;
        let remaining = st.len.saturating_sub(st.taken) as usize;
        let available = self.accumulators.data(source).len().min(remaining);
        if available > 0 {
            // A refused chunk stays in the accumulator, for whoever reads
            // the connection next.
            if let Some(e) = self.forward_refusal(source) {
                self.finish_forward(source, Some(e));
                return Some(Err(ForwardRefused));
            }
            let chunk = self.take_forward_chunk(source, available);
            self.forward_queue(executor, source, chunk);
        }
        if available >= remaining {
            self.finish_forward(source, None);
            return Some(Ok(()));
        }
        None
    }

    /// Whether a connection that forwards its receive buffers should stop
    /// receiving: it holds `forward_hold_cap` send slab entries, and the slab
    /// is over half used. A connection alone on the worker can queue as much
    /// as half the slab, because a peer that writes a large batch before
    /// reading is not stuck, and holding it would stall both sides for good.
    /// The same rule as the io_uring driver's.
    #[cfg(uring_engine_only)]
    pub(crate) fn forward_recv_over_cap(&self, conn_index: u32) -> bool {
        let generation = self.connections.generation(conn_index);
        self.send_slab.over_half_used()
            && self.send_slab.held_by(conn_index, generation) >= self.forward_hold_cap
    }

    /// Whether the entries the sink holds, queued and in flight (settled
    /// ones included), have reached the cap that stops the source reading.
    /// Without this a slow sink grows the queue without bound.
    pub(crate) fn forward_sink_full(&self, source: u32) -> bool {
        self.forward_conn[source as usize]
            .as_ref()
            .is_some_and(|st| self.unsent_entries(st.sink_index as usize) >= self.forward_hold_cap)
    }

    /// Entries of `idx` whose bytes the driver still holds: queued, and in
    /// the `Send` or `SendV` in flight, including those a progress
    /// completion settled, whose bytes stay until the final completion.
    pub(crate) fn unsent_entries(&self, idx: usize) -> usize {
        let in_flight = match self.backend_conns[idx].send {
            SendSide::Send { slot } => self.send_slots[slot as usize]
                .as_ref()
                .map_or(0, |f| f.entries.len()),
            _ => 0,
        };
        self.queued_sends[idx].len() + in_flight
    }

    /// Mark a source to be resumed once its sink drains (`forward_resume`).
    pub(crate) fn mark_forward_resume(&mut self, source: u32) {
        let i = source as usize;
        if !self.forward_resume_flag[i] {
            self.forward_resume_flag[i] = true;
            self.forward_resume.push(source);
        }
    }

    /// Settle a forward and leave the result for the waiting future: `Ok`,
    /// or `error`. The future resolves once the sends the forward queued
    /// have settled.
    pub(crate) fn finish_forward(&mut self, source: u32, error: Option<io::Error>) {
        self.settle_forward(
            source,
            ForwardDone::Settled(match error {
                None => Ok(()),
                Some(e) => Err(e),
            }),
        );
    }

    /// Settle a forward whose source is being torn down. The future, when
    /// it is polled, takes the receive error the source recorded, if any;
    /// a future dropped unpolled leaves that error for the source's reader.
    pub(crate) fn finish_forward_at_close(&mut self, source: u32) {
        self.settle_forward(source, ForwardDone::SourceClosed);
    }

    /// End `source`'s forward and record `done` with its sends. A record
    /// this replaces belongs to an earlier connection on the slot whose
    /// future has not yet taken it (it may be waiting for its sends); it
    /// moves to `forward_done_displaced`, where that future finds it.
    fn settle_forward(&mut self, source: u32, done: ForwardDone) {
        self.end_forward(source);
        let generation = self.connections.generation(source);
        let sends = self.forward_sends[source as usize]
            .take()
            .filter(|s| s.generation == generation);
        if let Some(old) = self.forward_done[source as usize].replace((generation, done, sends)) {
            self.forward_done_displaced.push((source, old));
        }
    }

    /// The settled record of the forward from `source` that started under
    /// `generation`, in `forward_done` or `forward_done_displaced`.
    pub(crate) fn forward_record_mut(
        &mut self,
        source: u32,
        generation: u32,
    ) -> Option<&mut ForwardRecord> {
        let i = source as usize;
        if self.forward_done[i]
            .as_ref()
            .is_some_and(|(g, _, _)| *g == generation)
        {
            return self.forward_done[i].as_mut();
        }
        self.forward_done_displaced
            .iter_mut()
            .find(|(s, (g, _, _))| *s == source && *g == generation)
            .map(|(_, r)| r)
    }

    /// The sends of the forward from `source` that started under
    /// `generation`: from its settled record if it has one, otherwise from
    /// the running forward.
    pub(crate) fn forward_sends_mut(
        &mut self,
        source: u32,
        generation: u32,
    ) -> Option<&mut ForwardSends> {
        if self.forward_record_mut(source, generation).is_some() {
            return self
                .forward_record_mut(source, generation)
                .and_then(|(_, _, s)| s.as_mut());
        }
        self.forward_sends[source as usize]
            .as_mut()
            .filter(|s| s.generation == generation)
    }

    /// Remove and return the record `forward_record_mut` finds.
    pub(crate) fn take_forward_record(
        &mut self,
        source: u32,
        generation: u32,
    ) -> Option<ForwardRecord> {
        let i = source as usize;
        if self.forward_done[i]
            .as_ref()
            .is_some_and(|(g, _, _)| *g == generation)
        {
            return self.forward_done[i].take();
        }
        let pos = self
            .forward_done_displaced
            .iter()
            .position(|(s, (g, _, _))| *s == source && *g == generation)?;
        Some(self.forward_done_displaced.swap_remove(pos).1)
    }

    /// Clear `source`'s forward state, so it takes no more bytes. Its
    /// queued sends stay in `forward_sends` for the future.
    pub(crate) fn end_forward(&mut self, source: u32) {
        if let Some(st) = self.forward_conn[source as usize].take() {
            self.forward_feeder[st.sink_index as usize] = None;
        }
    }

    /// Record `idx` in the dirty-sends list so the pass before the next
    /// wait (`submit_dirty_sends`) visits it. Every push into
    /// `queued_sends`, including the TLS paths that push from the event
    /// loop, must mark the connection, or its queue stalls.
    pub(crate) fn mark_send_dirty(&mut self, idx: usize) {
        if !self.sends_dirty_flag[idx] {
            self.sends_dirty_flag[idx] = true;
            self.sends_dirty.push(idx as u32);
        }
    }

    /// Queue `entry` on connection `idx` and mark it for the submit pass.
    pub(crate) fn queue_send(&mut self, idx: usize, entry: PendingSend) {
        self.queued_sends[idx].push_back(entry);
        self.mark_send_dirty(idx);
    }

    /// Whether connection `idx` has sends the backend has not yet taken
    /// (see [`sends_outstanding`]).
    pub(crate) fn sends_outstanding(&self, idx: usize) -> bool {
        sends_outstanding(&self.queued_sends[idx], &self.backend_conns[idx])
    }

    /// Whether a close of backend connection `idx` waits for its sends:
    /// some are queued or a `Send` or `SendV` is in flight. A due or
    /// in-flight `ShutdownWrite` does not hold the close, whose `Close` ends
    /// the write half anyway; a due one can wait behind a `Writable` that
    /// completes only when the socket has room.
    pub(crate) fn close_waits_for_sends(&self, idx: usize) -> bool {
        !self.queued_sends[idx].is_empty()
            || matches!(self.backend_conns[idx].send, SendSide::Send { .. })
    }

    /// Whether `conn_index` has nothing queued or in flight to write and its
    /// most recent send did not wait for room in the socket: the condition
    /// `SendAdmissionOrder::Budget` puts on the connection of a send that
    /// passes a waiting head. mio keeps a connection's unwritten sends in
    /// `queued_sends` and `send_slots`, not in `ConnSendState`'s `queue` and
    /// `in_flight`. Meaningful only while `track_room_waits` is set.
    pub(crate) fn send_idle(&self, conn_index: u32) -> bool {
        let idx = conn_index as usize;
        !self.sends_outstanding(idx) && !self.send_queues[idx].room_waited
    }

    /// Submit the send-side operation each connection on `sends_dirty` is
    /// ready for. Called before each backend wait, mid task pass once
    /// `SUBMIT_AFTER_SEALED` bytes of TLS records have been sealed, and while
    /// a long batch of completions is dispatched
    /// (`AsyncEventLoop::dispatch_completions`).
    pub(crate) fn submit_dirty_sends(&mut self) {
        let mut dirty = std::mem::take(&mut self.sends_dirty);
        for &conn_index in &dirty {
            self.sends_dirty_flag[conn_index as usize] = false;
            self.submit_sends(conn_index);
        }
        dirty.clear();
        // `submit_sends` marks nothing dirty, so `self.sends_dirty` is still
        // empty; the swap keeps the allocation.
        debug_assert!(self.sends_dirty.is_empty());
        self.sends_dirty = dirty;
    }

    /// Submit the next send-side operation of backend connection
    /// `conn_index`, if it has none in flight (contract 3) and was not
    /// aborted: a `ShutdownWrite` that `shutdown_write` left due, else a
    /// `Send` (one entry) or `SendV` (several) of the queued entries from
    /// the front, up to [`MAX_SEND_IOVECS`] entries and [`MAX_SEND_BYTES`]
    /// bytes, else, with nothing queued, the `ShutdownWrite` of a
    /// `WriteHalf::ShutdownPending`. The completion marks the connection
    /// again when more is left.
    pub(crate) fn submit_sends(&mut self, conn_index: u32) {
        let idx = conn_index as usize;
        let Some(fd) = self.backend_conns[idx].fd else {
            return;
        };
        if self.backend_conns[idx].send != SendSide::Idle || self.send_queues[idx].aborted {
            return;
        }
        let Some(cs) = self.connections.get_mut(conn_index) else {
            return;
        };
        let generation = cs.generation;
        if std::mem::take(&mut self.backend_conns[idx].shutdown_due) {
            self.submit_shutdown(conn_index, fd, generation);
            return;
        }
        #[cfg(uring_engine_only)]
        let sealed_waiting = self.send_queues[idx].sealed.is_some();
        #[cfg(not(uring_engine_only))]
        let sealed_waiting = false;
        if self.queued_sends[idx].is_empty() {
            // A deferred half-close goes out only now, after the final byte.
            if !sealed_waiting && matches!(cs.write, WriteHalf::ShutdownPending) {
                cs.write = WriteHalf::Shutdown;
                self.submit_shutdown(conn_index, fd, generation);
            }
            return;
        }

        let max_send_bytes = self.max_send_bytes;
        let mut total = 0usize;
        let mut partial = false;
        #[cfg(uring_engine_only)]
        let mut zc_send: Option<(u16, crate::buffer::fixed::RegionId)> = None;
        #[cfg(uring_engine_only)]
        let mut is_tls_zc_run = false;
        #[cfg(uring_engine_only)]
        let mut copy_run_slots = 0u8;
        let queue = &mut self.queued_sends[idx];
        #[cfg(uring_engine_only)]
        let front_zero_copy = matches!(
            queue.front().and_then(|e| e.extra.as_ref()),
            Some(SendExtra::ZeroCopy { .. })
        );
        #[cfg(not(uring_engine_only))]
        let front_zero_copy = false;
        // The common send, one entry and not zero-copy, goes out as one
        // `Op::Send` naming the entry's unsent bytes, with no vectors. A
        // coalesced TLS run needs two entries, so it is never this.
        // `one` is where those bytes start.
        let mut one: Option<*const u8> = None;
        // A zero-copy entry that one operation carries whole goes out naming
        // its slab entry's iovecs, which outlive the operation (the slab
        // holds them until the notifications land), so it takes no vectors
        // either and is not copied into `iov`. `UringBackend` copies the
        // array at submission and drops empty slices without validating
        // them, as the loop below drops them.
        #[cfg(uring_engine_only)]
        let mut zc_iov: Option<(*const libc::iovec, u32)> = None;
        #[cfg(uring_engine_only)]
        let zc_whole = matches!(
            queue.front(),
            Some(PendingSend {
                extra: Some(SendExtra::ZeroCopy { total, .. }),
                ..
            }) if *total <= max_send_bytes
        );
        #[cfg(not(uring_engine_only))]
        let zc_whole = false;
        let (entries, iov) = if queue.len() == 1 && !front_zero_copy {
            let entry = queue.pop_front().expect("one entry");
            let (base_ptr, rest_len, _) = entry.unsent();
            if rest_len > max_send_bytes {
                // Longer than one operation carries: send the first part,
                // and put the entry back at the front when it completes.
                partial = true;
                total = max_send_bytes;
            } else {
                total = rest_len;
            }
            one = Some(base_ptr);
            (SendEntries::One(entry), Vec::new())
        } else if zc_whole {
            #[cfg(uring_engine_only)]
            {
                let entry = queue.pop_front().expect("front exists");
                let Some(SendExtra::ZeroCopy {
                    slab_idx,
                    region,
                    total: len,
                }) = entry.extra
                else {
                    unreachable!()
                };
                // No operation has started it: one that did left more than
                // `max_send_bytes` unsent (`partial`), so `len` would be
                // larger.
                debug_assert_eq!(entry.offset, 0);
                let v = self.send_slab.iovecs(slab_idx);
                zc_iov = Some((v.as_ptr(), v.len() as u32));
                total = len;
                zc_send = Some((slab_idx, region));
                (SendEntries::One(entry), Vec::new())
            }
            #[cfg(not(uring_engine_only))]
            unreachable!()
        } else {
            #[cfg(uring_engine_only)]
            let is_tls = self.backend_conns[idx].tls
                || self.tls_table.as_ref().is_some_and(|t| t.has(conn_index));
            let (mut entries, mut iov) = self.spare_send_vecs.pop().unwrap_or_default();
            // At most `SPARE_SEND_VEC_CAP`, and exact, so that an operation within
            // it keeps its vectors; a larger one grows them as it pushes.
            let wanted = queue.len().min(SPARE_SEND_VEC_CAP);
            entries.reserve_exact(wanted);
            iov.reserve_exact(wanted);

            #[cfg(uring_engine_only)]
            if front_zero_copy {
                let entry = queue.pop_front().expect("front exists");
                let Some(SendExtra::ZeroCopy {
                    slab_idx, region, ..
                }) = entry.extra
                else {
                    unreachable!()
                };
                let mut skip = entry.offset;
                for v in self.send_slab.iovecs(slab_idx) {
                    let len = v.iov_len;
                    if skip >= len {
                        skip -= len;
                        continue;
                    }
                    let avail = len - skip;
                    let room = max_send_bytes - total;
                    if room == 0 {
                        partial = true;
                        break;
                    }
                    let take = avail.min(room);
                    if take > 0 {
                        iov.push(libc::iovec {
                            // SAFETY: `skip < len` inside a valid slab iovec.
                            iov_base: unsafe { (v.iov_base as *const u8).add(skip) }
                                as *mut libc::c_void,
                            iov_len: take,
                        });
                        total += take;
                    }
                    skip = 0;
                    if take < avail {
                        partial = true;
                        break;
                    }
                }
                zc_send = Some((slab_idx, region));
                entries.push(entry);
            }

            // Coalesced TLS ciphertext run: two or more consecutive `PoolSlot`
            // entries totalling at least `tls_send_zc_threshold` bytes go out as
            // one `Op::SendZc` (naming the registered send pool when enabled) if
            // not Unix-domain, not at `zero_copy_hold_cap`, the slab has a free
            // entry, and zero-copy runs stay within half the pool.
            #[cfg(uring_engine_only)]
            if entries.is_empty() && is_tls {
                use crate::buffer::send_slab::MAX_IOVECS;
                let is_unix = self.connections.get(conn_index).is_some_and(|c| {
                    matches!(c.peer_addr, Some(crate::connection::PeerAddr::Unix(_)))
                }) || self.backend.is_unix(fd);
                // A connection whose zero-copy sends the kernel copied sends
                // its runs copying, as a Unix-domain one does (#842).
                let no_zc = is_unix || self.send_queues[conn_index as usize].zc_copied;
                let mut run_len = 0usize;
                let mut run_total = 0usize;
                for entry in queue.iter().take(MAX_IOVECS) {
                    let Some(SendExtra::PoolSlot { len, .. }) = entry.extra else {
                        break;
                    };
                    let rem = len - entry.offset;
                    if run_total.saturating_add(rem) > max_send_bytes
                        || run_total.saturating_add(rem) > u32::MAX as usize
                    {
                        break;
                    }
                    run_total += rem;
                    run_len += 1;
                }
                let zc_min = tls_zc_min(self.tls_send_zc_threshold, is_tls, no_zc, || {
                    self.send_slab.zero_copy_over_cap(
                        conn_index,
                        generation,
                        self.zero_copy_hold_cap,
                    )
                });
                if run_len >= 2
                    && zc_min != 0
                    && run_total >= zc_min as usize
                    && self.send_slab.has_free()
                    && zc_pool_allows(
                        &self.send_copy_pool,
                        &self.send_slab,
                        self.copy_run_slots,
                        run_len,
                    )
                {
                    let mut pool_slots = [u16::MAX; MAX_IOVECS];
                    for pool_slot in pool_slots.iter_mut().take(run_len) {
                        let mut entry = queue.pop_front().expect("counted above");
                        let Some(SendExtra::PoolSlot { slot, ptr, len }) = entry.extra.take()
                        else {
                            unreachable!()
                        };
                        let rem = len - entry.offset;
                        // SAFETY: `entry.offset <= len` inside the pool slot.
                        let base = unsafe { ptr.add(entry.offset) };
                        *pool_slot = slot;
                        iov.push(libc::iovec {
                            iov_base: base as *mut libc::c_void,
                            iov_len: rem,
                        });
                        entry.extra = Some(SendExtra::SlabOwned { len });
                        entries.push(entry);
                    }
                    let (slab_idx, _) = self
                        .send_slab
                        .allocate_coalesced(
                            conn_index,
                            generation,
                            &iov,
                            &pool_slots[..run_len],
                            run_total as u32,
                            [],
                        )
                        .expect("has_free checked above");
                    let region = match self.tls_zc_fixed_buf {
                        Some(buf) => crate::buffer::fixed::RegionId(buf),
                        None => crate::buffer::fixed::RegionId::UNREGISTERED,
                    };
                    total = run_total;
                    zc_send = Some((slab_idx, region));
                    is_tls_zc_run = true;
                }
            }

            // `PoolSlot` entries this loop takes, for `copy_run_slots`.
            #[cfg(uring_engine_only)]
            let mut pool_slot_entries = 0usize;
            if entries.is_empty() {
                while let Some(front) = queue.front() {
                    #[cfg(uring_engine_only)]
                    if matches!(front.extra, Some(SendExtra::ZeroCopy { .. })) {
                        break;
                    }
                    if iov.len() == MAX_SEND_IOVECS {
                        break;
                    }
                    #[cfg(uring_engine_only)]
                    let (base_ptr, rest_len, is_pool_slot) = front.unsent();
                    #[cfg(not(uring_engine_only))]
                    let (base_ptr, rest_len, _) = front.unsent();
                    let room = max_send_bytes - total;
                    let take = if rest_len <= room {
                        rest_len
                    } else if entries.is_empty() {
                        // Longer than one operation carries: send the first part,
                        // and put the entry back at the front when it completes.
                        partial = true;
                        room
                    } else {
                        break;
                    };
                    if take > 0 {
                        iov.push(libc::iovec {
                            iov_base: base_ptr as *mut libc::c_void,
                            iov_len: take,
                        });
                    }
                    total += take;
                    #[cfg(uring_engine_only)]
                    {
                        pool_slot_entries += usize::from(is_pool_slot);
                    }
                    entries.push(queue.pop_front().expect("front exists"));
                    if partial {
                        break;
                    }
                }
            }
            #[cfg(uring_engine_only)]
            if zc_send.is_none() && pool_slot_entries >= 2 {
                copy_run_slots = pool_slot_entries.min(u8::MAX as usize) as u8;
            }
            (SendEntries::Many(entries), iov)
        };
        let slot = match self.send_slots_free.pop() {
            Some(slot) => slot,
            None => {
                self.send_slots.push(None);
                (self.send_slots.len() - 1) as u32
            }
        };
        let in_flight = InFlightSend {
            conn_index,
            generation,
            entries,
            iov,
            total,
            partial,
            waited: false,
            settled: 0,
            settled_bytes: 0,
            written: 0,
            #[cfg(uring_engine_only)]
            zc_slab: zc_send.map(|(slab_idx, _)| slab_idx),
            #[cfg(uring_engine_only)]
            copy_run_slots,
        };
        if total == 0 {
            // Only zero-length entries, which nothing writes: settle them
            // now. A fire-and-forget empty send on a plaintext connection
            // (`DriverCtx::send`) is queued and reaches this.
            self.send_slots_free.push(slot);
            self.settle_entries(idx, in_flight);
            #[cfg(uring_engine_only)]
            if let Some((slab_idx, _)) = zc_send {
                self.send_slab.mark_awaiting_notifications(slab_idx);
                if self.send_slab.should_release(slab_idx) {
                    for ps in self.send_slab.release(slab_idx) {
                        self.send_copy_pool.release(ps);
                        self.capacity_released = true;
                    }
                }
            }
            self.submit_sends(conn_index);
            return;
        }
        #[cfg(uring_engine_only)]
        let op = if let Some(buf) = one {
            Op::Send {
                fd,
                buf,
                len: total as u32,
            }
        } else if let Some((_, region)) = zc_send {
            let (iov, iovcnt) =
                zc_iov.unwrap_or((in_flight.iov.as_ptr(), in_flight.iov.len() as u32));
            Op::SendZc {
                fd,
                iov,
                iovcnt,
                region,
            }
        } else if in_flight.iov.len() == 1 {
            Op::Send {
                fd,
                buf: in_flight.iov[0].iov_base as *const u8,
                len: total as u32,
            }
        } else {
            Op::SendV {
                fd,
                iov: in_flight.iov.as_ptr(),
                iovcnt: in_flight.iov.len() as u32,
            }
        };
        #[cfg(not(uring_engine_only))]
        let op = if let Some(buf) = one {
            Op::Send {
                fd,
                buf,
                len: total as u32,
            }
        } else if in_flight.iov.len() == 1 {
            Op::Send {
                fd,
                buf: in_flight.iov[0].iov_base as *const u8,
                len: total as u32,
            }
        } else {
            Op::SendV {
                fd,
                iov: in_flight.iov.as_ptr(),
                iovcnt: in_flight.iov.len() as u32,
            }
        };
        let user_data = encode_user_data(UD_SEND, conn_index, slot);
        // SAFETY: the operation names `in_flight.iov` and, through it, the
        // entries' buffers (for `SendEntries::One`, the one entry's buffer
        // directly), which `send_slots[slot]` owns until the
        // completion: moving the `InFlightSend` into the table moves no heap
        // buffer, and nothing writes to the entries meanwhile. A whole
        // zero-copy entry's `Op::SendZc` names its slab entry's iovecs
        // instead, which the slab keeps unchanged until it releases the
        // entry, after the operation's final completion and notifications.
        // The worker drains the backend before the driver drops.
        match unsafe { self.backend.submit(op, user_data) } {
            Ok(()) => {
                #[cfg(uring_engine_only)]
                {
                    self.copy_run_slots += in_flight.copy_run_slots as usize;
                    if is_tls_zc_run && let Some((slab_idx, region)) = zc_send {
                        self.send_slab.note_run_pushed(slab_idx, true);
                        crate::metrics::RING.increment(crate::metrics::ring::TLS_SEND_ZC);
                        if region != crate::buffer::fixed::RegionId::UNREGISTERED {
                            crate::metrics::RING.increment(crate::metrics::ring::TLS_SEND_ZC_FIXED);
                        }
                    }
                }
                self.send_slots[slot as usize] = Some(in_flight);
                self.sends_submitted.push(slot);
                self.backend_conns[idx].send = SendSide::Send { slot };
            }
            // Over the limits the backend was set up with, which
            // `backend_limits` sizes for every connection: a driver bug.
            // The entries go back, and the connection closes.
            Err(e) => {
                debug_assert!(false, "Send refused: {e}");
                log::warn!("connection {conn_index}: Send refused: {e}");
                self.send_slots_free.push(slot);
                #[cfg(uring_engine_only)]
                if is_tls_zc_run && let Some((slab_idx, _)) = zc_send {
                    for ps in self.send_slab.release(slab_idx) {
                        self.send_copy_pool.release(ps);
                        self.capacity_released = true;
                    }
                }
                match in_flight.entries {
                    SendEntries::One(entry) => self.queued_sends[idx].push_front(entry),
                    SendEntries::Many(entries) => {
                        for entry in entries.into_iter().rev() {
                            self.queued_sends[idx].push_front(entry);
                        }
                    }
                }
                self.backend_conns[idx].send_failed = true;
                self.clear_pending_sends(idx, || clone_io_error(&e));
                self.close_connection(conn_index);
            }
        }
    }

    /// Submit a `ShutdownWrite` on backend connection `conn_index`, whose
    /// write half is marked `Shutdown`.
    fn submit_shutdown(&mut self, conn_index: u32, fd: BackendFd, generation: u32) {
        let user_data = encode_user_data(UD_SHUTDOWN, conn_index, generation);
        // SAFETY: the operation names no memory.
        match unsafe { self.backend.submit(Op::ShutdownWrite { fd }, user_data) } {
            Ok(()) => self.backend_conns[conn_index as usize].send = SendSide::Shutdown,
            // Over the backend's limits, which `backend_limits` sizes for
            // every connection.
            Err(e) => {
                debug_assert!(false, "ShutdownWrite refused: {e}");
                log::warn!("connection {conn_index}: ShutdownWrite refused: {e}");
                crate::metrics::CONNECTIONS.increment(crate::metrics::conn::SHUTDOWN_FAILED);
            }
        }
    }

    /// Settle the entries of a completed `Send`, `SendV` or `SendZc` that no
    /// progress completion settled (`settle_entry`), then keep its vectors
    /// (`keep_send_vecs`). The last entry of a `partial` operation goes
    /// back to the front of the queue with its offset moved on. Any
    /// `SendExtra::PoolSlot` held by completed entries is released here
    /// (never during `progress_send`, while the backend still references the
    /// slot's bytes).
    fn settle_entries(&mut self, idx: usize, in_flight: InFlightSend) {
        let InFlightSend {
            entries,
            iov,
            partial,
            total,
            settled,
            ..
        } = in_flight;
        match entries {
            SendEntries::One(mut entry) => {
                if partial {
                    entry.offset += total;
                    self.queued_sends[idx].push_front(entry);
                    return;
                }
                #[cfg(uring_engine_only)]
                if let Some(SendExtra::PoolSlot { slot, .. }) = entry.extra.take() {
                    self.send_copy_pool.release(slot);
                    self.capacity_released = true;
                }
                if settled == 0 {
                    self.settle_entry(idx, &mut entry);
                }
            }
            SendEntries::Many(mut entries) => {
                if partial && let Some(mut last) = entries.pop() {
                    last.offset += total;
                    self.queued_sends[idx].push_front(last);
                }
                // One pass, in place: release the pool slot of every
                // completed entry, including any whose send_id already
                // settled on an earlier progress completion, and settle the
                // rest (the first `settled` settled on progress completions).
                for (i, entry) in entries.iter_mut().enumerate() {
                    #[cfg(uring_engine_only)]
                    if let Some(SendExtra::PoolSlot { slot, .. }) = entry.extra.take() {
                        self.send_copy_pool.release(slot);
                        self.capacity_released = true;
                    }
                    if i >= settled {
                        self.settle_entry(idx, entry);
                    }
                }
                self.keep_send_vecs(entries, iov);
            }
        }
    }

    /// Keep the `entries` and `iov` vectors of a send whose operation has
    /// completed, emptied, in `spare_send_vecs` for `submit_sends` to reuse.
    /// A `SendEntries::One` send has none. The backend no longer reads
    /// `iov`: its final completion has arrived (`MioBackend` reads the array
    /// until then, `UringBackend` copies it at submission). Entries still in
    /// `entries` drop here.
    fn recycle_send_vecs(&mut self, in_flight: InFlightSend) {
        if let SendEntries::Many(entries) = in_flight.entries {
            self.keep_send_vecs(entries, in_flight.iov);
        }
    }

    /// `recycle_send_vecs` for the vectors themselves. Keeps at most
    /// `send_slots.len()` pairs, which is at least the number of sends in
    /// flight at once, and neither vector with capacity beyond
    /// [`SPARE_SEND_VEC_CAP`].
    fn keep_send_vecs(&mut self, mut entries: Vec<PendingSend>, mut iov: Vec<libc::iovec>) {
        if self.spare_send_vecs.len() >= self.send_slots.len()
            || entries.capacity() > SPARE_SEND_VEC_CAP
            || iov.capacity() > SPARE_SEND_VEC_CAP
            || (entries.capacity() == 0 && iov.capacity() == 0)
        {
            return;
        }
        entries.clear();
        iov.clear();
        self.spare_send_vecs.push((entries, iov));
    }

    /// Release every `SendExtra::PoolSlot` in `entries` once the backend's
    /// operation referencing them has completed.
    #[cfg(uring_engine_only)]
    fn release_pool_slot_entries(&mut self, entries: &mut [PendingSend]) {
        for entry in entries {
            if let Some(SendExtra::PoolSlot { slot, .. }) = entry.extra.take() {
                self.send_copy_pool.release(slot);
                self.capacity_released = true;
            }
        }
    }

    /// Account for the operation completion of a `SendZc` carrying `slab_idx`.
    /// When `has_more` (`F_MORE`) is set, parks `slot` in `send_slots` until
    /// `F_NOTIF` lands so the guards and copy slot stay alive; otherwise frees
    /// `slot` and releases `slab_idx` once no notifications remain.
    #[cfg(uring_engine_only)]
    fn finish_zc_slab(
        &mut self,
        slot: u32,
        conn_index: u32,
        generation: u32,
        slab_idx: u16,
        has_more: bool,
        final_part: bool,
    ) {
        if has_more {
            self.send_slab.inc_pending_notifs(slab_idx);
            if final_part {
                self.send_slab.mark_awaiting_notifications(slab_idx);
            }
            self.send_slots[slot as usize] = Some(InFlightSend {
                conn_index,
                generation,
                entries: SendEntries::Many(Vec::new()),
                settled: 0,
                settled_bytes: 0,
                written: 0,
                iov: Vec::new(),
                total: 0,
                partial: false,
                waited: false,
                zc_slab: Some(slab_idx),
                copy_run_slots: 0,
            });
        } else {
            self.send_slots_free.push(slot);
            if final_part {
                self.send_slab.mark_awaiting_notifications(slab_idx);
                if self.send_slab.should_release(slab_idx) {
                    for pool_slot in self.send_slab.release(slab_idx) {
                        self.send_copy_pool.release(pool_slot);
                        self.capacity_released = true;
                    }
                }
            }
        }
    }

    /// Settle one entry of connection `idx` whose bytes are all written:
    /// return its permit, complete its awaited send with the length it
    /// reports, and, under `SendAdmissionOrder::Budget`, carry the waits into
    /// `room_waited` as io_uring's `end_logical_send` does.
    fn settle_entry(&mut self, idx: usize, entry: &mut PendingSend) {
        if let Some(permit) = entry.permit.take() {
            self.send_copy_pool.release_reservation(permit);
            self.capacity_released = true;
        }
        let settled = entry.send_id.take();
        let awaited = settled.is_some();
        if let Some((id, len)) = settled {
            self.settled_sends.push_back((id, Ok(len)));
        }
        // This send's wait joins the ones since the last awaited send,
        // and an awaited send leaves them as the connection's
        // `room_waited`.
        if self.track_room_waits {
            let state = &mut self.send_queues[idx];
            if state.waited_entries > 0 {
                state.waited_entries -= 1;
                state.send_waited = true;
            }
            if awaited {
                state.room_waited = std::mem::take(&mut state.send_waited);
            }
        }
    }

    /// A progress completion of the `Send`, `SendV`, or `SendZc` in `slot`: the
    /// backend has written its first `written` bytes and the operation is still in
    /// flight (contract 4 in `completion_backend`). Every entry whose bytes
    /// lie within them settles (`settle_entry`), in order. With `waited`
    /// (the completion's `F_WAITED`) the operation stopped for room after
    /// `written` bytes, and the entries left, with the sends queued behind
    /// them, are marked as waited for room (`mark_stopped`). The last entry
    /// of a `partial` operation has bytes after the operation's, so no
    /// progress settles it.
    fn progress_send(&mut self, slot: u32, written: i32, waited: bool) {
        let Some(mut in_flight) = self.send_slots[slot as usize].take() else {
            debug_assert!(false, "a Send progress for an empty slot {slot}");
            return;
        };
        let idx = in_flight.conn_index as usize;
        let live = self
            .connections
            .get(in_flight.conn_index)
            .is_some_and(|c| c.generation == in_flight.generation)
            && self.backend_conns[idx].send == (SendSide::Send { slot });
        // A stale operation's ids and permits were taken out at teardown
        // (`fail_in_flight_sends`); its progress settles nothing.
        if live {
            debug_assert!(
                written >= 0
                    && (written as usize) < in_flight.total
                    && written as usize >= in_flight.written,
                "progress {written} after {} of {} (contract 4)",
                in_flight.written,
                in_flight.total
            );
            let written = (written.max(0) as usize).min(in_flight.total);
            if written > in_flight.written {
                crate::metrics::BYTES.add(
                    crate::metrics::bytes::SENT,
                    (written - in_flight.written) as u64,
                );
                in_flight.written = written;
            }
            while !in_flight.partial && in_flight.settled < in_flight.entries.len() {
                let entry = &mut in_flight.entries.as_mut_slice()[in_flight.settled];
                let end = in_flight.settled_bytes + (entry.byte_len() - entry.offset);
                if end > in_flight.written {
                    break;
                }
                self.settle_entry(idx, entry);
                in_flight.settled += 1;
                in_flight.settled_bytes = end;
            }
            if waited {
                self.mark_stopped(&mut in_flight);
            }
        }
        self.send_slots[slot as usize] = Some(in_flight);
    }

    /// A `Send`, `SendV`, or `SendZc` completed with `result` (or delivered an
    /// `F_NOTIF` completion for a zero-copy send). On success its entries
    /// settle (`settle_entries`) and the connection is marked for its next
    /// send-side operation. Returns the connection and the error when the
    /// send failed on a live connection: its own awaited sends have failed
    /// with it, and the caller fails the rest and closes the connection
    /// (`EventLoop::fail_connection_on_send_error`).
    ///
    /// `flags` are the completion's. With `F_PROGRESS` the operation is still
    /// in flight and `result` is the bytes written so far
    /// (`progress_send`). On a final completion `F_WAITED` says the backend
    /// found the socket full during the operation, so, unless a progress
    /// completion or `note_sends_waited` has marked the operation, the
    /// entries not yet settled are marked as `note_sends_waited` marks
    /// them.
    pub(crate) fn complete_send(
        &mut self,
        slot: u32,
        result: i32,
        flags: u32,
    ) -> Option<(u32, io::Error)> {
        #[cfg(uring_engine_only)]
        use crate::backend::completion_backend::{F_MORE, F_NOTIF};
        use crate::backend::completion_backend::{F_PROGRESS, F_WAITED};
        let waited = flags & F_WAITED != 0;
        if flags & F_PROGRESS != 0 {
            self.progress_send(slot, result, waited);
            return None;
        }
        #[cfg(uring_engine_only)]
        if flags & F_NOTIF != 0 {
            let Some(in_flight) = self.send_slots[slot as usize].take() else {
                debug_assert!(false, "a Send F_NOTIF for an empty slot {slot}");
                return None;
            };
            self.send_slots_free.push(slot);
            // The kernel copied the send's data (#842): later sends on the
            // connection, if it is still the same occupant, are copied by
            // ringline instead.
            if flags & crate::backend::completion_backend::F_ZC_COPIED != 0
                && self.connections.generation(in_flight.conn_index) == in_flight.generation
            {
                let state = &mut self.send_queues[in_flight.conn_index as usize];
                if !state.zc_copied_reported {
                    state.zc_copied_reported = true;
                    crate::metrics::POOL.increment(crate::metrics::pool::SEND_ZC_COPIED);
                }
                if self.zero_copy_copied_fallback {
                    state.zc_copied = true;
                }
            }
            if let Some(slab_idx) = in_flight.zc_slab {
                self.send_slab.dec_pending_notifs(slab_idx);
                if self.send_slab.should_release(slab_idx) {
                    for pool_slot in self.send_slab.release(slab_idx) {
                        self.send_copy_pool.release(pool_slot);
                        self.capacity_released = true;
                    }
                }
            }
            return None;
        }
        let Some(mut in_flight) = self.send_slots[slot as usize].take() else {
            debug_assert!(false, "a Send completion for an empty slot {slot}");
            return None;
        };
        #[cfg(uring_engine_only)]
        {
            self.copy_run_slots -= in_flight.copy_run_slots as usize;
        }
        #[cfg(uring_engine_only)]
        let (has_more, zc_slab) = (flags & F_MORE != 0, in_flight.zc_slab);
        #[cfg(uring_engine_only)]
        if zc_slab.is_none() {
            self.send_slots_free.push(slot);
        }
        #[cfg(not(uring_engine_only))]
        self.send_slots_free.push(slot);
        let conn_index = in_flight.conn_index;
        let generation = in_flight.generation;
        let idx = conn_index as usize;
        let live = self
            .connections
            .get(conn_index)
            .is_some_and(|c| c.generation == generation)
            && self.backend_conns[idx].send == (SendSide::Send { slot });
        if !live {
            // The connection was torn down while the send was in flight, and
            // its `Close` cancelled it; `fail_in_flight_sends` took the ids
            // and permits out. Release any pool slots and handle the ZC slab
            // entry (which still waits for `F_NOTIF` when `F_MORE` is set).
            debug_assert!(
                in_flight
                    .entries
                    .as_slice()
                    .iter()
                    .all(|e| e.send_id.is_none() && e.permit.is_none()),
                "a stale send still holds an id or a permit"
            );
            #[cfg(uring_engine_only)]
            {
                self.release_pool_slot_entries(in_flight.entries.as_mut_slice());
                if let Some(slab_idx) = zc_slab {
                    self.finish_zc_slab(slot, conn_index, generation, slab_idx, has_more, true);
                }
            }
            self.recycle_send_vecs(in_flight);
            return None;
        }
        self.backend_conns[idx].send = SendSide::Idle;
        if result < 0 {
            let err = io::Error::from_raw_os_error(-result);
            self.backend_conns[idx].send_failed = true;
            for entry in in_flight.entries.as_mut_slice() {
                if let Some(permit) = entry.permit.take() {
                    self.send_copy_pool.release_reservation(permit);
                    self.capacity_released = true;
                }
                if let Some((id, _len)) = entry.send_id.take() {
                    self.settled_sends
                        .push_back((id, Err(clone_io_error(&err))));
                }
            }
            #[cfg(uring_engine_only)]
            {
                self.release_pool_slot_entries(in_flight.entries.as_mut_slice());
                if let Some(slab_idx) = zc_slab {
                    self.finish_zc_slab(slot, conn_index, generation, slab_idx, has_more, true);
                }
            }
            self.recycle_send_vecs(in_flight);
            return Some((conn_index, err));
        }
        debug_assert_eq!(
            result as usize, in_flight.total,
            "a short Send (contract 4)"
        );
        crate::metrics::BYTES.add(
            crate::metrics::bytes::SENT,
            (in_flight.total - in_flight.written) as u64,
        );
        if waited {
            self.mark_waited(&mut in_flight);
        }
        #[cfg(uring_engine_only)]
        let partial = in_flight.partial;
        self.settle_entries(idx, in_flight);
        #[cfg(uring_engine_only)]
        if let Some(slab_idx) = zc_slab {
            self.finish_zc_slab(slot, conn_index, generation, slab_idx, has_more, !partial);
        }
        if self.sends_outstanding(idx)
            || self
                .connections
                .get(conn_index)
                .is_some_and(|c| matches!(c.write, WriteHalf::ShutdownPending))
        {
            self.mark_send_dirty(idx);
        } else if self.track_room_waits {
            // The connection is idle under `SendAdmissionOrder::Budget`, so a
            // waiter on it may now pass a waiting head: the end-of-iteration
            // capacity wake looks for it.
            self.capacity_released = true;
        }
        None
    }

    /// A `ShutdownWrite` completed with `result`: the connection's next
    /// send-side operation may go.
    pub(crate) fn complete_shutdown(&mut self, conn_index: u32, generation: u32, result: i32) {
        let idx = conn_index as usize;
        if !self
            .connections
            .get(conn_index)
            .is_some_and(|c| c.generation == generation)
            || self.backend_conns[idx].send != SendSide::Shutdown
        {
            return;
        }
        self.backend_conns[idx].send = SendSide::Idle;
        if result < 0 && result != -libc::ECANCELED {
            crate::metrics::CONNECTIONS.increment(crate::metrics::conn::SHUTDOWN_FAILED);
        }
        if self.sends_outstanding(idx) {
            self.mark_send_dirty(idx);
        }
    }

    /// After a backend wait, with its completions handled: a `Send` or
    /// `SendV` submitted before the wait and still in flight waited for room
    /// in the socket, for a backend without `Caps::SEND_WAITED`, which
    /// attempts every send in the wait that follows its submission
    /// (contract 7). With the capability this only clears `submitted`. Each
    /// awaited send then in flight or queued on its connection is marked for
    /// `SendCompletion::waited_for_room`, once, and under
    /// `SendAdmissionOrder::Budget` the connection's `room_waited` is set,
    /// with `waited_entries` counting those entries.
    ///
    /// On a backend without `Caps::SEND_WAITED`, completion handling submits
    /// no send (`AsyncEventLoop::flush_interval` is `None` there), so a slot
    /// still occupied here is the send that was submitted before the wait. A
    /// send that found the socket full and completed within the wait is
    /// marked from its completion's `F_WAITED` instead (`complete_send`).
    pub(crate) fn note_sends_waited(&mut self, submitted: &mut Vec<u32>) {
        if !self.infer_send_waits {
            submitted.clear();
            return;
        }
        for slot in submitted.drain(..) {
            let Some(mut in_flight) = self.send_slots[slot as usize].take() else {
                continue;
            };
            self.mark_stopped(&mut in_flight);
            self.send_slots[slot as usize] = Some(in_flight);
        }
    }

    /// `mark_stopped`, unless `in_flight` has been marked: for a final
    /// completion's `F_WAITED`, which says the socket was full at some point
    /// during the operation, not where.
    fn mark_waited(&mut self, in_flight: &mut InFlightSend) {
        if !in_flight.waited {
            self.mark_stopped(in_flight);
        }
    }

    /// Mark `in_flight` as a send stopped for room: each awaited send not
    /// yet settled in it or queued behind it on its connection for
    /// `SendCompletion::waited_for_room`, each send once, and under
    /// `SendAdmissionOrder::Budget` the connection's `room_waited`, with
    /// `waited_entries` counting those entries.
    fn mark_stopped(&mut self, in_flight: &mut InFlightSend) {
        in_flight.waited = true;
        let idx = in_flight.conn_index as usize;
        let queue = &mut self.queued_sends[idx];
        let unsettled = &mut in_flight.entries.as_mut_slice()[in_flight.settled..];
        for entry in unsettled.iter_mut().chain(queue.iter_mut()) {
            if let Some((id, _)) = entry.send_id
                && !std::mem::replace(&mut entry.waited_for_room, true)
            {
                self.room_waited_sends.push(id);
            }
        }
        if self.track_room_waits {
            let state = &mut self.send_queues[idx];
            state.waited_entries = in_flight.entries.len() - in_flight.settled + queue.len();
            state.room_waited = true;
        }
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        // Cancel the backend's operations before anything they name goes:
        // the `Recv` buffers in `recv_slots` and the `Connect` addresses in
        // `connect_slots` drop after this body, unless `drain` leaves
        // operations outstanding, when they are leaked below. The backend
        // closes its descriptors when it drops.
        let mut cancelled = Vec::new();
        #[cfg(uring_engine_only)]
        let drain_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        #[cfg(not(uring_engine_only))]
        let drain_deadline = std::time::Instant::now();
        let outstanding = self.backend.drain(&mut cancelled, drain_deadline);
        #[cfg(test)]
        let outstanding = outstanding.map(|n| n + self.drain_outstanding_extra);
        #[cfg(uring_engine_only)]
        {
            for c in &cancelled {
                let (tag, _, slot) = decode_user_data(c.user_data);
                if tag == UD_FS_META {
                    self.discard_fs_meta_at_exit(slot, c.result);
                }
            }
            // Only reclaim remaining fs metadata heap pointers once the
            // backend confirmed zero operations remain in flight.
            if matches!(outstanding, Ok(0)) {
                for meta in self.fs_meta_slots.drain(..).flatten() {
                    meta.reclaim();
                }
            }
        }
        // Operations the backend could not end may still use their memory
        // (contract 8): a `CloseDrain` receive writes `close_drain_buf`, a
        // `Recv` writes its `recv_slots` buffer, and a `Connect` reads its
        // address in `connect_slots`. Leak them all. A TLS receive with the
        // unbuffered engine writes the connection's own ciphertext buffer.
        // `CiphertextBuf`'s drop leaks an allocation with a receive in
        // flight but debug-asserts that the driver took it out first, so
        // take it out of the TLS state here and leak it.
        if !matches!(outstanding, Ok(0)) {
            std::mem::forget(std::mem::take(&mut self.close_drain_buf));
            if let Some(t) = self.tls_table.as_mut() {
                for entry in self.recv_slots.iter().flatten() {
                    if matches!(entry.buf, RecvBuf::Tls(None))
                        && let Some(buf) = crate::tls::tls_take_recv_allocation(t, entry.conn_index)
                    {
                        std::mem::forget(buf);
                    }
                }
            }
            std::mem::forget(std::mem::take(&mut self.recv_slots));
            std::mem::forget(std::mem::take(&mut self.connect_slots));
        }
        // A TLS receive into the connection's own ciphertext buffer ends in
        // its engine, which otherwise leaks the buffer as still written to.
        // A receive whose TLS state was released owns its allocation, which
        // drops with `recv_slots`.
        if matches!(outstanding, Ok(0)) {
            for entry in self.recv_slots.iter_mut() {
                if let Some(InFlightRecv {
                    conn_index,
                    buf: RecvBuf::Tls(buf @ None),
                    ..
                }) = entry
                    && let Some(t) = self.tls_table.as_mut()
                {
                    crate::tls::tls_recv_cancel(t, *conn_index, buf.take());
                }
            }
        }

        // Close connections still queued for this worker: dropping the
        // receiver drops what is queued (`crate::handoff`).
        drop(self.accept_rx.take());

        // Hand back the copy-pool permits of any bounded sends still
        // queued or in flight. Worker shutdown drops the driver with
        // whatever is in `queued_sends` and `send_slots`; a `PendingSend`'s
        // `SlotReservation` cannot release itself and debug-asserts if it is
        // dropped unfilled, so this is the last of the disposal paths (the
        // others are `clear_pending_sends`, `fail_in_flight_sends` and
        // `settle_entries`). No completion is pushed: the executor is going
        // away with the driver. The backend was drained above, so nothing
        // writes the bytes any more.
        let pool = &mut self.send_copy_pool;
        let in_flight = self
            .send_slots
            .iter_mut()
            .flatten()
            .flat_map(|f| f.entries.as_mut_slice().iter_mut());
        for entry in self
            .queued_sends
            .iter_mut()
            .flat_map(|q| q.iter_mut())
            .chain(in_flight)
        {
            if let Some(permit) = entry.permit.take() {
                pool.release_reservation(permit);
            }
        }
        // Any in-flight send left outstanding after `drain` may still be read
        // by the kernel (for example, a zero-copy send whose notification did
        // not arrive before the deadline); leak its buffers, slab entries and
        // copy-pool memory rather than dropping them (contract 8).
        if !matches!(outstanding, Ok(0)) {
            std::mem::forget(std::mem::take(&mut self.send_slots));
            #[cfg(uring_engine_only)]
            {
                self.send_slab.leak_in_flight();
                self.send_copy_pool.leak_backing();
                std::mem::forget(std::mem::take(&mut self.udp_provided_bufs));
                std::mem::forget(std::mem::take(&mut self.udp_sockets));
            }
        }
    }
}

/// Effective TLS zero-copy run threshold for a connection: `0` when the
/// setting is off, the connection is plaintext or Unix-domain, or the
/// connection is over `zero_copy_hold_cap`. Mirrors `backend/uring/driver.rs`.
#[cfg(uring_engine_only)]
pub(crate) fn tls_zc_min(
    threshold: u32,
    is_tls: bool,
    is_unix: bool,
    over_cap: impl FnOnce() -> bool,
) -> u32 {
    if threshold == 0 || !is_tls || is_unix || over_cap() {
        0
    } else {
        threshold
    }
}

/// Whether a TLS ciphertext run of `run_slots` pool slots may go out as
/// `Op::SendZc`: zero-copy runs (with this run's slots added) must not exceed
/// half the send pool. Counts the check and any refusal in
/// `ringline/tls_zc_pool`, matching `backend/uring/driver.rs`.
#[cfg(uring_engine_only)]
pub(crate) fn zc_pool_allows(
    pool: &SendCopyPool,
    slab: &crate::buffer::send_slab::InFlightSendSlab,
    copy_run_slots: usize,
    run_slots: usize,
) -> bool {
    use crate::metrics::{TLS_ZC_POOL, tls_zc_pool as m};
    let allowed = (slab.zc_slots() + run_slots) * 2 <= pool.slot_count();
    let used = (pool.slot_count() - pool.free_count()) as u64;
    let zc = slab.zc_slots() as u64;
    let notif = slab.zc_notif_slots() as u64;
    let copy = (slab.copy_slots() + copy_run_slots) as u64;
    TLS_ZC_POOL.increment(m::CHECKED);
    TLS_ZC_POOL.add(m::USED_AT_CHECK, used);
    TLS_ZC_POOL.add(m::ZC_AT_CHECK, zc);
    TLS_ZC_POOL.add(m::ZC_NOTIF_AT_CHECK, notif);
    TLS_ZC_POOL.add(m::COPY_RUN_AT_CHECK, copy);
    if !allowed {
        TLS_ZC_POOL.increment(m::REFUSED);
        TLS_ZC_POOL.add(m::USED_AT_REFUSAL, used);
        TLS_ZC_POOL.add(m::ZC_AT_REFUSAL, zc);
        TLS_ZC_POOL.add(m::ZC_NOTIF_AT_REFUSAL, notif);
        TLS_ZC_POOL.add(m::COPY_RUN_AT_REFUSAL, copy);
        TLS_ZC_POOL.add(m::RESERVED_AT_REFUSAL, pool.reserved() as u64);
    }
    allowed
}

/// A new TCP socket for an outbound connection to `addr`, neither bound nor
/// connected, with `TCP_NODELAY` set when `nodelay` is: the backend's
/// `Connect` connects it, and the option is set here because nothing outside
/// the backend makes a system call on its descriptor once it is registered
/// (contract 6 in `completion_backend`). A failure to set the option is
/// ignored. The backend makes the socket nonblocking when it registers it.
pub(crate) fn connect_socket(addr: &SocketAddr, nodelay: bool) -> io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;

    let domain = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    // `SOCK_CLOEXEC` is Linux-only; elsewhere `FD_CLOEXEC` is set with
    // `fcntl`, as for the UDP sockets below.
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    // SAFETY: no pointers.
    let raw = unsafe { libc::socket(domain, sock_type, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is the socket just created, and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: `fd` is open; no pointers.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFD, 0) };
        if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if nodelay {
        let one: libc::c_int = 1;
        // SAFETY: `one` outlives the call.
        unsafe {
            libc::setsockopt(
                raw,
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                (&raw const one).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    Ok(fd)
}

/// A new `AF_UNIX` stream socket for an outbound Unix-domain connection,
/// neither bound nor connected. Unlike [`connect_socket`], `TCP_NODELAY` is
/// never set. On Linux, `SOCK_NONBLOCK | SOCK_CLOEXEC` are set at creation, as
/// the io_uring driver does: with a full listen backlog, `IORING_OP_CONNECT`
/// fails with `EAGAIN` at once on a nonblocking socket, and on a blocking one
/// was still pending after 1 s (measured on Linux 6.12, RINGLINE-104).
/// Elsewhere `FD_CLOEXEC` is set with `fcntl` and `MioBackend::register` makes
/// the socket nonblocking.
///
/// On Hermit, which has no Unix-domain sockets, returns `Unsupported` without
/// calling `socket(2)`.
pub(crate) fn connect_unix_socket() -> io::Result<OwnedFd> {
    #[cfg(target_os = "hermit")]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix-domain sockets are not supported on Hermit",
        ))
    }
    #[cfg(not(target_os = "hermit"))]
    {
        use std::os::fd::FromRawFd;

        // `SOCK_NONBLOCK` and `SOCK_CLOEXEC` are Linux-only; elsewhere
        // `FD_CLOEXEC` is set with `fcntl` below and `MioBackend::register`
        // sets nonblocking.
        #[cfg(target_os = "linux")]
        let sock_type = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let sock_type = libc::SOCK_STREAM;
        // SAFETY: no pointers.
        let raw = unsafe { libc::socket(crate::sys::AF_UNIX, sock_type, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is the socket just created, and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        #[cfg(not(target_os = "linux"))]
        {
            // SAFETY: `fd` is open; no pointers.
            let flags = unsafe { libc::fcntl(raw, libc::F_GETFD, 0) };
            if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(fd)
    }
}

/// Create and bind a UDP socket with `SO_REUSEPORT` enabled, returning a
/// `std::net::UdpSocket`.
///
/// `std::net::UdpSocket::bind` binds before any setsockopt can run, so it
/// can't be used here — multi-worker setups bind every worker to the same
/// port and need `SO_REUSEPORT` set before bind.
///
/// `reserved` is a socket `launch` already bound to `addr`; it is used
/// instead of creating and binding one.
fn bind_udp_with_reuseport(
    addr: SocketAddr,
    udp_gro: bool,
    reserved: Option<std::os::fd::OwnedFd>,
) -> io::Result<std::net::UdpSocket> {
    use std::os::fd::FromRawFd;

    if let Some(fd) = reserved {
        set_udp_gro(&fd, udp_gro)?;
        return Ok(std::net::UdpSocket::from(fd));
    }

    let domain = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    // `SOCK_CLOEXEC` is Linux-only; on macOS/BSD we set FD_CLOEXEC via fcntl
    // after the socket is created, mirroring the pattern in `acceptor.rs`.
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_DGRAM;
    let fd = unsafe { libc::socket(domain, sock_type, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let fd_flags = libc::fcntl(fd, libc::F_GETFD, 0);
        if fd_flags < 0 || libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) < 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
    }

    // SO_REUSEPORT lets every worker bind the same port. A zero port reaches
    // a worker only when each worker should get its own port, and with the
    // option set the free-port search can return a port another
    // SO_REUSEPORT socket already holds, so it is left off then.
    // Hermit has no SO_REUSEPORT, so only one worker can bind a port there.
    #[cfg(not(target_os = "hermit"))]
    if addr.port() != 0 {
        let optval: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }
    }

    // SAFETY: `fd` is a socket this function just created and owns.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    set_udp_gro(&fd, udp_gro)?;

    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let addr_len = crate::backend::socket_addr_to_sockaddr(addr, &mut storage);
    let rc = unsafe {
        libc::bind(
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            &storage as *const _ as *const libc::sockaddr,
            addr_len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(std::net::UdpSocket::from(fd))
}

/// Enable UDP GRO on `fd` when `udp_gro` is set (opt-in, so a failure is an
/// error, as on the io_uring backend). GRO is Linux-only; elsewhere this does
/// nothing.
fn set_udp_gro(fd: &std::os::fd::OwnedFd, udp_gro: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if udp_gro {
        let on: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(fd),
                libc::SOL_UDP,
                crate::backend::udp_gro::UDP_GRO,
                &on as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (fd, udp_gro);
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    //! Driver-level tests for the mio backend.
    //!
    //! There is no mio event-loop test harness: these build a real `Driver`
    //! around a real loopback socket pair and drive its methods directly
    //! (`make_ctx()` for the `DriverCtx` entry points, `pump_sends` for the
    //! send operations). The three helpers below are the shared scaffolding —
    //! `test_config` / `test_driver` / `attach_conn` — and are meant to be
    //! reused by every test added here. `attach_conn` and `token` are
    //! `pub(crate)` as well: the bounded-send tests that also need an
    //! `Executor` live in `backend/portable/event_loop.rs` and attach their
    //! connection the same way.

    use super::*;
    use crate::config::ConfigBuilder;
    use crate::handler::ConnId;
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    /// A minimal single-worker config for driver tests.
    ///
    /// Mirrors `backend/uring/event_loop.rs`'s `test_config_builder` minus the
    /// io_uring-only knobs. The send pool is deliberately tiny — 4 slots of
    /// 64 bytes — so tests can exhaust it and observe slot accounting with
    /// small payloads.
    fn test_config() -> Config {
        ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .build()
            .expect("valid test config")
    }

    /// Build a `Driver` with no acceptor, resolver, spawner, blocking or
    /// disk-I/O plumbing — every optional subsystem is `None`.
    ///
    /// The returned `WakeHandle` owns what the driver's `WakeFd` points to
    /// and must be bound for the lifetime of the driver
    /// (`let (mut driver, _wake) = test_driver(&config);`).
    fn test_driver(config: &Config) -> (Driver, crate::wakeup::WakeHandle) {
        let ((), handle) = crate::wakeup::create_wake_fd().expect("wake fd");
        let driver = Driver::new(
            config,
            None,
            handle.as_wake_fd(),
            Arc::new(AtomicBool::new(false)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .expect("build mio driver");
        (driver, handle)
    }

    /// Attach a real, connected socket to a fresh connection slot, as the
    /// plaintext half of `event_loop.rs`'s accept path does: the backend
    /// receives on the stream and writes to it.
    ///
    /// Returns the connection index and the *client* end of the pair, so a
    /// test can read back whatever the driver wrote. The client end is
    /// blocking with a 5 s read timeout: a read that the driver never
    /// satisfies fails the test instead of hanging it.
    pub(crate) fn attach_conn(driver: &mut Driver) -> (u32, std::net::TcpStream) {
        attach_backend_conn(driver)
    }

    /// One pass of what the event loop does for sends: submit the queued
    /// sends, wait up to `timeout` for completions, handle the send-side
    /// ones, and mark the sends that waited for room. Returns the failures
    /// `complete_send` reported. Receive-side completions are dropped: the
    /// tests that use this arm none.
    pub(crate) fn pump_sends(driver: &mut Driver, timeout: Duration) -> Vec<(u32, io::Error)> {
        driver.submit_dirty_sends();
        let mut submitted = std::mem::take(&mut driver.sends_submitted);
        let mut out = Vec::new();
        driver.backend.wait(&mut out, Some(timeout)).expect("wait");
        let mut failed = Vec::new();
        for c in out {
            let (tag, conn_index, payload) = decode_user_data(c.user_data);
            match tag {
                UD_SEND => failed.extend(driver.complete_send(payload, c.result, c.flags)),
                UD_SHUTDOWN => driver.complete_shutdown(conn_index, payload, c.result),
                UD_WRITABLE => {
                    let conn = &mut driver.backend_conns[conn_index as usize];
                    if conn.send == SendSide::Writable {
                        conn.send = SendSide::Idle;
                    }
                }
                _ => {}
            }
        }
        driver.note_sends_waited(&mut submitted);
        failed
    }

    /// [`pump_sends`] until `conn_index` has nothing queued or in flight, or
    /// 5 s pass. Returns the failures.
    pub(crate) fn pump_until_sent(driver: &mut Driver, conn_index: u32) -> Vec<(u32, io::Error)> {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut failed = Vec::new();
        while driver.sends_outstanding(conn_index as usize) {
            assert!(
                std::time::Instant::now() < deadline,
                "the sends never completed"
            );
            failed.extend(pump_sends(driver, Duration::from_millis(10)));
            if !failed.is_empty() {
                break;
            }
        }
        failed
    }

    /// [`attach_conn`] for a plaintext connection as `install_accepted` sets
    /// one up: the backend receives on the stream (`attach_recv_stream`).
    pub(crate) fn attach_backend_conn(driver: &mut Driver) -> (u32, std::net::TcpStream) {
        attach_backend_conn_with(driver, false)
    }

    /// [`attach_backend_conn`], for a TLS connection when `tls` is set: its
    /// `Recv` goes to the TLS state the caller installs.
    pub(crate) fn attach_backend_conn_with(
        driver: &mut Driver,
        tls: bool,
    ) -> (u32, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let client = std::net::TcpStream::connect(listener.local_addr().expect("listener address"))
            .expect("connect to the listener");
        let (server, _peer) = listener.accept().expect("accept the connection");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("client read timeout");
        let conn_index = driver
            .connections
            .allocate()
            .expect("no free connection slots");
        driver
            .attach_recv_stream(conn_index, server.into(), tls)
            .expect("register the accepted stream with the backend");
        driver.accumulators.reset(conn_index);
        driver.clear_pending_sends(conn_index as usize, || {
            io::Error::new(io::ErrorKind::ConnectionAborted, "slot reused")
        });
        if let Some(cs) = driver.connections.get_mut(conn_index) {
            cs.lifecycle = Lifecycle::Open;
            cs.established = true;
        }
        (conn_index, client)
    }

    /// The token for an attached connection, for the `DriverCtx` entry points.
    pub(crate) fn token(driver: &Driver, conn_index: u32) -> ConnId {
        ConnId::new(conn_index, driver.connections.generation(conn_index))
    }

    /// A forward whose sink is gone takes nothing from the source's
    /// accumulator: the bytes stay for whoever reads the connection next, and
    /// the forward fails with `EPIPE`.
    #[test]
    fn a_forward_into_a_gone_sink_leaves_the_bytes_in_the_accumulator() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let mut executor = crate::runtime::Executor::new(config.max_connections, 8, 8, 0, 0);
        let (source, _client) = attach_conn(&mut driver);
        let (sink, _sink_client) = attach_conn(&mut driver);
        driver.forward_conn[source as usize] = Some(MioForwardState {
            sink_index: sink,
            sink_generation: driver.connections.generation(sink),
            len: 100,
            taken: 0,
        });
        driver.forward_feeder[sink as usize] = Some(source);
        assert!(driver.accumulators.append(source, b"hello"));
        assert!(driver.abort(sink));
        assert_eq!(
            driver.forward_take_accumulated(&mut executor, source),
            Some(Err(ForwardRefused))
        );
        assert_eq!(driver.accumulators.data(source), b"hello");
    }

    /// A `Hangup` that reports the peer's end (`0`) while the drain waits on
    /// it submits the drain's receive, as one reporting bytes (`1`) does:
    /// `RingkernBackend` reports `0` whenever `POLLRDHUP` is set, even with a
    /// close_notify queued ahead of the FIN. A cancelled `Hangup` ends the
    /// drain.
    #[test]
    fn close_drain_reads_after_a_hangup_reporting_the_end() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        for (result, reads) in [(1, true), (0, true), (-libc::ECANCELED, false)] {
            let (conn_index, _client) = attach_backend_conn_with(&mut driver, true);
            let generation = driver.connections.generation(conn_index);
            let fd = std::mem::take(&mut driver.backend_conns[conn_index as usize])
                .fd
                .expect("fd");
            driver.begin_close_drain(fd, conn_index, generation, true);
            driver.close_drain_completed(conn_index, generation, true, false, result);
            let drain = driver.close_drains.get_mut(conn_index, generation);
            assert_eq!(
                drain.as_ref().map(|d| d.waiting),
                reads.then_some(false),
                "Hangup result {result}"
            );
            driver.end_close_drain(conn_index, generation);
            driver.connections.release(conn_index);
        }
    }

    /// Put a plaintext `Recv` into `recv_slots` whose buffer shares its
    /// allocation with the returned `Bytes`, which is unique again only once
    /// the driver frees the receive's buffer. No backend operation is
    /// submitted: `drain_outstanding_extra` stands in for one.
    fn plant_recv(driver: &mut Driver) -> bytes::Bytes {
        let mut buf = bytes::BytesMut::with_capacity(128);
        buf.extend_from_slice(&[0u8; 128]);
        let witness = buf.split_off(64).freeze();
        assert!(!witness.is_unique(), "shares the receive's allocation");
        driver.recv_slots.push(Some(InFlightRecv {
            conn_index: 0,
            generation: 0,
            buf: RecvBuf::Accumulator(buf),
        }));
        witness
    }

    /// When `drain` leaves an operation outstanding, worker exit leaks the
    /// receive buffers in `recv_slots`, which the kernel may still write
    /// (contract 8).
    #[test]
    fn drop_leaks_recv_buffers_when_drain_leaves_operations_outstanding() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let witness = plant_recv(&mut driver);
        driver.drain_outstanding_extra = 1;
        drop(driver);
        assert!(
            !witness.is_unique(),
            "a receive buffer was freed with its operation outstanding"
        );
    }

    /// When `drain` ends every operation, worker exit frees the receive
    /// buffers in `recv_slots`.
    #[test]
    fn drop_frees_recv_buffers_when_drain_completes() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let witness = plant_recv(&mut driver);
        drop(driver);
        assert!(witness.is_unique(), "the receive buffer was not freed");
    }

    /// With the unbuffered TLS engine, a receive writes the connection's
    /// ciphertext buffer. When `drain` leaves an operation outstanding,
    /// worker exit takes that allocation out of the TLS state and leaks it,
    /// so `CiphertextBuf`'s drop does not find a receive in flight. The test
    /// fails through that drop's debug assertion only, so a release build
    /// does not check it.
    #[cfg(not(feature = "tls-buffered"))]
    #[test]
    fn drop_leaks_tls_ciphertext_buffer_when_drain_leaves_operations_outstanding() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let mut table = crate::tls::TlsTable::with_listener_configs(
            config.max_connections,
            None,
            None,
            Vec::new(),
        );
        table.insert_for_test(0, handshaked_tls_conn());
        let target = crate::tls::tls_recv_arm(&mut table, 0, 64).expect("arm a TLS receive");
        driver.tls_table = Some(table);
        driver.recv_slots.push(Some(InFlightRecv {
            conn_index: 0,
            generation: 0,
            buf: RecvBuf::Tls(target.buf),
        }));
        driver.drain_outstanding_extra = 1;
        drop(driver);
    }

    /// Smoke test for the scaffolding itself: a plain send queues on the
    /// connection, a `Send` writes it all, and the peer reads the bytes.
    #[test]
    fn test_driver_builds_and_sends_a_plain_send() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;

        let conn = token(&driver, conn_index);
        driver
            .make_ctx()
            .send(conn, b"hello")
            .expect("queue a plain send");
        assert_eq!(
            driver.queued_sends[idx].len(),
            1,
            "mio sends are queued, never written inline"
        );

        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert!(driver.queued_sends[idx].is_empty());

        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).expect("read the sent bytes");
        assert_eq!(&buf, b"hello");
    }

    /// A completed `SendV`'s emptied `entries` and `iov` go to
    /// `spare_send_vecs`, and the next `SendV` takes them; vectors grown past
    /// `SPARE_SEND_VEC_CAP` are freed instead. A one-entry send neither takes
    /// nor returns vectors. The bytes arrive in order.
    #[test]
    fn completed_send_vectors_are_reused_up_to_the_cap() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;

        driver.queue_send(idx, PendingSend::plain(b"o".to_vec()));
        driver.queue_send(idx, PendingSend::plain(b"ne".to_vec()));
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert_eq!(driver.spare_send_vecs.len(), 1, "the vectors are kept");
        let (entries, iov) = &driver.spare_send_vecs[0];
        assert!(entries.is_empty() && iov.is_empty());
        let kept = iov.as_ptr();

        // One entry: `SendEntries::One`, which leaves the vectors kept.
        driver.queue_send(idx, PendingSend::plain(b"t".to_vec()));
        driver.submit_sends(conn_index);
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("the send is in flight");
        };
        assert!(matches!(
            driver.send_slots[slot as usize]
                .as_ref()
                .expect("in flight")
                .entries,
            SendEntries::One(_)
        ));
        assert_eq!(
            driver.spare_send_vecs.len(),
            1,
            "a one-entry send takes none"
        );
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert_eq!(driver.spare_send_vecs.len(), 1, "and returns none");

        driver.queue_send(idx, PendingSend::plain(b"w".to_vec()));
        driver.queue_send(idx, PendingSend::plain(b"o".to_vec()));
        driver.submit_sends(conn_index);
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("the send is in flight");
        };
        assert!(driver.spare_send_vecs.is_empty(), "the send took them");
        assert_eq!(
            driver.send_slots[slot as usize]
                .as_ref()
                .expect("in flight")
                .iov
                .as_ptr(),
            kept,
            "the same iovec allocation"
        );
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert_eq!(driver.spare_send_vecs.len(), 1);

        // One `SendV` of more entries than the cap grows both vectors past
        // it, so they are not kept.
        let many = SPARE_SEND_VEC_CAP + 1;
        for i in 0..many {
            driver.queue_send(idx, PendingSend::plain(vec![b'a' + (i % 26) as u8]));
        }
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert!(driver.spare_send_vecs.is_empty(), "too large to keep");

        let mut buf = vec![0u8; 6 + many];
        client.read_exact(&mut buf).expect("read the sent bytes");
        assert_eq!(&buf[..6], b"onetwo");
        for (i, &b) in buf[6..].iter().enumerate() {
            assert_eq!(b, b'a' + (i % 26) as u8, "byte {i} of the SendV");
        }
    }

    /// A plaintext send that fits one pool slot goes out as
    /// `SendEntries::One`, holds its slot while in flight, and releases it
    /// on the completion. The bytes arrive.
    #[cfg(uring_engine_only)]
    #[test]
    fn a_one_slot_send_holds_its_pool_slot_until_the_completion() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let free = driver.send_copy_pool.free_count();
        let conn = token(&driver, conn_index);
        driver.make_ctx().send(conn, b"hello").expect("queued");
        driver.submit_sends(conn_index);
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("the send is in flight");
        };
        let in_flight = driver.send_slots[slot as usize]
            .as_ref()
            .expect("in flight");
        assert!(matches!(
            &in_flight.entries,
            SendEntries::One(PendingSend {
                extra: Some(SendExtra::PoolSlot { .. }),
                ..
            })
        ));
        assert!(in_flight.iov.is_empty(), "no iovec vector");
        assert_eq!(driver.copy_run_slots, 0, "one slot is not a run");
        assert_eq!(driver.send_copy_pool.free_count(), free - 1);
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert_eq!(driver.send_copy_pool.free_count(), free, "slot released");
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).expect("read the sent bytes");
        assert_eq!(&buf, b"hello");
    }

    /// Two pool-slot entries go out in one `SendV` and count as a copying
    /// run of two slots (`copy_run_slots`) while it is in flight, and as
    /// none once it completes.
    #[cfg(uring_engine_only)]
    #[test]
    fn two_pool_slot_entries_count_as_a_copy_run_while_in_flight() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let free = driver.send_copy_pool.free_count();
        let conn = token(&driver, conn_index);
        driver.make_ctx().send(conn, b"one").expect("queued");
        driver.make_ctx().send(conn, b"two").expect("queued");
        assert_eq!(driver.queued_sends[idx].len(), 2);
        driver.submit_sends(conn_index);
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("the send is in flight");
        };
        let in_flight = driver.send_slots[slot as usize]
            .as_ref()
            .expect("in flight");
        assert_eq!(in_flight.entries.len(), 2, "both in one SendV");
        assert_eq!(in_flight.copy_run_slots, 2);
        assert_eq!(driver.copy_run_slots, 2);
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert_eq!(driver.copy_run_slots, 0);
        assert_eq!(driver.send_copy_pool.free_count(), free, "slots released");
        let mut buf = [0u8; 6];
        client.read_exact(&mut buf).expect("read the sent bytes");
        assert_eq!(&buf, b"onetwo");
    }

    /// `CloseDrains` keeps drains in deadline order, finds one by its
    /// connection's index and generation, and skips drains that ended
    /// early, so ending one in the middle costs no scan.
    #[test]
    fn close_drains_keep_deadline_order_and_find_by_connection() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_backend_conn_with(&mut driver, true);
        let fd = driver.backend_conns[conn_index as usize].fd.expect("fd");
        let t0 = std::time::Instant::now();
        let ms = |n: u64| t0 + Duration::from_millis(n);
        let mut drains = CloseDrains::default();
        for i in 0..4u32 {
            drains.push(CloseDrain {
                fd,
                conn_index: i,
                generation: 7,
                deadline: ms(u64::from(i)),
                waiting: false,
            });
        }
        // The same index with another generation is another drain.
        drains.push(CloseDrain {
            fd,
            conn_index: 1,
            generation: 8,
            deadline: ms(10),
            waiting: true,
        });
        assert_eq!(drains.len(), 5);
        assert!(drains.get_mut(1, 8).expect("found").waiting);
        assert!(!drains.get_mut(1, 7).expect("found").waiting);
        assert!(drains.remove(0, 7).is_some(), "the front");
        assert!(drains.remove(2, 7).is_some(), "the middle");
        assert!(drains.remove(2, 7).is_none(), "removed twice");
        assert!(drains.get_mut(2, 7).is_none());
        assert_eq!(drains.next_deadline(), Some(ms(1)));
        let due: Vec<(u32, u32)> = std::iter::from_fn(|| drains.pop_due(Some(ms(3))))
            .map(|d| (d.conn_index, d.generation))
            .collect();
        assert_eq!(due, [(1, 7), (3, 7)]);
        assert_eq!(drains.next_deadline(), Some(ms(10)));
        let rest = drains.pop_due(None).map(|d| (d.conn_index, d.generation));
        assert_eq!(rest, Some((1, 8)));
        assert!(drains.is_empty());
        assert!(drains.queue.is_empty());
        assert_eq!(drains.next_deadline(), None);
    }

    /// Mint `n` distinct [`SendId`]s.
    ///
    /// Ids are only constructible through the executor's FIFO, and the
    /// driver never looks inside one — it carries the id from `send_bounded`
    /// to the completion queue. A throwaway queue is therefore enough here;
    /// the two event-loop tests that need the executor to route the result
    /// mint theirs from a real `Executor`.
    pub(crate) fn bounded_ids(n: usize) -> Vec<SendId> {
        let mut queue = crate::runtime::send_completion::SendCompletions::new();
        (0..n).map(|i| queue.enqueue(0, 0, 1, i as u32)).collect()
    }

    /// Set `SO_SNDBUF`/`SO_RCVBUF` on a raw fd.
    pub(crate) fn set_socket_buf(fd: RawFd, option: libc::c_int, bytes: libc::c_int) {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                &bytes as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt: {}", io::Error::last_os_error());
    }

    /// Drain and return the bounded completions the driver has queued.
    fn take_completions(driver: &mut Driver) -> Vec<(SendId, io::Result<u32>)> {
        driver.settled_sends.drain(..).collect()
    }

    /// An already-handshaked `TlsConn` driven by whichever record-layer engine
    /// this build compiled in. Admission maths is only worth testing against
    /// records the engine under test actually produced, and the two engines
    /// size slots differently — the buffered one straddles them, the
    /// unbuffered one cannot.
    fn handshaked_tls_conn() -> crate::tls::TlsConn {
        #[cfg(not(feature = "tls-buffered"))]
        {
            crate::tls::unbuffered::tests::handshaked_pair().0
        }
        #[cfg(feature = "tls-buffered")]
        {
            let (server, _peer) = crate::tls::buffered::test_support::handshaked();
            crate::tls::buffered::test_support::wrap_server(server)
        }
    }

    /// The whole point of series PR 8: a bounded TLS send is admitted against
    /// the *ciphertext* bound, not the plaintext length. Getting this wrong is
    /// asymmetric — too large only delays the caller, too small lets rustls
    /// advance its record sequence and then run out of pool, which by
    /// departure 1 closes the connection.
    #[test]
    fn send_bounded_admits_a_tls_send_against_the_ciphertext_bound() {
        // Slots big enough to hold a whole worst-case record, so the bound is
        // expressible; the default 64-byte test slot is not.
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(8, 16448)
            .build()
            .expect("valid test config");
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        // A real, already-handshaked rustls session — the admission maths is
        // only worth testing against records rustls actually produced.
        let mut table = crate::tls::TlsTable::with_listener_configs(
            config.max_connections,
            None,
            None,
            Vec::new(),
        );
        table.insert_for_test(conn_index, handshaked_tls_conn());
        // One byte-slot's worth of plaintext, chosen so the two sizings give
        // different answers: it fits in ONE slot as plaintext but spans two
        // records, so the ciphertext cannot. Sizing the permit by
        // `data.len()` would admit this send against one slot and then need
        // two — the under-admission this PR exists to prevent.
        const PLAINTEXT: usize = 16448;
        assert_eq!(PLAINTEXT.div_ceil(16448), 1, "one slot as plaintext");

        let bound = table
            .ciphertext_capacity(conn_index, PLAINTEXT)
            .expect("the connection has TLS state");
        driver.tls_table = Some(table);

        // Two records for the plaintext plus the unconditional slack record.
        assert_eq!(bound.records(), 3);
        assert_eq!(bound.slots(16448), Some(3));

        assert_eq!(driver.send_copy_pool.free_count(), 8);
        driver
            .make_ctx()
            .send_bounded(conn, &[b'z'; PLAINTEXT], id)
            .expect("the pool can admit the bound");

        assert_eq!(
            driver.send_copy_pool.free_count(),
            6,
            "admitted against the three-slot ciphertext bound, then shrunk to \
             the two the records actually cost"
        );

        #[cfg(not(uring_engine_only))]
        {
            let entry = &driver.queued_sends[idx][0];
            assert!(
                entry.data.len() > PLAINTEXT,
                "the queued bytes are ciphertext, not the plaintext"
            );
            assert!(
                entry.data.len() <= bound.bytes(),
                "the bound must cover what rustls produced"
            );
            assert_eq!(entry.send_id.map(|(qid, _)| qid), Some(id));
            assert_eq!(
                entry.permit.as_ref().map(|p| p.remaining()),
                Some(2),
                "the permit left on the entry is the shrunk one"
            );
        }
        #[cfg(uring_engine_only)]
        {
            assert_eq!(driver.queued_sends[idx].len(), 2, "two pool slots queued");
            let total_ct: usize = driver.queued_sends[idx].iter().map(|e| e.byte_len()).sum();
            assert!(
                total_ct > PLAINTEXT,
                "the queued bytes are ciphertext, not the plaintext"
            );
            assert!(
                total_ct <= bound.bytes(),
                "the bound must cover what rustls produced"
            );
            assert!(
                driver.queued_sends[idx][0].send_id.is_none(),
                "intermediate slot carries no send id"
            );
            assert_eq!(
                driver.queued_sends[idx][1].send_id.map(|(qid, _)| qid),
                Some(id),
                "final slot carries the send id"
            );
            assert_eq!(
                driver.send_copy_pool.held_by(conn_index, conn.generation),
                2,
                "the connection holds the two filled slots"
            );
        }
    }

    /// The contract series PR 9's FIFO depends on: if `bounded_send_slots`
    /// says N, then `send_bounded` must succeed with exactly N slots free.
    /// The FIFO releases a waiter the moment `free_count() >= required_slots`,
    /// so N free slots is the designed operating point, not a margin.
    ///
    /// This is a **smoke check, not a proof**, and the distinction matters.
    /// The failure it guards against — the future enqueueing one number while
    /// the backend reserves another — is prevented structurally: both go
    /// through `bounded_send_slots`, so an inconsistent pair cannot be
    /// expressed. Verified by mutation: shrinking that function's result by
    /// one leaves this test green, because it shrinks *both* callers at once
    /// and the bound's slack record absorbs the difference. A test cannot
    /// catch a disagreement the type system has made impossible; what this
    /// does catch is someone reintroducing a second, separate computation.
    #[test]
    fn the_admitted_slot_count_is_enough_to_actually_send() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(8, 16448)
            .build()
            .expect("valid test config");
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        let mut table = crate::tls::TlsTable::with_listener_configs(
            config.max_connections,
            None,
            None,
            Vec::new(),
        );
        table.insert_for_test(conn_index, handshaked_tls_conn());
        driver.tls_table = Some(table);

        const PLAINTEXT: usize = 16448;
        let needed = crate::handler::bounded_send_slots(
            &driver.send_copy_pool,
            driver.tls_table.as_mut().unwrap() as *mut _,
            conn_index,
            PLAINTEXT,
        )
        .expect("the default slot size can bound this");

        // Starve the pool down to exactly what was admitted.
        let mut held = Vec::new();
        while driver.send_copy_pool.free_count() > needed {
            let (slot, _p, _l) = driver
                .send_copy_pool
                .copy_in(crate::buffer::send_copy::SlotOwner::NONE, b"x")
                .unwrap();
            held.push(slot);
        }
        assert_eq!(driver.send_copy_pool.free_count(), needed);

        driver
            .make_ctx()
            .send_bounded(conn, &[b'z'; PLAINTEXT], id)
            .expect("admitted at N free slots, so it must send at N free slots");

        for slot in held {
            driver.send_copy_pool.release(slot);
        }
    }

    /// A slot too small for the ciphertext bound refuses the send outright
    /// rather than admitting it against a smaller number. Which refusal you
    /// get depends on the engine, and both are correct: the buffered engine
    /// straddles slots, so a 64-byte slot is merely expensive (513 of them) and
    /// the pool-size refusal fires; the unbuffered engine cannot straddle, so
    /// no bound is expressible at all and the slot-size refusal fires. What
    /// must never happen in either build is a send admitted against a bound
    /// that is too small.
    #[test]
    fn send_bounded_refuses_a_tls_send_a_64_byte_slot_cannot_bound() {
        let config = test_config(); // 64-byte slots
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        let mut table = crate::tls::TlsTable::with_listener_configs(
            config.max_connections,
            None,
            None,
            Vec::new(),
        );
        table.insert_for_test(conn_index, handshaked_tls_conn());
        driver.tls_table = Some(table);

        let err = driver
            .make_ctx()
            .send_bounded(conn, &[b'z'; 100], id)
            .expect_err("a 64-byte slot cannot bound a TLS send");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        // Either way the message has to name the knob the operator can change.
        let msg = err.to_string();
        #[cfg(not(feature = "tls-buffered"))]
        assert!(
            msg.contains("send_copy_slot_size"),
            "no bound is expressible, so the refusal names the slot size: {msg}"
        );
        #[cfg(feature = "tls-buffered")]
        assert!(
            msg.contains("send-pool slots") && msg.contains("Config::send_pool"),
            "the bound is expressible but exceeds the pool: {msg}"
        );
        assert_eq!(
            driver.send_copy_pool.free_count(),
            4,
            "a refusal reserves nothing"
        );
        assert!(driver.settled_sends.is_empty());
    }

    /// Admission is the reservation: `send_bounded` takes its copy-pool
    /// permit up front, queues the bytes, and writes nothing.
    #[test]
    fn send_bounded_reserves_a_permit_and_queues_without_writing() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        assert_eq!(driver.send_copy_pool.free_count(), 4);
        // 200 bytes over 64-byte slots needs all four.
        let payload = vec![b'a'; 200];
        driver
            .make_ctx()
            .send_bounded(conn, &payload, id)
            .expect("the pool can admit the whole message");

        assert_eq!(
            driver.send_copy_pool.free_count(),
            0,
            "the permit is held from admission until the last byte reaches the socket"
        );
        assert_eq!(driver.queued_sends[idx].len(), 1);
        let entry = &driver.queued_sends[idx][0];
        assert_eq!(entry.data.len(), 200);
        assert_eq!(entry.offset, 0);
        assert_eq!(
            entry.send_id.map(|(qid, _)| qid),
            Some(id),
            "the entry carries its id"
        );
        assert!(entry.permit.is_some(), "the entry carries its permit");
        assert!(
            driver.settled_sends.is_empty(),
            "queueing completes nothing"
        );
        assert!(
            !driver.capacity_released,
            "no permit came back, so the capacity head must not be woken"
        );

        // Nothing was written: the peer sees no bytes at all.
        client
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("short read timeout");
        let mut buf = [0u8; 1];
        let err = client
            .read(&mut buf)
            .expect_err("send_bounded must not write synchronously");
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "expected an empty socket, got {err:?}"
        );
    }

    /// A driver under `Budget`, which keeps the room-wait flags, and a
    /// connection to a client that is not reading yet.
    fn idle_order_driver() -> (Driver, crate::wakeup::WakeHandle, u32, std::net::TcpStream) {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .send_admission_order(crate::SendAdmissionOrder::Budget { slots: 32 })
            .build()
            .expect("valid config");
        let (mut driver, wake) = test_driver(&config);
        let (conn_index, client) = attach_conn(&mut driver);
        (driver, wake, conn_index, client)
    }

    /// More than a loopback socket's buffers take on either side, so the
    /// send that carries it waits for room.
    const ROOM_FILL: usize = 16 << 20;

    /// Queue `len` bytes of `b'f'` on connection `idx` as one entry, settling
    /// `id` when given, through `send_awaited` (or, without an id, `send`).
    /// In a `ringline_uring_backend` build a plaintext send copies into
    /// `SendCopyPool` slots, which these tests' pools are too small to hold
    /// `ROOM_FILL` in, so there the entry `send_awaited` queues elsewhere is
    /// pushed directly: the tests are about one entry larger than the socket
    /// takes.
    fn queue_fill(driver: &mut Driver, idx: usize, len: usize, id: Option<SendId>) {
        let data = vec![b'f'; len];
        #[cfg(not(uring_engine_only))]
        {
            let conn = token(driver, idx as u32);
            match id {
                Some(id) => driver.make_ctx().send_awaited(conn, &data, id),
                None => driver.make_ctx().send(conn, &data),
            }
            .expect("queued");
        }
        #[cfg(uring_engine_only)]
        {
            let entry = match id {
                Some(id) => PendingSend::awaited(data, id, len as u32),
                None => PendingSend::plain(data),
            };
            driver.queue_send(idx, entry);
        }
    }

    /// Have `client` read `len` bytes while the driver sends, until the
    /// connection has nothing queued or in flight.
    fn drain(driver: &mut Driver, conn_index: u32, client: &mut std::net::TcpStream, len: usize) {
        let mut reader = client.try_clone().expect("clone the client");
        let read = std::thread::spawn(move || {
            let mut got = vec![0u8; len];
            reader
                .read_exact(&mut got)
                .expect("the client reads it all");
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while driver.sends_outstanding(conn_index as usize) {
            assert!(pump_sends(driver, Duration::from_millis(10)).is_empty());
            assert!(
                std::time::Instant::now() < deadline,
                "the queue never drained"
            );
        }
        read.join().expect("the reading thread");
    }

    /// Under `Budget` mio keeps the flag by the rule io_uring keeps: a
    /// send queued or in flight when a send waits for room waited, and an
    /// awaited send leaves whether the sends since the previous one waited as
    /// the connection's flag. Here both sends are awaited and go in one
    /// `SendV`: the first fills the socket, and the second, behind it, is
    /// marked only by `waited_entries`, so the drained connection is still
    /// not idle. An awaited send that completes without waiting makes it
    /// idle.
    #[test]
    fn an_awaited_send_queued_at_a_full_socket_leaves_the_connection_not_idle() {
        let (mut driver, _wake, conn_index, mut client) = idle_order_driver();
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(3);
        queue_fill(&mut driver, conn_index as usize, ROOM_FILL, Some(ids[0]));
        driver
            .make_ctx()
            .send_awaited(conn, b"end", ids[1])
            .expect("queued");
        assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
        assert!(
            driver.sends_outstanding(conn_index as usize),
            "the socket filled"
        );
        assert!(driver.send_queues[conn_index as usize].room_waited);
        assert_eq!(driver.room_waited_sends, ids[..2], "both were marked");
        drain(&mut driver, conn_index, &mut client, ROOM_FILL + 3);
        assert!(
            !driver.send_idle(conn_index),
            "the last awaited send was queued at the full socket"
        );

        driver
            .make_ctx()
            .send_awaited(conn, b"x", ids[2])
            .expect("queued");
        drain(&mut driver, conn_index, &mut client, 1);
        assert!(
            driver.send_idle(conn_index),
            "its most recent send did not wait"
        );
    }

    /// A send that found the socket full and completed within the same
    /// backend wait is not in flight after the wait, so `note_sends_waited`
    /// does not see it; its completion's `F_WAITED` marks it. The 3-byte
    /// send here completes without the flag, and the test passes `waited`
    /// to `complete_send` as a backend that set it would.
    #[test]
    fn a_send_completed_with_f_waited_is_marked() {
        let (mut driver, _wake, conn_index, mut client) = idle_order_driver();
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(1);
        driver
            .make_ctx()
            .send_awaited(conn, b"abc", ids[0])
            .expect("queued");
        driver.submit_dirty_sends();
        let mut submitted = std::mem::take(&mut driver.sends_submitted);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let completion = loop {
            assert!(std::time::Instant::now() < deadline, "no completion");
            let mut out = Vec::new();
            driver
                .backend
                .wait(&mut out, Some(Duration::from_millis(10)))
                .expect("wait");
            if let Some(c) = out
                .into_iter()
                .find(|c| decode_user_data(c.user_data).0 == UD_SEND)
            {
                break c;
            }
        };
        let (_, _, payload) = decode_user_data(completion.user_data);
        assert!(
            driver
                .complete_send(
                    payload,
                    completion.result,
                    crate::backend::completion_backend::F_WAITED,
                )
                .is_none()
        );
        driver.note_sends_waited(&mut submitted);
        assert_eq!(driver.room_waited_sends, ids, "marked from the flag");
        assert!(
            !driver.send_idle(conn_index),
            "the awaited send waited, so the connection is not idle"
        );
        let mut got = [0u8; 3];
        client.read_exact(&mut got).expect("the client reads it");
        assert_eq!(&got, b"abc");
    }

    /// A send in flight across a backend wait, in a socket with room, as a
    /// backend reporting `Caps::SEND_WAITED` may leave one: calling
    /// `note_sends_waited` before the backend has attempted the send models
    /// that wait. With the capability (`infer_send_waits` off) the send is
    /// not marked, and the connection is idle once it completes without
    /// `F_WAITED`. Without it, the same sequence marks the send, which is
    /// right only for a backend that attempts every send within the wait.
    #[test]
    fn a_send_in_flight_across_a_wait_with_room_is_marked_only_without_send_waited() {
        for infer in [false, true] {
            let (mut driver, _wake, conn_index, mut client) = idle_order_driver();
            driver.infer_send_waits = infer;
            let conn = token(&driver, conn_index);
            let ids = bounded_ids(1);
            driver
                .make_ctx()
                .send_awaited(conn, b"abc", ids[0])
                .expect("queued");
            driver.submit_dirty_sends();
            let mut submitted = std::mem::take(&mut driver.sends_submitted);
            assert!(
                driver.sends_outstanding(conn_index as usize),
                "the send is in flight and not yet attempted"
            );
            driver.note_sends_waited(&mut submitted);
            assert!(submitted.is_empty());
            let marked: &[SendId] = if infer { &ids } else { &[] };
            assert_eq!(driver.room_waited_sends, marked, "infer = {infer}");
            assert_eq!(
                driver.send_queues[conn_index as usize].room_waited, infer,
                "infer = {infer}"
            );
            drain(&mut driver, conn_index, &mut client, 3);
            assert_eq!(driver.send_idle(conn_index), !infer, "infer = {infer}");
        }
    }

    /// A send without an id ends no wait: once it drains the connection is
    /// still not idle, and its wait carries to the next awaited send, as on
    /// io_uring; the awaited send after that makes it idle.
    #[test]
    fn a_send_without_an_id_carries_its_wait_to_the_next_awaited_send() {
        let (mut driver, _wake, conn_index, mut client) = idle_order_driver();
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(2);
        queue_fill(&mut driver, conn_index as usize, ROOM_FILL, None);
        assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
        assert!(
            driver.sends_outstanding(conn_index as usize),
            "the socket filled"
        );
        drain(&mut driver, conn_index, &mut client, ROOM_FILL);
        assert!(!driver.send_idle(conn_index), "set when the send waited");

        for (id, idle) in [(ids[0], false), (ids[1], true)] {
            driver
                .make_ctx()
                .send_awaited(conn, b"x", id)
                .expect("queued");
            drain(&mut driver, conn_index, &mut client, 1);
            assert_eq!(driver.send_idle(conn_index), idle);
        }
    }

    /// The completion and the permit are produced together, by the
    /// completion of the send that carries the entry's last byte.
    #[test]
    fn a_send_completion_completes_a_bounded_entry_and_releases_its_permit() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        let payload = vec![b'a'; 200];
        driver
            .make_ctx()
            .send_bounded(conn, &payload, id)
            .expect("admitted");

        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert!(driver.queued_sends[idx].is_empty());
        assert_eq!(
            driver.send_copy_pool.free_count(),
            4,
            "the permit goes back when the message is on the socket"
        );
        assert!(
            driver.capacity_released,
            "the event loop must be told capacity came back"
        );

        let completions = take_completions(&mut driver);
        assert_eq!(
            completions.len(),
            1,
            "exactly one completion per bounded id"
        );
        assert_eq!(completions[0].0, id);
        assert_eq!(
            *completions[0].1.as_ref().expect("a flushed send succeeds"),
            200
        );

        let mut buf = vec![0u8; 200];
        client.read_exact(&mut buf).expect("read the whole message");
        assert!(buf.iter().all(|&b| b == b'a'));
    }

    /// A `shutdown_write` whose `ShutdownWrite` the socket refuses is counted
    /// under `shutdown_failed`, and the write half still reads `Shutdown`.
    /// The socket was never connected, which `shutdown(2)` refuses with
    /// `ENOTCONN` on Linux and macOS.
    #[test]
    fn a_refused_shutdown_is_counted() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .build()
            .expect("valid test config");
        let (mut driver, _wake) = test_driver(&config);
        let unconnected = {
            use std::os::fd::FromRawFd;
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            assert!(fd >= 0, "socket");
            // SAFETY: a fresh fd this test owns and nothing else holds.
            unsafe { OwnedFd::from_raw_fd(fd) }
        };
        let conn_index = driver.connections.allocate().expect("a free slot");
        driver
            .attach_recv_stream(conn_index, unconnected, false)
            .expect("register with the backend");
        if let Some(cs) = driver.connections.get_mut(conn_index) {
            cs.lifecycle = Lifecycle::Open;
            cs.established = true;
        }
        let conn = ConnId::new(conn_index, driver.connections.generation(conn_index));
        let count = || {
            crate::metrics::CONNECTIONS
                .value(crate::metrics::conn::SHUTDOWN_FAILED)
                .unwrap_or(0)
        };

        let before = count();
        driver.make_ctx().shutdown_write(conn);
        assert!(driver.backend_conns[conn_index as usize].shutdown_due);
        assert!(pump_sends(&mut driver, Duration::ZERO).is_empty());

        assert!(count() > before, "the refused shutdown was not counted");
        assert_eq!(
            driver.backend_conns[conn_index as usize].send,
            SendSide::Idle,
            "the completion ends the send-side operation"
        );
        assert_eq!(
            driver.connections.get(conn_index).map(|c| c.write),
            Some(WriteHalf::Shutdown),
            "the write half does not record the request"
        );
    }

    /// A send made after `shutdown_write` is refused at once with
    /// `BrokenPipe` (`EPIPE`), queues nothing, and the peer reads the FIN.
    #[test]
    fn a_send_after_shutdown_write_is_refused() {
        use std::io::Read;
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let conn = token(&driver, conn_index);
        driver.make_ctx().shutdown_write(conn);
        let err = driver
            .make_ctx()
            .send(conn, b"late")
            .expect_err("refused after shutdown_write");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(err.raw_os_error(), Some(libc::EPIPE));
        assert!(
            driver.queued_sends[conn_index as usize].is_empty(),
            "nothing is queued"
        );
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        let mut buf = [0u8; 8];
        assert_eq!(client.read(&mut buf).expect("read the FIN"), 0);
    }

    /// A message the socket cannot take at once waits inside the backend and
    /// keeps its id and its permit until the operation completes, then
    /// completes exactly once.
    #[test]
    fn a_send_waiting_for_room_keeps_its_permit_and_id() {
        // `test_config`'s four 64-byte slots cap a bounded send at 256
        // bytes, which no socket buffer is small enough to hold back, so
        // this test builds its own pool: 1 MiB over four 512 KiB slots
        // reserves two slots and cannot fit in any plausible socket buffer.
        const PAYLOAD: usize = 1024 * 1024;
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 512 * 1024)
            .build()
            .expect("valid test config");
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        let fd = driver.stream_fd(idx).expect("attached stream");
        set_socket_buf(fd, libc::SO_SNDBUF, 4096);
        // Explicitly sizing the peer's receive buffer also disables its
        // autotuning, so the window cannot grow to swallow the message.
        set_socket_buf(client.as_raw_fd(), libc::SO_RCVBUF, 64 * 1024);

        let payload = vec![b'p'; PAYLOAD];
        driver
            .make_ctx()
            .send_bounded(conn, &payload, id)
            .expect("admitted");
        let reserved_free = driver.send_copy_pool.free_count();
        assert_eq!(
            reserved_free, 2,
            "1 MiB reserves two of the four 512 KiB slots"
        );

        assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
        assert!(
            driver.sends_outstanding(idx),
            "no socket buffer takes a 1 MiB message at once"
        );
        assert_eq!(
            driver.room_waited_sends,
            [id],
            "a send still in flight after a wait waited for room"
        );
        assert_eq!(
            driver.send_copy_pool.free_count(),
            reserved_free,
            "the permit is not released mid-message"
        );
        assert!(
            driver.settled_sends.is_empty(),
            "no completion before the last byte"
        );

        let mut reader = client;
        let read = std::thread::spawn(move || {
            let mut sink = vec![0u8; PAYLOAD];
            reader.read_exact(&mut sink).expect("the peer reads it all");
            sink
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while driver.sends_outstanding(idx) {
            assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
            if driver.sends_outstanding(idx) {
                assert_eq!(
                    driver.send_copy_pool.free_count(),
                    reserved_free,
                    "the permit is not released mid-message"
                );
                assert!(
                    driver.settled_sends.is_empty(),
                    "no completion before the last byte"
                );
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the message did not drain within 30 s"
            );
        }
        let sink = read.join().expect("the reading thread");
        assert!(
            sink.iter().all(|&b| b == b'p'),
            "the peer received the message intact"
        );

        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "the message completes exactly once");
        assert_eq!(completions[0].0, id);
        assert_eq!(
            *completions[0].1.as_ref().expect("the send succeeded") as usize,
            PAYLOAD,
            "the completion reports the whole message"
        );
        assert_eq!(driver.send_copy_pool.free_count(), 4, "permit returned");
    }

    /// An entry longer than one operation carries (`max_send_bytes`, 64 KiB
    /// here) goes out in several, in order, and its id settles once,
    /// with the whole length, after the last. In a `ringline_uring_backend`
    /// build the entry is one 256 KiB pool slot.
    #[test]
    fn an_entry_longer_than_one_operation_settles_once_after_the_last() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 256 * 1024)
            .build()
            .expect("valid test config");
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(1);
        driver.max_send_bytes = 64 * 1024;
        let len = 3 * driver.max_send_bytes + 100;
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        driver
            .make_ctx()
            .send_awaited(conn, &payload, ids[0])
            .expect("queued");
        let mut reader = client;
        let read = std::thread::spawn(move || {
            let mut got = vec![0u8; len];
            reader.read_exact(&mut got).expect("read it all");
            got
        });
        let mut ops = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while driver.sends_outstanding(idx) {
            if driver.backend_conns[idx].send == SendSide::Idle
                && !driver.queued_sends[idx].is_empty()
            {
                ops += 1;
                assert!(
                    driver.settled_sends.is_empty(),
                    "settled before the last part"
                );
            }
            assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
            assert!(std::time::Instant::now() < deadline, "never sent");
        }
        assert_eq!(ops, 4, "three full operations and the rest");
        assert_eq!(read.join().expect("reader"), payload, "in order and intact");
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1);
        assert_eq!(*completions[0].1.as_ref().expect("sent"), len as u32);
    }

    /// A guard for the zero-copy send tests below.
    #[cfg(uring_engine_only)]
    struct VecGuard(Vec<u8>);

    #[cfg(uring_engine_only)]
    impl crate::guard::SendGuard for VecGuard {
        fn as_bytes(&self) -> &[u8] {
            &self.0
        }
        fn region(&self) -> crate::buffer::fixed::RegionId {
            crate::buffer::fixed::RegionId::UNREGISTERED
        }
    }

    /// Queue a zero-copy send of `payload` on `conn`, settling `id`.
    #[cfg(uring_engine_only)]
    fn queue_guarded(driver: &mut Driver, conn: ConnId, payload: &[u8], id: SendId) {
        let mut ctx = driver.make_ctx();
        let builder = ctx.send_parts(conn).expect("a builder");
        builder
            .guard(crate::guard::GuardBox::new(VecGuard(payload.to_vec())))
            .submit_awaited(id)
            .expect("queued");
        assert!(
            matches!(
                driver.queued_sends[conn.index as usize]
                    .front()
                    .and_then(|e| e.extra.as_ref()),
                Some(SendExtra::ZeroCopy { .. })
            ),
            "queued as a zero-copy entry"
        );
    }

    /// A zero-copy entry that one operation carries whole goes out as one
    /// `Op::SendZc` naming its slab entry's iovecs: the in-flight send holds
    /// the entry alone (`SendEntries::One`) and no vector of its own. The
    /// bytes arrive intact, the id settles once, and the slab entry is
    /// released after the notification.
    #[cfg(uring_engine_only)]
    #[test]
    fn a_whole_zero_copy_entry_names_its_slab_iovecs() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(1);
        let len = 64 * 1024;
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let slab_free = driver.send_slab.free_count();
        queue_guarded(&mut driver, conn, &payload, ids[0]);
        let spare = driver.spare_send_vecs.len();
        driver.submit_dirty_sends();
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("the send is in flight");
        };
        let in_flight = driver.send_slots[slot as usize]
            .as_ref()
            .expect("in flight");
        assert!(
            matches!(in_flight.entries, SendEntries::One(_)),
            "the entry alone"
        );
        assert!(in_flight.iov.is_empty(), "no vector of its own");
        assert_eq!(in_flight.total, len);
        assert!(!in_flight.partial);
        assert_eq!(
            driver.spare_send_vecs.len(),
            spare,
            "no spare vectors taken"
        );
        let mut reader = client;
        let read = std::thread::spawn(move || {
            let mut got = vec![0u8; len];
            reader.read_exact(&mut got).expect("read it all");
            got
        });
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert_eq!(read.join().expect("reader"), payload, "intact");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while driver.send_slab.free_count() != slab_free {
            assert!(std::time::Instant::now() < deadline, "slab never released");
            assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
        }
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "settles once");
        assert_eq!(*completions[0].1.as_ref().expect("sent"), len as u32);
    }

    /// A guard over a registered region, for the test below.
    #[cfg(uring_engine_only)]
    struct RegionGuard(&'static [u8], crate::buffer::fixed::RegionId);

    #[cfg(uring_engine_only)]
    impl crate::guard::SendGuard for RegionGuard {
        fn as_bytes(&self) -> &[u8] {
            self.0
        }
        fn region(&self) -> crate::buffer::fixed::RegionId {
            self.1
        }
    }

    /// An empty copy part beside a guard in a registered region has no copy
    /// bytes, so its slab iovec is `(null, 0)`, outside the region. The
    /// whole entry goes out as one `Op::SendZc` naming the region and that
    /// iovec; the backend skips the empty slice rather than refusing the
    /// send, and the guard's bytes arrive.
    #[cfg(uring_engine_only)]
    #[test]
    fn an_empty_copy_part_beside_a_region_guard_is_delivered() {
        use crate::buffer::fixed::{MemoryRegion, RegionId};
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .max_registered_regions(1)
            .build()
            .expect("valid config");
        let (mut driver, _wake) = test_driver(&config);
        let len = 64 * 1024;
        let buf: &'static mut [u8] = Box::leak(vec![0u8; len].into_boxed_slice());
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        // SAFETY: leaked, so valid and unmoved for the life of the process.
        let region = unsafe { MemoryRegion::new(buf.as_mut_ptr(), len) };
        driver
            .backend
            .register_region(0, &region)
            .expect("register slot 0");
        let buf: &'static [u8] = buf;
        let (conn_index, client) = attach_conn(&mut driver);
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(1);
        {
            let mut ctx = driver.make_ctx();
            ctx.send_parts(conn)
                .expect("a builder")
                .copy(b"")
                .guard(crate::guard::GuardBox::new(RegionGuard(buf, RegionId(0))))
                .submit_awaited(ids[0])
                .expect("queued");
        }
        assert!(
            matches!(
                driver.queued_sends[conn_index as usize]
                    .front()
                    .and_then(|e| e.extra.as_ref()),
                Some(SendExtra::ZeroCopy { region, .. }) if *region == RegionId(0)
            ),
            "queued as a zero-copy entry naming the region"
        );
        let mut reader = client;
        let read = std::thread::spawn(move || {
            let mut got = vec![0u8; len];
            reader.read_exact(&mut got).expect("read it all");
            got
        });
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "settles once");
        assert_eq!(*completions[0].1.as_ref().expect("sent"), len as u32);
        assert_eq!(read.join().expect("reader"), buf, "intact");
    }

    /// A zero-copy entry longer than one operation carries
    /// (`max_send_bytes`, 64 KiB here) goes out in several, in order, with
    /// its id settled once, after the last: the whole-entry path of
    /// `submit_sends` does not take it.
    #[cfg(uring_engine_only)]
    #[test]
    fn a_zero_copy_entry_longer_than_one_operation_goes_out_in_several() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(1);
        driver.max_send_bytes = 64 * 1024;
        let len = 3 * driver.max_send_bytes + 100;
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let slab_free = driver.send_slab.free_count();
        queue_guarded(&mut driver, conn, &payload, ids[0]);
        let mut reader = client;
        let read = std::thread::spawn(move || {
            let mut got = vec![0u8; len];
            reader.read_exact(&mut got).expect("read it all");
            got
        });
        let mut ops = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while driver.sends_outstanding(idx) || driver.send_slab.free_count() != slab_free {
            if driver.backend_conns[idx].send == SendSide::Idle
                && !driver.queued_sends[idx].is_empty()
            {
                ops += 1;
                assert!(
                    driver.settled_sends.is_empty(),
                    "settled before the last part"
                );
            }
            assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
            assert!(std::time::Instant::now() < deadline, "never sent");
        }
        assert_eq!(ops, 4, "three full operations and the rest");
        assert_eq!(read.join().expect("reader"), payload, "in order and intact");
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1);
        assert_eq!(*completions[0].1.as_ref().expect("sent"), len as u32);
    }

    /// A refused admission reserves nothing, queues nothing, and produces no
    /// completion — the caller owns the failure.
    #[test]
    fn send_bounded_refuses_without_side_effects() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(3);

        // 129 bytes = three 64-byte slots, leaving one free.
        driver
            .make_ctx()
            .send_bounded(conn, &[b'h'; 129], ids[0])
            .expect("admitted");
        assert_eq!(driver.send_copy_pool.free_count(), 1);

        // Needs two slots; only one is free.
        let err = driver
            .make_ctx()
            .send_bounded(conn, &[b'x'; 65], ids[1])
            .expect_err("the pool cannot admit the whole message");
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(
            err.to_string().contains("send copy pool exhausted"),
            "unexpected message: {err}"
        );
        assert_eq!(driver.queued_sends[idx].len(), 1, "nothing was queued");
        assert_eq!(
            driver.send_copy_pool.free_count(),
            1,
            "a refusal must not consume capacity"
        );
        assert!(
            driver.settled_sends.is_empty(),
            "a refused id never completes"
        );

        // Larger than the whole pool: a different, permanent failure.
        let err = driver
            .make_ctx()
            .send_bounded(conn, &[b'y'; 257], ids[2])
            .expect_err("no pool occupancy could ever admit this");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("raise Config::send_pool"),
            "unexpected message: {err}"
        );
        assert_eq!(driver.queued_sends[idx].len(), 1);
        assert_eq!(driver.send_copy_pool.free_count(), 1);
        assert!(driver.settled_sends.is_empty());
    }

    /// Discarding a send queue fails every bounded id in it, in queue order,
    /// and returns every permit.
    #[test]
    fn clear_pending_sends_fans_out_and_releases() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(2);

        driver
            .make_ctx()
            .send_bounded(conn, b"first", ids[0])
            .expect("admitted");
        driver.make_ctx().send(conn, b"plain").expect("queued");
        driver
            .make_ctx()
            .send_bounded(conn, b"second", ids[1])
            .expect("admitted");
        assert_eq!(driver.queued_sends[idx].len(), 3);
        #[cfg(not(uring_engine_only))]
        assert_eq!(
            driver.send_copy_pool.free_count(),
            2,
            "one slot per bounded entry"
        );
        #[cfg(uring_engine_only)]
        assert_eq!(
            driver.send_copy_pool.free_count(),
            1,
            "one slot per bounded entry, and the plain send's pool slot"
        );
        assert!(!driver.capacity_released);

        driver.clear_pending_sends(idx, || {
            io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed")
        });

        assert!(driver.queued_sends[idx].is_empty());
        assert_eq!(
            driver.send_copy_pool.free_count(),
            4,
            "both permits, and in a ringline_uring_backend build the plain \
             send's slot, came back"
        );
        assert!(driver.capacity_released);

        let completions = take_completions(&mut driver);
        assert_eq!(
            completions.len(),
            2,
            "one completion per bounded entry; the plain entry has nobody to tell"
        );
        assert_eq!(
            completions.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            ids,
            "completions follow queue order"
        );
        for (id, result) in &completions {
            let err = result.as_ref().expect_err("a discarded send fails");
            assert_eq!(
                err.kind(),
                io::ErrorKind::ConnectionAborted,
                "wrong kind for {id:?}"
            );
        }
    }

    /// `finish_close` gives the accumulator's allocation back, so a slot
    /// does not keep the largest message its last connection buffered.
    #[test]
    fn finish_close_releases_the_accumulator_allocation() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        driver
            .accumulators
            .append(conn_index, &vec![0u8; 1024 * 1024]);
        assert!(driver.accumulators.capacity(conn_index) >= 1024 * 1024);

        driver.close_connection(conn_index);
        driver.finish_close(conn_index);

        // The slot holds no allocation until its next connection's first
        // data (#935).
        assert_eq!(driver.accumulators.capacity(conn_index), 0);
    }

    /// A driver advises its send pool `MADV_NOHUGEPAGE` unless it prefaults
    /// the pool (#936). 64 MiB pools, so each is a fresh mapping.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_send_pool_avoids_huge_pages_unless_prefaulted() {
        if !std::path::Path::new("/sys/kernel/mm/transparent_hugepage").exists() {
            eprintln!("skipping: the kernel has no transparent huge pages");
            return;
        }
        let nh = |driver: &Driver| {
            crate::buffer::prefault::vm_flags(driver.send_copy_pool.backing_mid())
                .split_whitespace()
                .any(|f| f == "nh")
        };
        let lazy = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(1024, 65536)
            .build()
            .expect("config");
        let (driver, _wake) = test_driver(&lazy);
        assert!(nh(&driver), "a pool that is not prefaulted");
        let prefaulted = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(1024, 65536)
            .prefault_buffers(true)
            .build()
            .expect("config");
        let (driver, _wake) = test_driver(&prefaulted);
        assert!(!nh(&driver), "a prefaulted pool");
    }

    /// A new driver allocates no accumulator for its connection slots (#935).
    #[test]
    fn a_new_driver_allocates_no_accumulator() {
        let config = test_config();
        let (driver, _wake) = test_driver(&config);
        for i in 0..config.max_connections {
            assert_eq!(driver.accumulators.capacity(i), 0, "slot {i}");
        }
    }

    /// `abort` fails the queued send with `ConnectionAborted` and returns its
    /// permit, and the close that follows writes nothing: the peer reads a
    /// reset and none of the queued bytes.
    #[test]
    fn abort_writes_nothing_and_resets_the_peer() {
        use std::io::Read;
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];
        driver
            .make_ctx()
            .send_bounded(conn, b"never sent", id)
            .expect("admitted");
        assert_eq!(driver.send_copy_pool.free_count(), 3);

        assert!(driver.abort(conn_index));
        assert!(!driver.abort(conn_index), "a second abort");

        assert!(driver.queued_sends[idx].is_empty());
        assert_eq!(driver.send_copy_pool.free_count(), 4, "the permit is back");
        assert!(driver.pending_closes.contains(&conn_index));
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].0, id);
        let err = completions[0].1.as_ref().expect_err("the send failed");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(err.to_string(), "connection aborted");
        let err = driver
            .make_ctx()
            .send(conn, b"late")
            .expect_err("a send after the abort");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);

        // A send queued after the abort without its refusal, as a forward
        // into this sink could be: the close must not write it.
        driver.queue_send(idx, PendingSend::plain(b"forwarded".to_vec()));
        driver.submit_dirty_sends();
        assert_eq!(
            driver.backend_conns[idx].send,
            SendSide::Idle,
            "nothing submitted"
        );
        driver.finish_close(conn_index);
        assert!(
            !driver.send_queues[idx].aborted,
            "cleared for the next occupant"
        );
        // The backend runs the `Close`.
        pump_sends(&mut driver, Duration::ZERO);
        let mut buf = [0u8; 64];
        let read = client.read(&mut buf);
        assert!(
            matches!(&read, Err(e) if e.kind() == io::ErrorKind::ConnectionReset),
            "expected a reset and no bytes: {read:?}"
        );
    }

    /// A driver dropped after `abort`'s `Close` was submitted, before the
    /// backend ran it, still resets the peer: the backend's `drain` honours
    /// the reset.
    #[test]
    fn abort_then_driver_drop_resets_the_peer() {
        abort_then_drop(false);
    }

    /// As above with a hangup poll in flight. On `UringBackend` the `Close`
    /// then waits for the poll's cancellation, so the reset is left to
    /// `drain`; with nothing in flight `submit` closes at once.
    #[test]
    fn abort_with_a_poll_in_flight_then_driver_drop_resets_the_peer() {
        abort_then_drop(true);
    }

    fn abort_then_drop(hangup: bool) {
        use std::io::Read;
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        // Set while the socket is connected: macOS refuses `SO_RCVTIMEO`
        // with `EINVAL` once the connection is reset.
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        if hangup {
            driver.arm_hangup(conn_index);
            assert!(driver.backend_conns[conn_index as usize].arm == RecvArm::Hangup);
            let mut out = Vec::new();
            driver
                .backend
                .wait(&mut out, Some(Duration::ZERO))
                .expect("submit the poll");
            assert!(out.is_empty(), "the poll is still armed: {out:?}");
        }
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];
        driver
            .make_ctx()
            .send_bounded(conn, b"never sent", id)
            .expect("admitted");
        assert!(driver.abort(conn_index));
        driver.finish_close(conn_index);
        let _ = take_completions(&mut driver);
        drop(driver);

        let mut buf = [0u8; 64];
        // A read with `SO_RCVTIMEO` set can return `EINTR`.
        let read = loop {
            match client.read(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => break r,
            }
        };
        assert!(
            matches!(&read, Err(e) if e.kind() == io::ErrorKind::ConnectionReset),
            "expected a reset and no bytes: {read:?}"
        );
    }

    /// `finish_close` disposes of whatever is still queued, as at a close
    /// deadline that passed: the send fails with `ConnectionAborted`, its
    /// permit comes back, and the peer reads a reset rather than a FIN behind
    /// a truncated stream.
    ///
    /// One of the permit-disposal sites; a bare `queued_sends[idx].clear()`
    /// here strands the id and trips `SlotReservation`'s drop assert.
    #[test]
    fn finish_close_fails_a_send_left_queued_and_resets_the_peer() {
        use std::io::Read;
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        driver
            .make_ctx()
            .send_bounded(conn, b"never sent", id)
            .expect("admitted");
        assert_eq!(driver.send_copy_pool.free_count(), 3);
        driver.capacity_released = false;

        driver.close_connection(conn_index);
        driver.finish_close(conn_index);
        pump_sends(&mut driver, Duration::ZERO);

        assert!(driver.queued_sends[idx].is_empty());
        assert_eq!(
            driver.send_copy_pool.free_count(),
            4,
            "teardown returns the permit"
        );
        assert!(driver.capacity_released);
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "the stranded id must be told");
        assert_eq!(completions[0].0, id);
        let err = completions[0].1.as_ref().expect_err("the send never went");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(
            err.to_string()
                .contains("closed before the send reached the socket"),
            "unexpected message: {err}"
        );
        let mut buf = [0u8; 16];
        let read = client.read(&mut buf);
        assert!(
            matches!(&read, Err(e) if e.kind() == io::ErrorKind::ConnectionReset),
            "expected a reset and no bytes: {read:?}"
        );
    }

    /// `finish_close` with a send in flight fails its id and returns its
    /// permit; the bytes stay in `send_slots` until the `Close` cancels the
    /// operation, and the stale completion then drops them.
    #[test]
    fn finish_close_fails_a_send_in_flight_and_keeps_its_bytes_until_the_cancel() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 8 << 20)
            .build()
            .expect("valid test config");
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];
        // Size both buffers, which also stops their autotuning: left alone,
        // the send buffer can grow to `tcp_wmem`'s maximum (4 MiB by
        // default) and take the whole 4 MiB send, which then completes
        // before the close (RINGLINE-183).
        let fd = driver.stream_fd(idx).expect("attached stream");
        set_socket_buf(fd, libc::SO_SNDBUF, 4096);
        set_socket_buf(client.as_raw_fd(), libc::SO_RCVBUF, 64 * 1024);
        driver
            .make_ctx()
            .send_bounded(conn, &vec![b'f'; ROOM_FILL / 4], id)
            .expect("admitted");
        assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("the send waits for room");
        };

        driver.close_connection(conn_index);
        driver.finish_close(conn_index);
        assert!(
            driver.send_slots[slot as usize].is_some(),
            "the bytes stay until the completion"
        );
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1);
        assert_eq!(
            completions[0].1.as_ref().expect_err("failed").kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(driver.send_copy_pool.free_count(), 4, "permit returned");

        assert!(pump_sends(&mut driver, Duration::ZERO).is_empty());
        assert!(
            driver.send_slots[slot as usize].is_none(),
            "the cancel dropped them"
        );
        assert!(take_completions(&mut driver).is_empty(), "settled once");
    }

    /// A `SendV` submitted to a full socket stops before its first byte, and
    /// that stop marks both its sends, the head included, although the head
    /// settles on a later progress completion, possibly within the same
    /// backend wait (contract 4).
    #[test]
    fn a_send_that_meets_a_full_socket_is_marked_when_later_progress_settles_it() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        // Only progress completions may mark the sends: with the inference
        // on, a byte-0 stop that posted nothing would still be marked.
        driver.infer_send_waits = false;
        let (conn_index, client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let raw = driver.stream_fd(idx).expect("an fd");
        // Fill the socket with writes on its descriptor, which the backend
        // does not see; contract 6 does not hold for this test.
        let filled = crate::backend::completion_backend::contract::fill_send_buffer(raw);
        let ids = bounded_ids(2);
        driver
            .make_ctx()
            .send_awaited(conn, b"head", ids[0])
            .expect("queued");
        queue_fill(&mut driver, idx, ROOM_FILL, Some(ids[1]));
        let len = filled + 4 + ROOM_FILL;
        // The first pass meets the full socket and posts progress 0; the
        // reader starts only after it, so the head cannot be written first.
        assert!(pump_sends(&mut driver, Duration::from_secs(1)).is_empty());
        let mut reader = client.try_clone().expect("clone the client");
        let read = std::thread::spawn(move || {
            let mut got = vec![0u8; len];
            reader
                .read_exact(&mut got)
                .expect("the client reads it all");
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while driver.sends_outstanding(idx) {
            assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
            assert!(
                std::time::Instant::now() < deadline,
                "the sends never completed"
            );
        }
        read.join().expect("the reader");
        assert_eq!(take_completions(&mut driver).len(), 2);
        assert_eq!(driver.room_waited_sends, ids, "both met a full socket");
    }

    /// A bounded send queued ahead of a send the socket cannot hold goes
    /// out in the same `SendV`. The peer reads nothing, so the `SendV` stays
    /// in flight; its progress completion settles the first send, returns
    /// its permit, and leaves it unmarked, since the socket took its bytes
    /// before the operation waited. The second settles once the peer reads.
    #[test]
    fn a_send_ahead_of_one_the_socket_cannot_hold_settles_while_the_peer_reads_nothing() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(4, 64)
            .build()
            .expect("valid test config");
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(2);
        let sent_before = crate::metrics::BYTES
            .value(crate::metrics::bytes::SENT)
            .unwrap_or(0);
        driver
            .make_ctx()
            .send_bounded(conn, b"head", ids[0])
            .expect("admitted");
        queue_fill(&mut driver, idx, ROOM_FILL, Some(ids[1]));
        assert_eq!(driver.send_copy_pool.free_count(), 3, "one permit held");
        for _ in 0..20 {
            assert!(pump_sends(&mut driver, Duration::from_millis(5)).is_empty());
        }
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("the SendV waits for room");
        };
        let in_flight = driver.send_slots[slot as usize]
            .as_ref()
            .expect("in flight");
        assert_eq!(in_flight.entries.len(), 2, "both went in one SendV");
        assert_eq!(in_flight.settled, 1);
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "only the first settled");
        assert_eq!(completions[0].0, ids[0]);
        assert_eq!(*completions[0].1.as_ref().expect("written"), 4);
        assert_eq!(driver.send_copy_pool.free_count(), 4, "permit returned");
        assert_eq!(driver.room_waited_sends, ids[1..], "only the second waited");

        drain(&mut driver, conn_index, &mut client, 4 + ROOM_FILL);
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].0, ids[1]);
        assert_eq!(
            *completions[0].1.as_ref().expect("written"),
            ROOM_FILL as u32
        );
        // Under `cargo test` other tests in this process add to the counter.
        if std::env::var_os("NEXTEST").is_some() {
            let sent = crate::metrics::BYTES
                .value(crate::metrics::bytes::SENT)
                .unwrap_or(0)
                - sent_before;
            assert_eq!(sent, (4 + ROOM_FILL) as u64, "each byte counted once");
        }
    }

    /// A progress completion that reports exactly the bytes of the first
    /// entry settles it, and leaves the next, which its `F_WAITED` marks.
    /// The completions are fed by hand, before the backend has written
    /// anything, so their counts are exact.
    #[test]
    fn progress_up_to_an_entry_s_last_byte_settles_it() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(2);
        driver
            .make_ctx()
            .send_awaited(conn, b"head", ids[0])
            .expect("queued");
        driver
            .make_ctx()
            .send_awaited(conn, b"tail", ids[1])
            .expect("queued");
        driver.submit_dirty_sends();
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("a SendV in flight");
        };
        use crate::backend::completion_backend::{F_PROGRESS, F_WAITED};
        assert!(driver.complete_send(slot, 3, F_PROGRESS).is_none());
        assert!(take_completions(&mut driver).is_empty(), "3 of 4 bytes");
        assert!(
            driver
                .complete_send(slot, 4, F_PROGRESS | F_WAITED)
                .is_none()
        );
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "the head ends at byte 4");
        assert_eq!(completions[0].0, ids[0]);
        assert_eq!(driver.room_waited_sends, ids[1..], "the tail is marked");
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].0, ids[1]);
        let mut got = [0u8; 8];
        client.read_exact(&mut got).expect("the client reads both");
        assert_eq!(&got, b"headtail");
    }

    /// A backend with `Caps::SEND_WAITED` reports a stop for room before
    /// the first byte as progress 0 (contract 4). That marks both sends of
    /// the operation, and the head keeps its mark when a later progress
    /// completion settles it. The later stop marks the send queued behind
    /// the operation since the first one.
    #[test]
    fn each_stop_for_room_marks_the_sends_unsettled_or_queued_at_it() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(3);
        driver
            .make_ctx()
            .send_awaited(conn, b"head", ids[0])
            .expect("queued");
        driver
            .make_ctx()
            .send_awaited(conn, b"tail", ids[1])
            .expect("queued");
        driver.submit_dirty_sends();
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("a SendV in flight");
        };
        use crate::backend::completion_backend::{F_PROGRESS, F_WAITED};
        assert!(
            driver
                .complete_send(slot, 0, F_PROGRESS | F_WAITED)
                .is_none()
        );
        assert_eq!(driver.room_waited_sends, ids[..2], "both were unsettled");
        driver
            .make_ctx()
            .send_awaited(conn, b"more", ids[2])
            .expect("queued");
        assert!(
            driver
                .complete_send(slot, 6, F_PROGRESS | F_WAITED)
                .is_none()
        );
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].0, ids[0]);
        assert_eq!(driver.room_waited_sends, ids, "each marked once");
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());
        assert_eq!(take_completions(&mut driver).len(), 2);
        let mut got = [0u8; 12];
        client
            .read_exact(&mut got)
            .expect("the client reads all three");
        assert_eq!(&got, b"headtailmore");
    }

    /// A final completion's `F_WAITED` says the socket was full at some
    /// point, not where, so it marks nothing more once a progress
    /// completion has marked the operation: the send queued after that
    /// stop stays unmarked. The final completion is fed by hand, so the
    /// test ends without pumping the backend, whose own completion for the
    /// operation would name a freed slot.
    #[test]
    fn a_final_completion_after_a_stop_marks_no_later_send() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(3);
        driver
            .make_ctx()
            .send_awaited(conn, b"head", ids[0])
            .expect("queued");
        driver
            .make_ctx()
            .send_awaited(conn, b"tail", ids[1])
            .expect("queued");
        driver.submit_dirty_sends();
        let SendSide::Send { slot } = driver.backend_conns[idx].send else {
            panic!("a SendV in flight");
        };
        use crate::backend::completion_backend::{F_PROGRESS, F_WAITED};
        assert!(
            driver
                .complete_send(slot, 2, F_PROGRESS | F_WAITED)
                .is_none()
        );
        assert_eq!(driver.room_waited_sends, ids[..2]);
        driver
            .make_ctx()
            .send_awaited(conn, b"more", ids[2])
            .expect("queued");
        assert!(driver.complete_send(slot, 8, F_WAITED).is_none());
        assert_eq!(take_completions(&mut driver).len(), 2);
        assert_eq!(
            driver.room_waited_sends,
            ids[..2],
            "the third is not marked"
        );
    }

    /// Batching: 20000 awaited sends queued at once go out 1024 to a
    /// `SendV`, so the peer reads them all in about 20 passes of the send
    /// loop, not 20000, and each settles once with its length.
    #[test]
    fn twenty_thousand_queued_sends_take_about_twenty_passes() {
        const SENDS: usize = 20_000;
        // In a `ringline_uring_backend` build each send takes a pool slot.
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(SENDS as u16, 64)
            .build()
            .expect("valid test config");
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(SENDS);
        for &id in &ids {
            driver
                .make_ctx()
                .send_awaited(conn, b"x", id)
                .expect("queued");
        }
        let read = std::thread::spawn(move || {
            let mut got = vec![0u8; SENDS];
            client.read_exact(&mut got).expect("the client reads them");
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut passes = 0;
        while driver.sends_outstanding(conn_index as usize) {
            assert!(std::time::Instant::now() < deadline, "never drained");
            assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
            passes += 1;
        }
        read.join().expect("the reading thread");
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), SENDS);
        assert!(completions.iter().all(|(_, r)| matches!(r, Ok(1))));
        assert!(
            passes <= 4 * SENDS.div_ceil(MAX_SEND_IOVECS),
            "{passes} passes for {SENDS} sends"
        );
    }

    /// A send that fails reports the write error to its id, and
    /// `complete_send` hands the error to the caller, which fails the
    /// connection.
    #[test]
    fn a_failed_send_reports_the_write_error() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        // A socket whose write side is shut down refuses a write with
        // `EPIPE` at once.
        let fd = driver.stream_fd(idx).expect("attached stream");
        // SAFETY: the connection's open socket.
        assert_eq!(unsafe { libc::shutdown(fd, libc::SHUT_WR) }, 0);
        driver
            .make_ctx()
            .send_bounded(conn, b"never sent", id)
            .expect("admitted");

        let failed = pump_until_sent(&mut driver, conn_index);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].0, conn_index);
        assert_eq!(failed[0].1.kind(), io::ErrorKind::BrokenPipe);
        assert!(driver.backend_conns[idx].send_failed);
        assert!(!driver.queue_close_notify(conn_index), "no alert after it");
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "the send was told");
        assert_eq!(completions[0].0, id);
        let err = completions[0].1.as_ref().expect_err("the send never went");
        assert_eq!(
            err.kind(),
            io::ErrorKind::BrokenPipe,
            "unexpected error: {err}"
        );
        assert_eq!(driver.send_copy_pool.free_count(), 4, "permit returned");
    }

    /// A close after a write shutdown queues no close_notify: the FIN has been
    /// issued, and the alert would follow it. io_uring applies the rule in
    /// `queue_tls_close_notify` and `DriverCtx::close`. The write half is
    /// marked shut down without shutting the socket, so an alert queued here
    /// would reach the peer instead of failing with `EPIPE`.
    #[test]
    fn a_close_after_a_write_shutdown_queues_no_close_notify() {
        use std::io::Read;
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);

        let mut table = crate::tls::TlsTable::with_listener_configs(
            config.max_connections,
            None,
            None,
            Vec::new(),
        );
        table.insert_for_test(conn_index, handshaked_tls_conn());
        driver.tls_table = Some(table);
        driver.connections.get_mut(conn_index).unwrap().write = WriteHalf::Shutdown;

        driver.close_connection(conn_index);
        assert!(!driver.queue_close_notify(conn_index));
        driver.finish_close(conn_index);
        pump_sends(&mut driver, Duration::ZERO);

        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).expect("read to the server's FIN");
        assert_eq!(n, 0, "the peer read {n} bytes after the write shutdown");
    }

    /// A graceful TLS close queues its close_notify behind the queued sends
    /// without arming a close deadline, and queues it once.
    #[test]
    fn a_tls_close_queues_its_close_notify_behind_the_sends() {
        use std::io::Read;
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let mut table = crate::tls::TlsTable::with_listener_configs(
            config.max_connections,
            None,
            None,
            Vec::new(),
        );
        table.insert_for_test(conn_index, handshaked_tls_conn());
        driver.tls_table = Some(table);
        driver.queue_send(idx, PendingSend::plain(b"before".to_vec()));

        driver.close_connection_graceful(conn_index);
        assert!(!driver.queue_close_notify(conn_index), "queued once");
        assert_eq!(driver.queued_sends[idx].len(), 2, "behind the queued send");
        assert!(driver.send_queues[idx].close_notify_deadline.is_none());
        assert!(pump_until_sent(&mut driver, conn_index).is_empty());

        let mut buf = vec![0u8; 6];
        client.read_exact(&mut buf).expect("the queued send");
        assert_eq!(buf, b"before");
        let mut alert = [0u8; 5];
        client.read_exact(&mut alert).expect("a record header");
        assert!(
            alert[0] == 0x15 || alert[0] == 0x17,
            "an alert record (0x15, or 0x17 under TLS 1.3): {alert:?}"
        );
    }

    /// A close_notify that is still waiting for room when the close deadline
    /// passes is dropped, and the connection closes with a FIN: the peer
    /// reads every byte already in the socket and then the end of stream,
    /// not a reset.
    #[test]
    fn a_close_notify_left_waiting_at_the_deadline_closes_with_a_fin() {
        use std::io::Read;
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, mut client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let mut table = crate::tls::TlsTable::with_listener_configs(
            config.max_connections,
            None,
            None,
            Vec::new(),
        );
        table.insert_for_test(conn_index, handshaked_tls_conn());
        driver.tls_table = Some(table);

        let token_conn = token(&driver, conn_index);
        // Bytes of sends that completed: in the socket, which they fill.
        let fd = driver.stream_fd(idx).expect("attached stream");
        // The shared fill, which takes what 4096-byte chunks leave behind in
        // single-byte writes too. The alert below is a few bytes, and a fill
        // that stops when a 4096-byte write is refused leaves that room for
        // it: on macOS the close then found room, wrote the alert, and the
        // connection stopped waiting for sends. The close runs at once after
        // the fill: the socket holds no room only for a while there.
        let filled = crate::backend::completion_backend::contract::fill_send_buffer(fd);

        // The close that sets a deadline on an established connection
        // (`DriverCtx::close`).
        crate::driver_ops::DriverOps::close(&mut driver.make_ctx(), token_conn);
        assert!(driver.backend_conns[idx].close_notify_queued);
        assert!(driver.send_queues[idx].close_notify_deadline.is_some());
        assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
        assert!(
            driver.close_waits_for_sends(idx),
            "the alert waits for room"
        );
        // As `drain_pending_closes` does once the deadline has passed.
        driver.finish_close(conn_index);
        pump_sends(&mut driver, Duration::ZERO);

        let mut read = 0usize;
        let mut buf = vec![0u8; 1 << 16];
        loop {
            match client.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(e) => panic!("the peer read {e} after {read} of {filled} bytes"),
            }
        }
        assert!(read >= filled, "read {read} of {filled} bytes");
    }

    /// A TLS send made after the close_notify is queued is refused with
    /// `NotConnected`, as on io_uring: its record would follow the alert,
    /// and the peer discards it.
    #[test]
    fn a_tls_send_after_the_close_notify_is_queued_is_refused() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let mut table = crate::tls::TlsTable::with_listener_configs(
            config.max_connections,
            None,
            None,
            Vec::new(),
        );
        table.insert_for_test(conn_index, handshaked_tls_conn());
        driver.tls_table = Some(table);

        driver.close_connection_graceful(conn_index);
        assert!(driver.backend_conns[idx].close_notify_queued);
        let ids = bounded_ids(2);
        let plain = driver.make_ctx().send(conn, b"after the alert");
        let awaited = driver
            .make_ctx()
            .send_awaited(conn, b"after the alert", ids[0]);
        let bounded = driver
            .make_ctx()
            .send_bounded(conn, b"after the alert", ids[1]);
        for result in [plain, awaited, bounded] {
            let err = result.expect_err("refused after the alert");
            assert_eq!(err.kind(), io::ErrorKind::NotConnected, "{err}");
        }
        assert_eq!(driver.queued_sends[idx].len(), 1, "only the alert");
        #[cfg(not(uring_engine_only))]
        assert_eq!(driver.send_copy_pool.free_count(), 4, "no permit taken");
        #[cfg(uring_engine_only)]
        assert_eq!(
            driver.send_copy_pool.free_count(),
            3,
            "one slot for the alert, none taken by the refused sends"
        );
    }

    /// The connect-time slot-reuse clear (`start_connect`) disposes of
    /// whatever the previous occupant left queued: permit back, id failed.
    ///
    /// One of the permit-disposal sites; a bare `queued_sends[idx].clear()`
    /// here strands the id and trips `SlotReservation`'s drop assert.
    #[test]
    fn connect_time_slot_reuse_fails_a_stale_bounded_send() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        driver
            .make_ctx()
            .send_bounded(conn, b"stranded", id)
            .expect("admitted");
        assert_eq!(driver.send_copy_pool.free_count(), 3);
        driver.capacity_released = false;

        // Free the slot with its send queue still populated — the state the
        // defensive clear exists for. No production path gets here today,
        // which is exactly why nothing else would notice it regressing.
        std::mem::take(&mut driver.backend_conns[idx]);
        driver.connections.release(conn_index);

        // Nobody has to accept: mio's connect is nonblocking.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener address");
        let reused = driver
            .make_ctx()
            .start_connect(addr, None)
            .expect("connect");
        assert_eq!(
            reused.index, conn_index,
            "the free list is LIFO, so this is the same slot"
        );

        assert!(driver.queued_sends[idx].is_empty(), "the stale entry went");
        assert_eq!(
            driver.send_copy_pool.free_count(),
            4,
            "its permit came back to the pool"
        );
        assert!(driver.capacity_released, "the capacity head must be woken");
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "the stranded id must be told");
        assert_eq!(completions[0].0, id);
        let err = completions[0].1.as_ref().expect_err("the send never went");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(
            err.to_string().contains("reused by a new connect"),
            "unexpected message: {err}"
        );
    }

    /// A zero-length entry, which no operation carries, settles when it
    /// reaches the front of the queue, and gives its permit back.
    ///
    /// `DriverCtx::send` and `send_bounded` settle an empty send without
    /// queueing it, so the entry is built by hand — permit included, exactly
    /// as `send_bounded` would hold it. One of the permit-disposal sites.
    #[test]
    fn a_zero_length_entry_settles_without_an_operation() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let id = bounded_ids(1)[0];

        let permit = driver
            .send_copy_pool
            .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, 1)
            .expect("a free slot to promise");
        driver.queue_send(idx, PendingSend::bounded(Vec::new(), id, 0, permit));
        assert_eq!(driver.send_copy_pool.free_count(), 3);

        driver.submit_dirty_sends();
        assert_eq!(
            driver.backend_conns[idx].send,
            SendSide::Idle,
            "no operation"
        );
        assert!(driver.queued_sends[idx].is_empty());
        assert_eq!(
            driver.send_copy_pool.free_count(),
            4,
            "the entry's permit came back"
        );
        assert!(driver.capacity_released);
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "the id must be told");
        assert_eq!(completions[0].0, id);
        assert_eq!(*completions[0].1.as_ref().expect("settled"), 0);
    }

    /// A TLS encrypt failure closes the connection, as on io_uring: the
    /// records rustls sealed before the failure spent sequence numbers, so a
    /// later send would be `bad_record_mac` at the peer. Key exhaustion
    /// takes 2^24 records; the trigger here is a session the record layer
    /// refuses to encrypt on because it has not handshaked, which fails the
    /// same call. A bounded send also gives its permit back.
    #[cfg(not(feature = "tls-buffered"))]
    #[test]
    fn a_tls_encrypt_error_closes_the_connection() {
        for bounded in [false, true] {
            let config = ConfigBuilder::new()
                .workers(1)
                .pin_to_core(false)
                .max_connections(16)
                .send_pool(8, 16448)
                .build()
                .expect("valid test config");
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, _client) = attach_conn(&mut driver);
            let conn = token(&driver, conn_index);

            let mut table = crate::tls::TlsTable::with_listener_configs(
                config.max_connections,
                None,
                None,
                Vec::new(),
            );
            let tls_conn = crate::tls::unbuffered::tests::fresh_pair().0;
            table.insert_for_test(conn_index, tls_conn);
            driver.tls_table = Some(table);

            let result = if bounded {
                let id = bounded_ids(1)[0];
                driver
                    .make_ctx()
                    .send_bounded(conn, b"after close_notify", id)
            } else {
                driver.make_ctx().send(conn, b"after close_notify")
            };
            assert!(
                result.is_err(),
                "bounded={bounded}: encrypting before the handshake fails"
            );
            assert!(
                driver
                    .connections
                    .get(conn_index)
                    .unwrap()
                    .close_requested(),
                "bounded={bounded}: the encrypt failure closes the connection"
            );
            assert!(driver.pending_closes.contains(&conn_index));
            assert!(
                driver.queued_sends[conn_index as usize].is_empty(),
                "bounded={bounded}: nothing was queued"
            );
            if bounded {
                assert_eq!(
                    driver.send_copy_pool.free_count(),
                    8,
                    "the permit was released before the close"
                );
            }
        }
    }

    /// `TCP_NODELAY` on an outbound socket, set before its `Connect` since
    /// the driver makes no system call on it once registered: on with
    /// `tcp_nodelay`, off without.
    #[test]
    fn an_outbound_socket_has_tcp_nodelay_as_configured() {
        for nodelay in [true, false] {
            let mut config = test_config();
            config.tcp_nodelay = nodelay;
            let (mut driver, _wake) = test_driver(&config);
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let conn = driver
                .make_ctx()
                .start_connect(listener.local_addr().expect("address"), None)
                .expect("connect");
            let raw = driver.stream_fd(conn.index as usize).expect("an fd");
            let mut value: libc::c_int = -1;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `value` and `len` outlive the call; the read is a
            // test's, outside the contract.
            let rc = unsafe {
                libc::getsockopt(
                    raw,
                    libc::IPPROTO_TCP,
                    libc::TCP_NODELAY,
                    (&raw mut value).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt: {}", io::Error::last_os_error());
            assert_eq!(value != 0, nodelay, "tcp_nodelay = {nodelay}");
        }
    }

    // ---- Zero-copy TLS ciphertext runs on UringBackend ----

    #[cfg(uring_engine_only)]
    struct TlsTestPeer {
        #[cfg(not(feature = "tls-buffered"))]
        inner: crate::tls::TlsConn,
        #[cfg(feature = "tls-buffered")]
        inner: crate::tls::buffered::BufferedKind,
    }

    #[cfg(uring_engine_only)]
    impl TlsTestPeer {
        fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
            #[cfg(not(feature = "tls-buffered"))]
            {
                crate::tls::unbuffered::tests::decrypt_at(&mut self.inner, ciphertext)
            }
            #[cfg(feature = "tls-buffered")]
            {
                crate::tls::buffered::test_support::decrypt_at(&mut self.inner, ciphertext)
            }
        }
    }

    #[cfg(uring_engine_only)]
    fn handshaked_tls_pair() -> (crate::tls::TlsConn, TlsTestPeer) {
        #[cfg(not(feature = "tls-buffered"))]
        {
            let (server, peer) = crate::tls::unbuffered::tests::handshaked_pair();
            (server, TlsTestPeer { inner: peer })
        }
        #[cfg(feature = "tls-buffered")]
        {
            let (server, peer) = crate::tls::buffered::test_support::handshaked();
            (
                crate::tls::buffered::test_support::wrap_server(server),
                TlsTestPeer { inner: peer },
            )
        }
    }

    #[cfg(uring_engine_only)]
    const TLS_ZC_PLAINTEXT: usize = 40_000;

    #[cfg(uring_engine_only)]
    fn tls_zc_driver(threshold: u32) -> (Driver, crate::wakeup::WakeHandle) {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(32, 16448)
            .tls_send_zc_threshold(threshold)
            .build()
            .expect("valid test config");
        test_driver(&config)
    }

    #[cfg(uring_engine_only)]
    fn attach_tls_conn_with_peer(
        driver: &mut Driver,
    ) -> (u32, ConnId, std::net::TcpStream, TlsTestPeer) {
        let (conn_index, client) = attach_backend_conn_with(driver, true);
        let conn = token(driver, conn_index);
        let (server, peer) = handshaked_tls_pair();
        if driver.tls_table.is_none() {
            driver.tls_table = Some(crate::tls::TlsTable::with_listener_configs(
                driver.send_queues.len() as u32,
                None,
                None,
                Vec::new(),
            ));
        }
        driver
            .tls_table
            .as_mut()
            .unwrap()
            .insert_for_test(conn_index, server);
        (conn_index, conn, client, peer)
    }

    /// A seal that fails on a send's second chunk, with no progress or with
    /// an error, returns the first chunk's slot and the rest of the
    /// reservation to the pool, leaves `tls_send_chunks` empty and closes the
    /// connection, since the first record spent a sequence number. The
    /// 40,000-byte send needs three chunks of 16 KiB records.
    #[cfg(all(uring_engine_only, not(feature = "tls-buffered")))]
    #[test]
    fn a_seal_failure_on_a_later_chunk_releases_the_earlier_chunks() {
        use crate::tls::backend_portable_uring::inject::{Failure, fail_chunk};
        for failure in [Failure::NoProgress, Failure::Error] {
            let (mut driver, _wake) = tls_zc_driver(0);
            let (conn_index, conn, _client, _peer) = attach_tls_conn_with_peer(&mut driver);
            let free_before = driver.send_copy_pool.free_count();
            let id = bounded_ids(1)[0];
            let payload = vec![b'q'; TLS_ZC_PLAINTEXT];
            fail_chunk(1, failure);
            let result = driver.make_ctx().send_bounded(conn, &payload, id);
            assert!(result.is_err(), "{failure:?}: the send fails");
            assert!(
                driver.tls_send_chunks.is_empty(),
                "{failure:?}: no chunk left behind"
            );
            // The close queues a close_notify, one short record in one
            // slot; no chunk of the failed send is queued.
            let queued = &driver.queued_sends[conn_index as usize];
            assert!(queued.len() <= 1, "{failure:?}: at most the close_notify");
            assert!(
                queued.iter().all(|e| e.byte_len() < 64),
                "{failure:?}: no record of the send is queued"
            );
            assert_eq!(
                driver.send_copy_pool.free_count(),
                free_before - queued.len(),
                "{failure:?}: every slot of the call is back in the pool"
            );
            assert!(
                driver
                    .connections
                    .get(conn_index)
                    .unwrap()
                    .close_requested(),
                "{failure:?}: the connection is closing"
            );
        }
    }

    /// A chunk left in `tls_send_chunks` (as a panic caught while sealing
    /// would leave one) is not queued by the next TLS send, on another
    /// connection, and its slot is returned to the pool.
    #[cfg(uring_engine_only)]
    #[test]
    fn a_chunk_left_behind_is_released_by_the_next_tls_send() {
        let (mut driver, _wake) = tls_zc_driver(0);
        let (first_index, first, _client1, _peer1) = attach_tls_conn_with_peer(&mut driver);
        let (second_index, second, _client2, _peer2) = attach_tls_conn_with_peer(&mut driver);
        let free_before = driver.send_copy_pool.free_count();
        let (slot, ptr, len) = driver
            .send_copy_pool
            .copy_in(
                crate::buffer::send_copy::SlotOwner::conn(first_index, first.generation),
                b"left behind",
            )
            .expect("a free slot");
        driver
            .tls_send_chunks
            .push(crate::tls::backend_portable_uring::PoolChunk { slot, ptr, len });
        let id = bounded_ids(1)[0];
        driver
            .make_ctx()
            .send_bounded(second, b"the next send", id)
            .expect("admitted");
        assert!(driver.tls_send_chunks.is_empty());
        // One record, so one chunk: the one left behind would be a second.
        // Its slot may be the one the send reuses, so it is told apart by
        // count, not address.
        let queued = &driver.queued_sends[second_index as usize];
        assert_eq!(queued.len(), 1, "only the send's own chunk is queued");
        assert!(driver.queued_sends[first_index as usize].is_empty());
        assert_eq!(
            driver.send_copy_pool.free_count(),
            free_before - 1,
            "the chunk left behind is back in the pool"
        );
    }

    #[cfg(uring_engine_only)]
    fn try_read_nonblocking(stream: &mut std::net::TcpStream, out: &mut Vec<u8>) {
        let mut buf = [0u8; 1 << 16];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("client read failed: {e}"),
            }
        }
    }

    #[cfg(uring_engine_only)]
    fn pump_tls_zc_and_read(
        driver: &mut Driver,
        conn_index: u32,
        client: &mut std::net::TcpStream,
    ) -> Vec<u8> {
        client
            .set_nonblocking(true)
            .expect("set client nonblocking");
        let mut wire = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while driver.sends_outstanding(conn_index as usize) || driver.send_slab.zc_slots() > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "TLS zero-copy send or notification never completed (outstanding={}, zc_slots={})",
                driver.sends_outstanding(conn_index as usize),
                driver.send_slab.zc_slots()
            );
            try_read_nonblocking(client, &mut wire);
            let failed = pump_sends(driver, Duration::from_millis(10));
            assert!(failed.is_empty(), "send failed: {failed:?}");
        }
        try_read_nonblocking(client, &mut wire);
        wire
    }

    /// A TLS send whose coalesced run reaches `tls_send_zc_threshold` goes out
    /// as `SendMsgZc`, holds its send-pool slots until `F_NOTIF` arrives,
    /// increments `RING::TLS_SEND_ZC` and `TLS_ZC_POOL` counters, decrypts in
    /// order at the peer, and returns every slot.
    #[cfg(uring_engine_only)]
    #[test]
    fn a_tls_run_at_threshold_uses_send_zc_and_returns_slots_after_notif() {
        use crate::backend::uring::sqe::Op;
        let (mut driver, _wake) = tls_zc_driver(1);
        let (conn_index, conn, mut client, mut peer) = attach_tls_conn_with_peer(&mut driver);
        let free_before = driver.send_copy_pool.free_count();
        let zc_before = crate::metrics::RING
            .value(crate::metrics::ring::TLS_SEND_ZC)
            .unwrap_or(0);
        let checked_before = crate::metrics::TLS_ZC_POOL
            .value(crate::metrics::tls_zc_pool::CHECKED)
            .unwrap_or(0);
        let released_before = crate::metrics::TLS_ZC_POOL
            .value(crate::metrics::tls_zc_pool::ZC_RELEASED)
            .unwrap_or(0);

        let id = bounded_ids(1)[0];
        let payload = vec![b'q'; TLS_ZC_PLAINTEXT];
        driver
            .make_ctx()
            .send_bounded(conn, &payload, id)
            .expect("admitted");
        let slots_used = free_before - driver.send_copy_pool.free_count();
        assert!(slots_used >= 2, "multi-record run spans at least 2 slots");

        driver.backend.clear_last_pushed_op();
        driver.submit_dirty_sends();
        assert!(
            matches!(driver.backend.last_pushed_op(), Some(Op::SendMsgZc { .. })),
            "expected SendMsgZc, got {:?}",
            driver.backend.last_pushed_op()
        );
        assert!(
            crate::metrics::RING
                .value(crate::metrics::ring::TLS_SEND_ZC)
                .unwrap_or(0)
                > zc_before
        );
        assert!(
            crate::metrics::TLS_ZC_POOL
                .value(crate::metrics::tls_zc_pool::CHECKED)
                .unwrap_or(0)
                > checked_before
        );
        assert_eq!(driver.send_slab.zc_slots(), slots_used);

        let wire = pump_tls_zc_and_read(&mut driver, conn_index, &mut client);
        assert_eq!(
            driver.send_copy_pool.free_count(),
            free_before,
            "every slot returned after F_NOTIF"
        );
        assert_eq!(driver.send_slab.zc_slots(), 0);
        assert!(
            crate::metrics::TLS_ZC_POOL
                .value(crate::metrics::tls_zc_pool::ZC_RELEASED)
                .unwrap_or(0)
                > released_before
        );
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].0, id);
        assert_eq!(
            *completions[0].1.as_ref().expect("settled"),
            TLS_ZC_PLAINTEXT as u32
        );
        assert_eq!(
            peer.decrypt(&wire).as_deref(),
            Ok(payload.as_slice()),
            "all records decrypted in order"
        );
    }

    /// A TLS run below `tls_send_zc_threshold`, with the threshold off, on a
    /// Unix-domain connection, or on a connection over `zero_copy_hold_cap`
    /// goes out with a copying `SendMsg`, and so does a plaintext run.
    #[cfg(uring_engine_only)]
    #[test]
    fn tls_runs_below_threshold_on_unix_or_over_cap_are_copied() {
        use crate::backend::uring::sqe::Op;
        let payload = vec![b'f'; TLS_ZC_PLAINTEXT];

        // Below threshold, and off (0).
        for threshold in [TLS_ZC_PLAINTEXT as u32 * 2, 0] {
            let (mut driver, _wake) = tls_zc_driver(threshold);
            let (conn_index, conn, mut client, _peer) = attach_tls_conn_with_peer(&mut driver);
            driver.make_ctx().send(conn, &payload).expect("send");
            driver.backend.clear_last_pushed_op();
            driver.submit_dirty_sends();
            assert!(
                matches!(driver.backend.last_pushed_op(), Some(Op::SendMsg { .. })),
                "threshold {threshold}: expected SendMsg, got {:?}",
                driver.backend.last_pushed_op()
            );
            assert_eq!(driver.send_slab.zc_slots(), 0);
            let _ = pump_tls_zc_and_read(&mut driver, conn_index, &mut client);
        }

        // Unix-domain connection.
        {
            let (mut driver, _wake) = tls_zc_driver(1);
            let (conn_index, conn, mut client, _peer) = attach_tls_conn_with_peer(&mut driver);
            driver.connections.get_mut(conn_index).unwrap().peer_addr =
                Some(crate::connection::PeerAddr::Unix("/tmp/tls-zc-unix".into()));
            driver.make_ctx().send(conn, &payload).expect("send");
            driver.backend.clear_last_pushed_op();
            driver.submit_dirty_sends();
            assert!(
                matches!(driver.backend.last_pushed_op(), Some(Op::SendMsg { .. })),
                "unix: expected SendMsg, got {:?}",
                driver.backend.last_pushed_op()
            );
            assert_eq!(driver.send_slab.zc_slots(), 0);
            let _ = pump_tls_zc_and_read(&mut driver, conn_index, &mut client);
        }

        // Over `zero_copy_hold_cap`: slab (8 entries) over half used by this
        // connection.
        {
            let config = ConfigBuilder::new()
                .workers(1)
                .pin_to_core(false)
                .max_connections(16)
                .send_pool(32, 16448)
                .send_slab_slots(8)
                .tls_send_zc_threshold(1)
                .zero_copy_hold_cap(1)
                .build()
                .expect("valid config");
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, conn, mut client, _peer) = attach_tls_conn_with_peer(&mut driver);
            let iov = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 1,
            }];
            let mut held = Vec::new();
            for _ in 0..5 {
                let (slab_idx, _) = driver
                    .send_slab
                    .allocate(
                        conn_index,
                        conn.generation,
                        &iov,
                        u16::MAX,
                        [const { None }; crate::buffer::send_slab::MAX_GUARDS],
                        0,
                        1,
                    )
                    .expect("free slab entry");
                held.push(slab_idx);
            }
            driver.make_ctx().send(conn, &payload).expect("send");
            driver.backend.clear_last_pushed_op();
            driver.submit_dirty_sends();
            assert!(
                matches!(driver.backend.last_pushed_op(), Some(Op::SendMsg { .. })),
                "over cap: expected SendMsg, got {:?}",
                driver.backend.last_pushed_op()
            );
            assert_eq!(driver.send_slab.zc_slots(), 0);
            let _ = pump_tls_zc_and_read(&mut driver, conn_index, &mut client);
            for slab_idx in held {
                let _ = driver.send_slab.release(slab_idx);
            }
        }

        // Plaintext connection at the threshold: sends are copied, never TLS ZC.
        {
            let (mut driver, _wake) = tls_zc_driver(1);
            let (conn_index, mut client) = attach_conn(&mut driver);
            let conn = token(&driver, conn_index);
            driver.make_ctx().send(conn, &payload).expect("send");
            driver.backend.clear_last_pushed_op();
            driver.submit_dirty_sends();
            assert!(
                !matches!(
                    driver.backend.last_pushed_op(),
                    Some(Op::SendMsgZc { .. } | Op::SendMsgZcFixed { .. } | Op::SendZcFixed { .. })
                ),
                "plaintext: unexpected zero-copy op {:?}",
                driver.backend.last_pushed_op()
            );
            let _ = pump_tls_zc_and_read(&mut driver, conn_index, &mut client);
        }
    }

    /// A connection whose zero-copy sends the kernel copied
    /// (`ConnSendState::zc_copied`, #842) sends a TLS run at the threshold
    /// with a copying `SendMsg`, where the same run on an unflagged
    /// connection goes out as `SendMsgZc`.
    #[cfg(uring_engine_only)]
    #[test]
    fn tls_runs_on_a_connection_whose_zero_copy_sends_were_copied_are_copied() {
        use crate::backend::uring::sqe::Op;
        let payload = vec![b'c'; TLS_ZC_PLAINTEXT];
        for flagged in [false, true] {
            let (mut driver, _wake) = tls_zc_driver(1);
            let (conn_index, conn, mut client, _peer) = attach_tls_conn_with_peer(&mut driver);
            driver.send_queues[conn_index as usize].zc_copied = flagged;
            driver.make_ctx().send(conn, &payload).expect("send");
            driver.backend.clear_last_pushed_op();
            driver.submit_dirty_sends();
            let op = driver.backend.last_pushed_op();
            if flagged {
                assert!(
                    matches!(op, Some(Op::SendMsg { .. })),
                    "flagged: expected SendMsg, got {op:?}"
                );
                assert_eq!(driver.send_slab.zc_slots(), 0);
            } else {
                assert!(
                    matches!(op, Some(Op::SendMsgZc { .. })),
                    "unflagged: expected SendMsgZc, got {op:?}"
                );
            }
            let _ = pump_tls_zc_and_read(&mut driver, conn_index, &mut client);
        }
    }

    /// Zero-copy TLS runs stay within half the send pool regardless of other
    /// pool usage: non-ZC slots do not turn ZC off, and once ZC runs would
    /// exceed half the pool `TLS_ZC_POOL::REFUSED` increments and the run
    /// falls back to a copying `SendMsg`.
    #[cfg(uring_engine_only)]
    #[test]
    fn tls_zc_half_pool_limit_falls_back_to_copying_sendmsg() {
        use crate::backend::uring::sqe::Op;
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(16, 16448)
            .tls_send_zc_threshold(1)
            .build()
            .expect("valid config");
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, conn, mut client, mut peer) = attach_tls_conn_with_peer(&mut driver);
        let owner = crate::buffer::send_copy::SlotOwner::NONE;

        // Hold 6 non-ZC slots in the pool (10 of 16 free): ZC count is 0, so a
        // 3-slot TLS run still goes zero-copy.
        let non_zc: Vec<u16> = (0..6)
            .map(|_| {
                driver
                    .send_copy_pool
                    .copy_in(owner, &[0u8; 8])
                    .expect("free slot")
                    .0
            })
            .collect();
        let payload1 = vec![b'a'; TLS_ZC_PLAINTEXT];
        driver.make_ctx().send(conn, &payload1).expect("send 1");
        driver.backend.clear_last_pushed_op();
        driver.submit_dirty_sends();
        assert!(
            matches!(driver.backend.last_pushed_op(), Some(Op::SendMsgZc { .. })),
            "non-ZC slots must not disable ZC, got {:?}",
            driver.backend.last_pushed_op()
        );
        let wire1 = pump_tls_zc_and_read(&mut driver, conn_index, &mut client);
        assert_eq!(peer.decrypt(&wire1).as_deref(), Ok(payload1.as_slice()));
        for ps in non_zc {
            driver.send_copy_pool.release(ps);
        }
        // The first run went over loopback, whose kernel reports the send's
        // data copied, flagging the connection to send copying from then on
        // (#842). Clear the flag: this test exercises the half-pool limit,
        // which an unflagged connection's runs are still subject to.
        driver.send_queues[conn_index as usize].zc_copied = false;

        // Now pin 6 slots in `send_slab` as in-flight zero-copy TLS runs. Half
        // of 16 is 8, so a 3-slot run (6 + 3 = 9 > 8) must be refused and sent
        // copying via `SendMsg`.
        let mut zc_pool_slots = [u16::MAX; 6];
        let mut iovs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 1,
        }; 6];
        for i in 0..6 {
            let (slot, ptr, len) = driver
                .send_copy_pool
                .copy_in(owner, &[1u8; 16])
                .expect("free slot");
            zc_pool_slots[i] = slot;
            iovs[i] = libc::iovec {
                iov_base: ptr as *mut libc::c_void,
                iov_len: len as usize,
            };
        }
        let (pinned_slab, _) = driver
            .send_slab
            .allocate_coalesced(conn_index, conn.generation, &iovs, &zc_pool_slots, 96, [])
            .expect("free slab entry");
        driver.send_slab.note_run_pushed(pinned_slab, true);
        driver.send_slab.inc_pending_notifs(pinned_slab);
        driver.send_slab.mark_awaiting_notifications(pinned_slab);
        assert_eq!(driver.send_slab.zc_slots(), 6);

        let refused_before = crate::metrics::TLS_ZC_POOL
            .value(crate::metrics::tls_zc_pool::REFUSED)
            .unwrap_or(0);
        let payload2 = vec![b'b'; TLS_ZC_PLAINTEXT];
        driver.make_ctx().send(conn, &payload2).expect("send 2");
        driver.backend.clear_last_pushed_op();
        driver.submit_dirty_sends();
        assert!(
            matches!(driver.backend.last_pushed_op(), Some(Op::SendMsg { .. })),
            "over half-pool limit must fall back to copying SendMsg, got {:?}",
            driver.backend.last_pushed_op()
        );
        assert!(
            crate::metrics::TLS_ZC_POOL
                .value(crate::metrics::tls_zc_pool::REFUSED)
                .unwrap_or(0)
                > refused_before
        );
        assert_eq!(driver.send_slab.zc_slots(), 6);

        // Drain the copying send (only `sends_outstanding`, since `pinned_slab`
        // keeps `zc_slots() == 6`).
        client.set_nonblocking(true).expect("nonblocking");
        let mut wire2 = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while driver.sends_outstanding(conn_index as usize) {
            assert!(std::time::Instant::now() < deadline, "copying send stalled");
            try_read_nonblocking(&mut client, &mut wire2);
            assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
        }
        try_read_nonblocking(&mut client, &mut wire2);
        assert_eq!(peer.decrypt(&wire2).as_deref(), Ok(payload2.as_slice()));

        // Clean up the simulated slab entry and its 6 pool slots.
        driver.send_slab.dec_pending_notifs(pinned_slab);
        for ps in driver.send_slab.release(pinned_slab) {
            driver.send_copy_pool.release(ps);
        }
        assert_eq!(driver.send_slab.zc_slots(), 0);
        assert_eq!(driver.send_copy_pool.free_count(), 16);
    }

    /// With `tls_send_zc_registered`, a worker registers its send pool in the
    /// slot past `max_registered_regions` when the probe passed a fixed
    /// `SENDMSG_ZC` for the pool's page kind (base pages by default, 2 MiB
    /// huge pages with `tls_send_zc_pool_huge_pages`).
    #[cfg(uring_engine_only)]
    #[test]
    fn tls_zc_registered_registers_send_pool_in_base_and_huge_pages() {
        let _ = crate::backend::uring::fixed_send::probe_once();

        // Base pages.
        let base_config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(32, 16448)
            .tls_send_zc_threshold(1)
            .tls_send_zc_registered(true)
            .tls_client(
                ringline_tls_config::TlsClientConfig::builder()
                    .build()
                    .unwrap(),
            )
            .max_registered_regions(4)
            .build()
            .expect("valid base config");
        let (base_driver, _wake1) = test_driver(&base_config);
        let (start, len) = base_driver.send_copy_pool.backing_range();
        assert_eq!(len, 32 * 16448);
        if !crate::smaps::small_folios_always() {
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
            assert!(
                crate::smaps::base_pages_in(&smaps, start, len, crate::smaps::thp_configured()),
                "the pool was advised MADV_NOHUGEPAGE before it was touched"
            );
        }
        let base_multi = crate::backend::uring::fixed_send::allowed().base.multi;
        let iovecs = base_driver.backend.fixed_buffers().iovecs();
        if base_multi {
            assert_eq!(iovecs.len(), 5, "four region slots and the pool's");
            assert_eq!(iovecs[4].iov_base as usize, start);
            assert_eq!(iovecs[4].iov_len, len);
            assert!(base_driver.backend.fixed_buffers().base_pages(4));
            assert_eq!(base_driver.tls_zc_fixed_buf, Some(4));
        } else {
            assert_eq!(iovecs.len(), 4);
            assert_eq!(base_driver.tls_zc_fixed_buf, None);
        }

        // Huge pages.
        let huge_config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(256, 16448)
            .tls_send_zc_threshold(1)
            .tls_send_zc_registered(true)
            .tls_send_zc_pool_huge_pages(true)
            .tls_client(
                ringline_tls_config::TlsClientConfig::builder()
                    .build()
                    .unwrap(),
            )
            .max_registered_regions(4)
            .build()
            .expect("valid huge config");
        let (huge_driver, _wake2) = test_driver(&huge_config);
        let (h_start, h_len) = huge_driver.send_copy_pool.backing_range();
        assert_eq!(h_start % (2 << 20), 0, "2 MiB-aligned");
        assert_eq!(h_len, (256usize * 16448).next_multiple_of(2 << 20));
        let enabled = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
            .unwrap_or_default();
        let thp = enabled.contains("[always]") || enabled.contains("[madvise]");
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let kib = crate::smaps::anon_huge_kib_in(&smaps, h_start, h_len);
        if thp {
            assert!(kib > 0, "THP {enabled} backs the pool with huge pages");
        }
        let huge_multi = crate::backend::uring::fixed_send::allowed().huge.multi;
        assert_eq!(huge_driver.tls_zc_fixed_buf, huge_multi.then_some(4));
        assert_eq!(
            huge_driver.backend.fixed_buffers().iovecs().len(),
            if huge_multi { 5 } else { 4 }
        );
    }

    /// With `tls_send_zc_registered`, a coalesced TLS run names the send
    /// pool's fixed buffer (`SendMsgZcFixed`), increments `TLS_SEND_ZC_FIXED`
    /// without incrementing `SEND_FIXED_BUFFER`, resends a short send over
    /// small socket buffers still naming the pool, decrypts in order, and
    /// returns every slot after `F_NOTIF`.
    #[cfg(uring_engine_only)]
    #[test]
    fn tls_zc_registered_run_names_send_pool_and_resends_short_fixed() {
        use crate::backend::uring::sqe::Op;
        use std::os::fd::FromRawFd;

        let _ = crate::backend::uring::fixed_send::probe_once();
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .send_pool(32, 16448)
            .tls_send_zc_threshold(1)
            .tls_send_zc_registered(true)
            .tls_client(
                ringline_tls_config::TlsClientConfig::builder()
                    .build()
                    .unwrap(),
            )
            .max_registered_regions(4)
            .build()
            .expect("valid config");
        let (mut driver, _wake) = test_driver(&config);
        let Some(buf) = driver.tls_zc_fixed_buf else {
            eprintln!("skipped: probe did not pass a fixed SENDMSG_ZC from base pages");
            return;
        };

        // Build a loopback pair with small socket buffers so the send goes
        // short while the peer does not read.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let small: libc::c_int = 4096;
        // SAFETY: plain socket calls on descriptors this test owns.
        let mut client = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0, "socket");
            let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&small as *const libc::c_int).cast(),
                len,
            );
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = port.to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            let rc = libc::connect(
                fd,
                (&sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
            assert_eq!(rc, 0, "connect: {}", io::Error::last_os_error());
            std::net::TcpStream::from_raw_fd(fd)
        };
        let (server, _) = listener.accept().expect("accept");
        // SAFETY: setting SO_SNDBUF on the accepted socket we own.
        unsafe {
            let len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            libc::setsockopt(
                server.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&small as *const libc::c_int).cast(),
                len,
            );
        }

        let conn_index = driver.connections.allocate().expect("free conn slot");
        driver
            .attach_recv_stream(conn_index, server.into(), true)
            .expect("attach");
        driver.accumulators.reset(conn_index);
        if let Some(cs) = driver.connections.get_mut(conn_index) {
            cs.lifecycle = Lifecycle::Open;
            cs.established = true;
        }
        let conn = token(&driver, conn_index);
        let (tls_server, mut peer) = handshaked_tls_pair();
        let mut table = crate::tls::TlsTable::with_listener_configs(
            config.max_connections,
            None,
            None,
            Vec::new(),
        );
        table.insert_for_test(conn_index, tls_server);
        driver.tls_table = Some(table);

        let free_before = driver.send_copy_pool.free_count();
        let tls_fixed_before = crate::metrics::RING
            .value(crate::metrics::ring::TLS_SEND_ZC_FIXED)
            .unwrap_or(0);

        let ids = bounded_ids(2);
        let p1 = vec![b'm'; TLS_ZC_PLAINTEXT];
        let p2 = vec![b'n'; TLS_ZC_PLAINTEXT];
        driver
            .make_ctx()
            .send_bounded(conn, &p1, ids[0])
            .expect("send 1");
        driver
            .make_ctx()
            .send_bounded(conn, &p2, ids[1])
            .expect("send 2");

        driver.backend.clear_last_pushed_op();
        let user_fixed_before = crate::metrics::RING
            .value(crate::metrics::ring::SEND_FIXED_BUFFER)
            .unwrap_or(0);
        driver.submit_dirty_sends();
        assert!(
            matches!(
                driver.backend.last_pushed_op(),
                Some(Op::SendMsgZcFixed { buf_index, .. }) if buf_index == buf
            ),
            "expected SendMsgZcFixed({buf}), got {:?}",
            driver.backend.last_pushed_op()
        );
        assert!(
            crate::metrics::RING
                .value(crate::metrics::ring::TLS_SEND_ZC_FIXED)
                .unwrap_or(0)
                > tls_fixed_before
        );
        assert_eq!(
            crate::metrics::RING
                .value(crate::metrics::ring::SEND_FIXED_BUFFER)
                .unwrap_or(0),
            user_fixed_before,
            "send-pool fixed runs must not count as SEND_FIXED_BUFFER"
        );

        // Pump briefly while the peer is not reading so the run stalls short.
        let _ = pump_sends(&mut driver, Duration::from_millis(20));
        // Now drain the peer while pumping; every retry must keep using
        // `SendMsgZcFixed { buf_index: buf }`.
        client.set_nonblocking(true).expect("nonblocking");
        let mut wire = Vec::new();
        let mut saw_retry_fixed = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while driver.sends_outstanding(conn_index as usize) || driver.send_slab.zc_slots() > 0 {
            assert!(std::time::Instant::now() < deadline, "fixed send stalled");
            try_read_nonblocking(&mut client, &mut wire);
            driver.backend.clear_last_pushed_op();
            let failed = pump_sends(&mut driver, Duration::from_millis(10));
            assert!(failed.is_empty(), "send failed: {failed:?}");
            if let Some(op) = driver.backend.last_pushed_op() {
                assert!(
                    matches!(op, Op::SendMsgZcFixed { buf_index, .. } if buf_index == buf),
                    "retry must keep naming send pool {buf}, got {op:?}"
                );
                saw_retry_fixed = true;
            }
        }
        try_read_nonblocking(&mut client, &mut wire);
        assert!(
            saw_retry_fixed,
            "small buffers must force at least one retry"
        );

        let mut expected = p1;
        expected.extend_from_slice(&p2);
        assert_eq!(peer.decrypt(&wire).as_deref(), Ok(expected.as_slice()));
        assert_eq!(driver.send_copy_pool.free_count(), free_before);
        assert_eq!(driver.send_slab.zc_slots(), 0);
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 2);
        assert_eq!(completions[0].0, ids[0]);
        assert_eq!(*completions[0].1.as_ref().unwrap(), TLS_ZC_PLAINTEXT as u32);
        assert_eq!(completions[1].0, ids[1]);
        assert_eq!(*completions[1].1.as_ref().unwrap(), TLS_ZC_PLAINTEXT as u32);
    }

    /// Plaintext `send` in a `ringline_uring_backend` build: a copy into
    /// `SendCopyPool` slots, refused whole when the pool cannot admit it, and
    /// each slot returned once by the path that disposes of its entry.
    #[cfg(uring_engine_only)]
    mod plain_pool_send {
        use super::*;

        /// 129 bytes over `test_config`'s 64-byte slots: three slots.
        const THREE_SLOTS: usize = 129;

        fn slot_entries(driver: &Driver, idx: usize) -> usize {
            driver.queued_sends[idx]
                .iter()
                .filter(|e| matches!(e.extra, Some(SendExtra::PoolSlot { .. })))
                .count()
        }

        /// One `PoolSlot` entry per slot, the id and the whole length on the
        /// last, and no `Vec`.
        #[test]
        fn a_multi_slot_send_queues_one_pool_slot_entry_per_slot() {
            let config = test_config();
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, _client) = attach_conn(&mut driver);
            let idx = conn_index as usize;
            let conn = token(&driver, conn_index);
            let id = bounded_ids(1)[0];
            driver
                .make_ctx()
                .send_awaited(conn, &[b'a'; THREE_SLOTS], id)
                .expect("queued");
            assert_eq!(driver.send_copy_pool.free_count(), 1);
            assert_eq!(
                driver.send_copy_pool.held_by(conn_index, conn.generation),
                3
            );
            let queue = &driver.queued_sends[idx];
            assert_eq!(queue.len(), 3);
            assert_eq!(slot_entries(&driver, idx), 3);
            let lens: Vec<usize> = queue.iter().map(|e| e.byte_len()).collect();
            assert_eq!(lens, [64, 64, 1]);
            assert!(queue.iter().all(|e| e.data.capacity() == 0), "no Vec");
            assert!(queue[0].send_id.is_none() && queue[1].send_id.is_none());
            assert_eq!(queue[2].send_id, Some((id, THREE_SLOTS as u32)));
        }

        /// A send that needs more slots than are free is refused with the
        /// io_uring driver's `Other`, and one wider than the pool with its
        /// `InvalidInput`; neither queues an entry, takes a slot or settles
        /// anything.
        #[test]
        fn a_send_the_pool_cannot_admit_queues_nothing() {
            let config = test_config();
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, _client) = attach_conn(&mut driver);
            let idx = conn_index as usize;
            let conn = token(&driver, conn_index);
            let ids = bounded_ids(2);
            driver
                .make_ctx()
                .send(conn, &[b'h'; THREE_SLOTS])
                .expect("queued");
            assert_eq!(driver.send_copy_pool.free_count(), 1);
            driver.capacity_released = false;

            let err = driver
                .make_ctx()
                .send_awaited(conn, &[b'x'; 65], ids[0])
                .expect_err("two slots needed, one free");
            assert_eq!(err.kind(), io::ErrorKind::Other);
            assert_eq!(err.to_string(), "send copy pool exhausted");

            let err = driver
                .make_ctx()
                .send_awaited(conn, &[b'y'; 257], ids[1])
                .expect_err("five slots needed, four in the pool");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                err.to_string(),
                "send of 257 bytes needs 5 send-pool slots but the pool has 4 \
                 (raise Config::send_pool)"
            );

            assert_eq!(driver.queued_sends[idx].len(), 3, "nothing was queued");
            assert_eq!(driver.send_copy_pool.free_count(), 1, "no slot taken");
            assert_eq!(driver.send_copy_pool.reserved(), 0, "none left reserved");
            assert!(driver.settled_sends.is_empty());
            assert!(!driver.capacity_released);
        }

        /// A send that fits one slot is charged to its connection, marked
        /// passing while a passing send allocates, carries its id, and
        /// returns its slot and its passing count on the completion. With no
        /// slot free it is refused with the io_uring driver's `Other`, queues
        /// nothing, and counts one `SEND_EXHAUSTED`.
        #[test]
        fn a_one_slot_send_is_charged_marked_and_refused_like_a_reservation() {
            let config = test_config();
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, mut client) = attach_conn(&mut driver);
            let idx = conn_index as usize;
            let conn = token(&driver, conn_index);
            let ids = bounded_ids(2);
            driver.send_copy_pool.track_passing();
            driver.send_copy_pool.begin_passing();
            driver
                .make_ctx()
                .send_awaited(conn, b"pass", ids[0])
                .expect("queued");
            driver.send_copy_pool.end_passing();
            assert_eq!(driver.send_copy_pool.passing_held(), 1);
            assert_eq!(
                driver.send_copy_pool.held_by(conn_index, conn.generation),
                1
            );
            assert_eq!(driver.send_copy_pool.reserved(), 0);
            let queue = &driver.queued_sends[idx];
            assert_eq!(queue.len(), 1);
            assert_eq!(queue[0].byte_len(), 4);
            assert_eq!(queue[0].send_id, Some((ids[0], 4)));
            assert!(pump_until_sent(&mut driver, conn_index).is_empty());
            assert_eq!(driver.send_copy_pool.passing_held(), 0, "returned");
            assert_eq!(
                driver.send_copy_pool.held_by(conn_index, conn.generation),
                0
            );
            let mut buf = [0u8; 4];
            client.read_exact(&mut buf).expect("read the sent bytes");
            assert_eq!(&buf, b"pass");

            driver
                .make_ctx()
                .send(conn, &[b'f'; 4 * 64])
                .expect("fills the pool");
            assert_eq!(driver.send_copy_pool.free_count(), 0);
            let exhausted = || {
                crate::metrics::POOL
                    .value(crate::metrics::pool::SEND_EXHAUSTED)
                    .unwrap_or(0)
            };
            let before = exhausted();
            let err = driver
                .make_ctx()
                .send_awaited(conn, b"x", ids[1])
                .expect_err("no slot free");
            assert_eq!(err.kind(), io::ErrorKind::Other);
            assert_eq!(err.to_string(), "send copy pool exhausted");
            assert_eq!(driver.queued_sends[idx].len(), 4, "nothing was queued");
            // Under `cargo test` other tests in this process add to the counter.
            if std::env::var_os("NEXTEST").is_some() {
                assert_eq!(exhausted() - before, 1);
            }
        }

        /// The completion of the operation that carries the slots returns
        /// them, wakes the bounded senders, and settles the id once.
        #[test]
        fn the_completion_returns_the_slots() {
            let config = test_config();
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, mut client) = attach_conn(&mut driver);
            let conn = token(&driver, conn_index);
            let id = bounded_ids(1)[0];
            let payload: Vec<u8> = (0..THREE_SLOTS as u8).collect();
            driver
                .make_ctx()
                .send_awaited(conn, &payload, id)
                .expect("queued");
            driver.capacity_released = false;
            assert!(pump_until_sent(&mut driver, conn_index).is_empty());
            assert_eq!(driver.send_copy_pool.free_count(), 4);
            assert!(driver.capacity_released);
            let completions = take_completions(&mut driver);
            assert_eq!(completions.len(), 1);
            assert_eq!(completions[0].0, id);
            assert_eq!(
                *completions[0].1.as_ref().expect("sent"),
                THREE_SLOTS as u32
            );
            let mut got = vec![0u8; THREE_SLOTS];
            client.read_exact(&mut got).expect("the peer reads it");
            assert_eq!(got, payload);
        }

        /// A short send keeps the slot still being written, and the message's
        /// id unsettled, until the operation that writes its last byte
        /// completes; every slot is free once it has.
        #[test]
        fn a_short_send_keeps_its_slots_until_the_last_byte() {
            const PAYLOAD: usize = 1024 * 1024;
            let config = ConfigBuilder::new()
                .workers(1)
                .pin_to_core(false)
                .max_connections(16)
                .send_pool(4, 512 * 1024)
                .build()
                .expect("valid test config");
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, client) = attach_conn(&mut driver);
            let idx = conn_index as usize;
            let conn = token(&driver, conn_index);
            let id = bounded_ids(1)[0];
            let fd = driver.stream_fd(idx).expect("attached stream");
            set_socket_buf(fd, libc::SO_SNDBUF, 4096);
            set_socket_buf(client.as_raw_fd(), libc::SO_RCVBUF, 64 * 1024);
            driver
                .make_ctx()
                .send_awaited(conn, &vec![b'p'; PAYLOAD], id)
                .expect("queued");
            assert_eq!(driver.send_copy_pool.free_count(), 2);

            assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
            assert!(driver.sends_outstanding(idx), "the socket is full");
            assert_eq!(driver.send_copy_pool.free_count(), 2);

            let mut reader = client;
            let read = std::thread::spawn(move || {
                let mut sink = vec![0u8; PAYLOAD];
                reader.read_exact(&mut sink).expect("the peer reads it all");
                sink
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while driver.sends_outstanding(idx) {
                assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
                if driver.sends_outstanding(idx) {
                    // The slot whose bytes have all gone may be back; the
                    // one still being written may not.
                    assert!(driver.send_copy_pool.free_count() < 4);
                    assert!(driver.settled_sends.is_empty());
                }
                assert!(std::time::Instant::now() < deadline, "never drained");
            }
            assert!(read.join().expect("reader").iter().all(|&b| b == b'p'));
            assert_eq!(driver.send_copy_pool.free_count(), 4);
            let completions = take_completions(&mut driver);
            assert_eq!(completions.len(), 1);
            assert_eq!(*completions[0].1.as_ref().expect("sent"), PAYLOAD as u32);
        }

        /// A discarded queue returns the slots and fails the id.
        #[test]
        fn a_discarded_queue_returns_the_slots() {
            let config = test_config();
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, _client) = attach_conn(&mut driver);
            let idx = conn_index as usize;
            let conn = token(&driver, conn_index);
            let id = bounded_ids(1)[0];
            driver
                .make_ctx()
                .send_awaited(conn, &[b'd'; THREE_SLOTS], id)
                .expect("queued");
            driver.capacity_released = false;
            driver.clear_pending_sends(idx, || {
                io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed")
            });
            assert!(driver.queued_sends[idx].is_empty());
            assert_eq!(driver.send_copy_pool.free_count(), 4);
            assert!(driver.capacity_released);
            let completions = take_completions(&mut driver);
            assert_eq!(completions.len(), 1);
            assert_eq!(completions[0].0, id);
            assert!(completions[0].1.is_err());
        }

        /// An abort returns the slots of the queued send, and the id fails
        /// with `ConnectionAborted`.
        #[test]
        fn an_abort_returns_the_slots() {
            let config = test_config();
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, _client) = attach_conn(&mut driver);
            let conn = token(&driver, conn_index);
            let id = bounded_ids(1)[0];
            driver
                .make_ctx()
                .send_awaited(conn, &[b'a'; THREE_SLOTS], id)
                .expect("queued");
            driver.capacity_released = false;
            assert!(driver.abort(conn_index));
            assert_eq!(driver.send_copy_pool.free_count(), 4);
            assert!(driver.capacity_released);
            let completions = take_completions(&mut driver);
            assert_eq!(completions.len(), 1);
            assert_eq!(
                completions[0].1.as_ref().expect_err("aborted").kind(),
                io::ErrorKind::ConnectionAborted
            );
        }

        /// A send that fails returns the slots of the operation and reports
        /// the write error to the id.
        #[test]
        fn a_send_error_returns_the_slots() {
            let config = test_config();
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, _client) = attach_conn(&mut driver);
            let idx = conn_index as usize;
            let conn = token(&driver, conn_index);
            let id = bounded_ids(1)[0];
            let fd = driver.stream_fd(idx).expect("attached stream");
            // SAFETY: the connection's open socket.
            assert_eq!(unsafe { libc::shutdown(fd, libc::SHUT_WR) }, 0);
            driver
                .make_ctx()
                .send_awaited(conn, &[b'e'; THREE_SLOTS], id)
                .expect("queued");
            driver.capacity_released = false;
            let failed = pump_until_sent(&mut driver, conn_index);
            assert_eq!(failed.len(), 1);
            assert_eq!(failed[0].1.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(driver.send_copy_pool.free_count(), 4);
            assert!(driver.capacity_released);
            let completions = take_completions(&mut driver);
            assert_eq!(completions.len(), 1);
            assert_eq!(
                completions[0].1.as_ref().expect_err("failed").kind(),
                io::ErrorKind::BrokenPipe
            );
        }

        /// A close with the send in flight fails its id at once but keeps
        /// its slot, which the kernel may still read, until the cancelled
        /// operation completes.
        #[test]
        fn a_close_keeps_an_in_flight_slot_until_the_completion() {
            let config = ConfigBuilder::new()
                .workers(1)
                .pin_to_core(false)
                .max_connections(16)
                .send_pool(4, 8 << 20)
                .build()
                .expect("valid test config");
            let (mut driver, _wake) = test_driver(&config);
            let (conn_index, client) = attach_conn(&mut driver);
            let idx = conn_index as usize;
            let conn = token(&driver, conn_index);
            let id = bounded_ids(1)[0];
            // Sized so that autotuning cannot grow them to take the whole
            // send (RINGLINE-183).
            let fd = driver.stream_fd(idx).expect("attached stream");
            set_socket_buf(fd, libc::SO_SNDBUF, 4096);
            set_socket_buf(client.as_raw_fd(), libc::SO_RCVBUF, 64 * 1024);
            driver
                .make_ctx()
                .send_awaited(conn, &vec![b'f'; ROOM_FILL / 4], id)
                .expect("queued");
            assert!(pump_sends(&mut driver, Duration::from_millis(10)).is_empty());
            let SendSide::Send { slot } = driver.backend_conns[idx].send else {
                panic!("the send waits for room");
            };
            driver.close_connection(conn_index);
            driver.finish_close(conn_index);
            let completions = take_completions(&mut driver);
            assert_eq!(completions.len(), 1);
            assert!(completions[0].1.is_err());
            assert_eq!(driver.send_copy_pool.free_count(), 3, "still in flight");
            assert!(pump_sends(&mut driver, Duration::ZERO).is_empty());
            assert!(driver.send_slots[slot as usize].is_none(), "cancelled");
            assert_eq!(driver.send_copy_pool.free_count(), 4);
        }
    }
}
