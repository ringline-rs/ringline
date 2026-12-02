//! Mio backend driver — owns per-worker I/O state.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use bytes::BytesMut;

use crate::accumulator::AccumulatorTable;
use crate::backend::completion_backend::mio_backend::{MioBackend, MioFd};
use crate::backend::completion_backend::{CompletionBackend, FdKind, Limits, Op};
use crate::buffer::send_copy::{SendCopyPool, SlotReservation};
use crate::config::Config;
use crate::connection::{ConnectionTable, Lifecycle, WriteHalf};
use crate::disk_io_pool::DiskIoPool;
use crate::handler::{ConnSendState, DriverCtx};
use crate::runtime::send_completion::SendId;

use mio::Interest;

/// What a connection's stream that the driver reads itself (a TLS or a
/// connecting one) is registered for. `PRIORITY` reports a TCP urgent mark,
/// which the event loop handles as a readable event.
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(mio_unsupported_force_poll_poll)
))]
pub(crate) const STREAM_INTEREST: mio::Interest = mio::Interest::READABLE
    .add(mio::Interest::WRITABLE)
    .add(mio::Interest::PRIORITY);
/// What a connection's stream is registered for.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "hermit",
    mio_unsupported_force_poll_poll
)))]
pub(crate) const STREAM_INTEREST: mio::Interest =
    mio::Interest::READABLE.add(mio::Interest::WRITABLE);
/// What a connection's stream is registered for. mio's poll selector, which
/// Hermit uses and `--cfg mio_unsupported_force_poll_poll` selects on other
/// Unix targets, clears an interest when it fires and restores it after an
/// operation through mio returns `WouldBlock`; a stream registered WRITABLE
/// therefore reports writable again after every read that drains the
/// socket, and the loop never blocks. So a stream starts writable
/// ([`WRITABLE_ON_DEMAND`]) and has WRITABLE added only while a write waits
/// for room ([`WAITING_INTEREST`]).
#[cfg(any(target_os = "hermit", mio_unsupported_force_poll_poll))]
pub(crate) const STREAM_INTEREST: mio::Interest = mio::Interest::READABLE;

/// What a connecting stream is registered for: WRITABLE reports the end of
/// the connect.
pub(crate) const CONNECT_INTEREST: mio::Interest = STREAM_INTEREST.add(mio::Interest::WRITABLE);

/// What a stream is registered for while a write waits for room, where
/// [`WRITABLE_ON_DEMAND`] holds.
pub(crate) const WAITING_INTEREST: mio::Interest = STREAM_INTEREST.add(mio::Interest::WRITABLE);

/// Whether a stream is taken as writable from the start and registers
/// WRITABLE only while a write waits for room (mio's poll selector; see
/// [`STREAM_INTEREST`]). Elsewhere WRITABLE stays registered and the first
/// writable event sets `writable`.
pub(crate) const WRITABLE_ON_DEMAND: bool = MIO_POLL_SELECTOR;

/// Whether mio uses its poll selector: on Hermit, and on a Unix target built
/// with `--cfg mio_unsupported_force_poll_poll`. That selector clears an
/// interest when it fires and restores it when an operation through mio
/// returns `WouldBlock`, or on `reregister`, so a read loop runs to
/// `WouldBlock` and goes through mio (`try_io` for a raw call).
pub(crate) const MIO_POLL_SELECTOR: bool =
    cfg!(any(target_os = "hermit", mio_unsupported_force_poll_poll));

/// mio token 0 is reserved for the wake pipe.
pub(crate) const WAKE_TOKEN: mio::Token = mio::Token(0);

/// The kind of operation a completion's `user_data` names, in its top 8
/// bits. Bits 32 to 55 carry the connection index and bits 0 to 31 the
/// payload: the `Driver::recv_slots` index for [`UD_RECV`], the connection's
/// generation for [`UD_HANGUP`] and [`UD_WRITABLE`].
pub(crate) const UD_RECV: u8 = 1;
/// See [`UD_RECV`].
pub(crate) const UD_HANGUP: u8 = 2;
/// See [`UD_RECV`].
pub(crate) const UD_WRITABLE: u8 = 3;
/// See [`UD_RECV`]. The payload is unused.
pub(crate) const UD_CLOSE: u8 = 4;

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

/// Per-connection state of a stream registered with the worker's
/// [`MioBackend`] (`Driver::attach_recv_stream`). The backend receives on
/// it; the driver still writes to it (`flush_sends`) and shuts it down,
/// through `fd`'s raw descriptor, which stays open until the `Close` that
/// `finish_close` submits runs.
#[derive(Default)]
pub(crate) struct BackendConn {
    /// The backend's descriptor and its raw fd. `None` for a connection
    /// still connecting, whose stream the driver holds in `tcp_streams`.
    pub(crate) fd: Option<(MioFd, RawFd)>,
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
    /// A `Writable` is in flight: `flush_sends` found the socket full, or a
    /// `writable` future did.
    pub(crate) writable_armed: bool,
    /// On `Driver::recv_idle`.
    pub(crate) idle_queued: bool,
}

/// A `Recv` in flight and the buffer it writes into. Kept apart from the
/// connection so that a connection closed with a `Recv` in flight releases
/// its slot while the buffer stays here until the completion.
pub(crate) struct InFlightRecv {
    pub(crate) conn_index: u32,
    pub(crate) generation: u32,
    pub(crate) buf: RecvBuf,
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

/// The raw descriptor of connection `idx`'s stream: the driver's own
/// stream, or the one registered with the backend.
pub(crate) fn stream_raw_fd(
    tcp_streams: &[Option<mio::net::TcpStream>],
    backend_conns: &[BackendConn],
    idx: usize,
) -> Option<RawFd> {
    match &tcp_streams[idx] {
        Some(stream) => Some(stream.as_raw_fd()),
        None => backend_conns[idx].fd.map(|(_, raw)| raw),
    }
}

/// Per-connection pending send: the bytes plus how far into them the socket
/// has got, so a partial write can resume where it stopped.
///
/// `send_id` names the awaited send this entry settles once its last byte
/// reaches the socket, with the length that send reports: the length its
/// caller passed, which under TLS is the plaintext length, not `data.len()`.
/// A logical send that queues several entries carries its id on the last.
///
/// `permit` is a `send_backpressured` entry's copy-pool admission. It is held
/// unfilled for the entry's whole life and released when the entry completes
/// or is discarded — never dropped (`SlotReservation`'s `Drop`
/// debug-asserts that).
pub(crate) struct PendingSend {
    pub(crate) data: Vec<u8>,
    pub(crate) offset: usize,
    pub(crate) send_id: Option<(SendId, u32)>,
    pub(crate) permit: Option<SlotReservation>,
    /// A flush write that carried this entry returned `WouldBlock`, and its id
    /// went on `Driver::room_waited_sends`.
    pub(crate) waited_for_room: bool,
}

impl PendingSend {
    /// A fire-and-forget send: it settles nothing.
    pub(crate) fn plain(data: Vec<u8>) -> Self {
        Self {
            data,
            offset: 0,
            send_id: None,
            permit: None,
            waited_for_room: false,
        }
    }

    /// An awaited send, settling `id` with `len` once flushed.
    pub(crate) fn awaited(data: Vec<u8>, id: SendId, len: u32) -> Self {
        Self {
            data,
            offset: 0,
            send_id: Some((id, len)),
            permit: None,
            waited_for_room: false,
        }
    }

    /// A bounded (`send_backpressured`) send holding its admission permit.
    ///
    /// Built by `DriverCtx::send_bounded`; the permit is released (and `id`
    /// completed) by [`Driver::flush_sends`] or
    /// [`Driver::clear_pending_sends`], never by dropping the entry.
    pub(crate) fn bounded(data: Vec<u8>, id: SendId, len: u32, permit: SlotReservation) -> Self {
        Self {
            data,
            offset: 0,
            send_id: Some((id, len)),
            permit: Some(permit),
            waited_for_room: false,
        }
    }
}

/// An in-flight `forward_to_conn` on the mio backend, indexed by source.
///
/// The bytes are copied into a queued send on the sink as they are read, so
/// all that survives between reads is where they are going and how many are
/// left.
pub(crate) struct MioForwardState {
    pub(crate) sink_index: u32,
    /// Sink generation at the start. Slots recycle; a forward that kept
    /// writing to a reused index would deliver this stream to another peer.
    pub(crate) sink_generation: u32,
    /// Bytes the caller asked to forward.
    pub(crate) len: u64,
    /// Bytes queued on the sink so far.
    pub(crate) forwarded: u64,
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
    completions: &mut VecDeque<(SendId, io::Result<u32>)>,
    capacity_released: &mut bool,
    err: impl Fn() -> io::Error,
) {
    while let Some(entry) = queue.pop_front() {
        if let Some(permit) = entry.permit {
            pool.release_reservation(permit);
            *capacity_released = true;
        }
        if let Some((id, _len)) = entry.send_id {
            completions.push_back((id, Err(err())));
        }
    }
}

/// The bounds a worker's backend is set up with. A connection has at most
/// one receive-side operation, one `Writable` and its `Close` in flight; a
/// closed connection's operations can still be in flight while its slot holds
/// the next connection, whose descriptor is registered before the old one's
/// `Close` has run.
fn backend_limits(max_connections: usize) -> Limits {
    Limits {
        max_fds: 2 * max_connections,
        max_in_flight: 6 * max_connections,
    }
}

/// The longest worker exit waits for disk-I/O operations already running,
/// the same bound the io_uring exit drain uses.
const DISK_IO_EXIT_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// Per-worker mio driver state.
pub(crate) struct Driver {
    pub(crate) connections: ConnectionTable,
    pub(crate) accumulators: AccumulatorTable,
    /// Per-connection receive arrival log (`recv::arrival`).
    pub(crate) arrival: Vec<crate::recv::arrival::ArrivalLog>,
    /// The current batch, whose time the arrival logs record. A batch begins
    /// after the backend's wait returns, and in `drain_forward_resumes` when
    /// it reads a TLS source.
    pub(crate) recv_batch: crate::recv::arrival::BatchClock,
    pub(crate) send_copy_pool: SendCopyPool,
    pub(crate) send_queues: Vec<ConnSendState>,
    pub(crate) accept_rx: Option<crate::handoff::Receiver<crate::acceptor::AcceptedConn>>,
    /// Where this worker counts the connections it takes from `accept_rx`.
    pub(crate) accept_state: Option<Arc<crate::acceptor::AcceptState>>,
    /// This worker's index into `accept_state`.
    pub(crate) worker_index: usize,
    pub(crate) wake_handle: crate::wakeup::WakeFd,
    /// Set by a disk-I/O pool thread that wrote the wake pipe, cleared by
    /// `drain_channels` before it reads the responses, so a burst of
    /// completions writes the pipe once (`disk_io_pool::wake_coalesced`).
    pub(crate) disk_io_wake_pending: Arc<AtomicBool>,
    pub(crate) shutdown_flag: Arc<AtomicBool>,
    pub(crate) shutdown_local: bool,
    /// Handles task panics caught on this worker, under the runtime's policy.
    pub(crate) panic_reporter: crate::task_panic::PanicReporter,
    #[cfg(test)]
    pub(crate) test_fault: Option<std::sync::Arc<crate::config::TestFault>>,
    pub(crate) tls_table: Option<crate::tls::TlsTable>,
    pub(crate) connect_addrs: Vec<libc::sockaddr_storage>,
    /// The worker's backend. Its `Poll` also carries the sources the driver
    /// handles itself, registered through `MioBackend::registry` with
    /// tokens below its `managed_tokens`: the wake pipe (`WAKE_TOKEN`),
    /// connections (`index + 1`) that are connecting or TLS, UDP sockets
    /// (`udp_token_base + i`) and, with the `ringkern` feature on Hermit, the
    /// completion ring. Their events come back from
    /// `MioBackend::take_raw_events`.
    pub(crate) backend: MioBackend,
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
    /// Per-connection mio TcpStream storage.
    pub(crate) tcp_streams: Vec<Option<mio::net::TcpStream>>,
    /// Per-connection pending send buffers: `VecDeque<(data, offset)>`.
    /// Populated by DriverCtx::send(), drained by the event loop on writable.
    pub(crate) pending_sends: Vec<VecDeque<PendingSend>>,
    /// Connection indices with non-empty `pending_sends`, so the per-loop
    /// flush pass touches only dirty connections instead of scanning all
    /// slots. Invariant: `pending_sends[i]` non-empty ⇒ `sends_dirty_flag[i]`
    /// set (and `i` present in `sends_dirty`).
    pub(crate) sends_dirty: Vec<u32>,
    pub(crate) sends_dirty_flag: Vec<bool>,
    /// Number of connections with an armed connect deadline — lets the
    /// per-loop timeout sweep skip the scan entirely in the common case.
    pub(crate) connect_pending: u32,
    /// Per-connection writable flag (most recent readiness from mio).
    pub(crate) writable: Vec<bool>,
    /// Per-connection connect timeout deadline (None if no timeout or not connecting).
    pub(crate) connect_deadlines: Vec<Option<std::time::Instant>>,
    /// TLS handshakes in progress and their deadlines.
    pub(crate) handshake_deadlines: crate::tls::handshake_deadline::HandshakeDeadlines,
    /// The wake pipe's read end, registered with mio as `WAKE_TOKEN`. Not
    /// owned: the worker's `WakeHandle` owns it, and `Config::wake_keep_alive`
    /// holds that handle until the worker exits.
    pub(crate) wake_pipe_fd: RawFd,
    /// Whether to set TCP_NODELAY on accepted connections.
    pub(crate) tcp_nodelay: bool,
    /// Connections whose teardown has been requested (`close_pending`),
    /// awaiting executor cleanup and slot release by the event loop's
    /// `drain_pending_closes`. An entry stays here until its
    /// `pending_sends` have drained (or its stream is gone), so a response
    /// queued before the close is still delivered (io_uring's
    /// `try_finalize_close` defers the same way). Deferring the release also
    /// (a) lets `Executor::remove_connection` run first (stale parked
    /// futures and waiter flags used to survive into the slot's next
    /// occupant), and (b) closes the reuse window between a task closing a
    /// connection and its own post-poll cleanup.
    pub(crate) pending_closes: Vec<u32>,
    /// Per-connection `forward_to_conn` state, indexed by the **source**.
    pub(crate) forward_conn: Vec<Option<MioForwardState>>,
    /// Terminal result of a forward, set once by the event loop and consumed
    /// by the future: `Ok(bytes forwarded)` or `Err(errno)`.
    pub(crate) forward_done: Vec<Option<Result<u64, i32>>>,
    /// Reverse index, sink → source, so a sink's teardown can fail the forward
    /// that feeds it instead of leaving its future parked forever.
    pub(crate) forward_feeder: Vec<Option<u32>>,
    /// Sources held because their sink hit `forward_hold_cap`: a plaintext
    /// source's `Recv` is not armed (`arm_recv`), and a TLS source stopped
    /// reading. Nothing reports the sink draining, so the loop keeps the list
    /// and `drain_forward_resumes` resumes each source once its sink has.
    pub(crate) forward_resume: Vec<u32>,
    /// Membership flag for `forward_resume` (no duplicate entries).
    pub(crate) forward_resume_flag: Vec<bool>,
    /// Per connection index: is a [`RecvHalf`](crate::RecvHalf) currently out?
    pub(crate) recv_half_taken: Vec<bool>,
    /// Per connection index: is a [`SendHalf`](crate::SendHalf) currently out?
    /// The write-side twin of `recv_half_taken`; see the io_uring driver.
    pub(crate) send_half_taken: Vec<bool>,
    /// Queued sends allowed on a sink before its source stops reading
    /// (`Config::forward_hold_cap`).
    pub(crate) forward_hold_cap: usize,
    /// Results of bounded (`send_backpressured`) sends, in completion order
    /// and keyed by the id the submitting future holds. Not per-connection:
    /// a [`SendId`] is unique on the worker, and the consumer
    /// (`Executor::complete_send`) looks entries up by id.
    ///
    /// Produced here by [`Driver::flush_sends`] (`Ok(len)` when the entry's
    /// last byte reaches the socket) and [`Driver::clear_pending_sends`]
    /// (`Err` when the entry is discarded); drained by the event loop's
    /// `drain_send_completions`. The driver never touches the `Executor`
    /// itself.
    pub(crate) settled_sends: VecDeque<(SendId, io::Result<u32>)>,
    /// Awaited sends whose entry a flush write carried when it returned
    /// `WouldBlock`, for the event loop to mark in the executor's completion
    /// table before it next polls a task (`SendCompletion::waited_for_room`).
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
    pub(crate) udp_sockets: Vec<mio::net::UdpSocket>,
    /// The peer each UDP socket is `connect(2)`ed to, parallel to
    /// `udp_sockets`. `None` for an unconnected bind.
    pub(crate) udp_connected_peers: Vec<Option<SocketAddr>>,
    /// Whether UDP GRO was requested; when set, the readable handler uses
    /// `recvmsg` with a control buffer to read the `UDP_GRO` segment size.
    /// Only consulted on Linux (GRO is a Linux feature).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) udp_gro: bool,
    /// First mio token used for UDP sockets. UDP socket `i` has token
    /// `udp_token_base + i`. Tokens below this are WAKE_TOKEN (0) and
    /// TCP connections (1..=max_connections).
    pub(crate) udp_token_base: usize,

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
    /// The fs writes in the pool per file, and the fsyncs
    /// held, with their keys and work, until the writes submitted before
    /// them complete (#905). A held fsync is in `disk_io_in_flight`; at
    /// worker exit it is dropped with the driver, unsent.
    pub(crate) write_orders: crate::disk_order::WriteOrders<crate::disk_io_pool::HeldRequest>,
    /// Set by [`drain_disk_io_at_exit`](Self::drain_disk_io_at_exit) when an
    /// operation was still running at its bound. A pool thread can still use
    /// the operation's buffer, so the worker leaks its event loop (#856).
    pub(crate) disk_io_outstanding: bool,
    /// Ringkern's completion ring, which takes the reads and writes on block
    /// devices that would otherwise go to the disk-I/O pool; `None` when no
    /// file subsystem is configured.
    #[cfg(all(target_os = "hermit", feature = "ringkern"))]
    pub(crate) kernel_ring: Option<super::kernel_ring::KernelRing>,

    // ── Filesystem file management ──────────────────────────────────
    /// Filesystem file table (allocates file slots and generations).
    pub(crate) fs_files: Option<crate::fs::FsFileTable>,
    /// Filesystem fds, indexed by file slot. Each operation queued on the
    /// disk-I/O pool holds a clone, so closing a file leaves its fd open until
    /// those operations finish.
    pub(crate) fs_fds: Vec<Option<Arc<OwnedFd>>>,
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
}

impl Driver {
    /// At worker exit: with the `ringkern` feature on Hermit, first wait for
    /// the ring operations in flight (`drain_kernel_ring_at_exit`, up to its
    /// own bound). Then tell the disk-I/O pool to answer the requests it has
    /// not started with `-ECANCELED`, then wait up to [`DISK_IO_EXIT_BOUND`]
    /// for the started ones that use a caller's buffer (`disk_io_borrowing`).
    /// Any other request uses only memory its closure owns, which outlives
    /// the worker. Responses are dropped: no task is polled again. Sets
    /// `disk_io_outstanding` if one is still running at the bound.
    pub(crate) fn drain_disk_io_at_exit(&mut self) {
        #[cfg(all(target_os = "hermit", feature = "ringkern"))]
        self.drain_kernel_ring_at_exit();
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

    /// At worker exit: wait for the ring operations in flight, which read or
    /// write a caller's buffer, until none is left or [`DISK_IO_EXIT_BOUND`]
    /// has passed. The bound is checked between waits, and a wait returns
    /// when at least one operation completes; Ringkern fails every ring
    /// operation if one of its NVMe commands times out. Sets
    /// `disk_io_outstanding` if one is still running.
    #[cfg(all(target_os = "hermit", feature = "ringkern"))]
    fn drain_kernel_ring_at_exit(&mut self) {
        let Some(ring) = self.kernel_ring.as_mut() else {
            return;
        };
        let deadline = std::time::Instant::now() + DISK_IO_EXIT_BOUND;
        let mut done = Vec::new();
        while ring.has_in_flight() && std::time::Instant::now() < deadline {
            done.clear();
            if ring.reap(&mut done, true).is_err() {
                break;
            }
            for (key, _) in &done {
                self.disk_io_borrowing.remove(key);
                self.disk_io_in_flight.remove(key);
            }
        }
        self.disk_io_outstanding |= ring.has_in_flight();
    }

    /// Bytes the connection holds that no consumer has taken: the
    /// accumulator, and the bytes an armed `Recv`'s buffer holds
    /// (`BackendConn::held`). The arrival log takes the first unread stream offset as
    /// `delivered - recv_buffered`.
    pub(crate) fn recv_buffered(&self, conn_index: u32) -> usize {
        self.accumulators.len(conn_index) + self.backend_conns[conn_index as usize].held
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
        eventfd: RawFd,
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
    ) -> io::Result<Self> {
        let max_conn = config.max_connections as usize;
        let backend = MioBackend::setup(&backend_limits(max_conn))?;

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

        // UDP token range starts after WAKE_TOKEN (0) and TCP connections
        // (1..=max_connections).
        let udp_token_base = max_conn + 2;

        // Bind UDP sockets and register with mio poll.
        //
        // We can't use `std::net::UdpSocket::bind` here because it binds
        // before we get a chance to set `SO_REUSEPORT`, which the io_uring
        // backend already enables and which is required for multi-worker
        // setups (each worker creates its own socket bound to the same
        // address).
        let mut udp_sockets = Vec::with_capacity(config.udp_bind.len());
        let mut udp_connected_peers = Vec::with_capacity(config.udp_bind.len());
        for (i, addr) in config.udp_bind.iter().enumerate() {
            let std_socket =
                bind_udp_with_reuseport(*addr, config.udp_gro, config.take_udp_reserved(i))
                    .map_err(|e| io::Error::new(e.kind(), format!("UDP bind {addr}: {e}")))?;
            // A connected bind: the kernel then delivers only datagrams from
            // `peer`, as on io_uring.
            let peer = config.udp_connect_peers.get(i).copied().flatten();
            if let Some(peer) = peer {
                std_socket.connect(peer).map_err(|e| {
                    io::Error::new(e.kind(), format!("UDP connect {addr} -> {peer}: {e}"))
                })?;
            }
            udp_connected_peers.push(peer);
            std_socket.set_nonblocking(true)?;
            let mut mio_socket = mio::net::UdpSocket::from_std(std_socket);
            backend.registry().register(
                &mut mio_socket,
                mio::Token(udp_token_base + i),
                Interest::READABLE,
            )?;
            udp_sockets.push(mio_socket);
        }

        let mut accumulators = AccumulatorTable::new_with_max(
            config.max_connections,
            config.recv_accumulator_capacity,
            config.recv_accumulator_max,
        );
        accumulators.set_direct_pool_max(config.recv_direct_pool_max);

        Ok(Driver {
            connections: ConnectionTable::new(config.max_connections),
            accumulators,
            arrival: (0..config.max_connections)
                .map(|_| crate::recv::arrival::ArrivalLog::default())
                .collect(),
            recv_batch: crate::recv::arrival::BatchClock::new(),
            send_copy_pool: {
                let mut pool =
                    SendCopyPool::new(config.send_copy_count, config.send_copy_slot_size);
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
            },
            send_queues: (0..max_conn).map(|_| ConnSendState::new()).collect(),
            accept_rx,
            accept_state: config.accept_state.clone(),
            worker_index: config.worker_index,
            // The pipe's WRITE end: handed to worker-pool threads (disk I/O,
            // resolver, spawner) so their completion wakes actually reach
            // this worker. `eventfd` is the READ end (polled by the loop) —
            // it used to be wrapped here, making every pool wake an EBADF
            // no-op observed only at the poll timeout (~10 ms).
            wake_handle: wake_fd,
            disk_io_wake_pending: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            test_fault: config.test_fault.clone(),
            panic_reporter: crate::task_panic::PanicReporter::new(
                config.task_panic_policy,
                shutdown_flag.clone(),
                config.runtime_shutdown.clone(),
            ),
            shutdown_flag,
            shutdown_local: false,
            tls_table,
            connect_addrs: vec![unsafe { std::mem::zeroed() }; max_conn],
            backend,
            backend_conns: (0..max_conn).map(|_| BackendConn::default()).collect(),
            recv_slots: Vec::new(),
            recv_slots_free: Vec::new(),
            recv_idle: Vec::new(),
            recv_direct_region: config.recv_direct_region,
            resolve_rx,
            resolve_tx,
            resolver,
            spawn_rx,
            spawn_tx,
            spawner,
            blocking_rx,
            blocking_tx,
            blocking_pool,
            tcp_streams: (0..max_conn).map(|_| None).collect(),
            pending_closes: Vec::new(),
            pending_sends: (0..max_conn).map(|_| VecDeque::new()).collect(),
            sends_dirty: Vec::new(),
            sends_dirty_flag: vec![false; max_conn],
            connect_pending: 0,
            writable: vec![false; max_conn],
            connect_deadlines: vec![None; max_conn],
            handshake_deadlines: crate::tls::handshake_deadline::HandshakeDeadlines::new(
                config.tls_handshake_timeout,
                config.max_connections,
            ),
            wake_pipe_fd: eventfd,
            tcp_nodelay: config.tcp_nodelay,
            forward_conn: (0..max_conn).map(|_| None).collect(),
            forward_done: vec![None; max_conn],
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
            udp_connected_peers,
            udp_gro: config.udp_gro,
            udp_token_base,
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
            #[cfg(all(target_os = "hermit", feature = "ringkern"))]
            kernel_ring: {
                let entries: u32 = [
                    config.fs.as_ref().map(|f| f.max_commands_in_flight),
                    config.direct_io.as_ref().map(|d| d.max_commands_in_flight),
                ]
                .into_iter()
                .flatten()
                .map(u32::from)
                .sum();
                if entries == 0 {
                    None
                } else {
                    Some(super::kernel_ring::KernelRing::new(entries)?)
                }
            },
            fs_files: config
                .fs
                .as_ref()
                .map(|fs| crate::fs::FsFileTable::new(fs.max_files)),
            fs_fds: config
                .fs
                .as_ref()
                .map(|fs| vec![None; fs.max_files as usize])
                .unwrap_or_default(),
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
            connections: &mut self.connections,
            send_copy_pool: &mut self.send_copy_pool,
            tls_table: tls_ptr,
            shutdown_requested: &mut self.shutdown_local,
            connect_addrs: &mut self.connect_addrs,
            tcp_nodelay: self.tcp_nodelay,
            send_queues: &mut self.send_queues,
            pending_sends: &mut self.pending_sends,
            sends_dirty: &mut self.sends_dirty,
            sends_dirty_flag: &mut self.sends_dirty_flag,
            connect_pending: &mut self.connect_pending,
            pending_closes: &mut self.pending_closes,
            tcp_streams: &mut self.tcp_streams,
            backend_conns: &self.backend_conns,
            registry: self.backend.registry(),
            writable: &mut self.writable,
            settled_sends: &mut self.settled_sends,
            capacity_released: &mut self.capacity_released,
            connect_deadlines: &mut self.connect_deadlines,
            disk_io_pool: &self.disk_io_pool,
            disk_io_tx: &self.disk_io_tx,
            wake_handle: self.wake_handle,
            disk_io_wake_pending: &self.disk_io_wake_pending,
            disk_io_in_flight: &mut self.disk_io_in_flight,
            disk_io_counts: &mut self.disk_io_counts,
            disk_io_limits: self.disk_io_limits,
            disk_io_borrowing: &mut self.disk_io_borrowing,
            write_orders: &mut self.write_orders,
            fs_files: &mut self.fs_files,
            fs_fds: &mut self.fs_fds,
            pending_fs_opens: &mut self.pending_fs_opens,
            direct_io_files: &mut self.direct_io_files,
            direct_io_fds: &mut self.direct_io_fds,
            ticket_waiting: false,
            #[cfg(all(target_os = "hermit", feature = "ringkern"))]
            kernel_ring: &mut self.kernel_ring,
        }
    }

    /// Register `fd`, connection `conn_index`'s stream, with the backend,
    /// which receives on it from here on; `tls` says whether the connection
    /// is a TLS one. The connection starts writable, and with its receive
    /// side idle, so a `Hangup` is armed before the next wait unless a
    /// receive is armed first: by a reader that parks, or, on a TLS
    /// connection, by the caller once its TLS state exists, for the
    /// handshake.
    pub(crate) fn attach_recv_stream(
        &mut self,
        conn_index: u32,
        fd: OwnedFd,
        tls: bool,
    ) -> io::Result<()> {
        let raw = fd.as_raw_fd();
        let mio_fd = self.backend.register(fd, FdKind::Stream)?;
        let idx = conn_index as usize;
        self.backend_conns[idx] = BackendConn {
            fd: Some((mio_fd, raw)),
            tls,
            ..BackendConn::default()
        };
        self.writable[idx] = true;
        self.queue_recv_idle(conn_index);
        Ok(())
    }

    /// Whether the backend receives on `conn_index`'s stream.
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
    }

    /// Whether a TLS connection's `Recv` is armed again after each
    /// completion, rather than through a `Hangup`: before its handshake
    /// completes, when no task reads it yet.
    pub(crate) fn tls_rearms(&self, conn_index: u32) -> bool {
        self.backend_conns[conn_index as usize].tls
            && self
                .connections
                .get(conn_index)
                .is_some_and(|c| !c.established)
    }

    /// The raw descriptor of connection `idx`'s stream, if it has one.
    pub(crate) fn stream_fd(&self, idx: usize) -> Option<RawFd> {
        stream_raw_fd(&self.tcp_streams, &self.backend_conns, idx)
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
        let Some((fd, _)) = state.fd else {
            return;
        };
        if state.arm != RecvArm::Idle || state.data_waiting {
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
    /// armed, and no forward from it is held at `forward_hold_cap`. `need`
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
        let (fd, _) = state.fd?;
        state.need = need;
        if state.arm != RecvArm::Idle {
            return None;
        }
        let cs = self.connections.get(conn_index)?;
        if !matches!(cs.lifecycle, Lifecycle::Open) || cs.recv_finished() {
            return None;
        }
        let generation = cs.generation;
        // A sink at `forward_hold_cap` holds its source: the bytes stay in
        // the socket and the peer's window closes. `drain_forward_resumes`
        // arms the receive once the sink drains.
        if self.forward_conn[idx].is_some() && self.forward_sink_full(conn_index) {
            self.mark_forward_resume(conn_index);
            return None;
        }
        let (buf, ptr, len, held) = if self.backend_conns[idx].tls {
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
            (RecvBuf::Tls(target.buf), target.ptr, target.len, 0)
        } else {
            let Some((mut buf, len, _known)) =
                self.accumulators
                    .detach_for_recv(conn_index, self.recv_direct_region, need)
            else {
                return Some(self.abort_recv(conn_index, crate::accumulator::recv_cap_exceeded()));
            };
            let held = buf.len();
            // SAFETY: `len` bytes are reserved behind the buffer's length.
            let ptr = unsafe { buf.as_mut_ptr().add(held) };
            (RecvBuf::Accumulator(buf), ptr, len, held)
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
                None
            }
            Err(e) => {
                self.cancel_recv_buf(conn_index, buf);
                self.recv_slots_free.push(slot);
                Some(self.abort_recv(conn_index, e))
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
    /// take more bytes, with a `Writable`, unless one is in flight. The
    /// caller found the socket full. Does nothing for a connection the
    /// driver reads itself, which waits for its own writable event.
    pub(crate) fn want_writable(&mut self, conn_index: u32) {
        let idx = conn_index as usize;
        let state = &self.backend_conns[idx];
        let Some((fd, _)) = state.fd else {
            return;
        };
        if state.writable_armed {
            return;
        }
        let generation = self.connections.generation(conn_index);
        let user_data = encode_user_data(UD_WRITABLE, conn_index, generation);
        // SAFETY: the operation names no memory.
        match unsafe { self.backend.submit(Op::Writable { fd }, user_data) } {
            Ok(()) => self.backend_conns[idx].writable_armed = true,
            // Over the backend's limits, which `backend_limits` sizes for
            // every connection.
            Err(e) => {
                debug_assert!(false, "Writable refused: {e}");
                log::warn!("connection {conn_index}: Writable refused: {e}");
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

    /// Request teardown of a connection. The only place (with the
    /// `DriverCtx` close) that sets `Lifecycle::Closing` on this backend —
    /// see the invariant on `Lifecycle::Closing`.
    ///
    /// Teardown itself (socket, buffers, executor state, slot release)
    /// happens in the event loop's `drain_pending_closes`, which has
    /// Executor access and defers until `pending_sends` has drained.
    /// Marking `Closing` here makes the call idempotent.
    pub(crate) fn close_connection(&mut self, conn_index: u32) {
        let idx = conn_index as usize;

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

    /// `abort`: fail the connection's queued sends with `ConnectionAborted`,
    /// returning their copy-pool permits, set `SO_LINGER {1, 0}` on its
    /// socket so that the close sends an RST and discards the data queued on
    /// it, and request its close. `finish_close` then skips the flush and the
    /// close_notify. Returns `false`, having done nothing, when the
    /// connection is gone or was aborted already. The caller
    /// (`ConnCtx::abort`) has failed the reader and the sends waiting for
    /// capacity.
    pub(crate) fn abort(&mut self, conn_index: u32) -> bool {
        let idx = conn_index as usize;
        if self.connections.get(conn_index).is_none() || self.send_queues[idx].aborted {
            return false;
        }
        self.send_queues[idx].aborted = true;
        self.clear_pending_sends(idx, crate::handler::aborted_error);
        if let Some(fd) = self.stream_fd(idx) {
            let linger = crate::sys::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // A failure leaves an ordinary close, which still releases the
            // queued sends: they were failed above.
            // SAFETY: `fd` is the connection's open socket, and `linger`
            // outlives the call.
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
        // Does nothing for a connection already closing, which is on
        // `pending_closes` until `finish_close`.
        self.close_connection(conn_index);
        true
    }

    /// Count every connection still open out of `CONNECTIONS_ACTIVE` and
    /// into `conn::CLOSED`, at worker exit. Both counters follow
    /// `established`, as in `finish_close`. The worker then drops the event
    /// loop, which closes each socket: sends still queued are not written and
    /// no close_notify is sent.
    pub(crate) fn count_out_open_connections(&mut self) {
        for idx in 0..self.connections.max_slots() {
            if self.connections.get(idx).is_some_and(|c| c.established) {
                crate::metrics::CONNECTIONS.increment(crate::metrics::conn::CLOSED);
                crate::metrics::CONNECTIONS_ACTIVE.decrement();
            }
        }
    }

    /// Tear down a closed connection's driver-side state: best-effort
    /// nonblocking flush of pending sends, TLS close_notify while the write
    /// half is open, socket deregistration, buffer cleanup, and slot
    /// release. Called by the event loop after `Executor::remove_connection`.
    ///
    /// The flush is a single nonblocking attempt: a blocking write here
    /// would let one zero-window peer stall the worker.
    pub(crate) fn finish_close(&mut self, conn_index: u32) {
        let idx = conn_index as usize;

        // After `abort` nothing is written: its sends were failed, and the
        // socket's `SO_LINGER {1, 0}` makes the close below an RST.
        let aborted = std::mem::take(&mut self.send_queues[idx].aborted);
        // A write error here is why the sends still queued below did not
        // go, and they report it.
        let flush_error = if aborted {
            None
        } else {
            self.flush_sends(conn_index).err()
        };

        // No alert once a write shutdown has been requested: `flush_sends`
        // above issued the FIN when it drained the queue, and a write after
        // it fails with `EPIPE`. A shutdown still pending here has no stream
        // to write to. `queue_tls_close_notify` and `DriverCtx::close` apply
        // the rule on io_uring. No alert either while sends are still queued
        // or the flush failed: the alert would follow an unsent or partly
        // written record, and the peer would read a corrupt stream. That is
        // the case for a connection closed before its handshake completed
        // whose close deadline passed.
        let alert_allowed = !aborted
            && flush_error.is_none()
            && self.pending_sends[idx].is_empty()
            && self
                .connections
                .get(conn_index)
                .is_some_and(|c| matches!(c.write, WriteHalf::Open));

        if let Some(fd) = self.stream_fd(idx) {
            // Send TLS close_notify if this is a TLS connection
            // (best-effort, nonblocking).
            if let Some(ref mut tls_table) = self.tls_table
                && tls_table.has(conn_index)
                && alert_allowed
            {
                // close_notify generation is engine-specific: the buffered
                // engine queues the alert on the rustls connection here (see
                // `crate::tls::buffered::BufferedKind::send_close_notify`),
                // while the unbuffered one encrypts it inside
                // `flush_tls_output_mio_direct` via
                // `WriteTraffic::queue_close_notify`. Both are best-effort --
                // the socket is going away.
                #[cfg(feature = "tls-buffered")]
                if let Some(tls_conn) = tls_table.get_mut(conn_index)
                    && let Some(buffered) = tls_conn.conn.as_buffered_mut()
                {
                    buffered.send_close_notify();
                }
                crate::tls::flush_tls_output_mio_direct(tls_table, fd, conn_index);
            }
        }
        // Before `backend_conns` is reset below: a `Recv` in flight keeps
        // its buffer.
        self.release_tls_state(conn_index);

        // Deregister from poll and drop the TcpStream.
        if let Some(mut stream) = self.tcp_streams[idx].take() {
            let _ = self.backend.registry().deregister(&mut stream);
            // stream is dropped here, closing the fd
        }
        // A backend connection: the backend completes the operations in
        // flight with `-ECANCELED`, then closes the descriptor (with an RST
        // after `abort`, whose `SO_LINGER` is on the socket). A `Recv`'s
        // buffer stays in `recv_slots` until its completion.
        if let Some((fd, _)) = std::mem::take(&mut self.backend_conns[idx]).fd {
            let user_data = encode_user_data(UD_CLOSE, conn_index, 0);
            // SAFETY: the operation names no memory.
            if let Err(e) = unsafe {
                self.backend
                    .submit(Op::Close { fd, reset: false }, user_data)
            } {
                debug_assert!(false, "Close refused: {e}");
                log::warn!("connection {conn_index}: Close refused: {e}");
            }
        }

        let was_established = self
            .connections
            .get(conn_index)
            .map(|c| c.established)
            .unwrap_or(false);

        self.clear_pending_sends(idx, || match &flush_error {
            Some(e) => clone_io_error(e),
            None => io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed before the send reached the socket",
            ),
        });
        self.writable[idx] = false;
        if self.connect_deadlines[idx].take().is_some() {
            self.connect_pending -= 1;
        }
        self.accumulators.release(conn_index);
        self.arrival[idx].release();

        self.send_queues[idx].queue.clear();
        self.send_queues[idx].in_flight = false;
        self.send_queues[idx].close_pending = false;
        self.send_queues[idx].close_notify_deadline = None;
        self.send_queues[idx].writable_task = None;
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

    /// Drop every queued send for `idx`, failing each awaited send with
    /// `err()` and returning each bounded entry's copy-pool permit.
    ///
    /// The only sanctioned way to discard a `PendingSend`: a plain
    /// `pending_sends[idx].clear()` would drop a live [`SlotReservation`]
    /// (debug-assert) and strand the `send_backpressured` future that owns
    /// the entry's id. `err` is a closure because `io::Error` is not
    /// `Clone` and one call may have to fail several ids — see
    /// [`clone_io_error`].
    ///
    /// Callers pass the write error where there is one
    /// (`EventLoop::fail_connection_on_send_error`, and `finish_close` when
    /// its own flush fails) and `ConnectionAborted` at the slot-reuse sites
    /// and when teardown finds bytes queued with no error.
    pub(crate) fn clear_pending_sends(&mut self, idx: usize, err: impl Fn() -> io::Error) {
        clear_pending_sends_into(
            &mut self.pending_sends[idx],
            &mut self.send_copy_pool,
            &mut self.settled_sends,
            &mut self.capacity_released,
            err,
        );
    }

    /// Queue forwarded bytes on the sink. Returns false if the sink is gone,
    /// its slot was recycled or it was aborted, which fails the forward.
    pub(crate) fn forward_push(&mut self, source: u32, data: &[u8]) -> bool {
        let Some(st) = self.forward_conn[source as usize].as_ref() else {
            return false;
        };
        let (sink, sink_gen) = (st.sink_index, st.sink_generation);
        if self.connections.generation(sink) != sink_gen
            || self.stream_fd(sink as usize).is_none()
            || self.send_queues[sink as usize].aborted
        {
            return false;
        }
        self.pending_sends[sink as usize].push_back(PendingSend::plain(data.to_vec()));
        self.mark_send_dirty(sink as usize);
        if let Some(st) = self.forward_conn[source as usize].as_mut() {
            st.forwarded += data.len() as u64;
        }
        true
    }

    /// Move what the accumulator is holding into a running forward, up to its
    /// remaining length, and settle the forward if that satisfies it.
    ///
    /// Two callers need this. A forward starts after the handler parsed a
    /// length header, so the body bytes that arrived with the header are
    /// already in the accumulator and are the front of the forward. And a TLS
    /// source has no other route: `feed_tls_recv_mio` decrypts into the
    /// accumulator, so forwarded plaintext is collected from there rather than
    /// from the socket read.
    ///
    /// Returns the settled result if the forward ended here, so the caller can
    /// wake the waiting task.
    pub(crate) fn forward_take_accumulated(&mut self, source: u32) -> Option<Result<u64, i32>> {
        let st = self.forward_conn[source as usize].as_ref()?;
        let remaining = st.len.saturating_sub(st.forwarded) as usize;
        let available = self.accumulators.data(source).len().min(remaining);
        if available > 0 {
            let head = self.accumulators.data(source)[..available].to_vec();
            // A refused push leaves the bytes in the accumulator, for
            // whoever reads the connection next.
            if !self.forward_push(source, &head) {
                self.finish_forward(source, Err(libc::EPIPE));
                return Some(Err(libc::EPIPE));
            }
            self.accumulators.consume(source, available);
        }
        if available >= remaining {
            let forwarded = self.forward_conn[source as usize]
                .as_ref()
                .map_or(0, |st| st.forwarded);
            self.finish_forward(source, Ok(forwarded));
            return Some(Ok(forwarded));
        }
        None
    }

    /// Whether the sink's queue has reached the cap that stops the source
    /// reading. Without this a slow sink grows the queue without bound.
    pub(crate) fn forward_sink_full(&self, source: u32) -> bool {
        self.forward_conn[source as usize]
            .as_ref()
            .is_some_and(|st| {
                self.pending_sends[st.sink_index as usize].len() >= self.forward_hold_cap
            })
    }

    /// Mark a source to be resumed once its sink drains (`forward_resume`).
    pub(crate) fn mark_forward_resume(&mut self, source: u32) {
        let i = source as usize;
        if !self.forward_resume_flag[i] {
            self.forward_resume_flag[i] = true;
            self.forward_resume.push(source);
        }
    }

    /// Settle a forward and leave the result for the waiting future.
    pub(crate) fn finish_forward(&mut self, source: u32, result: Result<u64, i32>) {
        let i = source as usize;
        if let Some(st) = self.forward_conn[i].take() {
            self.forward_feeder[st.sink_index as usize] = None;
        }
        self.forward_done[i] = Some(result);
    }

    /// Record `idx` in the dirty-sends list so the event loop's flush pass
    /// visits it. Invariant: non-empty `pending_sends[idx]` ⇒ flag set.
    /// Every push into `pending_sends` — including the TLS paths that push
    /// from the event loop — and every partial flush must uphold this, or
    /// the queue stalls until an unrelated writable event arrives.
    pub(crate) fn mark_send_dirty(&mut self, idx: usize) {
        if !self.sends_dirty_flag[idx] {
            self.sends_dirty_flag[idx] = true;
            self.sends_dirty.push(idx as u32);
        }
    }

    /// Whether `conn_index` has nothing queued to write and its most recent
    /// send did not wait for room in the socket: the condition
    /// `SendAdmissionOrder::Budget` puts on the connection of a send that
    /// passes a waiting head. mio keeps a connection's unwritten sends in
    /// `pending_sends`, not in `ConnSendState`'s `queue` and `in_flight`.
    /// Meaningful only while `track_room_waits` is set.
    pub(crate) fn send_idle(&self, conn_index: u32) -> bool {
        let idx = conn_index as usize;
        self.pending_sends[idx].is_empty() && !self.send_queues[idx].room_waited
    }

    /// Flush pending sends for a connection. Called by the event loop when
    /// the connection becomes writable.
    ///
    /// Returns `Ok((all_flushed, bytes_written))`: `all_flushed` is true if
    /// all pending data was flushed (or there was nothing to flush), false
    /// if we got WouldBlock mid-flush. A hard write error is returned as
    /// `Err` — the caller must fail the connection (the previous code
    /// swallowed it, kept the queue, and retried the failing write every
    /// loop iteration forever while awaited sends reported success).
    ///
    /// An entry carrying an awaited send settles it when the entry's last
    /// byte reaches the socket.
    pub(crate) fn flush_sends(&mut self, conn_index: u32) -> io::Result<(bool, u32)> {
        let idx = conn_index as usize;
        let Some(fd) = self.stream_fd(idx) else {
            return Ok((true, 0));
        };

        let mut total_written: u32 = 0;
        // Under `SendAdmissionOrder::Budget`, whether this flush can end a
        // busy queue.
        let had_sends = self.track_room_waits && !self.pending_sends[idx].is_empty();

        // Write every pending send in one syscall (`write_iovecs`),
        // reducing TCP segment count under pipelining.
        while !self.pending_sends[idx].is_empty() {
            let mut iovecs: Vec<libc::iovec> =
                Vec::with_capacity(self.pending_sends[idx].len().min(1024));
            for entry in self.pending_sends[idx].iter() {
                if iovecs.len() >= 1024 {
                    break;
                }
                let remaining = &entry.data[entry.offset..];
                if !remaining.is_empty() {
                    iovecs.push(libc::iovec {
                        iov_base: remaining.as_ptr() as *mut libc::c_void,
                        iov_len: remaining.len(),
                    });
                }
            }

            if iovecs.is_empty() {
                // Every queued entry has nothing left to write (only a
                // zero-length entry can get here; `send_bounded` never
                // queues one). Discard them through the permit-aware path
                // so a bounded entry cannot leak its reservation.
                clear_pending_sends_into(
                    &mut self.pending_sends[idx],
                    &mut self.send_copy_pool,
                    &mut self.settled_sends,
                    &mut self.capacity_released,
                    || {
                        io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "queued send discarded with no bytes left to write",
                        )
                    },
                );
                break;
            }

            let result = write_iovecs(fd, &iovecs);

            if result < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    self.writable[idx] = false;
                    if self.recv_on_backend(conn_index) {
                        self.want_writable(conn_index);
                    } else if WRITABLE_ON_DEMAND
                        && let Some(stream) = self.tcp_streams[idx].as_mut()
                    {
                        let _ = self.backend.registry().reregister(
                            stream,
                            mio::Token(idx + 1),
                            WAITING_INTEREST,
                        );
                    }
                    // Every awaited send queued now has bytes the full socket
                    // did not take (`SendCompletion::waited_for_room`).
                    for entry in self.pending_sends[idx].iter_mut() {
                        if let Some((id, _)) = entry.send_id
                            && !std::mem::replace(&mut entry.waited_for_room, true)
                        {
                            self.room_waited_sends.push(id);
                        }
                    }
                    // Under `SendAdmissionOrder::Budget` every send queued now
                    // was in the write that found the socket full, so each
                    // waited for room (`ConnSendState::room_waited`).
                    if self.track_room_waits {
                        let state = &mut self.send_queues[idx];
                        state.waited_entries = self.pending_sends[idx].len();
                        state.room_waited = true;
                    }
                    // Queue survives this flush — keep the dirty invariant.
                    self.mark_send_dirty(idx);
                    return Ok((false, total_written));
                }
                return Err(err);
            }
            if result == 0 {
                // Connection closed by peer.
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "peer closed during send flush",
                ));
            }

            // Advance through the pending sends by the number of bytes written.
            crate::metrics::BYTES.add(crate::metrics::bytes::SENT, result as u64);
            let mut remaining = result as usize;
            total_written += result as u32;
            while remaining > 0 {
                if let Some(entry) = self.pending_sends[idx].front_mut() {
                    let avail = entry.data.len() - entry.offset;
                    if remaining >= avail {
                        remaining -= avail;
                        // Take the permit and the id out of the entry before
                        // it is popped: the permit must go back to the pool
                        // here, never by dropping the entry.
                        if let Some(permit) = entry.permit.take() {
                            self.send_copy_pool.release_reservation(permit);
                            self.capacity_released = true;
                        }
                        let settled = entry.send_id.take();
                        let awaited = settled.is_some();
                        if let Some((id, len)) = settled {
                            self.settled_sends.push_back((id, Ok(len)));
                        }
                        self.pending_sends[idx].pop_front();
                        // Under `SendAdmissionOrder::Budget`: this send's
                        // wait joins the ones since the last awaited send,
                        // and an awaited send leaves them as the
                        // connection's `room_waited`, as io_uring's
                        // `end_logical_send` does.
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
                    } else {
                        entry.offset += remaining;
                        remaining = 0;
                    }
                } else {
                    break;
                }
            }
        }

        // All sends flushed. Under `SendAdmissionOrder::Budget` the
        // connection is idle, so a waiter on it may now pass a waiting head:
        // the end-of-iteration capacity wake looks for it.
        if had_sends {
            self.capacity_released = true;
        }

        // All sends flushed. A deferred half-close goes out only now, after
        // the final byte reached the socket.
        if let Some(cs) = self.connections.get_mut(conn_index)
            && matches!(cs.write, WriteHalf::ShutdownPending)
        {
            cs.write = WriteHalf::Shutdown;
            // SAFETY: `fd` is the connection's open socket.
            if unsafe { libc::shutdown(fd, libc::SHUT_WR) } < 0 {
                crate::metrics::CONNECTIONS.increment(crate::metrics::conn::SHUTDOWN_FAILED);
            }
        }

        // All sends flushed. Interest is registered once, as
        // READABLE|WRITABLE, and never modified, except under mio's poll
        // selector (`WRITABLE_ON_DEMAND`), where `handle_writable` removes WRITABLE
        // once the queue is written: dropping WRITABLE after each
        // drain and re-adding it on the next send cost two `epoll_ctl(MOD)`
        // per operation on an echo workload (#395), and a `reregister` here
        // re-reported EOF on a half-closed socket and spun the loop at 100%
        // CPU.
        Ok((true, total_written))
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        // Cancel the backend's operations before anything they name goes:
        // the `Recv` buffers in `recv_slots` drop after this body. The
        // backend closes its descriptors when it drops.
        let mut cancelled = Vec::new();
        let outstanding = self
            .backend
            .drain(&mut cancelled, std::time::Instant::now());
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
        // queued. Worker shutdown drops the driver with whatever is in
        // `pending_sends`; a `PendingSend`'s `SlotReservation` cannot
        // release itself and debug-asserts if it is dropped unfilled, so
        // this is the last of the disposal paths (the others are
        // `clear_pending_sends` and the completion in `flush_sends`). No
        // completion is pushed: the executor is going away with the driver.
        let pool = &mut self.send_copy_pool;
        for queue in self.pending_sends.iter_mut() {
            for entry in queue.drain(..) {
                if let Some(permit) = entry.permit {
                    pool.release_reservation(permit);
                }
            }
        }

        // `WakeHandle` owns and closes both ends of the wake pipe; closing the
        // read end here as well would close it twice.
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

impl Driver {
    /// Register UDP socket `udp_index` with mio again, after mio's poll
    /// selector dropped it on `POLLERR` (`MIO_POLL_SELECTOR`). The
    /// `deregister` clears mio's record of the old registration and returns
    /// `NotFound`, which is ignored.
    pub(crate) fn register_udp_again(&mut self, udp_index: u32) {
        let idx = udp_index as usize;
        let token = mio::Token(self.udp_token_base + idx);
        let registry = self.backend.registry();
        let socket = &mut self.udp_sockets[idx];
        let _ = registry.deregister(socket);
        if let Err(e) = registry.register(socket, token, Interest::READABLE) {
            log::warn!("UDP socket {udp_index} not registered again: {e}");
        }
    }
}

/// Write `iovecs` to the socket `fd` in one call, without raising SIGPIPE when
/// the socket's write side is shut down or the peer has reset it.
///
/// On Linux and Android this is `sendmsg` with `MSG_NOSIGNAL`, so the write
/// fails with `EPIPE` instead. `writev` cannot carry the flag. Elsewhere it is
/// `writev`. std and mio protect Apple sockets with `SO_NOSIGPIPE`, and the mio
/// driver does the same: `mio::net::TcpStream::connect` sets it on outbound
/// sockets and `install_accepted` on accepted ones. Hermit has neither
/// `sendmsg` nor signals. Other Unix targets are not protected.
pub(crate) fn write_iovecs(fd: std::os::fd::RawFd, iovecs: &[libc::iovec]) -> isize {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: a zeroed `msghdr` is valid (no name, no control data).
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iovecs.as_ptr() as *mut libc::iovec;
        msg.msg_iovlen = iovecs.len() as _;
        // SAFETY: every iovec points into a pending send's buffer, which
        // outlives the call.
        unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        // SAFETY: as above.
        unsafe { libc::writev(fd, iovecs.as_ptr(), iovecs.len() as _) }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! Driver-level tests for the mio backend.
    //!
    //! There is no mio event-loop test harness: these build a real `Driver`
    //! around a real loopback socket pair and drive its methods directly
    //! (`make_ctx()` for the `DriverCtx` entry points, `flush_sends` for the
    //! write side). The three helpers below are the shared scaffolding —
    //! `test_config` / `test_driver` / `attach_conn` — and are meant to be
    //! reused by every test added here. `attach_conn` and `token` are
    //! `pub(crate)` as well: the bounded-send tests that also need an
    //! `Executor` live in `backend/mio/event_loop.rs` and attach their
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
    /// The returned `WakeHandle` owns both ends of the wake pipe and must be
    /// bound for the lifetime of the driver
    /// (`let (mut driver, _wake) = test_driver(&config);`); dropping it closes
    /// the read end the driver holds.
    fn test_driver(config: &Config) -> (Driver, crate::wakeup::WakeHandle) {
        let (read_fd, handle) = crate::wakeup::create_wake_fd().expect("wake fd");
        let driver = Driver::new(
            config,
            None,
            read_fd,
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

    /// Attach a real, connected socket to a fresh connection slot, mirroring
    /// the plaintext half of `event_loop.rs`'s accept path: allocate the slot,
    /// register the accepted stream with the poll, reset the accumulator, and
    /// mark the connection `Open` / established / writable.
    ///
    /// Returns the connection index and the *client* end of the pair, so a
    /// test can read back whatever the driver wrote. The client end is
    /// blocking with a 5 s read timeout: a read that the driver never
    /// satisfies fails the test instead of hanging it.
    ///
    /// The listener is dropped before returning — an already accepted
    /// connection is unaffected by closing the listening socket, so nothing
    /// needs to keep the port bound.
    pub(crate) fn attach_conn(driver: &mut Driver) -> (u32, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener address");
        let client = std::net::TcpStream::connect(addr).expect("connect to the listener");
        let (server, _peer) = listener.accept().expect("accept the connection");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("client read timeout");
        server
            .set_nonblocking(true)
            .expect("nonblocking accepted side");

        let conn_index = driver
            .connections
            .allocate()
            .expect("no free connection slots");
        let idx = conn_index as usize;

        let mut stream = mio::net::TcpStream::from_std(server);
        driver
            .backend
            .registry()
            .register(&mut stream, mio::Token(idx + 1), Interest::READABLE)
            .expect("register the accepted stream");
        driver.tcp_streams[idx] = Some(stream);
        driver.accumulators.reset(conn_index);
        driver.clear_pending_sends(idx, || {
            io::Error::new(io::ErrorKind::ConnectionAborted, "slot reused")
        });
        driver.writable[idx] = true;
        if let Some(cs) = driver.connections.get_mut(conn_index) {
            cs.lifecycle = Lifecycle::Open;
            cs.established = true;
        }

        (conn_index, client)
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
        let (source, _client) = attach_conn(&mut driver);
        let (sink, _sink_client) = attach_conn(&mut driver);
        driver.forward_conn[source as usize] = Some(MioForwardState {
            sink_index: sink,
            sink_generation: driver.connections.generation(sink),
            len: 100,
            forwarded: 0,
        });
        driver.forward_feeder[sink as usize] = Some(source);
        assert!(driver.accumulators.append(source, b"hello"));
        assert!(driver.abort(sink));
        assert_eq!(
            driver.forward_take_accumulated(source),
            Some(Err(libc::EPIPE))
        );
        assert_eq!(driver.accumulators.data(source), b"hello");
    }

    /// Smoke test for the scaffolding itself: a plain send queues on the
    /// connection, `flush_sends` writes it all, and the peer reads the bytes.
    #[test]
    fn test_driver_builds_and_flushes_a_plain_send() {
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
            driver.pending_sends[idx].len(),
            1,
            "mio sends are queued, never written inline"
        );

        let (all_flushed, written) = driver.flush_sends(conn_index).expect("flush");
        assert!(
            all_flushed,
            "the whole queue should have reached the socket"
        );
        assert_eq!(written, 5);
        assert!(driver.pending_sends[idx].is_empty());

        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).expect("read the flushed bytes");
        assert_eq!(&buf, b"hello");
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

    /// Wait until `fd` polls writable, for at most `timeout`.
    fn wait_writable(fd: RawFd, timeout: std::time::Duration) -> bool {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        loop {
            let n = unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as libc::c_int) };
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return n > 0;
        }
    }

    /// Set `SO_SNDBUF`/`SO_RCVBUF` on a raw fd.
    fn set_socket_buf(fd: RawFd, option: libc::c_int, bytes: libc::c_int) {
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

        let entry = &driver.pending_sends[idx][0];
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
        assert_eq!(driver.pending_sends[idx].len(), 1);
        let entry = &driver.pending_sends[idx][0];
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
    /// write that carries it returns `WouldBlock`.
    const ROOM_FILL: usize = 16 << 20;

    /// Have `client` read `len` bytes while the driver flushes, until the
    /// connection's queue is empty.
    fn drain(driver: &mut Driver, conn_index: u32, client: &mut std::net::TcpStream, len: usize) {
        let mut reader = client.try_clone().expect("clone the client");
        let read = std::thread::spawn(move || {
            let mut got = vec![0u8; len];
            reader
                .read_exact(&mut got)
                .expect("the client reads it all");
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !driver.pending_sends[conn_index as usize].is_empty() {
            driver.flush_sends(conn_index).expect("flush");
            assert!(
                std::time::Instant::now() < deadline,
                "the queue never drained"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        read.join().expect("the reading thread");
    }

    /// Under `Budget` mio keeps the flag by the rule io_uring keeps:
    /// a send queued when a write finds the socket full waited, and an
    /// awaited send leaves whether the sends since the previous one waited as
    /// the connection's flag. Here both sends are awaited: the first fills
    /// the socket, and the second, queued behind it at the `WouldBlock`, is
    /// marked only by `waited_entries`, so the drained connection is still
    /// not idle. An awaited send that completes without waiting makes it
    /// idle.
    #[test]
    fn an_awaited_send_queued_at_a_full_socket_leaves_the_connection_not_idle() {
        let (mut driver, _wake, conn_index, mut client) = idle_order_driver();
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(3);
        driver
            .make_ctx()
            .send_awaited(conn, &vec![b'f'; ROOM_FILL], ids[0])
            .expect("queued");
        driver
            .make_ctx()
            .send_awaited(conn, b"end", ids[1])
            .expect("queued");
        let (all_flushed, _) = driver.flush_sends(conn_index).expect("flush");
        assert!(!all_flushed, "the socket filled");
        assert!(driver.send_queues[conn_index as usize].room_waited);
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

    /// A send without an id ends no wait: once it drains the connection is
    /// still not idle, and its wait carries to the next awaited send, as on
    /// io_uring; the awaited send after that makes it idle.
    #[test]
    fn a_send_without_an_id_carries_its_wait_to_the_next_awaited_send() {
        let (mut driver, _wake, conn_index, mut client) = idle_order_driver();
        let conn = token(&driver, conn_index);
        let ids = bounded_ids(2);
        driver
            .make_ctx()
            .send(conn, &vec![b'f'; ROOM_FILL])
            .expect("queued");
        let (all_flushed, _) = driver.flush_sends(conn_index).expect("flush");
        assert!(!all_flushed, "the socket filled");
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

    /// The completion and the permit are produced together, by the flush
    /// that puts the entry's last byte on the socket.
    #[test]
    fn flush_completes_bounded_entry_and_releases_permit() {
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

        let (all_flushed, written) = driver.flush_sends(conn_index).expect("flush");
        assert!(all_flushed);
        assert_eq!(written, 200);
        assert!(driver.pending_sends[idx].is_empty());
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

    /// A `shutdown_write` whose `shutdown(SHUT_WR)` the socket refuses is
    /// counted under `shutdown_failed`, and the write half still reads
    /// `Shutdown`. The socket was never connected, which `shutdown(2)`
    /// refuses with `ENOTCONN` on Linux and macOS.
    #[test]
    fn a_refused_shutdown_is_counted() {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .max_connections(16)
            .build()
            .expect("valid test config");
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = ConnId::new(conn_index, driver.connections.generation(conn_index));
        let unconnected = {
            use std::os::fd::FromRawFd;
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            assert!(fd >= 0, "socket");
            // SAFETY: a fresh fd this test owns and nothing else holds.
            unsafe { std::net::TcpStream::from_raw_fd(fd) }
        };
        driver.tcp_streams[idx] = Some(mio::net::TcpStream::from_std(unconnected));
        let count = || {
            crate::metrics::CONNECTIONS
                .value(crate::metrics::conn::SHUTDOWN_FAILED)
                .unwrap_or(0)
        };

        let before = count();
        driver.make_ctx().shutdown_write(conn);

        assert!(count() > before, "the refused shutdown was not counted");
        assert_eq!(
            driver.connections.get(conn_index).map(|c| c.write),
            Some(WriteHalf::Shutdown),
            "the write half does not record the request"
        );
    }

    /// A message split across flushes keeps its id and its permit until the
    /// final byte, then completes exactly once.
    #[test]
    fn partial_write_keeps_permit_and_id() {
        // `test_config`'s four 64-byte slots cap a bounded send at 256
        // bytes, which no socket buffer is small enough to split, so this
        // test builds its own pool: 1 MiB over four 512 KiB slots reserves
        // two slots and cannot fit in any plausible socket buffer, shrunk or
        // not. The drain below is single-threaded, reads only bytes it
        // already knows were written, and waits for the socket to become
        // writable after a flush that wrote nothing. A read waits for the
        // kernel to deliver bytes already written, bounded by `attach_conn`'s
        // 5 s read timeout; a writability wait is bounded at 5 s, and the
        // whole drain at 30 s. The drain takes under 1 ms on Linux.
        // Three earlier shapes failed on one or the other: a reader-thread
        // race that never drained 2 MiB, a 64 KiB payload that Linux
        // swallowed whole in the first flush, and a 10,000-flush budget that
        // a busy host spent on would-block flushes (#785).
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

        set_socket_buf(
            driver.tcp_streams[idx]
                .as_ref()
                .expect("attached stream")
                .as_raw_fd(),
            libc::SO_SNDBUF,
            4096,
        );
        // Explicitly sizing the peer's receive buffer also disables its
        // autotuning, so the window cannot grow to swallow the message. A
        // smaller buffer slows the test: at 4 KiB each read waits about
        // 600 ms on Linux. At 64 KiB the message takes about 20 flushes.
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

        let (all_flushed, written) = driver
            .flush_sends(conn_index)
            .expect("a short write is not an error");
        assert!(
            !all_flushed,
            "no socket buffer takes a 1 MiB message in one write"
        );
        assert!(
            (written as usize) < PAYLOAD,
            "expected a short write, got {written} of {PAYLOAD}"
        );
        assert_eq!(driver.pending_sends[idx].len(), 1, "the entry survives");
        assert_eq!(driver.pending_sends[idx][0].offset, written as usize);
        assert_eq!(
            driver.pending_sends[idx][0].send_id.map(|(qid, _)| qid),
            Some(id),
            "id and permit stay with the unfinished entry"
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

        // Drain and flush alternately on this one thread. Each read asks for
        // exactly the bytes the driver has already reported writing, so it
        // never waits for a byte the driver has not written. A flush that writes
        // nothing found the send buffer still full: the read opens the
        // peer's small receive window, and the window update, the segments it
        // admits and their ACKs are processed off this thread, so the buffer
        // frees later. The loop waits for `POLLOUT` before flushing again.
        let fd = driver.tcp_streams[idx]
            .as_ref()
            .expect("attached stream")
            .as_raw_fd();
        let mut client = client;
        let mut sink: Vec<u8> = Vec::with_capacity(PAYLOAD);
        let mut buf = vec![0u8; 64 * 1024];
        let mut written_total = written as usize;
        let mut drained = 0usize;
        let mut partial_flushes = 0usize;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);

        loop {
            while drained < written_total {
                let want = (written_total - drained).min(buf.len());
                client
                    .read_exact(&mut buf[..want])
                    .expect("the peer reads bytes the driver already wrote");
                sink.extend_from_slice(&buf[..want]);
                drained += want;
            }
            let (done, w) = driver.flush_sends(conn_index).expect("flush");
            written_total += w as usize;
            if done {
                // Drain once more before leaving, so `sink` holds every byte.
                while drained < written_total {
                    let want = (written_total - drained).min(buf.len());
                    client
                        .read_exact(&mut buf[..want])
                        .expect("the peer reads bytes the driver already wrote");
                    sink.extend_from_slice(&buf[..want]);
                    drained += want;
                }
                break;
            }
            if w > 0 {
                partial_flushes += 1;
            }
            assert_eq!(
                driver.send_copy_pool.free_count(),
                reserved_free,
                "the permit is not released mid-message"
            );
            assert!(
                driver.settled_sends.is_empty(),
                "no completion before the last byte"
            );
            if w == 0 {
                assert!(
                    wait_writable(fd, std::time::Duration::from_secs(5)),
                    "the socket did not become writable within 5 s"
                );
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the message did not drain within 30 s"
            );
        }
        assert_eq!(
            written_total, PAYLOAD,
            "every byte was written exactly once"
        );
        // The mid-message checks above ran after every partial flush; too
        // few flushes that wrote bytes and a permit released early could go
        // unseen.
        assert!(
            partial_flushes >= 4,
            "the message split over only {partial_flushes} partial flushes"
        );
        assert_eq!(sink.len(), PAYLOAD, "the peer received the whole message");
        assert!(
            sink.iter().all(|&b| b == b'p'),
            "the peer received the message intact"
        );

        let completions = take_completions(&mut driver);
        assert_eq!(
            completions.len(),
            1,
            "a message split across flushes still completes exactly once"
        );
        assert_eq!(completions[0].0, id);
        assert_eq!(
            *completions[0].1.as_ref().expect("the send succeeded") as usize,
            PAYLOAD,
            "the completion reports the whole message, not the last chunk"
        );
        assert_eq!(driver.send_copy_pool.free_count(), 4, "permit returned");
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
        assert_eq!(driver.pending_sends[idx].len(), 1, "nothing was queued");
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
        assert_eq!(driver.pending_sends[idx].len(), 1);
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
        assert_eq!(driver.pending_sends[idx].len(), 3);
        assert_eq!(
            driver.send_copy_pool.free_count(),
            2,
            "one slot per bounded entry"
        );
        assert!(!driver.capacity_released);

        driver.clear_pending_sends(idx, || {
            io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed")
        });

        assert!(driver.pending_sends[idx].is_empty());
        assert_eq!(
            driver.send_copy_pool.free_count(),
            4,
            "both permits came back"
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

        assert!(driver.pending_sends[idx].is_empty());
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
        driver.pending_sends[idx].push_back(PendingSend::plain(b"forwarded".to_vec()));
        driver.finish_close(conn_index);
        assert!(
            !driver.send_queues[idx].aborted,
            "cleared for the next occupant"
        );
        let mut buf = [0u8; 64];
        let read = client.read(&mut buf);
        assert!(
            matches!(&read, Err(e) if e.kind() == io::ErrorKind::ConnectionReset),
            "expected a reset and no bytes: {read:?}"
        );
    }

    /// `finish_close` disposes of whatever is still queued when the socket
    /// is already gone — the one way teardown reaches its clear with a
    /// non-empty queue (`drain_pending_closes` finalizes on
    /// `pending_sends.is_empty() || tcp_streams[idx].is_none()`).
    ///
    /// One of the permit-disposal sites; a bare `pending_sends[idx].clear()`
    /// here strands the id and trips `SlotReservation`'s drop assert.
    #[test]
    fn finish_close_fails_a_send_left_queued_by_a_gone_socket() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        driver
            .make_ctx()
            .send_bounded(conn, b"never sent", id)
            .expect("admitted");
        assert_eq!(driver.send_copy_pool.free_count(), 3);
        driver.capacity_released = false;

        // The stream is gone, so `finish_close`'s opening flush writes
        // nothing and the entry survives to the clear.
        driver.tcp_streams[idx] = None;
        driver.close_connection(conn_index);
        driver.finish_close(conn_index);

        assert!(driver.pending_sends[idx].is_empty());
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
    }

    /// A write error in `finish_close`'s own flush is why the sends still
    /// queued did not go, so they report it, as
    /// `fail_connection_on_send_error` reports a flush error before the
    /// close. The event loop reaches `finish_close` only once the queue has
    /// drained or the stream is gone, so this arm is for a direct caller.
    #[test]
    fn finish_close_reports_its_flush_error_to_the_sends_left_queued() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let conn = token(&driver, conn_index);
        let id = bounded_ids(1)[0];

        // A socket whose write side is shut down refuses a write with
        // `EPIPE` at once, and `send_bounded` writes nothing itself, so the
        // flush in `finish_close` is the first and only write attempt.
        driver.tcp_streams[idx]
            .as_ref()
            .unwrap()
            .shutdown(std::net::Shutdown::Write)
            .unwrap();
        driver
            .make_ctx()
            .send_bounded(conn, b"never sent", id)
            .expect("admitted");
        assert!(
            !driver.pending_sends[idx].is_empty(),
            "test premise: the send is queued"
        );

        driver.close_connection(conn_index);
        driver.finish_close(conn_index);

        assert!(driver.pending_sends[idx].is_empty());
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "the queued send was told");
        assert_eq!(completions[0].0, id);
        let err = completions[0].1.as_ref().expect_err("the send never went");
        assert_eq!(
            err.kind(),
            io::ErrorKind::BrokenPipe,
            "unexpected error: {err}"
        );
    }

    /// A close after a write shutdown sends no close_notify: the FIN has been
    /// issued, and the alert would follow it. io_uring applies the rule in
    /// `queue_tls_close_notify` and
    /// `DriverCtx::close`. The write half is marked shut down without
    /// shutting the socket, so an alert written here reaches the peer
    /// instead of failing with `EPIPE`.
    #[test]
    fn finish_close_after_a_write_shutdown_writes_no_close_notify() {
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
        driver.finish_close(conn_index);

        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).expect("read to the server's FIN");
        assert_eq!(n, 0, "the peer read {n} bytes after the write shutdown");
    }

    /// The connect-time slot-reuse clear (`start_connect`) disposes of
    /// whatever the previous occupant left queued: permit back, id failed.
    ///
    /// One of four permit-disposal sites; a bare `pending_sends[idx].clear()`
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
        driver.tcp_streams[idx] = None;
        driver.connections.release(conn_index);

        // Nobody has to accept: mio's connect is nonblocking.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener address");
        let reused = driver.make_ctx().start_connect(addr).expect("connect");
        assert_eq!(
            reused.index, conn_index,
            "the free list is LIFO, so this is the same slot"
        );

        assert!(driver.pending_sends[idx].is_empty(), "the stale entry went");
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

    /// `flush_sends`' empty-iovec bail-out disposes of what it discards.
    ///
    /// Only a zero-length entry reaches that branch and `send_bounded`
    /// settles those itself, so the entry is built by hand — permit
    /// included, exactly as `send_bounded` would hold it. One of four
    /// permit-disposal sites.
    #[test]
    fn empty_iovec_bailout_fails_the_bounded_entry_it_discards() {
        let config = test_config();
        let (mut driver, _wake) = test_driver(&config);
        let (conn_index, _client) = attach_conn(&mut driver);
        let idx = conn_index as usize;
        let id = bounded_ids(1)[0];

        let permit = driver
            .send_copy_pool
            .reserve_slots(crate::buffer::send_copy::SlotOwner::NONE, 1)
            .expect("a free slot to promise");
        driver.pending_sends[idx].push_back(PendingSend::bounded(Vec::new(), id, 0, permit));
        assert_eq!(driver.send_copy_pool.free_count(), 3);

        let (all_flushed, written) = driver.flush_sends(conn_index).expect("flush");
        assert!(all_flushed, "nothing is left to write");
        assert_eq!(written, 0);

        assert!(driver.pending_sends[idx].is_empty());
        assert_eq!(
            driver.send_copy_pool.free_count(),
            4,
            "the discarded entry's permit came back"
        );
        assert!(driver.capacity_released);
        let completions = take_completions(&mut driver);
        assert_eq!(completions.len(), 1, "the discarded id must be told");
        assert_eq!(completions[0].0, id);
        let err = completions[0].1.as_ref().expect_err("discarded, not sent");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(
            err.to_string().contains("no bytes left to write"),
            "unexpected message: {err}"
        );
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
                driver.pending_sends[conn_index as usize].is_empty(),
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
}
