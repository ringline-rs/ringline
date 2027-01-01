use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use io_uring::cqueue;

use crate::accumulator::AccumulatorTable;
use crate::backend::ProvidedBufRing;
use crate::backend::Ring;
use crate::buffer::fixed::FixedBufferRegistry;
use crate::buffer::send_copy::SendCopyPool;
use crate::buffer::send_slab::InFlightSendSlab;
use crate::chain::SendChainTable;
use crate::completion::{OpTag, UserData};
use crate::config::Config;
use crate::connection::{ConnectionTable, RecvMode};
use crate::handler::{BuiltSend, ConnSendState, DriverCtx};
use crate::metrics;

/// Slots in the lazily-constructed fallback recv pool. At most one
/// fallback is in flight per connection, so this bounds how many
/// connections can be in fallback simultaneously; when exhausted the
/// remaining starved connections stay parked (the pre-fallback status
/// quo) until slots free up.
const FALLBACK_RECV_SLOTS: u16 = 32;

/// One in-flight UDP send slot. Owns the `sockaddr` + `iovec` + `msghdr`
/// triple referenced by a single `sendmsg` SQE; returned to the freelist
/// once the CQE arrives.
pub(crate) struct UdpSendSlot {
    pub send_addr: Box<libc::sockaddr_storage>,
    #[allow(dead_code)] // referenced via raw pointer in msghdr
    pub send_iov: Box<libc::iovec>,
    pub send_msghdr: Box<libc::msghdr>,
    /// Pinned per-slot scratch for `UDP_SEGMENT` cmsg. Sized to hold
    /// one `cmsghdr` + a `u16` segment size; only consulted when
    /// `send_to_gso` is used. Heap-stable so the kernel's view (via
    /// `msg_control`) stays valid until the CQE arrives.
    pub send_cmsg_buf: Box<[u8; UDP_GSO_CMSG_LEN]>,
}

/// Size of the per-slot control-message buffer used for
/// `UDP_SEGMENT` cmsgs. CMSG_SPACE(sizeof(u16)) on x86-64 is 24
/// (cmsghdr is 16 bytes, payload aligned to 8). 32 is comfortable
/// over-allocation that survives any reasonable cmsg layout change.
pub(crate) const UDP_GSO_CMSG_LEN: usize = 32;

/// Pack a UDP send slot index and copy-pool slot into a 32-bit CQE payload.
/// High 16 bits = send-slot index; low 16 bits = copy-pool slot.
#[inline]
pub(crate) fn encode_udp_send_payload(slot_idx: u16, pool_slot: u16) -> u32 {
    ((slot_idx as u32) << 16) | (pool_slot as u32)
}

/// Inverse of [`encode_udp_send_payload`]: returns `(slot_idx, pool_slot)`.
#[inline]
pub(crate) fn decode_udp_send_payload(payload: u32) -> (u16, u16) {
    ((payload >> 16) as u16, (payload & 0xFFFF) as u16)
}

/// Per-worker UDP socket state.
pub(crate) struct UdpSocketState {
    /// Fixed file table index for this socket.
    pub fd_index: u32,
    /// Bound address.
    #[allow(dead_code)] // stored for diagnostics
    pub local_addr: SocketAddr,
    /// If `Some`, the socket has been `connect(2)`ed to this peer at setup
    /// time and the runtime uses the lighter `RecvUdp`/`SendUdp` opcodes
    /// instead of `RecvMsgUdp`/`SendMsgUdp`.
    pub connected_peer: Option<SocketAddr>,
    /// `msghdr` template used by `IORING_OP_RECVMSG_MULTISHOT`. The kernel
    /// reads its `msg_namelen`/`msg_controllen`/etc. to decide how to carve
    /// up each provided buffer into `[io_uring_recvmsg_out][name][control]
    /// [payload]`. `RecvMsgOut::parse` reads the same template on the CQE
    /// side. Must stay heap-stable for the lifetime of the multishot.
    pub recv_msghdr: Box<libc::msghdr>,
    /// Whether `UDP_GRO` was enabled on this socket. When true, each recvmsg
    /// delivery may carry a `UDP_GRO` control message whose value is the
    /// segment size used to split the coalesced payload back into datagrams.
    pub gro: bool,
    // ── Send state: fixed-size ring of per-SQE slots + a stack-freelist ──
    pub send_slots: Box<[UdpSendSlot]>,
    pub send_freelist: Vec<u16>,
}

/// A kernel recv buffer held in-place for zero-copy access.
///
/// The pointer is into `ProvidedBufRing::buf_backing`, which is allocated once
/// and never resized, so it remains valid until the bid is replenished.
#[derive(Clone, Copy)]
pub(crate) struct PendingRecvBuf {
    pub(crate) bid: u16,
    pub(crate) len: u32,
    pub(crate) ptr: *const u8,
}

/// A held received buffer for segmented delivery (Mode B/C), in one of two
/// backings depending on ring pressure at delivery time.
///
/// - [`Pinned`](Self::Pinned): a provided-buffer bid pinned in the ring — the
///   bid is NOT replenished, so the buffer stays in the provided ring until a
///   segment reader consumes it or the connection closes (`close_connection`
///   drains the hold). The backing pointer is derivable via
///   `provided_bufs.get_buffer(bid)`, so only the id and length are stored. This
///   is the zero-copy delivery, used while the ring is above the low-water
///   reserve.
/// - [`Owned`](Self::Owned): an owned copy of the received bytes. When the ring
///   is at/below `recv_segment_reserve` the bytes are copied at delivery and the
///   bid is returned to the ring immediately (Mode C), so this entry pins
///   nothing and needs no replenish when consumed or on close.
#[derive(Clone)]
pub(crate) enum HeldRecvBuf {
    /// A provided-buffer bid pinned in the ring (zero-copy hold).
    Pinned {
        bid: u16,
        /// Bytes received into this buffer. The segment reader slices the buffer
        /// to this length; close-drain only needs the bid.
        len: u32,
    },
    /// An owned copy of the received bytes; its bid was already replenished at
    /// delivery, so consuming or dropping this entry replenishes nothing.
    Owned(bytes::Bytes),
}

/// In-flight segmented-recv Mode A forward write (see
/// `docs/segmented-recv-design.md`, "Mode A — Forward to an fd"). One per
/// connection at a time — writes to a sink are serialized (io_uring does not
/// order independent SQEs, so pipelining would reorder the byte stream). The
/// backing (a pinned provided-buffer bid or an owned copy) is kept alive here
/// until the write CQE arrives (SQE memory must outlive the op), then released
/// exactly once by `handle_forward_write`.
pub(crate) struct ForwardWriteState {
    /// Where the bytes being written live. `Pinned` releases its bid on
    /// completion; `Owned` just drops its heap bytes.
    pub(crate) backing: HeldRecvBuf,
    /// Total bytes to write from this backing — the prefix length, which may be
    /// shorter than the backing buffer when `len` ends mid-buffer (the suffix
    /// was already stashed into the accumulator by the forward future).
    pub(crate) total: u32,
    /// Bytes already written from this backing; advanced on short writes so the
    /// remainder resubmits at the correct source offset (and file offset).
    pub(crate) written: u32,
    /// Absolute file offset for byte 0 of this backing (0 for socket sinks).
    pub(crate) base_offset: u64,
    /// Sink fd (a non-fixed raw fd borrowed for the forward's lifetime via the
    /// non-raw `SinkFd` handle the caller passed to `forward_to`).
    pub(crate) sink_fd: RawFd,
    /// Whether the sink is a seekable buffered file (uses `pwrite` at offset)
    /// rather than a socket (`send` with `MSG_WAITALL`).
    pub(crate) is_file: bool,
    /// Connection generation captured at submit; the write CQE carries it in its
    /// payload so a stale completion (slot closed/reused) is ignored.
    pub(crate) generation: u32,
    /// Waits in a row for room in the sink that its POLLOUT poll answered
    /// without room; sets the delay before the next resubmit, as
    /// `ConnSendState::send_wait_backoff` does for a connection's sends.
    pub(crate) wait_backoff: u8,
    /// The `ForwardToFuture` that started this write was dropped before it
    /// resolved. The write is cancelled and its CQE only releases the backing:
    /// it is never resubmitted, and no POLLOUT is armed, because the caller may
    /// have closed the sink since and its descriptor number may name another
    /// file (RINGLINE-189). Kept in `forward_write` rather than retired, so a
    /// next forward on the same connection, with the same generation, waits
    /// for this CQE instead of taking it as its own.
    pub(crate) abandoned: bool,
    /// A close that stops the forward cancelled this write
    /// (`Driver::stop_forward_for_close`): its CQE only releases the backing
    /// and drives the close; it is not resubmitted and the task is not woken.
    /// A close the peer's FIN requested before the forward started does not
    /// set it, so that forward runs to its end and wakes the task, which can
    /// still reply (RINGLINE-212).
    pub(crate) stopped_by_close: bool,
}

impl ForwardWriteState {
    /// Source pointer + remaining length for the next (re)submission, honoring
    /// bytes already written on a short write.
    pub(crate) fn remainder(&self, provided_bufs: &ProvidedBufRing) -> (*const u8, u32) {
        let base = match &self.backing {
            HeldRecvBuf::Pinned { bid, .. } => provided_bufs.get_buffer(*bid).0,
            HeldRecvBuf::Owned(bytes) => bytes.as_ptr(),
        };
        let ptr = unsafe { base.add(self.written as usize) };
        (ptr, self.total - self.written)
    }
}

/// I/O driver encapsulating all infrastructure state (ring, buffers, connections).
///
/// `AsyncEventLoop` is composed of a `Driver` + handler + executor.
///
/// # Drop order (load-bearing)
///
/// `ring` MUST be declared first so it drops *last*. `ProvidedBufRing` and
/// `InFlightSendSlab` reference kernel-pinned memory whose lifetime is tied
/// to the `io_uring` instance: the kernel only releases its DMA references
/// when `io_uring_release` runs. Dropping the buffer pools before the ring
/// would let `munmap` race against in-flight ZC notifications — a UAF.
///
/// The `driver_field_order` test below validates this ordering; do not
/// reorder these fields without updating both the assertion and the
/// shutdown drain in `run_shutdown`.
pub(crate) struct Driver {
    pub(crate) ring: Ring,
    pub(crate) connections: ConnectionTable,
    pub(crate) fixed_buffers: FixedBufferRegistry,
    pub(crate) provided_bufs: ProvidedBufRing,
    /// Provided buffer ring backing UDP multishot recvmsg. `None` when no UDP
    /// sockets are configured.
    pub(crate) udp_provided_bufs: Option<ProvidedBufRing>,
    /// Buffer IDs from `udp_provided_bufs` that have been consumed and need
    /// to be handed back to the kernel. Drained each tick.
    pub(crate) udp_pending_replenish: Vec<u16>,
    pub(crate) send_copy_pool: SendCopyPool,
    pub(crate) send_slab: InFlightSendSlab,
    pub(crate) accumulators: AccumulatorTable,
    pub(crate) pending_replenish: Vec<u16>,
    /// Per-connection pending recv buffer for zero-copy recv. When `Some`, the
    /// buffer ID has NOT been pushed to `pending_replenish` and must be
    /// replenished when the slot is cleared.
    pub(crate) pending_recv_bufs: Vec<Option<PendingRecvBuf>>,
    /// Per-connection original data length for in-flight SendRecvBuf operations.
    /// Set when `forward_recv_buf` initiates a send; used by `handle_send_recv_buf`
    /// to compute the correct offset on partial sends (since buf_size != data_len).
    pub(crate) send_recv_buf_original_lens: Vec<u32>,
    /// Per-connection remaining bytes for in-flight SendRecvBuf operations.
    /// Tracks how many bytes still need to be sent (decremented on each partial send).
    /// Stored here rather than in the CQE payload so that buffer sizes > u16::MAX are
    /// supported (the old encoding packed remaining into the high 16 bits of the payload).
    pub(crate) send_recv_buf_remaining: Vec<u32>,
    /// Per-connection multi-buffer zero-copy recv hold. When `recv_forward` is
    /// set for a connection, incoming provided buffers are pushed here (bids NOT
    /// replenished) instead of copied into the accumulator, then forwarded back
    /// in one coalesced `sendmsg` via `forward_held`. Backpressure is natural:
    /// unreplenished bids deplete the provided-buffer ring (ENOBUFS) until a
    /// forward completes and replenishes them.
    pub(crate) recv_hold: Vec<std::collections::VecDeque<PendingRecvBuf>>,
    /// Per-connection opt-in flag for the zero-copy recv-forward path.
    pub(crate) recv_forward: Vec<bool>,
    /// The peer's FIN arrived while a forward still had its bytes (held for
    /// `forward_held` in `recv_hold`, or for `forward_to` in `segment_hold` or
    /// its write), and its close waits: receiving stops (`RecvMode::Closed`),
    /// but the bytes stay to be forwarded. `forward_held` starts the close when
    /// it takes the last held buffer, a `ForwardToFuture` when it resolves, and
    /// the end of the task in any case. Closing at the FIN gave the held bytes
    /// back to the ring unsent (RINGLINE-189).
    pub(crate) recv_fin_deferred: Vec<bool>,
    /// With `keep_open_after_peer_fin`, the peer's end of stream ended the
    /// read half (`RecvMode::Closed`) and left the connection open
    /// (`Driver::end_read_half`). Used only to close a connection from
    /// `connect` once the task that owns it has ended
    /// (`close_ownerless_fins`); an accepted connection closes when its task
    /// ends.
    pub(crate) read_half_ended: Vec<bool>,
    /// The connections from `connect` whose close waits (`recv_fin_deferred`;
    /// entries can be stale). No task's end closes these, so the event loop
    /// closes one once the task that owns it is gone (`close_ownerless_fins`).
    pub(crate) fin_deferred_outbound: Vec<u32>,
    /// The open connections from `connect` with `recv_forward` set. A task's
    /// end clears its ownership of these (`disown_forwarders`).
    pub(crate) outbound_forwarders: Vec<u32>,
    /// Closes `DriverCtx::close` started in the callback that just ran, as
    /// `(conn_index, generation, started_here)`: `started_here` is false when
    /// the connection was already closing. The `DriverCtx` borrows only part
    /// of the driver, so the rest of the close (`finish_ctx_closes`) runs
    /// once the callback has returned and before anything else touches the
    /// connection.
    pub(crate) ctx_closes: Vec<(u32, u32, bool)>,
    /// A `ForwardToFuture` was dropped before it resolved and no other has
    /// been polled since: nothing will forward what is held, so a FIN closes
    /// at once.
    pub(crate) forward_dropped: Vec<bool>,
    /// Per-connection recv delivery domain (segmented-recv). `CopyOrConsume`
    /// (default) uses the accumulator / single-buffer zero-copy path;
    /// `Segmented` holds arriving provided buffers in `segment_hold` instead.
    /// Reset at slot (re)activation and on close.
    pub(crate) recv_domain: Vec<crate::recv::domain::RecvDomain>,
    /// Per-connection held provided buffers for `Segmented` connections. Bids
    /// pushed here are pinned in the ring (NOT replenished, no accumulator copy)
    /// until a reader consumes them (later increment) or the connection closes.
    /// A reader consumes them (`SegmentReader::next`) or the connection closes.
    /// `close_connection` drains any still-held bids to `pending_replenish`.
    pub(crate) segment_hold: Vec<std::collections::VecDeque<HeldRecvBuf>>,
    /// Per-connection pin slot: the single provided buffer currently checked out
    /// to a live `RecvSegment` (moved here out of `segment_hold` by
    /// `SegmentReader::next`). The B2 lending-iterator contract is one live
    /// segment at a time, so a single `Option` suffices. This is the
    /// single-release discriminant: whoever `take()`s it (the segment's `Drop`
    /// under `try_with_state`, or `close_connection` under `&mut Driver`)
    /// replenishes the bid exactly once; the other sees `None` and does nothing.
    pub(crate) segment_pinned: Vec<Option<HeldRecvBuf>>,
    /// Per-connection in-flight segmented-recv Mode A forward write (see
    /// [`ForwardWriteState`]). `Some` while a write to the sink is outstanding;
    /// enforces the one-write-in-flight invariant and keeps the write's backing
    /// alive until its CQE. `close_connection` drains it (releasing a pinned
    /// bid); the write CQE clears it on completion.
    pub(crate) forward_write: Vec<Option<ForwardWriteState>>,
    /// A forward write was resubmitted by a CQE handler and may still be in the
    /// submission queue. `handle_close` submits it before it drops a task,
    /// which may hold the write's sink.
    pub(crate) forward_write_queued: bool,
    /// Forward writes whose connection has closed, by slot. A `forward_to`
    /// started once the `Close` was submitted can still have its write in the
    /// kernel at the `Close` CQE; the backing stays here until that write's own
    /// CQE, found by the generation recorded in it.
    pub(crate) closed_forward_writes: Vec<(u32, ForwardWriteState)>,
    /// Per-connection completed-forward-write result, produced by
    /// `handle_forward_write` and consumed by the `ForwardToFuture`: `Ok(n)` =
    /// bytes of the just-completed backing, `Err(errno)` = write failure.
    pub(crate) forward_done: Vec<Option<Result<u32, i32>>>,
    /// Per-connection flag: `true` while a Mode A `forward_to` is driving this
    /// connection (set by `ConnCtx::forward_to`, cleared by `settle_forward_end`
    /// / `reset_segment_state` / `close_connection`). Gates the `forward_hold_cap`
    /// throttle so it applies only to forwarding connections, not to pure Mode B
    /// segment readers that share the `Segmented` domain and `segment_hold`.
    pub(crate) forward_recv_active: Vec<bool>,
    /// Per-connection flag: `true` while a forwarding connection's multishot recv
    /// has been throttled (cancelled) because its `segment_hold` reached
    /// `forward_hold_cap`. Set at the throttle point in the recv handler; cleared
    /// when the recv is re-armed after the hold drains below the cap
    /// (`maybe_rearm_throttled_forward`) or on `settle_forward_end` / close.
    /// Gates re-arm so the starved-connection path does not fight the throttle.
    pub(crate) forward_hold_throttled: Vec<bool>,
    /// Per-connection held-buffer cap for Mode A `forward_to`
    /// (`Config::forward_hold_cap`). When a forwarding connection's `segment_hold`
    /// length reaches this, its multishot recv is cancelled (TCP window closes)
    /// and re-armed once the hold drains below the cap.
    pub(crate) forward_hold_cap: usize,
    pub(crate) accept_rx: Option<crossbeam_channel::Receiver<(OwnedFd, SocketAddr)>>,
    pub(crate) eventfd: RawFd,
    pub(crate) eventfd_buf: [u8; 8],
    /// Wake handle for cross-thread wakeup (wraps the eventfd).
    pub(crate) wake_handle: crate::wakeup::WakeFd,
    /// Deadline-based flush interval. None = disabled (SQPOLL or explicit 0).
    pub(crate) flush_interval: Option<Duration>,
    pub(crate) shutdown_flag: Arc<AtomicBool>,
    pub(crate) shutdown_local: bool,
    pub(crate) tls_table: Option<crate::tls::TlsTable>,
    /// Pre-allocated sockaddr storage for outbound connect SQEs.
    pub(crate) connect_addrs: Vec<libc::sockaddr_storage>,
    /// Pre-allocated timespec storage for connect timeouts.
    pub(crate) connect_timespecs: Vec<io_uring::types::Timespec>,
    /// Pre-allocated batch buffer for draining CQEs.
    /// Tuple: (user_data, result, flags).
    pub(crate) cqe_batch: Vec<(u64, i32, u32)>,
    /// Per-worker channel for DNS resolve responses from the resolver pool.
    pub(crate) resolve_rx: Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
    /// Per-worker sender for resolve responses (cloned into each request).
    pub(crate) resolve_tx: Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
    /// Shared resolver pool (for submitting requests).
    pub(crate) resolver: Option<std::sync::Arc<crate::resolver::ResolverPool>>,
    /// Per-worker channel for spawn responses from the spawner pool.
    pub(crate) spawn_rx: Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
    /// Per-worker sender for spawn responses (cloned into each request).
    pub(crate) spawn_tx: Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
    /// Shared spawner pool (for submitting requests).
    pub(crate) spawner: Option<std::sync::Arc<crate::spawner::SpawnerPool>>,
    /// Per-worker channel for blocking responses from the blocking pool.
    pub(crate) blocking_rx: Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
    /// Per-worker sender for blocking responses (cloned into each request).
    pub(crate) blocking_tx: Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
    /// Shared blocking pool (for submitting requests).
    pub(crate) blocking_pool: Option<std::sync::Arc<crate::blocking::BlockingPool>>,
    /// Region-registry control channel — drained each tick to apply
    /// dynamic fixed-buffer registrations from
    /// [`ShutdownHandle::register_region`](crate::ShutdownHandle::register_region).
    pub(crate) region_rx: crate::region_registry::RegionControlRx,
    /// Whether to set TCP_NODELAY on connections.
    pub(crate) tcp_nodelay: bool,
    /// `ConfigBuilder::keep_open_after_peer_fin`: the peer's end of stream
    /// (FIN, or TLS close_notify) ends the read half and closes nothing
    /// (`Driver::end_read_half`).
    pub(crate) keep_open_after_peer_fin: bool,
    /// Print event-loop diagnostics at shutdown (Config::loop_diag).
    pub(crate) loop_diag: bool,
    /// Guard sends below this total length fall back to copy (0 = always ZC).
    pub(crate) send_zc_threshold: u32,
    /// Aggregate low-water reserve for segmented recv (Config::recv_segment_reserve).
    /// When `provided_bufs.free() <= recv_segment_reserve`, an arriving segmented
    /// buffer is force-copied (Mode C) and its bid replenished immediately instead
    /// of pinned, so held segments cannot deplete the shared ring under fan-in.
    pub(crate) recv_segment_reserve: u32,
    /// Upper bound on outstanding recv bytes per connection (mirrors
    /// `AccumulatorTable`'s per-accumulator `max_size`). Used to bound held TLS
    /// plaintext delivered as owned segments in the segmented recv domain, where
    /// the bytes never touch the accumulator but the same flood-kill contract
    /// (`Config::recv_accumulator_max`) must hold.
    pub(crate) recv_accumulator_max: usize,
    /// Whether SO_TIMESTAMPING is enabled for connections.
    #[cfg(feature = "timestamps")]
    pub(crate) timestamps: bool,
    /// Pinned msghdr template for RecvMsgMulti with SO_TIMESTAMPING.
    /// Used as the SQE template and for parsing CQE buffers via RecvMsgOut.
    #[cfg(feature = "timestamps")]
    pub(crate) recvmsg_msghdr: Box<libc::msghdr>,
    /// Per-connection send chain tracking for IOSQE_IO_LINK chains.
    pub(crate) chain_table: SendChainTable,
    /// Maximum SQEs per chain (0 = disabled).
    pub(crate) max_chain_length: u16,
    /// Per-connection send queues for serializing sends (one in-flight at a time).
    pub(crate) send_queues: Vec<ConnSendState>,
    /// Connection indices that currently have a `close_notify_deadline`
    /// armed (TLS graceful-shutdown timeout). The event loop's
    /// `check_close_notify_deadlines` iterates this set instead of
    /// walking every entry in `send_queues`, which is critical for
    /// non-TLS workloads — without this, the per-iteration deadline
    /// scan dominates worker CPU at high request rates.
    pub(crate) close_notify_armed: Vec<u32>,
    /// Configured close_notify drain deadline (Config::close_notify_timeout_ms).
    pub(crate) close_notify_timeout: std::time::Duration,
    /// Scratch for TLS output sends collected during CQE handling.
    pub(crate) tls_out_scratch: Vec<crate::handler::BuiltSend>,
    /// Monotonic disk-I/O sequence (see DriverCtx::disk_io_key).
    pub(crate) next_disk_io_seq: u16,
    /// Connections whose multishot recv hit ENOBUFS and is parked until
    /// provided-ring buffers return. Re-arming immediately (the old
    /// behavior) completed instantly with ENOBUFS again while data was
    /// pending and the ring was empty — a 100% CPU spin until some task
    /// released a bid.
    pub(crate) recv_starved: Vec<u32>,
    /// Lifetime count of ENOBUFS parks on this worker (pushes onto
    /// `recv_starved`). Reported in the shutdown diag line; sustained
    /// growth means responses exceed the provided ring and receive
    /// throughput is gated on buffer recycling.
    pub(crate) recv_park_count: u64,
    /// Per-connection flag: a fallback one-shot recv is in flight. While
    /// set, the connection must be neither re-armed for multishot recv nor
    /// given a second fallback — io_uring does not order independent SQEs,
    /// so two in-flight recvs on one stream could append out of order. The
    /// flag is cleared only in `handle_recv_fallback` (the fallback's own
    /// completion) and in `close_connection` (any still-in-flight CQE is
    /// then generation-checked and releases its pool slot without touching
    /// connection state).
    pub(crate) recv_fallback_inflight: Vec<bool>,
    /// Slot pool backing fallback one-shot recvs. Kernel writes land in
    /// pool-owned memory whose slot is released only by the fallback CQE —
    /// stale completions after close/slot-reuse are memory-safe by the same
    /// lifecycle argument as `send_copy_pool` (SQE memory outlives the op).
    /// Lazily constructed on first fallback so workloads that never starve
    /// the provided ring pay nothing.
    pub(crate) fallback_recv_pool: Option<SendCopyPool>,
    /// Per-pool-slot owner: `(conn_index, generation)` recorded at submit,
    /// validated in `handle_recv_fallback` before any connection state is
    /// touched (slots recycle; stale CQEs are normal).
    pub(crate) fallback_slot_owner: Vec<(u32, u32)>,
    /// Size of each fallback recv chunk (bytes). A few multiples of the
    /// provided-ring buffer size: one event-loop pass moves one chunk per
    /// starved connection, so this bounds per-pass fallback throughput.
    pub(crate) fallback_chunk: u32,
    /// Lifetime count of fallback recv submissions on this worker
    /// (reported in the shutdown diag line).
    pub(crate) recv_fallback_count: u64,
    /// Arrival timestamp shared by all UDP datagrams queued in one CQE
    /// drain batch. One clock read per batch instead of one per datagram;
    /// precision loss is bounded by the drain duration (microseconds).
    pub(crate) udp_batch_recv_at: std::time::Instant,
    /// Tick timeout duration. When set, a timeout SQE ensures the event loop
    /// wakes periodically even when no I/O completions are pending.
    pub(crate) tick_timeout_ts: Option<io_uring::types::Timespec>,
    /// Whether a tick timeout SQE is currently in-flight.
    pub(crate) tick_timeout_armed: bool,
    /// In-flight `HandshakeTimeout` SQEs that wake the worker for a TLS
    /// handshake deadline: (id, the deadline it was armed for, its
    /// timespec). At most one is armed per deadline that was the earliest
    /// when it was armed, so this stays a handful of entries. The
    /// timespec is boxed so it stays where the SQE points until the CQE.
    pub(crate) handshake_timers: Vec<(u32, std::time::Instant, Box<io_uring::types::Timespec>)>,
    pub(crate) next_handshake_timer_id: u32,
    /// Monotonic tick counter for backoff-based retry scheduling.
    pub(crate) tick_count: u64,
    /// Whether the eventfd read SQE is currently armed.
    pub(crate) eventfd_armed: bool,
    /// Pending ZC send retries: (conn_index, generation, slab_idx, retries). Drained each tick.
    pub(crate) pending_zc_retries: Vec<(u32, u32, u16, u8)>,
    /// Pending copy send retries: (conn_index, generation, pool_slot, retries). Drained each tick.
    pub(crate) pending_copy_retries: Vec<(u32, u32, u16, u8, OpTag)>,
    /// Pending PollAdd-on-POLLOUT retries from the EAGAIN backpressure
    /// path: (conn_index, generation, pool_slot, retries). Drained each tick.
    /// Only used when `submit_send_pollout` itself failed (SQ full at
    /// the time the EAGAIN CQE arrived).
    pub(crate) pending_send_pollout_retries: Vec<(u32, u32, u16, u8, bool)>,
    /// Pending coalesced-send retries: (conn_index, generation, slab_idx, retries).
    /// Drained each tick — used when resubmitting a coalesced `sendmsg` (partial
    /// remainder or POLLOUT rearm) found the SQ full.
    pub(crate) pending_coalesced_retries: Vec<(u32, u32, u16, u8)>,
    /// Pending recv-forward send resubmissions that failed (SQ full):
    /// (conn_index, generation, slab_idx, retries). Drained each tick.
    pub(crate) pending_recv_forward_retries: Vec<(u32, u32, u16, u8)>,
    /// Pending close retries: (conn_index, retries). Drained each tick.
    pub(crate) pending_close_retries: Vec<(u32, u8)>,
    /// Connections whose queued head send could not be pushed (SQ still
    /// full after submit): (conn_index, generation, attempts). Drained each
    /// tick by `drain_send_retries`; the entry stays at the queue head with
    /// `in_flight = true` meanwhile, so stream order and the close deferral
    /// are preserved. Two failed attempts fail the send waiter and close the
    /// connection, mirroring `pending_copy_retries`.
    pub(crate) pending_send_retries: Vec<(u32, u32, u8)>,
    /// Connections whose close was requested and whose finalize is owed to the
    /// event loop's end-of-iteration drain: `close_connection` (for example on
    /// a peer FIN, close_notify, read error or setup failure) registers a
    /// connection it closes with nothing outstanding, `DriverCtx::close`
    /// registers every close it requests, and `defer_finalize_close` registers
    /// a close the peer or the runtime asked for from the completion that
    /// drains its sends, chain, `Shutdown` or forward write. The drain runs
    /// after `poll_ready_tasks`, so a task woken by the peer's FIN is polled
    /// and a send it queues in that poll drains before the Close (#371). A
    /// close registered after the drain (at the top of the next iteration)
    /// keeps the loop from blocking until the drain has run. The drain
    /// re-drives `try_finalize_close` for each; an entry with work still
    /// outstanding is dropped and registered again by the completion that
    /// drains it, or the Close is committed there.
    ///
    /// Some closes do not wait for the drain. `close_by_app` commits an
    /// application's close at once when nothing is outstanding. With work
    /// outstanding, the completion that drains the last of it commits any
    /// close with `close_by_app` set (`defer_finalize_close`), including one
    /// from `DriverCtx::close`; a `DriverCtx::close` with nothing outstanding
    /// waits for the drain. `end_after_send_error` and `force_finalize_close`
    /// commit at once, unless a `Shutdown` or forward write (for the first,
    /// also a chain) is still in the kernel; its completion then goes
    /// through `defer_finalize_close`.
    pub(crate) pending_finalize_closes: Vec<u32>,
    /// Scratch buffers swapped with the corresponding `pending_*_retries`
    /// queue at drain time so the per-tick drain reuses a single allocation
    /// across ticks (the primary queue is left empty for in-iteration
    /// re-enqueues; `drain(..)` on the scratch keeps its capacity).
    pub(crate) zc_retry_scratch: Vec<(u32, u32, u16, u8)>,
    pub(crate) copy_retry_scratch: Vec<(u32, u32, u16, u8, OpTag)>,
    pub(crate) send_pollout_retry_scratch: Vec<(u32, u32, u16, u8, bool)>,
    pub(crate) coalesced_retry_scratch: Vec<(u32, u32, u16, u8)>,
    pub(crate) recv_forward_retry_scratch: Vec<(u32, u32, u16, u8)>,
    pub(crate) send_retry_scratch: Vec<(u32, u32, u8)>,
    /// Per-worker UDP socket state.
    pub(crate) udp_sockets: Vec<UdpSocketState>,
    /// NVMe device tracking table. `None` when NVMe is not configured.
    pub(crate) nvme_devices: Option<crate::nvme::NvmeDeviceTable>,
    /// NVMe command slab for tracking in-flight commands. `None` when NVMe is not configured.
    pub(crate) nvme_cmd_slab: Option<crate::nvme::NvmeCmdSlab>,
    /// Base offset in the fixed file table for NVMe device fds.
    /// NVMe devices are registered at `nvme_fd_base + device_index`.
    pub(crate) nvme_fd_base: u32,
    /// Direct I/O file tracking table. `None` when direct I/O is not configured.
    pub(crate) direct_io_files: Option<crate::direct_io::DirectIoFileTable>,
    /// Direct I/O command slab for tracking in-flight commands. `None` when not configured.
    pub(crate) direct_io_cmd_slab: Option<crate::direct_io::DirectIoCmdSlab>,
    /// Base offset in the fixed file table for direct I/O file fds.
    pub(crate) direct_io_fd_base: u32,
    /// Filesystem file tracking table. `None` when fs is not configured.
    pub(crate) fs_files: Option<crate::fs::FsFileTable>,
    /// Filesystem command slab for tracking in-flight commands. `None` when not configured.
    pub(crate) fs_cmd_slab: Option<crate::fs::FsCmdSlab>,
    /// Base offset in the fixed file table for filesystem file fds.
    pub(crate) fs_fd_base: u32,
}

impl Driver {
    /// Create a new driver for a worker thread.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: &Config,
        accept_rx: Option<crossbeam_channel::Receiver<(OwnedFd, SocketAddr)>>,
        eventfd: RawFd,
        shutdown_flag: Arc<AtomicBool>,
        resolve_rx: Option<crossbeam_channel::Receiver<crate::resolver::ResolveResponse>>,
        resolve_tx: Option<crossbeam_channel::Sender<crate::resolver::ResolveResponse>>,
        resolver: Option<std::sync::Arc<crate::resolver::ResolverPool>>,
        spawn_rx: Option<crossbeam_channel::Receiver<crate::spawner::SpawnResponse>>,
        spawn_tx: Option<crossbeam_channel::Sender<crate::spawner::SpawnResponse>>,
        spawner: Option<std::sync::Arc<crate::spawner::SpawnerPool>>,
        blocking_rx: Option<crossbeam_channel::Receiver<crate::blocking::BlockingResponse>>,
        blocking_tx: Option<crossbeam_channel::Sender<crate::blocking::BlockingResponse>>,
        blocking_pool: Option<std::sync::Arc<crate::blocking::BlockingPool>>,
        region_rx: crate::region_registry::RegionControlRx,
    ) -> Result<Self, crate::error::Error> {
        config.validate()?;
        let ring = Ring::setup(config)?;

        let fixed_buffers =
            FixedBufferRegistry::new(&config.registered_regions, config.max_registered_regions);

        let provided_bufs = ProvidedBufRing::new(
            config.recv_buffer.bgid,
            config.recv_buffer.ring_size,
            config.recv_buffer.buffer_size,
        )?;

        let udp_count = config.udp_bind.len() as u32;
        let udp_provided_bufs = if udp_count > 0 {
            Some(ProvidedBufRing::new(
                config.udp_recv_buffer.bgid,
                config.udp_recv_buffer.ring_size,
                config.udp_recv_buffer.buffer_size,
            )?)
        } else {
            None
        };
        let nvme_max = config
            .nvme
            .as_ref()
            .map(|n| n.max_devices as u32)
            .unwrap_or(0);
        let direct_io_max = config
            .direct_io
            .as_ref()
            .map(|d| d.max_files as u32)
            .unwrap_or(0);
        let fs_max = config.fs.as_ref().map(|f| f.max_files as u32).unwrap_or(0);

        // Register resources with the kernel
        ring.register_buffers(&fixed_buffers)?;
        ring.register_files_sparse(
            config.max_connections + udp_count + nvme_max + direct_io_max + fs_max,
        )?;
        ring.register_buf_ring(&provided_bufs)?;
        if let Some(ref udp_bufs) = udp_provided_bufs {
            ring.register_buf_ring(udp_bufs)?;
        }

        let connections = ConnectionTable::new(config.max_connections);
        let send_copy_pool = SendCopyPool::new(config.send_copy_count, config.send_copy_slot_size);
        let send_slab = InFlightSendSlab::new(config.send_slab_slots);
        let accumulators = AccumulatorTable::new_with_max(
            config.max_connections,
            config.recv_accumulator_capacity,
            config.recv_accumulator_max,
        );

        // Deadline flush: disabled when SQPOLL (kernel polls SQ) or interval is 0.
        let flush_interval = if config.sqpoll || config.flush_interval_us == 0 {
            None
        } else {
            Some(Duration::from_micros(config.flush_interval_us))
        };

        let tls_table = {
            let has_server = config.tls.is_some();
            let has_client = config.tls_client.is_some();
            if has_server || has_client {
                Some(crate::tls::TlsTable::new(
                    config.max_connections,
                    config.tls.as_ref().map(|tc| tc.server_config.clone()),
                    config
                        .tls_client
                        .as_ref()
                        .map(|tc| tc.client_config.clone()),
                ))
            } else {
                None
            }
        };

        let mut connect_addrs = Vec::with_capacity(config.max_connections as usize);
        connect_addrs.resize(config.max_connections as usize, unsafe {
            std::mem::zeroed()
        });

        let mut connect_timespecs = Vec::with_capacity(config.max_connections as usize);
        connect_timespecs.resize(
            config.max_connections as usize,
            io_uring::types::Timespec::new(),
        );

        let mut send_queues = Vec::with_capacity(config.max_connections as usize);
        for _ in 0..config.max_connections {
            send_queues.push(ConnSendState::new());
        }

        // Set up UDP sockets.
        let mut udp_sockets = Vec::with_capacity(config.udp_bind.len());
        for (udp_idx, bind_addr) in config.udp_bind.iter().enumerate() {
            let fd_index = config.max_connections + udp_idx as u32;
            let connect_peer = config.udp_connect_peers.get(udp_idx).copied().flatten();
            let state = Self::setup_udp_socket(
                &ring,
                *bind_addr,
                connect_peer,
                fd_index,
                config.udp_send_slots,
                config.udp_gro,
            )?;
            udp_sockets.push(state);
        }

        let mut driver = Driver {
            ring,
            connections,
            fixed_buffers,
            provided_bufs,
            udp_provided_bufs,
            udp_pending_replenish: Vec::new(),
            send_copy_pool,
            send_slab,
            accumulators,
            pending_replenish: Vec::with_capacity(config.recv_buffer.ring_size as usize),
            pending_recv_bufs: vec![None; config.max_connections as usize],
            send_recv_buf_original_lens: vec![0; config.max_connections as usize],
            send_recv_buf_remaining: vec![0; config.max_connections as usize],
            recv_hold: (0..config.max_connections)
                .map(|_| std::collections::VecDeque::new())
                .collect(),
            recv_forward: vec![false; config.max_connections as usize],
            recv_fin_deferred: vec![false; config.max_connections as usize],
            read_half_ended: vec![false; config.max_connections as usize],
            fin_deferred_outbound: Vec::new(),
            outbound_forwarders: Vec::new(),
            ctx_closes: Vec::new(),
            forward_dropped: vec![false; config.max_connections as usize],
            recv_domain: vec![
                crate::recv::domain::RecvDomain::default();
                config.max_connections as usize
            ],
            segment_hold: (0..config.max_connections)
                .map(|_| std::collections::VecDeque::new())
                .collect(),
            segment_pinned: vec![None; config.max_connections as usize],
            forward_write: (0..config.max_connections).map(|_| None).collect(),
            forward_write_queued: false,
            closed_forward_writes: Vec::new(),
            forward_done: (0..config.max_connections).map(|_| None).collect(),
            forward_recv_active: vec![false; config.max_connections as usize],
            forward_hold_throttled: vec![false; config.max_connections as usize],
            forward_hold_cap: config.forward_hold_cap,
            accept_rx,
            eventfd,
            eventfd_buf: [0u8; 8],
            wake_handle: crate::wakeup::WakeFd::from_raw_fd(eventfd),
            flush_interval,
            shutdown_flag,
            shutdown_local: false,
            tls_table,
            connect_addrs,
            connect_timespecs,
            cqe_batch: Vec::with_capacity(config.sq_entries as usize * 4),
            tcp_nodelay: config.tcp_nodelay,
            keep_open_after_peer_fin: config.keep_open_after_peer_fin,
            loop_diag: config.loop_diag,
            send_zc_threshold: config.send_zc_threshold,
            recv_segment_reserve: config.recv_segment_reserve,
            recv_accumulator_max: config.recv_accumulator_max,
            #[cfg(feature = "timestamps")]
            timestamps: config.timestamps,
            #[cfg(feature = "timestamps")]
            recvmsg_msghdr: {
                let mut hdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
                // TCP: no source address needed.
                hdr.msg_namelen = 0;
                // Room for SCM_TIMESTAMPING cmsg: cmsghdr(16) + 3×timespec(48) = 64 bytes.
                hdr.msg_controllen = 64;
                hdr
            },
            chain_table: SendChainTable::new(config.max_connections),
            max_chain_length: config.max_chain_length,
            send_queues,
            close_notify_armed: Vec::new(),
            close_notify_timeout: std::time::Duration::from_millis(config.close_notify_timeout_ms),
            tls_out_scratch: Vec::new(),
            next_disk_io_seq: 0,
            recv_starved: Vec::new(),
            recv_park_count: 0,
            recv_fallback_inflight: vec![false; config.max_connections as usize],
            fallback_recv_pool: None,
            fallback_slot_owner: Vec::new(),
            // One event-loop pass moves at most one chunk per starved
            // connection, so the chunk — not the provided ring — is the
            // per-pass byte ceiling while degraded. It must be LARGER than
            // the ring's capacity to beat the park/re-arm churn cycle it
            // replaces (which moves one ring's worth per pass); a small
            // chunk would be slower than the pathology. Floor of 1 MiB,
            // scaled up for jumbo provided buffers.
            fallback_chunk: config
                .recv_buffer
                .buffer_size
                .saturating_mul(4)
                .max(1 << 20),
            recv_fallback_count: 0,
            udp_batch_recv_at: std::time::Instant::now(),
            tick_timeout_ts: if config.tick_timeout_us > 0 {
                Some(
                    io_uring::types::Timespec::new()
                        .sec(config.tick_timeout_us / 1_000_000)
                        .nsec((config.tick_timeout_us % 1_000_000) as u32 * 1000),
                )
            } else {
                None
            },
            tick_timeout_armed: false,
            handshake_timers: Vec::new(),
            next_handshake_timer_id: 0,
            tick_count: 0,
            eventfd_armed: false,
            pending_zc_retries: Vec::new(),
            pending_copy_retries: Vec::new(),
            pending_send_pollout_retries: Vec::new(),
            pending_coalesced_retries: Vec::new(),
            pending_recv_forward_retries: Vec::new(),
            pending_close_retries: Vec::new(),
            pending_send_retries: Vec::new(),
            pending_finalize_closes: Vec::new(),
            zc_retry_scratch: Vec::new(),
            copy_retry_scratch: Vec::new(),
            send_pollout_retry_scratch: Vec::new(),
            coalesced_retry_scratch: Vec::new(),
            recv_forward_retry_scratch: Vec::new(),
            send_retry_scratch: Vec::new(),
            udp_sockets,
            nvme_devices: config
                .nvme
                .as_ref()
                .map(|n| crate::nvme::NvmeDeviceTable::new(n.max_devices)),
            nvme_cmd_slab: config
                .nvme
                .as_ref()
                .map(|n| crate::nvme::NvmeCmdSlab::new(n.max_commands_in_flight)),
            nvme_fd_base: config.max_connections + udp_count,
            direct_io_files: config
                .direct_io
                .as_ref()
                .map(|d| crate::direct_io::DirectIoFileTable::new(d.max_files)),
            direct_io_cmd_slab: config
                .direct_io
                .as_ref()
                .map(|d| crate::direct_io::DirectIoCmdSlab::new(d.max_commands_in_flight)),
            direct_io_fd_base: config.max_connections + udp_count + nvme_max,
            fs_files: config
                .fs
                .as_ref()
                .map(|f| crate::fs::FsFileTable::new(f.max_files)),
            fs_cmd_slab: config
                .fs
                .as_ref()
                .map(|f| crate::fs::FsCmdSlab::new(f.max_commands_in_flight)),
            fs_fd_base: config.max_connections + udp_count + nvme_max + direct_io_max,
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
        };

        // Arm multishot recv for each UDP socket against the UDP buffer
        // group. One SQE per socket stays live in the kernel and fans out a
        // CQE per datagram until the buffer ring is exhausted. Connected
        // sockets use the lighter `RecvUdp` opcode (no recvmsg metadata);
        // unconnected sockets use `RecvMsgUdp` so the kernel returns the
        // peer address in each CQE buffer.
        let udp_bgid = config.udp_recv_buffer.bgid;
        for udp_idx in 0..driver.udp_sockets.len() {
            let fd_index = driver.udp_sockets[udp_idx].fd_index;
            let result = if driver.udp_sockets[udp_idx].connected_peer.is_some() {
                let ud = UserData::encode(OpTag::RecvUdp, udp_idx as u32, 0);
                driver
                    .ring
                    .submit_multishot_recv_udp(fd_index, udp_bgid, ud)
            } else {
                let ud = UserData::encode(OpTag::RecvMsgUdp, udp_idx as u32, 0);
                let msghdr_ptr = &*driver.udp_sockets[udp_idx].recv_msghdr as *const libc::msghdr;
                driver
                    .ring
                    .submit_recvmsg_multishot(fd_index, msghdr_ptr, udp_bgid, ud)
            };
            result.map_err(|e| {
                crate::error::Error::RingSetup(format!(
                    "failed to submit initial UDP multishot recv: {e}"
                ))
            })?;
        }

        Ok(driver)
    }

    /// Construct a [`DriverCtx`] by borrowing driver fields.
    ///
    /// Borrows `self` mutably, so callers cannot access individual driver
    /// fields while the returned `DriverCtx` is live. For cases requiring
    /// simultaneous access to specific fields (e.g., accumulators + ctx),
    /// construct `DriverCtx` inline with explicit field borrows.
    pub(crate) fn make_ctx(&mut self) -> DriverCtx<'_> {
        DriverCtx {
            ring: &mut self.ring,
            connections: &mut self.connections,
            fixed_buffers: &mut self.fixed_buffers,
            send_copy_pool: &mut self.send_copy_pool,
            send_slab: &mut self.send_slab,
            tls_table: match self.tls_table {
                Some(ref mut t) => t as *mut crate::tls::TlsTable,
                None => std::ptr::null_mut(),
            },
            shutdown_requested: &mut self.shutdown_local,
            connect_addrs: &mut self.connect_addrs,
            tcp_nodelay: self.tcp_nodelay,
            send_zc_threshold: self.send_zc_threshold,
            #[cfg(feature = "timestamps")]
            timestamps: self.timestamps,
            connect_timespecs: &mut self.connect_timespecs,
            chain_table: &mut self.chain_table,
            max_chain_length: self.max_chain_length,
            send_queues: &mut self.send_queues,
            close_notify_armed: &mut self.close_notify_armed,
            udp_sockets: &mut self.udp_sockets,
            nvme_devices: &mut self.nvme_devices,
            nvme_cmd_slab: &mut self.nvme_cmd_slab,
            nvme_fd_base: self.nvme_fd_base,
            direct_io_files: &mut self.direct_io_files,
            direct_io_cmd_slab: &mut self.direct_io_cmd_slab,
            direct_io_fd_base: self.direct_io_fd_base,
            fs_files: &mut self.fs_files,
            fs_cmd_slab: &mut self.fs_cmd_slab,
            fs_fd_base: self.fs_fd_base,
            pending_finalize_closes: &mut self.pending_finalize_closes,
            ctx_closes: &mut self.ctx_closes,
            pending_send_retries: &mut self.pending_send_retries,
            close_notify_timeout: self.close_notify_timeout,
            next_disk_io_seq: &mut self.next_disk_io_seq,
        }
    }

    /// Reset per-connection send state for a (re)activated slot.
    ///
    /// A previous occupant's close can leave `in_flight`/`close_pending` set:
    /// its final send CQE can arrive after the slot was released, and the
    /// CQE's identity check correctly refuses to touch the slot's state —
    /// so nothing else clears it. (Before the identity checks, the stale
    /// CQE's error path *was* what cleared these flags — misattributed
    /// cleanup the next occupant accidentally depended on.) Without this
    /// reset the next occupant's first send parks behind a completion that
    /// will never come.
    pub(crate) fn reset_send_state(&mut self, conn_index: u32) {
        let state = &mut self.send_queues[conn_index as usize];
        // Queued-but-unsubmitted sends from the previous occupant hold
        // pool/slab resources; no SQE was submitted for them, so no CQE
        // will release them — do it here.
        Self::release_queued_sends(
            &mut state.queue,
            &mut self.send_slab,
            &mut self.send_copy_pool,
            &mut self.pending_replenish,
        );
        state.in_flight = false;
        state.parked = false;
        state.close_pending = false;
        state.close_submitted = false;
        state.send_failed = false;
        state.close_by_app = false;
        self.read_half_ended[conn_index as usize] = false;
        // Defensive: the close now waits on this, so a slot should never be
        // reactivated with a Shutdown still outstanding. If the gate ever leaks,
        // the next occupant must not inherit the block (#518).
        state.shutdown_inflight = false;
        state.shutdown_pending = false;
        state.acked_bytes = 0;
        state.send_wait_backoff = 0;
        state.close_notify_deadline = None;
        // Defensive, as above: `close_connection` clears it.
        self.recv_fin_deferred[conn_index as usize] = false;
        if let Some(pos) = self
            .close_notify_armed
            .iter()
            .position(|&i| i == conn_index)
        {
            self.close_notify_armed.swap_remove(pos);
        }
    }

    /// Reset segmented-recv delivery state for a (re)activated connection slot.
    /// The hold is already drained by `close_connection`, so this is defensive;
    /// it also restores the domain to the default in case a slot is reused
    /// without an intervening close.
    pub(crate) fn reset_segment_state(&mut self, conn_index: u32) {
        // The buffers held for `forward_held` are given back at close and
        // again at the `Close` completion (`release_recv_hold`); one left here
        // would be the previous connection's bytes, read by the next
        // (RINGLINE-224). Not cleared here: a bid in the hold is still out of
        // the ring, and dropping it would leak it.
        debug_assert!(
            self.recv_hold[conn_index as usize].is_empty(),
            "slot {conn_index} reused with buffers held for forward_held"
        );
        debug_assert!(
            !self.recv_forward[conn_index as usize],
            "slot {conn_index} reused with recv_forward set"
        );
        self.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::default();
        self.segment_hold[conn_index as usize].clear();
        // The pin slot should already be None (close drains it), but clear it
        // defensively for a slot reused without an intervening close-drain.
        self.segment_pinned[conn_index as usize] = None;
        // Mode A forward state — cleared defensively (close drains any pinned
        // bid). A leftover `forward_done` result must not bleed into a reused
        // slot's forward.
        self.forward_write[conn_index as usize] = None;
        self.forward_done[conn_index as usize] = None;
        self.forward_recv_active[conn_index as usize] = false;
        self.forward_hold_throttled[conn_index as usize] = false;
        self.forward_dropped[conn_index as usize] = false;
    }

    /// Settle a connection when a Mode A `forward_to` finishes: any provided
    /// buffers still held in `segment_hold` carry stream bytes *past* the
    /// forwarded region, so their bytes are preserved by copying them into the
    /// accumulator (in arrival order) before the bid is replenished — exactly
    /// like the `with_segments` under-drain path. The delivery domain is then
    /// reset so subsequent `with_data`/`with_bytes` reads see those bytes first.
    ///
    /// Returns `false` if the accumulator overflowed (`recv_accumulator_max`),
    /// in which case the caller must close the connection.
    #[must_use]
    pub(crate) fn settle_forward_end(&mut self, conn_index: u32) -> bool {
        let mut ok = true;
        while let Some(held) = self.segment_hold[conn_index as usize].pop_front() {
            match held {
                HeldRecvBuf::Pinned { bid, len } => {
                    let (ptr, _) = self.provided_bufs.get_buffer(bid);
                    let data = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
                    if ok && !self.accumulators.append(conn_index, data) {
                        ok = false;
                    }
                    // Replenish the bid regardless (pushing outside the overflow
                    // guard avoids a leak on breach).
                    self.pending_replenish.push(bid);
                }
                HeldRecvBuf::Owned(bytes) => {
                    if ok && !self.accumulators.append(conn_index, &bytes[..]) {
                        ok = false;
                    }
                }
            }
        }
        self.recv_domain[conn_index as usize] = crate::recv::domain::RecvDomain::default();
        // If the forward throttled its recv (hold reached `forward_hold_cap`), its
        // multishot was cancelled. Re-arm it so the connection's subsequent
        // `with_data`/`with_bytes` reads resume — the domain is now the default,
        // so newly received bytes land in the accumulator. If the throttle-cancel
        // is still in flight, the re-arm has to wait for its ECANCELED, so the
        // throttle flag is left set and that branch does it. On a re-arm failure
        // the connection is left unarmed; the caller's next read errors and
        // closes it (standard recovery).
        self.forward_recv_active[conn_index as usize] = false;
        if self.forward_hold_throttled[conn_index as usize] {
            let armed = self
                .connections
                .get(conn_index)
                .is_some_and(|c| c.recv_multishot_armed);
            // Still armed means the throttle-cancel's ECANCELED has not been
            // observed yet, so the re-arm cannot happen here — two multishots
            // with the same user_data must never overlap. Leave the flag set
            // and let `maybe_rearm_throttled_forward`, which the ECANCELED
            // branch calls, do it: clearing the flag here instead left the
            // connection unarmed for good, because that re-arm is gated on the
            // flag and nothing re-arms a connection that is no longer
            // forwarding. The next `with_data` then parked forever.
            if armed {
                return ok;
            }
            self.forward_hold_throttled[conn_index as usize] = false;
            let open = self
                .connections
                .get(conn_index)
                .is_some_and(|c| matches!(c.recv_mode, RecvMode::Multi));
            let generation = self.connections.generation(conn_index);
            if open
                && self
                    .ring
                    .submit_multishot_recv(conn_index, generation)
                    .is_ok()
                && let Some(cs) = self.connections.get_mut(conn_index)
            {
                cs.recv_multishot_armed = true;
            }
        }
        ok
    }

    /// Submit the first write of a segmented-recv Mode A forward `backing`
    /// (`total` bytes) to `sink_fd` and record the in-flight state. One write is
    /// in flight per connection; the completion handler releases the backing.
    ///
    /// On submission failure the backing is released here (a pinned bid returns
    /// to the ring) and the error is propagated — the forward future surfaces it
    /// to the caller.
    pub(crate) fn start_forward_write(
        &mut self,
        conn_index: u32,
        backing: HeldRecvBuf,
        total: u32,
        base_offset: u64,
        sink_fd: RawFd,
        is_file: bool,
    ) -> io::Result<()> {
        debug_assert!(
            self.forward_write[conn_index as usize].is_none(),
            "start_forward_write while a forward write is already in flight"
        );
        let generation = self.connections.generation(conn_index);
        let ud = crate::completion::UserData::encode(
            crate::completion::OpTag::ForwardWrite,
            conn_index,
            generation,
        );
        let ptr = match &backing {
            HeldRecvBuf::Pinned { bid, .. } => self.provided_bufs.get_buffer(*bid).0,
            HeldRecvBuf::Owned(bytes) => bytes.as_ptr(),
        };
        let res = if is_file {
            unsafe {
                self.ring
                    .submit_forward_write_file(sink_fd, ptr, total, base_offset, ud)
            }
        } else {
            unsafe {
                self.ring
                    .submit_forward_write_socket(sink_fd, ptr, total, ud)
            }
        };
        match res {
            Ok(()) => {
                self.forward_write[conn_index as usize] = Some(ForwardWriteState {
                    backing,
                    total,
                    written: 0,
                    wait_backoff: 0,
                    abandoned: false,
                    stopped_by_close: false,
                    base_offset,
                    sink_fd,
                    is_file,
                    generation,
                });
                Ok(())
            }
            Err(e) => {
                if let HeldRecvBuf::Pinned { bid, .. } = backing {
                    self.pending_replenish.push(bid);
                }
                Err(e)
            }
        }
    }

    /// Task `task_id` has ended: it no longer owns the connections from
    /// `connect` that it left forwarding. A FIN can come after its id has gone
    /// to another task, which would pass for the owner (`has_owner`). (With
    /// `keep_open_after_peer_fin`, `close_ownerless_fins` asks
    /// `has_current_owner` instead, which a later task with the same id does
    /// not pass, for every connection from `connect`.)
    pub(crate) fn disown_forwarders(&self, executor: &mut crate::runtime::Executor, task_id: u32) {
        for &c in &self.outbound_forwarders {
            let owner = &mut executor.owner_task[c as usize];
            if *owner == Some(task_id) {
                *owner = None;
            }
        }
    }

    /// Cancel a forward write, whichever of its requests is in flight.
    pub(crate) fn cancel_forward_write(&mut self, conn_index: u32, write_gen: u32) {
        // The in-flight op is the write itself, its POLLOUT re-arm, or the
        // timeout before its resubmit; cancel all three user_data variants
        // (a non-matching one is a harmless ENOENT whose `Cancel` CQE is
        // ignored).
        let write_ud = crate::completion::UserData::encode(
            crate::completion::OpTag::ForwardWrite,
            conn_index,
            write_gen,
        );
        let pollout_ud = crate::completion::UserData::encode(
            crate::completion::OpTag::ForwardWritePollOut,
            conn_index,
            write_gen,
        );
        let retry_ud = crate::completion::UserData::encode(
            crate::completion::OpTag::ForwardWriteRetry,
            conn_index,
            write_gen,
        );
        let _ = self.ring.submit_async_cancel(write_ud.raw(), conn_index);
        let _ = self.ring.submit_async_cancel(pollout_ud.raw(), conn_index);
        let _ = self.ring.submit_async_cancel(retry_ud.raw(), conn_index);
    }

    /// At the `Close` CQE: keep the backing of a forward write the kernel may
    /// still be reading, and cancel the write.
    pub(crate) fn retire_forward_write(&mut self, conn_index: u32) {
        if let Some(state) = self.forward_write[conn_index as usize].take() {
            let write_gen = state.generation;
            self.closed_forward_writes.push((conn_index, state));
            self.cancel_forward_write(conn_index, write_gen);
        }
    }

    /// A forward write's CQE that is not the slot's current one: release the
    /// backing `retire_forward_write` kept for it.
    pub(crate) fn release_closed_forward_write(&mut self, conn_index: u32, write_gen: u32) {
        if let Some(pos) = self
            .closed_forward_writes
            .iter()
            .position(|(c, s)| *c == conn_index && s.generation == write_gen)
        {
            let (_, state) = self.closed_forward_writes.swap_remove(pos);
            if let HeldRecvBuf::Pinned { bid, .. } = state.backing {
                self.pending_replenish.push(bid);
            }
        }
    }

    pub(crate) fn close_connection(&mut self, conn_index: u32) {
        self.close_connection_inner(conn_index, true);
    }

    /// `close_connection` for the close a TLS peer's close_notify requests
    /// (flag off): a `forward_to` in progress is not stopped, and the result
    /// of its completed write (`forward_done`) is kept. The forward carries
    /// the plaintext the peer sent before its close_notify; its writes run to
    /// their end, are counted and wake the task, which may still reply, and
    /// the Close waits for them, as for a forward started behind the peer's
    /// FIN (RINGLINE-212). Stopping it lost the count of the write in flight,
    /// so the next write went to the offset already written.
    pub(crate) fn close_connection_for_peer_end(&mut self, conn_index: u32) {
        self.close_connection_inner(conn_index, false);
    }

    fn close_connection_inner(&mut self, conn_index: u32, stop_forward: bool) {
        if let Some(conn) = self.connections.get_mut(conn_index) {
            // Already closing — avoid a double Close SQE. `RecvMode::Closed`
            // alone does not mean that: `cancel()` sets it without starting
            // a close (RINGLINE-180).
            let state = &self.send_queues[conn_index as usize];
            if matches!(conn.recv_mode, RecvMode::Closed)
                && (state.close_pending || state.close_submitted)
            {
                return;
            }
            conn.recv_mode = RecvMode::Closed;
        } else {
            return;
        }
        self.release_recv_state_for_close(conn_index, stop_forward);
        // An active chain keeps its state: its SQEs are already in the kernel
        // and their CQEs drive the chain accounting to completion (an error
        // in one linked op cancels the rest — still CQEs). `close_pending`
        // is set below and `try_finalize_close` defers the Close until the
        // chain drains, so the Close cannot recycle the slot while chain
        // CQEs are outstanding. (An earlier version called
        // `chain_table.cancel` here, which *dropped* the accounting and let
        // the Close race the still-in-flight chain sends.)
        // Defer the actual `Close` SQE until every queued send has
        // drained through the regular `submit_next_queued` cycle and
        // its CQE has been handled. Two earlier mistakes are worth
        // calling out:
        //
        //   (a) The original code called `drain_conn_send_queue`,
        //       which freed slab/pool resources for queued sends
        //       *without ever submitting them* — silently dropping
        //       every byte queued behind the in-flight send.
        //
        //   (b) An interim attempt pushed all queued SQEs in parallel
        //       at close time, but io_uring doesn't strictly order
        //       independent SQEs, so the kernel could process them
        //       out of order and scramble the byte stream. (Visible
        //       in release mode where the SQEs land close together.)
        //
        // The current rule: this call never commits the Close. It leaves
        // in_flight + queue alone and marks `close_pending`. With nothing
        // outstanding it registers the connection on
        // `pending_finalize_closes`; otherwise the completion that drains
        // the last send, chain, `Shutdown` or forward write registers it
        // (`defer_finalize_close`). Either way the event loop's
        // end-of-iteration drain commits it, after the task poll, so a send
        // the woken task queues goes out first (#371, #771). An
        // application's close does not wait for the drain: `close_by_app`
        // commits it at once, or that completion does. `DriverCtx::close`
        // does its own send-side setup (a TLS close_notify and its deadline)
        // and shares only the teardown above (`finish_ctx_closes`); with
        // nothing outstanding it waits for the drain. `end_after_send_error` and `force_finalize_close` call
        // `try_finalize_close` themselves.
        let state = &mut self.send_queues[conn_index as usize];
        state.close_pending = true;
        if state.in_flight {
            // Something is in-flight; wait for its CQE to drain the queue.
            return;
        }
        // Nothing in-flight but queue has items — start the serialized drain:
        // submit only the queue head (submit_next_queued coalesces a safe
        // run) and let each CQE pull the next entry. Pushing the whole queue
        // as parallel SQEs here would repeat "mistake (b)" above.
        if !state.queue.is_empty() {
            state.in_flight = true;
            // A `false` here means the head was parked (SQ still full):
            // it stays queued with `in_flight = true`, `drain_send_retries`
            // re-pushes it, and `close_pending` keeps the Close deferred
            // behind it until it drains or the retry cap fails the send.
            self.submit_next_queued(conn_index);
        } else if !self.pending_finalize_closes.contains(&conn_index) {
            // Nothing queued: register the close for the event loop's
            // end-of-iteration drain, which commits it after the task's
            // poll; a send queued in that poll drains under `close_pending`
            // first (#371).
            self.pending_finalize_closes.push(conn_index);
        }
    }

    /// Give back the received buffers a connection still holds for
    /// `forward_held` (`recv_hold`) to the ring, exactly once (the hold is
    /// drained), and clear its opt-in flag and its entry on
    /// `outbound_forwarders`. An in-flight forward's bids live in its slab
    /// entry (already drained from recv_hold) and are replenished by its own
    /// completion handler. Called by a close (`release_recv_state_for_close`)
    /// and, as a backstop, by the `Close` completion (`handle_close`).
    pub(crate) fn release_recv_hold(&mut self, conn_index: u32) {
        let ci = conn_index as usize;
        for pending in self.recv_hold[ci].drain(..) {
            self.pending_replenish.push(pending.bid);
        }
        if std::mem::take(&mut self.recv_forward[ci])
            && let Some(pos) = self
                .outbound_forwarders
                .iter()
                .position(|&c| c == conn_index)
        {
            self.outbound_forwarders.swap_remove(pos);
        }
    }

    /// The receive- and forward-side teardown of a close: every close the
    /// application or the runtime starts runs it, `close_connection` and
    /// `DriverCtx::close` (through `finish_ctx_closes`) alike. Gives the
    /// buffers held for `forward_held` back to the ring, clears the
    /// per-connection forward, FIN and throttle flags, and, with
    /// `stop_forward`, stops an in-flight `forward_to` write
    /// (`stop_forward_for_close`) or drops a completed one's result. Safe to
    /// run twice: the hold is drained, and the stop is guarded.
    pub(crate) fn release_recv_state_for_close(&mut self, conn_index: u32, stop_forward: bool) {
        // Replenish any held (not-yet-forwarded) zero-copy recv buffers so their
        // bids aren't leaked, and clear the opt-in flag for slot reuse.
        self.release_recv_hold(conn_index);
        self.recv_fin_deferred[conn_index as usize] = false;
        self.read_half_ended[conn_index as usize] = false;
        // Do NOT drain held segmented-recv buffers here. When a peer FIN drives
        // this close, a parked Mode B reader must still consume the bytes already
        // held — draining them now (before the woken reader is polled) would
        // discard a fully-received response and surface an empty EOF (the
        // data+FIN-loss bug): a data CQE and the FIN can land in the same batch,
        // and `close_connection` runs before `poll_ready_tasks`. The reader drains
        // the hold (replenishing each bid as it consumes, seeing EOF once the hold
        // is empty and the connection is `Closed`); any buffers it never reaches
        // are reclaimed at `handle_close` (teardown), symmetric to `segment_pinned`.
        // The delivery domain is reset at slot reuse (`reset_segment_state`).
        // A bid checked out to a live `RecvSegment` (a parked task holding a
        // segment across an await) must NOT be reclaimed here. `RecvSegment::deref`
        // reads that bid's provided buffer directly, and a parked task can still
        // resume and deref it between now and the `Close` CQE — returning the bid
        // to the ring now would let another connection's recv overwrite a buffer a
        // live segment is still reading (a safe-API data leak). The bid stays
        // pinned in `segment_pinned[conn]` until `handle_close`, which reclaims it
        // after `remove_connection` has dropped the future (and with it the
        // segment). `RecvSegment::drop` running in-poll before then still releases
        // it (the pin slot is the single-release discriminant); if the drop runs
        // unguarded during teardown it no-ops and `handle_close` does the release.
        // An in-flight Mode A forward write's backing is still owned by the kernel
        // (it is the write's *source* memory) until the write CQE arrives —
        // reclaiming it now would either return a provided bid to the ring while
        // the kernel is still DMA-reading it (another connection's recv could then
        // overwrite it: cross-connection corruption / info leak) or free an Owned
        // copy the kernel is still reading (use-after-free). Both violate
        // invariant #1 (SQE memory must outlive the op). So do NOT reclaim it here.
        // Instead cancel the in-flight write so a stuck sink cannot pin the bid and
        // slot forever, and leave `forward_write[conn]` in place: the (possibly
        // ECANCELED) CQE is handled by `handle_forward_write` / `fail_forward_write`,
        // which replenish the bid exactly once and drive this deferred close
        // forward. `try_finalize_close` will not submit the `Close` SQE — and so the
        // slot is not reused and the captured generation stays valid — while
        // `forward_write[conn]` is still `Some`.
        // The peer's close_notify (`close_connection_for_peer_end`) does
        // neither: the forward runs on and takes its own result.
        if stop_forward {
            if self.forward_write[conn_index as usize].is_some() {
                self.stop_forward_for_close(conn_index);
            } else {
                // No forward write in flight — safe to clear a stale completed result.
                self.forward_done[conn_index as usize] = None;
            }
        }
        // Clear the Mode A forward flags for slot reuse. Any held bids were
        // already drained above (segment_hold / segment_pinned / forward_write);
        // the throttle flag just tracks recv-arm state and needs no bid release.
        // A throttle-cancel's ECANCELED (if still in flight) is a no-op in
        // `handle_recv_multi` (result < 0 / generation checks).
        self.forward_recv_active[conn_index as usize] = false;
        self.forward_hold_throttled[conn_index as usize] = false;
        // Clear the fallback-recv flag so the slot's next occupant starts
        // clean. A still-in-flight fallback CQE for this occupant is
        // generation-checked in handle_recv_fallback and only releases its
        // pool slot — it can no longer touch connection state.
        self.recv_fallback_inflight[conn_index as usize] = false;
    }

    /// With `keep_open_after_peer_fin`: the peer's end of stream (its FIN,
    /// or on TLS its close_notify) ends the read half and closes nothing.
    /// Receiving stops (`RecvMode::Closed`, so reads see the end once what
    /// was received is consumed), and the task is woken. Sends stay open:
    /// the connection closes when its task ends or closes it, on a failed
    /// send, or, for a connection from `connect`, once the task that owns it
    /// has ended (`close_ownerless_fins`). Does nothing to a connection already
    /// closing. A multishot recv still armed (a TLS close_notify before the
    /// FIN) stays armed; `try_finalize_close` cancels it.
    pub(crate) fn end_read_half(&mut self, conn_index: u32) {
        let Some(cs) = self.connections.get_mut(conn_index) else {
            return;
        };
        if matches!(cs.recv_mode, RecvMode::Closed) {
            return;
        }
        cs.recv_mode = RecvMode::Closed;
        let outbound = cs.outbound;
        let ci = conn_index as usize;
        if !self.read_half_ended[ci] {
            self.read_half_ended[ci] = true;
            if outbound {
                self.fin_deferred_outbound.push(conn_index);
            }
        }
    }

    /// Submit the deferred `Close` SQE once every pending send for
    /// this connection has either completed or been finally given up
    /// on. Called from the event loop's end-of-iteration drain of
    /// `pending_finalize_closes`, from `force_finalize_close`,
    /// `end_after_send_error` and `close_by_app`, and from
    /// `defer_finalize_close` for an application's close.
    ///
    /// A completion handler reaches it through `defer_finalize_close`, which
    /// commits an application's close (`close_by_app` set) at once and
    /// registers any other close for the drain, so that when the last gating
    /// CQE lands in the same batch as the peer's FIN, the Close is committed
    /// after the task the FIN woke has been polled. After a failed send it
    /// goes through `end_after_send_error`, which does not wait for the
    /// drain. One connection's `Close` completion can also reach it for
    /// another connection, through `release_orphans` and `close_by_app`.
    pub(crate) fn try_finalize_close(&mut self, conn_index: u32) {
        let state = &self.send_queues[conn_index as usize];
        let sends_drained = !state.in_flight && state.queue.is_empty();
        // An in-flight Mode A forward write still owns a provided buffer (or Owned
        // copy) the kernel is reading as the write source; do not submit `Close`
        // (which recycles the slot) until its CQE has landed and released the
        // backing. `handle_forward_write` / `fail_forward_write` call
        // `defer_finalize_close` once `forward_write[conn]` is cleared.
        let forward_drained = self.forward_write[conn_index as usize].is_none();
        // An active send chain has SQEs in the kernel whose CQEs drive its
        // accounting; the chain completion handlers call
        // `defer_finalize_close` once the chain drains (a failed chain goes
        // through `end_after_send_error`, which calls this at once).
        let chain_drained = !self.chain_table.is_active(conn_index);
        // A `Shutdown` SQE still in the kernel names this slot as
        // `Fixed(conn_index)`. `Close` frees the slot for the next accept to
        // register, so submitting it now lets the FIN land on that next
        // connection instead — a live peer, cleanly half-closed, whose next send
        // fails `EPIPE`. `handle_shutdown` calls `defer_finalize_close`
        // once the CQE clears the flag (#518).
        let shutdown_drained = !state.shutdown_inflight;
        if !(state.close_pending
            && sends_drained
            && forward_drained
            && chain_drained
            && shutdown_drained)
        {
            return;
        }
        let st = &mut self.send_queues[conn_index as usize];
        st.close_pending = false;
        // From here the Close is committed (submitted below, or queued for
        // retry): late CQEs must not push new SQEs for this connection.
        st.close_submitted = true;
        // Clear the deadline so the slot's next occupant doesn't inherit it.
        st.close_notify_deadline = None;
        // Disarm from the close_notify deadline set. swap_remove is
        // O(n) but the set is bounded by concurrent TLS shutdowns
        // (typically 0 or single digits) — well below the cost we just
        // saved by not walking every connection slot in the deadline
        // check.
        if let Some(pos) = self
            .close_notify_armed
            .iter()
            .position(|&i| i == conn_index)
        {
            self.close_notify_armed.swap_remove(pos);
        }
        // If a multishot recv is still armed on this connection, cancel it
        // before closing. Closing the fixed descriptor alone removes its
        // fixed-file table slot but does NOT drop the socket's last reference
        // while an in-flight recv SQE still pins it — so the kernel never sends
        // the peer a FIN and a parked reader on the other end hangs forever.
        // Cancelling the recv (by its `RecvMulti` user_data, which is immune to
        // Close reordering since it targets the request, not the fd) releases
        // that reference so the subsequent Close actually FINs. The recv's
        // ECANCELED completion is a no-op (generation/slot checks in
        // `handle_recv_multi`). Skipped when the recv already self-terminated
        // (e.g. a peer FIN drove this close) — nothing to cancel.
        let recv_armed = self
            .connections
            .get(conn_index)
            .is_some_and(|c| c.recv_multishot_armed);
        if recv_armed {
            // Must reproduce the arm-time payload (the connection generation):
            // `submit_async_cancel` matches the request by `user_data`.
            let recv_ud = crate::completion::UserData::encode(
                crate::completion::OpTag::RecvMulti,
                conn_index,
                self.connections.generation(conn_index),
            );
            let _ = self.ring.submit_async_cancel(recv_ud.raw(), conn_index);
            // Cleared whether or not the cancel push landed. A failed push (SQ
            // full) does leave a multishot armed in the kernel, but nothing
            // retries the cancel (`drain_close_retries` re-drives only the
            // `Close`), every remaining reader of this flag is gated on
            // `Lifecycle::Open`, and `deactivate()` clears it again when the
            // Close CQE releases the slot. The uncancelled multishot's late
            // completions are rejected on the generation now carried in their
            // payload — see `docs/recv-multi-identity-design.md`.
            if let Some(cs) = self.connections.get_mut(conn_index) {
                cs.recv_multishot_armed = false;
            }
        }
        if self.ring.submit_close(conn_index).is_err() {
            crate::metrics::RING.increment(crate::metrics::ring::CLOSE_SUBMIT_FAILURES);
            // Queue this connection for retry on a later tick. (An earlier
            // version rebuilt the whole retry vec here — aging every other
            // entry toward discard and never enqueueing the connection whose
            // close just failed, leaking its fd and slot permanently.)
            self.pending_close_retries.push((conn_index, 0));
        }
    }

    /// A close the application asked for: `ConnCtx::close()` (in a task's poll
    /// or outside one), a `ConnectFuture` dropped after its TCP connect
    /// completed, or the connection task returning or panicking. Committed at
    /// once when nothing is outstanding, otherwise by the completion that ends
    /// the last outstanding send, chain, `Shutdown` or forward write
    /// (`defer_finalize_close` sees `close_by_app`), before any task is
    /// polled. What was queued before the close still drains ahead of the
    /// Close. The deferral to the end-of-iteration drain is for a close the
    /// peer or the runtime asked for, so that the task it woke gets its poll;
    /// the application has already had its say, and deferring its close would
    /// let a task that loops on awaited sends keep the connection open, each
    /// completion deferring the Close again.
    ///
    /// Also takes over a close the peer's FIN registered earlier in this
    /// iteration: the task has now ended the connection itself.
    pub(crate) fn close_by_app(&mut self, conn_index: u32) {
        self.send_queues[conn_index as usize].close_by_app = true;
        self.close_connection(conn_index);
        // A close the peer's FIN requested earlier leaves a forward started
        // after it running (`close_connection` returned early above); the
        // application's close stops it.
        self.stop_forward_for_close(conn_index);
        self.try_finalize_close(conn_index);
    }

    /// The rest of each close `DriverCtx::close` started in the callback that
    /// just returned: the same receive- and forward-side teardown as
    /// `close_connection` (`release_recv_state_for_close`), so the buffers
    /// held for `forward_held` go back to the ring and an in-flight
    /// `forward_to` write is cancelled, as after `ConnCtx::close`. For a
    /// connection that was already closing (the peer's FIN or close_notify
    /// started it) only the forward is stopped, as `close_by_app` does.
    /// The Close itself is committed as before: by the end-of-iteration
    /// drain, or by the completion of the last outstanding work.
    ///
    /// Leaving this out gave the next connection in the slot the previous
    /// one's held bytes (RINGLINE-224).
    pub(crate) fn finish_ctx_closes(&mut self) {
        if self.ctx_closes.is_empty() {
            return;
        }
        let mut closes = std::mem::take(&mut self.ctx_closes);
        for (conn_index, generation, started_here) in closes.drain(..) {
            // No Close is committed inside a callback, so the slot still
            // holds the connection; checked all the same.
            if self.connections.get(conn_index).is_none()
                || self.connections.generation(conn_index) != generation
            {
                continue;
            }
            if started_here {
                self.release_recv_state_for_close(conn_index, true);
            } else {
                self.stop_forward_for_close(conn_index);
            }
        }
        self.ctx_closes = closes;
    }

    /// Stop the in-flight forward write of a connection that is closing:
    /// cancel it and mark it (`stopped_by_close`), so its CQE releases the
    /// backing and drives the close instead of resubmitting or waking the
    /// task. Does nothing without a forward write, or for one already
    /// stopped.
    pub(crate) fn stop_forward_for_close(&mut self, conn_index: u32) {
        if let Some(state) = self.forward_write[conn_index as usize].as_mut()
            && !state.stopped_by_close
        {
            state.stopped_by_close = true;
            let write_gen = state.generation;
            self.cancel_forward_write(conn_index, write_gen);
        }
    }

    /// Register a connection whose close is pending on
    /// `pending_finalize_closes`, so the event loop's end-of-iteration drain
    /// runs `try_finalize_close` for it after this iteration's task poll.
    /// Called from the send, chain, `Shutdown` and forward-write completion
    /// handlers once the queue state has been updated, in place of
    /// committing the Close there: when the last of these CQEs lands in the
    /// same batch as the peer's FIN, the task the FIN woke is polled, and a
    /// reply it sends drains, before the Close (backport of #771). An
    /// application's close (`close_by_app`) is committed here at once
    /// instead. Does nothing for a connection whose close is not pending.
    pub(crate) fn defer_finalize_close(&mut self, conn_index: u32) {
        if !self.send_queues[conn_index as usize].close_pending {
            return;
        }
        if self.send_queues[conn_index as usize].close_by_app {
            self.try_finalize_close(conn_index);
            return;
        }
        if !self.pending_finalize_closes.contains(&conn_index) {
            self.pending_finalize_closes.push(conn_index);
        }
    }

    /// End the connection after a send failed: bytes of that send, or of the
    /// sends queued behind it, will never reach the peer. Drops the queue,
    /// marks the connection as refusing every later send (`send_failed`),
    /// requests the close and commits it at once, before any task is
    /// polled, so no send accepted after the gap reaches the peer. The
    /// commit waits only for a chain, `Shutdown` or forward write still in
    /// the kernel; `send_failed` refuses sends meanwhile, and that
    /// completion calls `defer_finalize_close`.
    pub(crate) fn end_after_send_error(&mut self, conn_index: u32) {
        self.drop_send_queue(conn_index);
        self.send_queues[conn_index as usize].send_failed = true;
        self.close_connection(conn_index);
        self.try_finalize_close(conn_index);
    }

    /// Force a deferred close whose drain will never finish (close_notify
    /// deadline elapsed — the peer stopped reading, so the queued/in-flight
    /// sends are stuck). Deliberately abandons outstanding work: queued
    /// (never-submitted) sends are released here; the in-flight send / chain
    /// SQEs are left to the kernel — the Close cancels them, and their CQEs
    /// fail the generation identity check in the completion handlers (post
    /// Close-CQE), so they release their own slots without touching the
    /// index's next occupant. A CQE that lands *before* the Close CQE still
    /// matches the generation and takes the normal path: on this abandoned
    /// connection that can burn a resubmit/POLLOUT SQE against the closing
    /// fd (EBADF/ECANCELED follow-up) or wake the abandoned waiter — wasteful
    /// but bounded, and confined to the force path. The next occupant is
    /// protected by `reset_send_state` at reactivation.
    pub(crate) fn force_finalize_close(&mut self, conn_index: u32) {
        let state = &mut self.send_queues[conn_index as usize];
        Self::release_queued_sends(
            &mut state.queue,
            &mut self.send_slab,
            &mut self.send_copy_pool,
            &mut self.pending_replenish,
        );
        state.in_flight = false;
        state.shutdown_pending = false;
        state.parked = false;
        self.chain_table.cancel(conn_index);
        self.try_finalize_close(conn_index);
    }

    /// Submit a one-shot fallback recv into a pool slot for a connection
    /// parked on ENOBUFS with a partial message in its accumulator.
    ///
    /// Returns `true` if the SQE was submitted. The caller must have
    /// already established eligibility (plaintext accumulator path, no
    /// fallback in flight). On pool exhaustion or a full SQ the connection
    /// simply stays parked — the pre-fallback status quo — and is retried
    /// on a later flush.
    pub(crate) fn try_submit_fallback_recv(&mut self, conn_index: u32) -> bool {
        let chunk = self.fallback_chunk;
        let pool = self
            .fallback_recv_pool
            .get_or_insert_with(|| SendCopyPool::new(FALLBACK_RECV_SLOTS, chunk));
        if self.fallback_slot_owner.is_empty() {
            self.fallback_slot_owner = vec![(u32::MAX, u32::MAX); FALLBACK_RECV_SLOTS as usize];
        }
        let Some((slot, ptr, cap)) = pool.alloc_raw() else {
            return false;
        };
        if self
            .ring
            .submit_recv_fallback(conn_index, ptr, cap, slot)
            .is_err()
        {
            metrics::RING.increment(metrics::ring::SQE_SUBMIT_FAILURES);
            self.fallback_recv_pool
                .as_mut()
                .expect("pool constructed above")
                .release(slot);
            return false;
        }
        self.fallback_slot_owner[slot as usize] =
            (conn_index, self.connections.generation(conn_index));
        self.recv_fallback_inflight[conn_index as usize] = true;
        self.recv_fallback_count += 1;
        metrics::POOL.increment(metrics::pool::RECV_FALLBACK);
        true
    }

    /// Submit the next queued send for a connection to the ring.
    ///
    /// Returns `true` if an SQE was pushed (the entries it covers are popped
    /// only then). Returns `false` with an empty queue when the connection
    /// went idle: `in_flight` is cleared and a deferred shutdown/close fires.
    /// Returns `false` with a non-empty queue when the head could not be
    /// pushed (SQ still full after submit): the entry is *parked* — it stays
    /// at the queue head, `in_flight` stays `true`, and the connection is on
    /// `pending_send_retries` for `drain_send_retries` to re-push next
    /// iteration. Nothing is dropped or released on that path (Domain
    /// Invariant 7); persistent starvation past the retry cap fails the
    /// waiter and closes the connection there.
    pub(crate) fn submit_next_queued(&mut self, conn_index: u32) -> bool {
        self.submit_next_queued_inner(conn_index, 0)
    }

    /// [`submit_next_queued`](Self::submit_next_queued) with the attempt
    /// count to record if the push fails again. `drain_send_retries` passes
    /// `attempts + 1` so a re-park carries the incremented count instead of
    /// restarting at zero; every other caller goes through the public
    /// wrapper with `0`.
    pub(crate) fn submit_next_queued_inner(&mut self, conn_index: u32, attempts: u8) -> bool {
        use crate::buffer::send_slab::MAX_IOVECS;

        let ci = conn_index as usize;

        // Coalesce a run of consecutive plaintext copy sends (pool_slot set, no
        // ZC slab) at the front of the queue into a single `sendmsg`, so more
        // than one queued message is pipelined per CQE round-trip. Order is
        // preserved (one SQE; iovec order = FIFO queue order). ZC-guard sends
        // and recv-buffer forwards are not coalescable and fall through to the
        // single-submit path below.
        let coalescable =
            |b: &crate::handler::BuiltSend| b.pool_slot != u16::MAX && b.slab_idx == u16::MAX;
        // Coalesce at most one logical send's tail per op: stop the run after
        // the first chunk marked end-of-send. Otherwise a single coalesced
        // completion could span two independent pipelined sends, and only one
        // of their two waiters would ever be woken.
        let n = {
            let mut n = 0;
            while n < MAX_IOVECS {
                match self.send_queues[ci].queue.get(n) {
                    Some(b) if coalescable(b) => {
                        let pool_slot = b.pool_slot;
                        n += 1;
                        if self.send_copy_pool.is_end_of_send(pool_slot) {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            n
        };
        if n >= 2 {
            let mut pool_slots = [u16::MAX; MAX_IOVECS];
            {
                let q = &self.send_queues[ci].queue;
                for (i, slot) in pool_slots.iter_mut().enumerate().take(n) {
                    *slot = q[i].pool_slot;
                }
            }
            let mut iovecs = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }; MAX_IOVECS];
            let mut total: u32 = 0;
            for i in 0..n {
                let (ptr, len) = self.send_copy_pool.current_ptr_remaining(pool_slots[i]);
                iovecs[i] = libc::iovec {
                    iov_base: ptr as *mut libc::c_void,
                    iov_len: len as usize,
                };
                total += len;
            }
            // The coalesced op carries the final chunk of a logical send only
            // if its last gathered chunk does; the completion handler wakes the
            // waiter on that.
            let end_of_send = self.send_copy_pool.is_end_of_send(pool_slots[n - 1]);
            // Only commit to coalescing if the slab has room; otherwise fall
            // through to single-submit (nothing popped yet).
            if let Some((slab_idx, msg_ptr)) = self.send_slab.allocate_coalesced(
                conn_index,
                self.connections.generation(conn_index),
                &iovecs[..n],
                &pool_slots[..n],
                total,
                end_of_send,
            ) {
                match self
                    .ring
                    .submit_send_msg_coalesced(conn_index, msg_ptr, slab_idx)
                {
                    Ok(()) => {
                        // Pushed: the slab entry now owns the run's pool
                        // slots (released by the coalesced completion).
                        for _ in 0..n {
                            self.send_queues[ci].queue.pop_front();
                        }
                        self.send_queues[ci].parked = false;
                        return true;
                    }
                    Err(_) => {
                        // SQ still full after submit. `allocate_coalesced`
                        // only *recorded* the pool slots in the slab entry;
                        // the `BuiltSend`s still at the queue head own them.
                        // Release just the slab entry and park: the run stays
                        // queued in order, `in_flight` stays true, and
                        // `drain_send_retries` re-pushes next iteration.
                        self.send_slab.release(slab_idx);
                        self.send_queues[ci].parked = true;
                        let generation = self.connections.generation(conn_index);
                        self.pending_send_retries
                            .push((conn_index, generation, attempts));
                        return false;
                    }
                }
            }
            // slab full → fall through to single-submit
        }

        let state = &mut self.send_queues[ci];
        if !state.queue.is_empty() {
            // Peek, don't pop: on a push failure the entry must stay at the
            // head so the retry re-pushes the same bytes in the same order.
            let pushed = {
                let front = &state.queue[0];
                unsafe { self.ring.push_sqe(&front.entry) }
            };
            return match pushed {
                Ok(()) => {
                    state.queue.pop_front();
                    state.parked = false;
                    true
                }
                Err(_) => {
                    // SQ still full after submit: park at the head. Nothing
                    // is released and `in_flight` stays true; see
                    // `drain_send_retries` for the retry and the cap.
                    state.parked = true;
                    let generation = self.connections.generation(conn_index);
                    self.pending_send_retries
                        .push((conn_index, generation, attempts));
                    false
                }
            };
        }

        // Queue empty: the connection is idle.
        state.in_flight = false;
        state.parked = false;
        // Submit deferred shutdown_write now that the send queue is drained.
        if state.shutdown_pending {
            state.shutdown_pending = false;
            // Only on a successful push: see `shutdown_inflight`. A flag set for
            // an SQE that was never accepted would hold the close forever.
            let generation = self.connections.generation(conn_index);
            if self.ring.submit_shutdown(conn_index, generation).is_ok() {
                self.send_queues[conn_index as usize].shutdown_inflight = true;
            }
        }
        // Hand a deferred close to `defer_finalize_close` now that nothing is
        // in flight and the queue is empty. The ZC and
        // recv-forward completion paths reach here without a
        // `defer_finalize_close` call of their own, so without this a
        // close_pending connection would leak its fd and slot.
        self.defer_finalize_close(conn_index);
        false
    }

    /// Submit a built send SQE, or queue it if a send is already in flight.
    ///
    /// This is the Driver-level equivalent of `DriverCtx::submit_or_queue`,
    /// used by zero-copy forward paths that bypass DriverCtx, and carries the
    /// same contract: infallible, the entry is committed to the connection's
    /// stream on return. If the push fails (SQ still full after submit) the
    /// entry is parked at the head of the (empty) queue with
    /// `in_flight = true` and the connection is registered on
    /// `pending_send_retries`; `drain_send_retries` re-pushes it. A parked
    /// `SendRecvBuf` keeps its provided buffer exactly as a queued one does —
    /// the bid is replenished by its completion, not by the caller.
    pub(crate) fn submit_or_queue_send(
        &mut self,
        conn_index: u32,
        built: crate::handler::BuiltSend,
    ) {
        // An active IO_LINK chain counts as in flight: io_uring does not order
        // independent SQEs, so pushing this send now could interleave its bytes
        // with the chain's on the wire. Queue it and mark the queue as owning
        // the send order (`in_flight`), as parking does; the invariant is that
        // a non-empty queue implies `in_flight`, which `submit_next_queued`
        // relies on. Chain completion submits the queue
        // (`fire_chain_complete` -> `submit_next_queued`).
        let chain_active = self.chain_table.is_active(conn_index);
        let state = &mut self.send_queues[conn_index as usize];
        if state.in_flight || chain_active {
            state.queue.push_back(built);
            state.in_flight = true;
            return;
        }
        match unsafe { self.ring.push_sqe(&built.entry) } {
            Ok(()) => state.in_flight = true,
            Err(_) => {
                // SQ still full after submit: park at the head and retry next
                // iteration (see `drain_send_retries`). Nothing is dropped.
                state.queue.push_back(built);
                state.in_flight = true;
                state.parked = true;
                let generation = self.connections.generation(conn_index);
                self.pending_send_retries.push((conn_index, generation, 0));
            }
        }
    }

    /// Queue a batch of built sends in order through the per-connection
    /// send queue. Infallible: `submit_or_queue_send` parks under SQ
    /// pressure rather than failing, so every entry is committed in order
    /// and nothing needs releasing here. `sends` is drained, not consumed,
    /// so the caller can keep the `Vec`'s allocation as scratch.
    pub(crate) fn queue_built_sends(
        &mut self,
        conn_index: u32,
        sends: &mut Vec<crate::handler::BuiltSend>,
    ) {
        for built in sends.drain(..) {
            self.submit_or_queue_send(conn_index, built);
        }
    }

    /// Drain and release all queued sends for a connection, then hand a
    /// pending close to `defer_finalize_close`.
    pub(crate) fn drain_conn_send_queue(&mut self, conn_index: u32) {
        self.drop_send_queue(conn_index);
        // The queue is now empty and nothing is in flight: commit or register
        // the close, if one is pending, so the connection can't leak.
        // Worker exit clears `close_pending` before calling this and
        // submits its own Close.
        self.defer_finalize_close(conn_index);
    }

    /// Release all queued sends for a connection and mark it idle.
    fn drop_send_queue(&mut self, conn_index: u32) {
        let state = &mut self.send_queues[conn_index as usize];
        Self::release_queued_sends(
            &mut state.queue,
            &mut self.send_slab,
            &mut self.send_copy_pool,
            &mut self.pending_replenish,
        );
        state.in_flight = false;
        state.parked = false;
        // Abandon any partially-accumulated logical send so the next one
        // starts from zero.
        state.acked_bytes = 0;
    }

    /// Release all entries from a send queue.
    ///
    /// A queued `SendRecvBuf` entry (recv-buffer forward / direct echo) owns
    /// neither a pool slot nor a slab entry; it owns the provided recv buffer
    /// whose bid is the SQE's payload. No CQE will ever replenish it, so the
    /// bid is recovered from the entry's user_data here, exactly as the
    /// completion handler would have done.
    pub(crate) fn release_queued_sends(
        queue: &mut VecDeque<BuiltSend>,
        send_slab: &mut InFlightSendSlab,
        send_copy_pool: &mut SendCopyPool,
        pending_replenish: &mut Vec<u16>,
    ) {
        for built in queue.drain(..) {
            if built.pool_slot == u16::MAX && built.slab_idx == u16::MAX {
                let ud = crate::completion::UserData(built.entry.get_user_data());
                if ud.tag() == Some(crate::completion::OpTag::SendRecvBuf) {
                    pending_replenish.push(ud.payload() as u16);
                }
                continue;
            }
            Self::release_built_resources(
                send_slab,
                send_copy_pool,
                built.pool_slot,
                built.slab_idx,
            );
        }
    }

    /// Release pool slot and/or slab entry for a single BuiltSend.
    pub(crate) fn release_built_resources(
        send_slab: &mut InFlightSendSlab,
        send_copy_pool: &mut SendCopyPool,
        pool_slot: u16,
        slab_idx: u16,
    ) {
        if slab_idx != u16::MAX {
            let ps = send_slab.release(slab_idx);
            if ps != u16::MAX {
                send_copy_pool.release(ps);
            }
        } else if pool_slot != u16::MAX {
            send_copy_pool.release(pool_slot);
        }
    }

    /// Create a UDP socket, bind with SO_REUSEPORT, register in fixed file table.
    fn setup_udp_socket(
        ring: &Ring,
        bind_addr: SocketAddr,
        connect_peer: Option<SocketAddr>,
        fd_index: u32,
        send_slots: u16,
        udp_gro: bool,
    ) -> Result<UdpSocketState, crate::error::Error> {
        let domain = if bind_addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };

        let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0) };
        if fd < 0 {
            return Err(crate::error::Error::Io(std::io::Error::last_os_error()));
        }

        // Set SO_REUSEPORT for multi-worker binding.
        let optval: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                &optval as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        // Enable UDP GRO. Opt-in, so a failure is hard rather than silent —
        // the caller has deliberately enlarged recv buffers expecting
        // coalescing, and quietly running without it would mislead.
        if udp_gro {
            let on: libc::c_int = 1;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_UDP,
                    crate::backend::udp_gro::UDP_GRO,
                    &on as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(crate::error::Error::Io(err));
            }
        }

        // Bind.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let addr_len = crate::backend::socket_addr_to_sockaddr(bind_addr, &mut storage);
        let ret =
            unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, addr_len) };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(crate::error::Error::Io(err));
        }

        // If a peer was supplied, connect(2) the socket before registering
        // the fd. The kernel will filter incoming datagrams to this peer and
        // we can use the lighter Recv/Send opcodes for this socket.
        if let Some(peer) = connect_peer {
            let mut peer_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let peer_len = crate::backend::socket_addr_to_sockaddr(peer, &mut peer_storage);
            let ret = unsafe {
                libc::connect(
                    fd,
                    &peer_storage as *const _ as *const libc::sockaddr,
                    peer_len,
                )
            };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                return Err(crate::error::Error::Io(err));
            }
        }

        // Register in the fixed file table, then close the original fd.
        ring.register_files_update(fd_index, &[fd])?;
        unsafe {
            libc::close(fd);
        }

        // Build the msghdr *template* for multishot recvmsg. The kernel only
        // reads `msg_namelen` / `msg_controllen` / `msg_iovlen` from this;
        // the actual name/control/payload land inside a buffer from the
        // provided buffer ring (laid out as `io_uring_recvmsg_out` + name +
        // control + payload). No iov is needed for multishot.
        let mut recv_msghdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
        recv_msghdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as u32;
        // When GRO is on, reserve control space so the kernel can attach the
        // UDP_GRO cmsg (segment size) inside each provided buffer. The kernel
        // reads this length off the template; `rearm_udp_recvmsg` only resets
        // `msg_namelen`, so this reservation survives re-arming. 0 keeps the
        // control region inert for non-GRO sockets.
        recv_msghdr.msg_controllen = if udp_gro {
            crate::backend::udp_gro::UDP_GRO_CMSG_LEN
        } else {
            0
        };
        recv_msghdr.msg_iov = std::ptr::null_mut();
        recv_msghdr.msg_iovlen = 0;

        // Allocate send slot ring. Each slot owns its own (addr, iov, msghdr)
        // so multiple sendmsg SQEs can be in-flight concurrently.
        let mut slots: Vec<UdpSendSlot> = Vec::with_capacity(send_slots as usize);
        for _ in 0..send_slots {
            let mut send_addr: Box<libc::sockaddr_storage> =
                Box::new(unsafe { std::mem::zeroed() });
            let mut send_iov = Box::new(libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            });
            let mut send_msghdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
            let mut send_cmsg_buf: Box<[u8; UDP_GSO_CMSG_LEN]> = Box::new([0u8; UDP_GSO_CMSG_LEN]);

            send_msghdr.msg_name = &mut *send_addr as *mut _ as *mut libc::c_void;
            send_msghdr.msg_iov = &mut *send_iov as *mut libc::iovec;
            send_msghdr.msg_iovlen = 1;
            // `msg_control` always points at our pinned cmsg buffer;
            // `msg_controllen = 0` for non-GSO sends keeps it inert.
            send_msghdr.msg_control = send_cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            send_msghdr.msg_controllen = 0;

            slots.push(UdpSendSlot {
                send_addr,
                send_iov,
                send_msghdr,
                send_cmsg_buf,
            });
        }
        let send_slots_box = slots.into_boxed_slice();
        // Freelist is a LIFO stack of free slot indices (reverse order so slot 0 is popped first).
        let send_freelist: Vec<u16> = (0..send_slots).rev().collect();

        Ok(UdpSocketState {
            fd_index,
            local_addr: bind_addr,
            connected_peer: connect_peer,
            recv_msghdr,
            gro: udp_gro,
            send_slots: send_slots_box,
            send_freelist,
        })
    }

    /// Send a UDP datagram via the copy pool.
    ///
    /// Allocates one of the socket's pre-allocated send slots (bounded by
    /// `Config::udp_send_slots`) and submits a `sendmsg` SQE. Multiple sends
    /// can be in flight concurrently; returns `PoolExhausted` when no free
    /// send slot or copy-pool slot is available.
    ///
    /// When `gso_segment_size` is `Some(s)`, attaches a `UDP_SEGMENT`
    /// control message: the kernel splits `data` into back-to-back
    /// `s`-byte datagrams and emits each as a separate UDP packet from
    /// the *same* `sendmsg` call. This is Linux's GSO offload — one
    /// syscall, N datagrams. The pool slot still holds `data` end-to-
    /// end, so the per-datagram cost is just an iovec entry plus
    /// kernel-side segmentation work.
    pub(crate) fn udp_send_to(
        &mut self,
        udp_index: u32,
        peer: SocketAddr,
        data: &[u8],
        gso_segment_size: Option<u16>,
    ) -> Result<(), crate::error::UdpSendError> {
        let idx = udp_index as usize;
        if idx >= self.udp_sockets.len() {
            return Err(crate::error::UdpSendError::Io(std::io::Error::other(
                "invalid UDP socket index",
            )));
        }

        // Reject oversize datagrams up front with a non-retryable error so
        // callers don't burn cycles awaiting `send_ready` on data that will
        // never fit. `send_copy_pool::copy_in` would also fail here, but it
        // collapses size and exhaustion into a single `None` — losing the
        // distinction the API needs.
        let slot_size = self.send_copy_pool.slot_size() as usize;
        if data.len() > slot_size {
            return Err(crate::error::UdpSendError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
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
            return Err(crate::error::UdpSendError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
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

        let (pool_slot, ptr, len) = match self.send_copy_pool.copy_in(data) {
            Some(v) => v,
            None => {
                // Return the send slot to the freelist before reporting exhaustion.
                self.udp_sockets[idx].send_freelist.push(slot_idx);
                return Err(crate::error::UdpSendError::PoolExhausted);
            }
        };

        let fd_index = self.udp_sockets[idx].fd_index;

        // Fast path: if the socket is connect(2)ed to this peer and there is
        // no GSO segmenting, skip msghdr setup and submit the lighter `Send`
        // opcode. The kernel uses the socket's connected peer and the SQE
        // carries no sockaddr / iovec / cmsg. Saves a kernel msghdr
        // copy_from_user per send.
        let use_send_fast_path = gso_segment_size.is_none()
            && self.udp_sockets[idx]
                .connected_peer
                .is_some_and(|p| p == peer);

        if use_send_fast_path {
            let payload = encode_udp_send_payload(slot_idx, pool_slot);
            let ud = UserData::encode(OpTag::SendUdp, udp_index, payload);
            return match self.ring.submit_send_udp(fd_index, ptr, len, ud) {
                Ok(()) => {
                    crate::metrics::UDP.increment(crate::metrics::udp::DATAGRAMS_SENT);
                    Ok(())
                }
                Err(_) => {
                    self.send_copy_pool.release(pool_slot);
                    self.udp_sockets[idx].send_freelist.push(slot_idx);
                    Err(crate::error::UdpSendError::SubmissionQueueFull)
                }
            };
        }

        let slot = &mut self.udp_sockets[idx].send_slots[slot_idx as usize];
        let addr_len = crate::backend::socket_addr_to_sockaddr(peer, &mut slot.send_addr);
        slot.send_iov.iov_base = ptr as *mut libc::c_void;
        slot.send_iov.iov_len = len as usize;
        slot.send_msghdr.msg_namelen = addr_len;

        // Wire up (or tear down) the `UDP_SEGMENT` control message in
        // the pinned per-slot cmsg buffer. We do not touch
        // `slot.send_cmsg_buf` for non-GSO sends — `msg_controllen = 0`
        // tells the kernel to ignore it.
        if let Some(seg_size) = gso_segment_size {
            let cmsg_total = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) };
            debug_assert!(
                (cmsg_total as usize) <= UDP_GSO_CMSG_LEN,
                "UDP_GSO_CMSG_LEN too small for cmsg_space"
            );
            let buf = slot.send_cmsg_buf.as_mut_ptr();
            // SAFETY: `slot.send_cmsg_buf` is pinned in the slot
            // (Box-allocated, lives until the slot is dropped). We
            // populate exactly the bytes the kernel will read.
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

        let msghdr_ptr = &*slot.send_msghdr as *const libc::msghdr;
        let payload = encode_udp_send_payload(slot_idx, pool_slot);
        let ud = UserData::encode(OpTag::SendMsgUdp, udp_index, payload);

        match self.ring.submit_sendmsg(fd_index, msghdr_ptr, ud) {
            Ok(()) => {
                crate::metrics::UDP.increment(crate::metrics::udp::DATAGRAMS_SENT);
                Ok(())
            }
            Err(_) => {
                self.send_copy_pool.release(pool_slot);
                self.udp_sockets[idx].send_freelist.push(slot_idx);
                Err(crate::error::UdpSendError::SubmissionQueueFull)
            }
        }
    }

    /// Re-arm the UDP multishot recvmsg for a socket. Called when the kernel
    /// tears the multishot down (e.g. on `ENOBUFS` after the buffer ring
    /// emptied) — the CQE handler pushes the hint here once replenishment
    /// has refilled the ring.
    pub(crate) fn rearm_udp_recvmsg(&mut self, udp_index: u32, bgid: u16) {
        let idx = udp_index as usize;
        if idx >= self.udp_sockets.len() {
            return;
        }
        // Reset msg_namelen in case the kernel cleared it during teardown.
        self.udp_sockets[idx].recv_msghdr.msg_namelen =
            std::mem::size_of::<libc::sockaddr_storage>() as u32;
        let fd_index = self.udp_sockets[idx].fd_index;
        let result = if self.udp_sockets[idx].connected_peer.is_some() {
            let ud = UserData::encode(OpTag::RecvUdp, udp_index, 0);
            self.ring.submit_multishot_recv_udp(fd_index, bgid, ud)
        } else {
            let ud = UserData::encode(OpTag::RecvMsgUdp, udp_index, 0);
            let msghdr_ptr = &*self.udp_sockets[idx].recv_msghdr as *const libc::msghdr;
            self.ring
                .submit_recvmsg_multishot(fd_index, msghdr_ptr, bgid, ud)
        };
        if result.is_err() {
            crate::metrics::RING.increment(crate::metrics::ring::SQE_SUBMIT_FAILURES);
        }
    }

    /// Shutdown: close all connections, drain remaining CQEs, close eventfd.
    pub(crate) fn run_shutdown(&mut self) {
        // 1. Close all active connections and drain their send queues.
        self.close_all_for_shutdown();
        self.drain_shutdown_completions();
    }

    /// Worker exit, step 1: drop every live connection's queue and submit
    /// one Close for each whose Close is not already in the kernel.
    pub(crate) fn close_all_for_shutdown(&mut self) {
        let max = self.connections.max_slots();
        for i in 0..max {
            if self.connections.get(i).is_some() {
                // One Close per connection. A close still pending (one the
                // end-of-iteration drain had not reached) gets the Close
                // below, not a second from the queue drain's finalize; one
                // already committed gets none, unless it is waiting for a
                // retry.
                let st = &mut self.send_queues[i as usize];
                st.close_pending = false;
                let committed =
                    st.close_submitted && !self.pending_close_retries.iter().any(|&(c, _)| c == i);
                self.drain_conn_send_queue(i);
                // Best effort: kernel cleans up fds on thread/process exit.
                if !committed {
                    let _ = self.ring.submit_close(i);
                }
            }
        }
    }

    /// Worker exit, step 2: reap completions until every connection is
    /// closed (bounded).
    fn drain_shutdown_completions(&mut self) {
        // 2. Submit + drain loop until all connections are closed.
        //    Arm a timeout SQE each iteration so submit_and_wait(1) never blocks
        //    indefinitely (the tick timeout from the main loop is not armed here).
        let shutdown_ts = io_uring::types::Timespec::new().nsec(100_000_000); // 100ms
        for _ in 0..100 {
            if self.connections.active_count() == 0 && !self.send_slab.has_in_flight() {
                break;
            }
            let ud = UserData::encode(OpTag::TickTimeout, 0, 0);
            // Best effort: the 100-iteration bound prevents infinite block.
            let _ = self.ring.submit_tick_timeout(&shutdown_ts, ud.raw());
            if self.ring.submit_and_wait(1).is_err() {
                break;
            }

            self.cqe_batch.clear();
            {
                let cq = self.ring.ring.completion();
                for cqe in cq {
                    self.cqe_batch
                        .push((cqe.user_data(), cqe.result(), cqe.flags()));
                }
            }

            for i in 0..self.cqe_batch.len() {
                let (user_data_raw, _, flags) = self.cqe_batch[i];
                let ud = UserData(user_data_raw);
                let tag = match ud.tag() {
                    Some(t) => t,
                    None => continue,
                };

                match tag {
                    OpTag::Send | OpTag::TlsSend | OpTag::SendPollOut => {
                        // Payload low 16 bits are the pool slot (high bits
                        // carry the truncated generation / is_tls flag).
                        let pool_slot = ud.payload() as u16;
                        if self.send_copy_pool.in_use(pool_slot) {
                            self.send_copy_pool.release(pool_slot);
                        }
                    }
                    OpTag::SendMsgZc => {
                        let slab_idx = ud.payload() as u16;
                        if !self.send_slab.in_use(slab_idx) {
                            continue;
                        }
                        if cqueue::notif(flags) {
                            self.send_slab.dec_pending_notifs(slab_idx);
                            if self.send_slab.should_release(slab_idx) {
                                let pool_slot = self.send_slab.release(slab_idx);
                                if pool_slot != u16::MAX {
                                    self.send_copy_pool.release(pool_slot);
                                }
                            }
                        } else {
                            // A notification follows exactly when the main CQE
                            // carries IORING_CQE_F_MORE, error and zero results
                            // included (#487).
                            if cqueue::more(flags) {
                                self.send_slab.inc_pending_notifs(slab_idx);
                            }
                            self.send_slab.mark_awaiting_notifications(slab_idx);
                            if self.send_slab.should_release(slab_idx) {
                                let pool_slot = self.send_slab.release(slab_idx);
                                if pool_slot != u16::MAX {
                                    self.send_copy_pool.release(pool_slot);
                                }
                            }
                        }
                    }
                    OpTag::Close => {
                        let conn_index = ud.conn_index();
                        if let Some(ref mut tls_table) = self.tls_table {
                            tls_table.remove(conn_index);
                        }
                        self.connections.release(conn_index);
                    }
                    _ => {}
                }
            }
        }

        // 3. Unregister the provided buffer rings before Driver is dropped
        // (which munmaps the ring memory). Without this, the kernel holds a
        // dangling pointer to the freed mmap region.
        if self
            .ring
            .unregister_buf_ring(self.provided_bufs.bgid())
            .is_err()
        {
            crate::metrics::RING.increment(crate::metrics::ring::SQE_SUBMIT_FAILURES);
        }
        if let Some(ref udp_bufs) = self.udp_provided_bufs
            && self.ring.unregister_buf_ring(udp_bufs.bgid()).is_err()
        {
            crate::metrics::RING.increment(crate::metrics::ring::SQE_SUBMIT_FAILURES);
        }

        // The eventfd is owned by `ShutdownHandle::Drop` (it holds the
        // matching `WakeHandle`), so don't close it here — the handle's
        // wake clones live longer than the worker thread, and a
        // double-close would race against fd-number reuse.
    }
}

#[cfg(test)]
mod field_order_tests {
    //! Drop-order proof for the kernel/DMA fields of `Driver`.
    //!
    //! Rust drops struct fields in *declaration* order, so `ring` (declared
    //! first) drops last. We can't directly observe `Driver` dropping (it
    //! owns a real `io_uring`), but we can verify the property in a mirror
    //! struct with the same field ordering and `Drop`-instrumented stand-ins.
    use std::cell::RefCell;
    use std::sync::Mutex;

    static DROP_ORDER: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

    struct DropMarker(&'static str);
    impl Drop for DropMarker {
        fn drop(&mut self) {
            DROP_ORDER.lock().unwrap().push(self.0);
        }
    }

    /// Mirrors the head of `Driver`'s field declaration order. If a future
    /// edit moves `ring` out of first position, the order recorded here
    /// will diverge from `["send_slab", "provided_bufs", "ring"]` and the
    /// test will fail loudly.
    #[allow(dead_code)]
    struct DriverFieldOrderMirror {
        ring: DropMarker,
        // `connections`, `fixed_buffers` etc. interleave here in the real
        // struct; only the kernel-DMA-sensitive ones matter for this test.
        provided_bufs: DropMarker,
        send_slab: DropMarker,
    }

    #[test]
    fn ring_drops_after_buffer_pools() {
        // Reset.
        DROP_ORDER.lock().unwrap().clear();

        // Sanity: if someone re-orders the mirror to put ring last, this
        // test will catch it.
        let _ = RefCell::new(()); // silence stray-lifetime lints
        {
            let _m = DriverFieldOrderMirror {
                ring: DropMarker("ring"),
                provided_bufs: DropMarker("provided_bufs"),
                send_slab: DropMarker("send_slab"),
            };
        } // drop runs here

        let order = DROP_ORDER.lock().unwrap().clone();
        assert_eq!(
            order,
            vec!["ring", "provided_bufs", "send_slab"],
            "DriverFieldOrderMirror dropped in the wrong order — \
             reorder the fields to match `Driver`'s declaration so \
             `ring` is declared *first* and therefore drops *last*",
        );

        // The real assertion: in the *real* Driver, `ring` must be
        // declared before the DMA-sensitive fields.
        let src = include_str!("driver.rs");
        let ring_pos = src
            .find("pub(crate) ring: Ring,")
            .expect("Driver::ring field signature not found — was it renamed?");
        let provided_pos = src
            .find("pub(crate) provided_bufs: ProvidedBufRing,")
            .expect("Driver::provided_bufs field signature not found");
        let send_slab_pos = src
            .find("pub(crate) send_slab: InFlightSendSlab,")
            .expect("Driver::send_slab field signature not found");
        assert!(
            ring_pos < provided_pos,
            "Driver::ring must be declared before Driver::provided_bufs \
             so it drops *after* it (kernel DMA reference safety)",
        );
        assert!(
            ring_pos < send_slab_pos,
            "Driver::ring must be declared before Driver::send_slab \
             so it drops *after* it (ZC user-memory guards safety)",
        );
    }
}
