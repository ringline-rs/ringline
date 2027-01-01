//! ringline runtime metrics.
//!
//! Per-worker counters for connections, bytes, ring utilization, and pool
//! exhaustion. Automatically exposed via Prometheus when registered with
//! the admin server.

use metriken::{Gauge, ShardedCounterGroup, metric};

// ── Sharded counter groups ──────────────────────────────────────

#[metric(
    name = "ringline/connections",
    description = "Connection lifecycle counters"
)]
pub static CONNECTIONS: ShardedCounterGroup = ShardedCounterGroup::new(9);

#[metric(name = "ringline/bytes", description = "Byte transfer counters")]
pub static BYTES: ShardedCounterGroup = ShardedCounterGroup::new(2);

#[metric(name = "ringline/ring", description = "Ring utilization counters")]
pub static RING: ShardedCounterGroup = ShardedCounterGroup::new(ring::COUNT);

#[metric(name = "ringline/pool", description = "Pool exhaustion counters")]
pub static POOL: ShardedCounterGroup = ShardedCounterGroup::new(8);

#[metric(
    name = "ringline/recv_ring",
    description = "TCP receive: bytes copied into receive storage"
)]
pub static RECV_RING: ShardedCounterGroup = ShardedCounterGroup::new(recv_ring::COUNT);

/// Direct receives into a plaintext connection's accumulator, or into a TLS
/// connection's ciphertext buffer.
#[metric(
    name = "ringline/recv_direct",
    description = "Direct receives into connection accumulators and TLS ciphertext buffers: armed, sized for a known length, bytes, stale, pooled buffers reused and allocated"
)]
pub static RECV_DIRECT: ShardedCounterGroup = ShardedCounterGroup::new(recv_direct::COUNT);

#[metric(name = "ringline/udp", description = "UDP counters")]
pub static UDP: ShardedCounterGroup = ShardedCounterGroup::new(5);

/// Receive arrival log lookups and merges (`docs/recv-arrival-times-design.md`).
#[metric(
    name = "ringline/recv_arrival",
    description = "Receive arrival log: lookups outside the log, and entries merged at the cap"
)]
pub static RECV_ARRIVAL: ShardedCounterGroup = ShardedCounterGroup::new(recv_arrival::COUNT);

/// io_uring: what holds the send pool when a TLS zero-copy run is checked
/// against the half-pool rule. See [`tls_zc_pool`].
#[metric(
    name = "ringline/tls_zc_pool",
    description = "TLS zero-copy runs checked against the half-pool rule, refusals, and the send-pool slots held at each check"
)]
pub static TLS_ZC_POOL: ShardedCounterGroup = ShardedCounterGroup::new(tls_zc_pool::COUNT);

/// Bounded sends (`send_admitted`, `send_backpressured`) in the worker's
/// send-pool admission FIFO: how many waited and for how long, and samples
/// of the pool and the FIFO taken once a millisecond. See
/// [`send_admission`].
#[metric(
    name = "ringline/send_admission",
    description = "Bounded sends admitted and waited, nanoseconds waited, and per-millisecond samples of send-pool slots in use and of connections waiting for admission"
)]
pub static SEND_ADMISSION: ShardedCounterGroup = ShardedCounterGroup::new(send_admission::COUNT);

// ── Gauge (not sharded) ─────────────────────────────────────────

/// Established connections, accepted or outbound, not yet torn down.
///
/// Incremented where `ConnectionState::established` is set (a plaintext
/// accept or connect; a TLS handshake completing) and decremented at
/// teardown only for a connection that was established, so a failed connect
/// or handshake moves it neither way. Same rule on both backends. A
/// connection still open when its worker exits is decremented as the worker
/// closes it; on io_uring a connection whose Close has not completed when
/// the worker's 10 s shutdown bound runs out is not: one holding a zero-copy
/// entry whose notification has not landed (#607), or one whose Close the
/// ring refused on every pass of the exit drain (#787).
#[metric(
    name = "ringline/connections/active",
    description = "Established connections not yet torn down"
)]
pub static CONNECTIONS_ACTIVE: Gauge = Gauge::new();

/// io_uring: what the ring refused and a worker is waiting to retry, summed
/// over workers: stream sends and receive arms on retry lists, hangup polls,
/// UDP re-arms, merged accept arms,
/// fs, direct I/O and NVMe commands queued for a push,
/// and one per worker whose last submit left SQEs queued (refused, or only
/// some submitted). Nonzero while the kernel refuses submissions; each worker withdraws its share when it exits.
/// The portable driver on io_uring (`ringline_uring_backend`) counts every
/// operation waiting in its backend's overflow queue for room in the
/// submission queue, and one while a submit left SQEs queued (refused, or
/// only some submitted); it is published after each wait, poll and flush of the backend.
#[metric(
    name = "ringline/ring/push_retries_pending",
    description = "Submissions the ring refused, waiting to be retried"
)]
pub static RING_PUSH_RETRIES_PENDING: Gauge = Gauge::new();

/// io_uring: which guard-only sends from one registered region name the
/// region's buffer, for a region not shown to be in base pages only, set
/// when the fixed-buffer send probe runs
/// (`docs/fixed-buffer-sends.md`): 0 none (the probe has not run, or did
/// not pass), 1 a send of one guard, 2 sends of one guard and of several.
#[metric(
    name = "ringline/ring/fixed_buffer_sends",
    description = "Guard-only sends from a region not in base pages that name its buffer: 0 none, 1 one guard, 2 one or several"
)]
pub static FIXED_BUFFER_SENDS: Gauge = Gauge::new();

/// io_uring: as `ringline/ring/fixed_buffer_sends`, for a region whose
/// registration showed it to be in base pages only
/// (`docs/fixed-buffer-sends.md`).
#[metric(
    name = "ringline/ring/fixed_buffer_sends_base_pages",
    description = "Guard-only sends from a region in base pages that name its buffer: 0 none, 1 one guard, 2 one or several"
)]
pub static FIXED_BUFFER_SENDS_BASE_PAGES: Gauge = Gauge::new();

// ── Index constants ─────────────────────────────────────────────

/// Counter slot indices for connection metrics.
pub mod conn {
    /// Inbound connections that became established: a plaintext accept, or a
    /// TLS handshake that completed. Outbound connections are not counted.
    pub const ACCEPTED: usize = 0;
    /// Teardowns of established connections, accepted or outbound. A failed
    /// connect or TLS handshake is not a close; a connection still open when
    /// its worker exits is counted as the worker closes it, with the same
    /// io_uring exception as the gauge. Same rule on both backends;
    /// `CONNECTIONS_ACTIVE` decrements under the same conditions.
    pub const CLOSED: usize = 1;
    /// Accepted connections closed before reaching a handler because the
    /// worker's connection table was full (`ConfigBuilder::max_connections`).
    pub const ACCEPT_TABLE_FULL: usize = 2;
    /// Accepted connections closed before reaching a handler because the
    /// worker could not register the socket (the io_uring fixed-file table,
    /// or the mio poll). In a `ringline_uring_backend` build, this includes
    /// a socket the worker's fixed file table had no free entry for.
    pub const ACCEPT_REGISTER_FAILED: usize = 3;
    /// The acceptor thread found every live worker's accept queue full
    /// (`ConfigBuilder::accept_queue_capacity`) and held a connection until
    /// one had room. Counted when the wait starts and once per 100 ms of it, so
    /// a wait that does not end counts 10 per second. While it waits,
    /// connections stay in the kernel's listen queue.
    pub const ACCEPT_QUEUE_FULL: usize = 4;
    /// A `shutdown_write` whose `shutdown(SHUT_WR)` failed at the socket:
    /// the Shutdown SQE's CQE on io_uring, the call's result on mio. Usually
    /// `ENOTCONN`: the socket is already in `TCP_CLOSE`, after a reset or a
    /// retransmission timeout.
    /// Nothing else changes: the write half stays `Shutdown`, and on
    /// io_uring the Close it held goes ahead.
    pub const SHUTDOWN_FAILED: usize = 5;
    /// An `accept` on the acceptor thread, or a worker's multishot accept in
    /// merged accept mode, or the reaper's `accept` on a stopped merged
    /// worker's socket (the thread `rl-reap`, which closes what reaches it),
    /// failed with an error that does not end the listener and is not
    /// retried at once (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`, or an errno
    /// ringline does not classify). The acceptor waits 10 ms and accepts
    /// again; the worker re-arms the accept after 10 ms; the reaper leaves
    /// that socket out of its poll for 10 ms.
    pub const ACCEPT_ERROR_BACKOFF: usize = 6;
    /// An acceptor thread stopped because its listening socket can no longer
    /// accept (`EBADF`, `ENOTSOCK`, `EINVAL` outside shutdown). Its listener
    /// accepts nothing afterwards; the error is also logged at `error`. In
    /// merged accept mode, a worker's multishot accept on one listener
    /// stopped outside shutdown for the same errors or `ECANCELED`; that
    /// worker accepts nothing more on that listener, and nothing is logged.
    pub const ACCEPTOR_STOPPED: usize = 7;
    /// TLS connections, inbound or outbound, closed because their handshake
    /// had not completed within `ConfigBuilder::tls_handshake_timeout`.
    pub const TLS_HANDSHAKE_TIMEOUT: usize = 8;
}

/// io_uring driver only: completions processed, split by `OpTag`. The
/// portable driver on io_uring (`ringline_uring_backend`) has no `OpTag`:
/// its operations are the backend's, and it counts its completions only in
/// `ring/cqe_processed`.
///
/// `ring/cqe_processed` is a single total, and every mechanism question about
/// per-operation cost reduces to *which* completions. A 64-byte echo costs
/// ~2.0 completions at full spread and ~0.44 concentrated, and that total is
/// consistent with recv batching, send coalescing, or both moving together —
/// the aggregate cannot distinguish them, and a measured ratio built from it
/// conflates causes.
///
/// Slot index is the `OpTag` discriminant, so the array is sized to the largest
/// one and the discriminants the enum skips are unused slots. That wastes those
/// slots and keeps the increment a plain cast with no lookup table to fall out
/// of step with the enum.
#[metric(
    name = "ringline/cqe_by_tag",
    description = "Completions processed, by operation tag"
)]
pub static CQE_BY_TAG: ShardedCounterGroup = ShardedCounterGroup::new(cqe_tag::COUNT);

/// Counter slot indices for byte metrics.
pub mod bytes {
    pub const RECEIVED: usize = 0;
    pub const SENT: usize = 1;
}

/// Counter slot indices for ring utilization metrics.
pub mod ring {
    /// io_uring: completions processed. The portable driver on io_uring
    /// (`ringline_uring_backend`) counts every completion it reaps from the
    /// ring, its wake read and the polls, cancels, peeks, descriptor installs and
    /// disconnects it submits for itself included.
    pub const CQE_PROCESSED: usize = 0;
    /// An SQE push the ring refused: the submit that frees room returned an
    /// error (`EAGAIN` when the kernel could not allocate a request), or the
    /// SQ was still full after it. Sends and receive arms retry a
    /// refused push (#830), so each retry that is refused again counts once
    /// more. Also counts a provided-buffer-ring
    /// unregistration that failed at worker exit.
    pub const SQE_SUBMIT_FAILURES: usize = 1;
    /// io_uring driver only: a `Close` push the ring refused. The portable
    /// driver on io_uring (`ringline_uring_backend`) closes a connection by
    /// removing its socket from the ring's fixed file table and submits no
    /// `Close`, so it never counts this.
    pub const CLOSE_SUBMIT_FAILURES: usize = 2;
    /// io_uring driver only: a receive arm, hangup poll or hangup peek the
    /// ring refused. The backend of the portable driver on io_uring
    /// (`ringline_uring_backend`) queues a refused push and pushes it again
    /// before the next enter (`ringline/ring/push_retries_pending`), so it
    /// never counts this.
    pub const RECV_ARM_FAILURES: usize = 3;
    /// A CQE arrived with an `OpTag` that `OpTag::from_u8` doesn't
    /// recognise. Indicates either a corrupted user_data or a future
    /// reorder of the `OpTag` enum that left a stale value in flight. The
    /// portable driver on io_uring (`ringline_uring_backend`) counts a
    /// completion whose tag its backend did not set.
    pub const CQE_UNKNOWN_TAG: usize = 4;
    /// io_uring driver only: a `Shutdown` CQE arrived for a connection slot
    /// whose generation had
    /// already moved on — the FIN was executed against the slot's *next*
    /// occupant. `try_finalize_close` now holds the `Close` that frees the slot
    /// until the `Shutdown` CQE lands, so this should stay at zero; a nonzero
    /// value means that gate leaked (#518). The portable driver on io_uring
    /// (`ringline_uring_backend`) frees a connection's slot only after every
    /// shutdown on it has completed, and never counts this.
    pub const SHUTDOWN_STALE: usize = 5;
    /// io_uring: reaps that found completions waiting in the kernel's
    /// overflow list because the CQ was full. They are delivered on the next
    /// enter; the count says the CQ is too small for the load.
    pub const CQ_OVERFLOW: usize = 6;
    /// io_uring: completions the kernel dropped because it could not allocate
    /// an overflow entry. Each is an operation that never completes.
    pub const CQE_DROPPED: usize = 7;
    /// io_uring: enters that returned `EBADR`, the kernel's report that
    /// completions were dropped. The worker carries on.
    pub const CQE_DROPPED_REPORTED: usize = 8;
    /// io_uring: waits a worker set because something the ring refused was
    /// still owed after the retry drains (`ringline/ring/push_retries_pending`
    /// lists what counts). A UDP re-arm or merged accept arm due that
    /// iteration, or a hangup poll owed from the last one, counts once even
    /// when its next push succeeds. The worker
    /// blocks until a completion or the retry is due; the wait starts at
    /// 50 µs and doubles up to 10 ms. The portable driver on io_uring
    /// (`ringline_uring_backend`) counts each blocking wait that starts while
    /// operations wait in its backend's overflow queue for room in the
    /// submission queue, or while SQEs a submit left queued are owed; such a
    /// wait lasts at most 1 ms.
    pub const PUSH_RETRY_WAITS: usize = 9;
    /// io_uring: sends built as `SEND_ZC` or `SENDMSG_ZC` from a registered
    /// buffer (`ConfigBuilder::fixed_buffer_sends`), counted when built. A send that
    /// waits in the send queue and is dropped when its connection closes is
    /// counted but never submitted. A send the kernel returns short or refuses
    /// with `EAGAIN` is resent from plain iovecs and still counted once.
    pub const SEND_FIXED_BUFFER: usize = 10;
    /// io_uring (and the portable driver on io_uring): times a worker's task
    /// pass reached 64 KiB of sealed TLS records and flushed the ring before
    /// polling its next task. A flush with no SQE queued makes no system call
    /// and is still counted; the flush after the last task is not counted.
    pub const SUBMIT_MID_PASS: usize = 11;
    /// io_uring: coalesced runs of TLS ciphertext slots pushed as
    /// `SENDMSG_ZC` (`ConfigBuilder::tls_send_zc_threshold`), counted once
    /// per run when first pushed; the resubmission of a short send's rest
    /// is not counted.
    pub const TLS_SEND_ZC: usize = 12;
    /// io_uring: the runs counted in `TLS_SEND_ZC` that named the registered
    /// send pool (`ConfigBuilder::tls_send_zc_registered`), counted once
    /// per run when first pushed.
    pub const TLS_SEND_ZC_FIXED: usize = 13;
    pub const COUNT: usize = 14;
}

/// Slot indices for `RECV_RING`: copies in the receive path.
pub mod recv_ring {
    /// Bytes copied into receive storage, on both backends: appended to or
    /// merged in a connection's accumulator (with the bytes a reallocation
    /// moves) or prepended to it, and TLS plaintext the unbuffered engine stashes when the send path
    /// decrypts it. Ciphertext staged for TLS is not counted.
    pub const BYTES_COPIED: usize = 0;
    pub const COUNT: usize = 1;
}

/// Slot indices for `RECV_DIRECT`.
pub mod recv_direct {
    /// Direct receives submitted.
    pub const ARMED: usize = 0;
    /// Of those, receives armed after the parser returned a `NeedAtLeast` of
    /// at least `recv_direct_region`, into a buffer grown to hold the rest of
    /// the message.
    pub const KNOWN_LENGTH: usize = 1;
    /// Bytes the kernel wrote into accumulators and TLS ciphertext buffers.
    pub const BYTES: usize = 2;
    /// Completions whose connection had closed or whose slot was reused.
    pub const STALE: usize = 3;
    /// Buffers a direct connection borrowed for a large message that came
    /// from the worker's free buffers.
    pub const POOL_REUSED: usize = 4;
    /// Buffers a direct connection borrowed for a large message that were
    /// allocated because no free buffer fit.
    pub const POOL_ALLOCATED: usize = 5;
    /// Hangup peeks that found the peer's FIN or a socket error with no
    /// receive in flight and nothing buffered. A peer's FIN finishes the read
    /// half and closes nothing; a socket error closes the connection.
    pub const HANGUP: usize = 6;
    /// Of `ARMED`, receives armed with `IORING_RECVSEND_POLL_FIRST`, because
    /// the connection's previous receive left its socket empty.
    pub const POLL_FIRST: usize = 7;
    pub const COUNT: usize = 8;
}

/// Slot indices for `RECV_ARRIVAL`.
pub mod recv_arrival {
    /// A reader call whose range started below the oldest entry or ended
    /// past the newest end, which took the nearest entry's time, or that
    /// read an empty log, which gave no time. A call counts at most once.
    /// Bytes held out of stream order return wrong times without counting
    /// here.
    pub const CLAMPED: usize = 0;
    /// A push into a log at its 1024-entry cap, which merged the two oldest
    /// entries. The merged entry keeps the earlier time.
    pub const MERGED: usize = 1;
    pub const COUNT: usize = 2;
}

/// Slot indices for `TLS_ZC_POOL`. A run is checked when it is a coalesced
/// run of TLS ciphertext that would otherwise go out as `SENDMSG_ZC` (at
/// least `tls_send_zc_threshold` bytes, not Unix-domain, not at
/// `zero_copy_hold_cap`). The `*_AT_CHECK` sums are taken at every check
/// and the `*_AT_REFUSAL` sums at the checks the rule refused; divided by
/// `CHECKED` or `REFUSED` they give the mean slots held. The run's own slots
/// are counted in `USED_*`. A run whose push the ring refused is checked
/// again when the push is retried. Slots in use that are held neither by a
/// run in the send slab nor by a reservation are bytes queued on a
/// connection and not yet submitted (ciphertext on a TLS connection), the
/// slot of a single copying send in flight, the slot of a send slab entry
/// that is not a run (a `send_parts` with both copy and guard parts, which
/// holds it until the send completes or its notifications land), and slots
/// being filled.
pub mod tls_zc_pool {
    /// Runs checked against the half-pool rule.
    pub const CHECKED: usize = 0;
    /// Checked runs the rule sent with a copying `sendmsg`.
    pub const REFUSED: usize = 1;
    /// Sum of the pool's slots in use (reservations included) at each check.
    pub const USED_AT_CHECK: usize = 2;
    /// Sum of the slots held by zero-copy runs (in the kernel or waiting for
    /// their notifications) at each check.
    pub const ZC_AT_CHECK: usize = 3;
    /// The part of `ZC_AT_CHECK` held by runs whose operation completed and
    /// which wait only for notifications.
    pub const ZC_NOTIF_AT_CHECK: usize = 4;
    /// Sum of the slots held by copying runs at each check, in the kernel
    /// or waiting for room to resubmit.
    pub const COPY_RUN_AT_CHECK: usize = 5;
    /// `USED_AT_CHECK` at refusals only.
    pub const USED_AT_REFUSAL: usize = 6;
    /// `ZC_AT_CHECK` at refusals only.
    pub const ZC_AT_REFUSAL: usize = 7;
    /// `ZC_NOTIF_AT_CHECK` at refusals only.
    pub const ZC_NOTIF_AT_REFUSAL: usize = 8;
    /// `COPY_RUN_AT_CHECK` at refusals only.
    pub const COPY_RUN_AT_REFUSAL: usize = 9;
    /// Sum of the slots promised to reservations at each refusal.
    pub const RESERVED_AT_REFUSAL: usize = 10;
    /// Zero-copy runs whose operation completed, and the sum of nanoseconds
    /// from each one's first push to that completion.
    pub const ZC_OP_DONE: usize = 11;
    /// Sum of nanoseconds from each `ZC_OP_DONE` run's first push to its
    /// operation completion.
    pub const ZC_OP_NS: usize = 12;
    /// Zero-copy runs released after their last notification, and the sum of
    /// nanoseconds from each one's operation completion to that release.
    pub const ZC_RELEASED: usize = 13;
    /// Sum of nanoseconds from each `ZC_RELEASED` run's operation completion
    /// to its release.
    pub const ZC_NOTIF_NS: usize = 14;
    pub const COUNT: usize = 15;
}

/// Slot indices for `SEND_ADMISSION`. The first four count bounded sends
/// (`send_admitted`, `send_backpressured`; not `submit_batch_admitted`) on
/// both backends. The `SAMPLE*` and `*_SUM` slots are taken on both backends
/// once a millisecond of event-loop time per worker, checked once per
/// loop iteration, so a worker blocked in its wait takes no sample until it
/// wakes. Divided by `SAMPLES` they give the mean slots in use and the mean
/// connections waiting.
pub mod send_admission {
    /// Bounded sends, or pieces of a split send, admitted to the send pool,
    /// at the head of the FIFO or passing it.
    pub const ADMITTED: usize = 0;
    /// Of those, sends not admitted on their first poll.
    pub const WAITED: usize = 1;
    /// Sum of nanoseconds from each `WAITED` send's first poll to its
    /// admission.
    pub const WAIT_NS: usize = 2;
    /// Sum of the slots each `WAITED` send was admitted against.
    pub const WAITED_SLOTS: usize = 3;
    /// Samples taken.
    pub const SAMPLES: usize = 4;
    /// Sum of the pool's slots in use (reservations included) at each sample.
    pub const USED_SUM: usize = 5;
    /// Sum of the connections with a bounded send or sealed TLS output
    /// waiting in the FIFO at each sample.
    pub const WAITERS_SUM: usize = 6;
    /// Samples at which at least one connection was waiting.
    pub const SAMPLES_WAITING: usize = 7;
    pub const COUNT: usize = 8;
}

/// Slot indices for per-`OpTag` completion counters: the slot *is* the
/// discriminant.
pub mod cqe_tag {
    /// One past the largest `OpTag` discriminant (`CloseDrain = 42`).
    ///
    /// Deliberately not derived from the enum: `ShardedCounterGroup::new` needs
    /// a const, and there is no const way to ask an enum for its maximum
    /// discriminant. `count_covers_every_tag` in the tests below fails if a new
    /// tag is added above this, which is the case that would otherwise drop
    /// completions silently.
    pub const COUNT: usize = 43;
}

/// Counter slot indices for pool exhaustion metrics.
pub mod pool {
    pub const SEND_EXHAUSTED: usize = 0;
    pub const TIMER_EXHAUSTED: usize = 1;
    pub const BUFFER_RING_EMPTY: usize = 2;
    /// A stream send returned `-EAGAIN` from the kernel: the send buffer was
    /// full and ringline waits for room before sending the rest. This is
    /// ordinary backpressure, and a resubmit can count again. High counts
    /// mean the peer is consuming bytes more slowly than the producer
    /// generates them; tune `tcp_*_buffer_size` or apply application-level
    /// backpressure. Counted on io_uring, the portable driver on io_uring
    /// (`ringline_uring_backend`) included; not on `MioBackend`.
    pub const SEND_EAGAIN: usize = 3;
    /// A zero-copy send (`SendMsgZc`) returned `-ENOMEM`, and the rest of that
    /// send went out as plain `send`s. On Linux the usual cause is that the
    /// pages the send would pin do not fit under `RLIMIT_MEMLOCK`, which
    /// charges them from Linux 6.15; on a kernel that charges rings (Linux 6.14
    /// to 7.2, except 7.2.y from 7.2.11 and 6.18.y from 6.18.58) the rings are
    /// charged to the same limit. A process with `CAP_IPC_LOCK` in the initial
    /// user namespace is not charged. Sustained counts mean zero-copy sends are
    /// paying a failed submission and a copy: raise the memlock limit, or raise
    /// `send_zc_threshold`.
    pub const SEND_ZC_ENOMEM: usize = 4;
    /// A standalone task did not fit in the worker's slab of
    /// `ConfigBuilder::standalone_task_capacity` slots. `spawn` and
    /// `spawn_with_handle` return `WouldBlock`, and an `on_start` or
    /// `on_udp_bind` task is dropped.
    pub const STANDALONE_TASKS_EXHAUSTED: usize = 5;
    /// io_uring: a TLS connection closed without its close_notify. The send
    /// pool had no slot for the alert when the close was requested and still
    /// had none once the connection's own sends had drained; the
    /// close_notify deadline forced the close first; or the alert had to wait
    /// and could not be held, because the close output was over
    /// `handler::SEALED_CLOSE_EXEMPT` bytes and would have put the
    /// connection's or the worker's sealed output over its bound, or needed
    /// more slots than the pool has (`handler::hold_sealed`). The peer reads
    /// the stream as truncated (`eof_truncated`). `abort` also counts a
    /// retained alert it drops; that peer reads a reset. The alert needs one
    /// slot. A sustained count means the pool was full at the close drain;
    /// `ConfigBuilder::send_pool` sets its size.
    pub const CLOSE_NOTIFY_DROPPED: usize = 6;
    /// A connection's zero-copy send was copied by the kernel anyway: the
    /// notification of a send that sent bytes carried
    /// `IORING_NOTIF_USAGE_ZC_COPIED`, as every loopback send does, and as a
    /// NIC send submitted before an earlier one's notification arrived can
    /// (see `ConfigBuilder::zero_copy_copied_fallback`). Counted once per
    /// connection; from then on the connection's guard sends and TLS runs
    /// are copied into send-pool slots and sent without zero-copy (#842),
    /// unless `ConfigBuilder::zero_copy_copied_fallback(false)` keeps them
    /// zero-copy, which still counts the connection here. Counted on
    /// io_uring, the portable driver on io_uring (`ringline_uring_backend`)
    /// included.
    pub const SEND_ZC_COPIED: usize = 7;
}

/// Counter slot indices for UDP metrics.
pub mod udp {
    pub const DATAGRAMS_RECEIVED: usize = 0;
    pub const DATAGRAMS_SENT: usize = 1;
    pub const SEND_ERRORS: usize = 2;
    /// Datagrams dropped by the runtime because the per-socket recv queue
    /// reached `Config::udp_recv_queue_capacity`. Usually means the
    /// handler future has stopped consuming (panicked, returned early,
    /// or stalled). On io_uring this counts only when the capacity is below
    /// the ring size. Otherwise a stalled reader stops the socket reading
    /// (`pool::BUFFER_RING_EMPTY`), and the kernel drops what does not fit in
    /// the receive buffer, which this counter does not see.
    pub const DATAGRAMS_DROPPED: usize = 3;
    /// Receive errors that delayed the socket's next receive by
    /// `UDP_RECV_RETRY` (io_uring, and the portable driver on io_uring in a
    /// `ringline_uring_backend` build): an errno that is not a one-shot
    /// ICMP error, or an end that follows `MAX_DRAIN_ERRORS` ends in a row.
    pub const RECV_DELAYED: usize = 4;
}

/// Initialize per-entry metadata (labels) for all counter groups.
///
/// Call once at startup before metrics are scraped.
pub fn init_metadata() {
    RECV_DIRECT.insert_metadata(recv_direct::ARMED, "op".into(), "armed".into());
    RECV_DIRECT.insert_metadata(
        recv_direct::KNOWN_LENGTH,
        "op".into(),
        "known_length".into(),
    );
    RECV_DIRECT.insert_metadata(recv_direct::BYTES, "op".into(), "bytes".into());
    RECV_DIRECT.insert_metadata(recv_direct::STALE, "op".into(), "stale".into());
    RECV_DIRECT.insert_metadata(recv_direct::POOL_REUSED, "op".into(), "pool_reused".into());
    RECV_DIRECT.insert_metadata(
        recv_direct::POOL_ALLOCATED,
        "op".into(),
        "pool_allocated".into(),
    );
    RECV_DIRECT.insert_metadata(recv_direct::HANGUP, "op".into(), "hangup".into());
    RECV_DIRECT.insert_metadata(recv_direct::POLL_FIRST, "op".into(), "poll_first".into());
    RECV_RING.insert_metadata(recv_ring::BYTES_COPIED, "op".into(), "bytes_copied".into());
    CONNECTIONS.insert_metadata(conn::ACCEPTED, "op".into(), "accepted".into());
    CONNECTIONS.insert_metadata(conn::CLOSED, "op".into(), "closed".into());
    CONNECTIONS.insert_metadata(
        conn::ACCEPT_TABLE_FULL,
        "op".into(),
        "accept_table_full".into(),
    );
    CONNECTIONS.insert_metadata(
        conn::ACCEPT_REGISTER_FAILED,
        "op".into(),
        "accept_register_failed".into(),
    );
    CONNECTIONS.insert_metadata(
        conn::ACCEPT_QUEUE_FULL,
        "op".into(),
        "accept_queue_full".into(),
    );
    CONNECTIONS.insert_metadata(conn::SHUTDOWN_FAILED, "op".into(), "shutdown_failed".into());
    CONNECTIONS.insert_metadata(
        conn::ACCEPT_ERROR_BACKOFF,
        "op".into(),
        "accept_error_backoff".into(),
    );
    CONNECTIONS.insert_metadata(
        conn::ACCEPTOR_STOPPED,
        "op".into(),
        "acceptor_stopped".into(),
    );
    CONNECTIONS.insert_metadata(
        conn::TLS_HANDSHAKE_TIMEOUT,
        "op".into(),
        "tls_handshake_timeout".into(),
    );

    RECV_ARRIVAL.insert_metadata(recv_arrival::CLAMPED, "op".into(), "clamped".into());
    for (idx, name) in [
        (tls_zc_pool::CHECKED, "checked"),
        (tls_zc_pool::REFUSED, "refused"),
        (tls_zc_pool::USED_AT_CHECK, "used_at_check"),
        (tls_zc_pool::ZC_AT_CHECK, "zc_at_check"),
        (tls_zc_pool::ZC_NOTIF_AT_CHECK, "zc_notif_at_check"),
        (tls_zc_pool::COPY_RUN_AT_CHECK, "copy_run_at_check"),
        (tls_zc_pool::USED_AT_REFUSAL, "used_at_refusal"),
        (tls_zc_pool::ZC_AT_REFUSAL, "zc_at_refusal"),
        (tls_zc_pool::ZC_NOTIF_AT_REFUSAL, "zc_notif_at_refusal"),
        (tls_zc_pool::COPY_RUN_AT_REFUSAL, "copy_run_at_refusal"),
        (tls_zc_pool::RESERVED_AT_REFUSAL, "reserved_at_refusal"),
        (tls_zc_pool::ZC_OP_DONE, "zc_op_done"),
        (tls_zc_pool::ZC_OP_NS, "zc_op_ns"),
        (tls_zc_pool::ZC_RELEASED, "zc_released"),
        (tls_zc_pool::ZC_NOTIF_NS, "zc_notif_ns"),
    ] {
        TLS_ZC_POOL.insert_metadata(idx, "op".into(), name.into());
    }
    RECV_ARRIVAL.insert_metadata(recv_arrival::MERGED, "op".into(), "merged".into());
    for (idx, name) in [
        (send_admission::ADMITTED, "admitted"),
        (send_admission::WAITED, "waited"),
        (send_admission::WAIT_NS, "wait_ns"),
        (send_admission::WAITED_SLOTS, "waited_slots"),
        (send_admission::SAMPLES, "samples"),
        (send_admission::USED_SUM, "used_sum"),
        (send_admission::WAITERS_SUM, "waiters_sum"),
        (send_admission::SAMPLES_WAITING, "samples_waiting"),
    ] {
        SEND_ADMISSION.insert_metadata(idx, "op".into(), name.into());
    }

    BYTES.insert_metadata(bytes::RECEIVED, "op".into(), "received".into());
    BYTES.insert_metadata(bytes::SENT, "op".into(), "sent".into());

    RING.insert_metadata(ring::CQE_PROCESSED, "op".into(), "cqe_processed".into());
    RING.insert_metadata(
        ring::SQE_SUBMIT_FAILURES,
        "op".into(),
        "sqe_submit_failures".into(),
    );
    RING.insert_metadata(
        ring::CLOSE_SUBMIT_FAILURES,
        "op".into(),
        "close_submit_failures".into(),
    );
    RING.insert_metadata(
        ring::RECV_ARM_FAILURES,
        "op".into(),
        "recv_arm_failures".into(),
    );

    // Names come from `OpTag::as_str` rather than a table here, so a new tag
    // cannot be added with its counter left unlabelled. Slots the enum does not
    // use are never registered.
    for v in 0..=u8::MAX {
        if let Some(tag) = crate::completion::OpTag::from_u8(v) {
            let slot = v as usize;
            if slot < cqe_tag::COUNT {
                CQE_BY_TAG.insert_metadata(slot, "op".into(), tag.as_str().into());
            }
        }
    }
    RING.insert_metadata(ring::CQE_UNKNOWN_TAG, "op".into(), "cqe_unknown_tag".into());
    RING.insert_metadata(ring::SHUTDOWN_STALE, "op".into(), "shutdown_stale".into());
    RING.insert_metadata(ring::CQ_OVERFLOW, "op".into(), "cq_overflow".into());
    RING.insert_metadata(ring::CQE_DROPPED, "op".into(), "cqe_dropped".into());
    RING.insert_metadata(
        ring::CQE_DROPPED_REPORTED,
        "op".into(),
        "cqe_dropped_reported".into(),
    );
    RING.insert_metadata(
        ring::PUSH_RETRY_WAITS,
        "op".into(),
        "push_retry_waits".into(),
    );
    RING.insert_metadata(
        ring::SEND_FIXED_BUFFER,
        "op".into(),
        "send_fixed_buffer".into(),
    );
    RING.insert_metadata(ring::SUBMIT_MID_PASS, "op".into(), "submit_mid_pass".into());
    RING.insert_metadata(ring::TLS_SEND_ZC, "op".into(), "tls_send_zc".into());
    RING.insert_metadata(
        ring::TLS_SEND_ZC_FIXED,
        "op".into(),
        "tls_send_zc_fixed".into(),
    );

    POOL.insert_metadata(pool::SEND_EXHAUSTED, "op".into(), "send_exhausted".into());
    POOL.insert_metadata(pool::TIMER_EXHAUSTED, "op".into(), "timer_exhausted".into());
    POOL.insert_metadata(
        pool::STANDALONE_TASKS_EXHAUSTED,
        "op".into(),
        "standalone_tasks_exhausted".into(),
    );
    POOL.insert_metadata(
        pool::BUFFER_RING_EMPTY,
        "op".into(),
        "buffer_ring_empty".into(),
    );
    POOL.insert_metadata(pool::SEND_EAGAIN, "op".into(), "send_eagain".into());
    POOL.insert_metadata(pool::SEND_ZC_ENOMEM, "op".into(), "send_zc_enomem".into());
    POOL.insert_metadata(
        pool::CLOSE_NOTIFY_DROPPED,
        "op".into(),
        "close_notify_dropped".into(),
    );
    POOL.insert_metadata(pool::SEND_ZC_COPIED, "op".into(), "send_zc_copied".into());

    UDP.insert_metadata(
        udp::DATAGRAMS_RECEIVED,
        "op".into(),
        "datagrams_received".into(),
    );
    UDP.insert_metadata(udp::DATAGRAMS_SENT, "op".into(), "datagrams_sent".into());
    UDP.insert_metadata(udp::SEND_ERRORS, "op".into(), "send_errors".into());
    UDP.insert_metadata(
        udp::DATAGRAMS_DROPPED,
        "op".into(),
        "datagrams_dropped".into(),
    );
    UDP.insert_metadata(udp::RECV_DELAYED, "op".into(), "recv_delayed".into());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each `conn` index names its own slot, and together they fill
    /// `CONNECTIONS`, so two counters cannot share a slot.
    #[test]
    fn conn_indices_are_distinct_and_fill_the_group() {
        let mut idx = [
            conn::ACCEPTED,
            conn::CLOSED,
            conn::ACCEPT_TABLE_FULL,
            conn::ACCEPT_REGISTER_FAILED,
            conn::ACCEPT_QUEUE_FULL,
            conn::SHUTDOWN_FAILED,
            conn::ACCEPT_ERROR_BACKOFF,
            conn::ACCEPTOR_STOPPED,
            conn::TLS_HANDSHAKE_TIMEOUT,
        ];
        idx.sort_unstable();
        assert_eq!(idx.to_vec(), (0..idx.len()).collect::<Vec<_>>());
        assert_eq!(
            CONNECTIONS.entries(),
            idx.len(),
            "CONNECTIONS is not sized to its named slots"
        );
    }

    /// Every declared slot index must be in bounds for its group —
    /// `ShardedCounterGroup::increment` silently returns `false` on an
    /// out-of-range index, so an undersized group means a counter that
    /// never counts (this caught `RING` sized 4 with 5 declared slots).
    #[test]
    fn declared_indices_are_in_bounds() {
        for idx in [
            conn::ACCEPTED,
            conn::CLOSED,
            conn::ACCEPT_TABLE_FULL,
            conn::ACCEPT_REGISTER_FAILED,
            conn::ACCEPT_QUEUE_FULL,
            conn::SHUTDOWN_FAILED,
            conn::ACCEPT_ERROR_BACKOFF,
            conn::ACCEPTOR_STOPPED,
            conn::TLS_HANDSHAKE_TIMEOUT,
        ] {
            assert!(
                CONNECTIONS.increment(idx),
                "CONNECTIONS[{idx}] out of bounds"
            );
        }
        for idx in [bytes::RECEIVED, bytes::SENT] {
            assert!(BYTES.increment(idx), "BYTES[{idx}] out of bounds");
        }
        for idx in [
            ring::CQE_PROCESSED,
            ring::SQE_SUBMIT_FAILURES,
            ring::CLOSE_SUBMIT_FAILURES,
            ring::RECV_ARM_FAILURES,
            ring::CQE_UNKNOWN_TAG,
            ring::SHUTDOWN_STALE,
            ring::PUSH_RETRY_WAITS,
            ring::SEND_FIXED_BUFFER,
            ring::SUBMIT_MID_PASS,
            ring::TLS_SEND_ZC,
            ring::TLS_SEND_ZC_FIXED,
        ] {
            assert!(RING.increment(idx), "RING[{idx}] out of bounds");
        }
        for idx in [
            pool::SEND_EXHAUSTED,
            pool::TIMER_EXHAUSTED,
            pool::STANDALONE_TASKS_EXHAUSTED,
            pool::BUFFER_RING_EMPTY,
            pool::SEND_EAGAIN,
            pool::SEND_ZC_ENOMEM,
            pool::CLOSE_NOTIFY_DROPPED,
            pool::SEND_ZC_COPIED,
        ] {
            assert!(POOL.increment(idx), "POOL[{idx}] out of bounds");
        }
        for idx in [
            udp::DATAGRAMS_RECEIVED,
            udp::DATAGRAMS_SENT,
            udp::SEND_ERRORS,
            udp::DATAGRAMS_DROPPED,
            udp::RECV_DELAYED,
        ] {
            assert!(UDP.increment(idx), "UDP[{idx}] out of bounds");
        }
        assert!(
            RECV_RING.increment(recv_ring::BYTES_COPIED),
            "RECV_RING[{}] out of bounds",
            recv_ring::BYTES_COPIED
        );
        for idx in [recv_arrival::CLAMPED, recv_arrival::MERGED] {
            assert!(
                RECV_ARRIVAL.increment(idx),
                "RECV_ARRIVAL[{idx}] out of bounds"
            );
        }
    }

    /// Every slot of the receive-ring groups is labelled, so an exporter
    /// can name what it counts.
    #[test]
    fn recv_ring_slots_are_labelled() {
        init_metadata();
        let op = |idx| {
            RECV_RING
                .load_metadata(idx)
                .and_then(|m| m.get("op").cloned())
        };
        assert_eq!(op(recv_ring::BYTES_COPIED).as_deref(), Some("bytes_copied"));
        for idx in 0..recv_ring::COUNT {
            assert!(
                RECV_RING
                    .load_metadata(idx)
                    .is_some_and(|m| m.contains_key("op")),
                "RECV_RING[{idx}] has no op label"
            );
        }
        for idx in 0..tls_zc_pool::COUNT {
            assert!(
                TLS_ZC_POOL
                    .load_metadata(idx)
                    .is_some_and(|m| m.contains_key("op")),
                "TLS_ZC_POOL[{idx}] has no op label"
            );
        }
        for idx in 0..send_admission::COUNT {
            assert!(
                SEND_ADMISSION
                    .load_metadata(idx)
                    .is_some_and(|m| m.contains_key("op")),
                "SEND_ADMISSION[{idx}] has no op label"
            );
        }
        for idx in 0..recv_arrival::COUNT {
            assert!(
                RECV_ARRIVAL
                    .load_metadata(idx)
                    .is_some_and(|m| m.contains_key("op")),
                "RECV_ARRIVAL[{idx}] has no op label"
            );
        }
    }
}

#[cfg(test)]
mod cqe_tag_tests {
    use super::cqe_tag;
    use crate::completion::OpTag;

    /// `cqe_tag::COUNT` sizes the counter array and the increment indexes it by
    /// raw discriminant, so a tag above `COUNT` would push completions into a
    /// slot that does not exist. `ShardedCounterGroup::increment` returns false
    /// for an out-of-range slot rather than panicking, so the failure mode is a
    /// counter that silently stays at zero — indistinguishable from "that
    /// operation never ran", which is precisely the reading this metric exists
    /// to make trustworthy.
    #[test]
    fn count_covers_every_tag() {
        let mut max = 0usize;
        let mut found = 0usize;
        for v in 0..=u8::MAX {
            if OpTag::from_u8(v).is_some() {
                max = max.max(v as usize);
                found += 1;
            }
        }
        assert!(
            max < cqe_tag::COUNT,
            "OpTag discriminant {max} needs cqe_tag::COUNT > {max}, but it is {}",
            cqe_tag::COUNT
        );
        // Guard against the walk finding nothing and passing vacuously.
        assert!(found >= 28, "expected the full tag set, found {found}");
    }

    /// The array is indexed by discriminant, which leaves gaps. Assert exactly
    /// which gaps we expect, rather than letting an unnoticed new one look
    /// normal — an unregistered slot reads as a counter stuck at zero.
    ///
    /// Slots 0, 1, 9, 11, 12, 20, 22, 25 to 30 and 32 have no `OpTag` variant.
    #[test]
    fn expected_slots_are_unused() {
        let unused: Vec<usize> = (0..cqe_tag::COUNT)
            .filter(|i| OpTag::from_u8(*i as u8).is_none())
            .collect();
        assert_eq!(
            unused,
            vec![0, 1, 9, 11, 12, 20, 22, 25, 26, 27, 28, 29, 30, 32],
            "unexpected unused CQE_BY_TAG slots"
        );
    }
}
