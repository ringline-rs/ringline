use std::collections::VecDeque;
use std::io;

use crate::buffer::send_copy::SendCopyPool;
#[cfg(has_io_uring)]
use crate::buffer::send_slab::{MAX_GUARDS, MAX_IOVECS};
use crate::guard::GuardBox;

pub(crate) use crate::backend::DriverCtx;

/// TLS output rustls has sealed that the send pool had no slots for when it
/// was produced, kept in the order it was produced. Its records carry
/// sequence numbers below those of any record encrypted after them, so they
/// go on the wire first.
///
/// It waits in a sealed ticket in the worker's admission queue
/// (`SendCompletions::push_sealed`), ahead of the connection's waiting
/// bounded sends; while it waits, no other send on the connection is
/// encrypted. The driver records changes on `Driver::sealed_dirty` and
/// `Driver::sealed_gone`, and `Driver::sync_sealed` brings the queue up to
/// date. [`hold_sealed`] bounds how much a connection, and the worker, holds.
#[cfg(any(has_io_uring, uring_engine_only))]
#[derive(Debug)]
pub(crate) struct SealedOutput {
    /// The ciphertext.
    pub bytes: Vec<u8>,
    /// `bytes` includes the connection's close_notify.
    pub close_notify: bool,
    /// `bytes` includes output from the receive path or the client's first
    /// flight.
    pub receive: bool,
    /// The ticket in the admission queue, once `Driver::sync_sealed` has
    /// pushed it.
    pub ticket: Option<crate::runtime::send_completion::SendId>,
    /// The connection is on `Driver::sealed_dirty`.
    pub dirty: bool,
}

/// The most sealed output one connection holds, unless one send-pool slot is
/// larger: then one slot's worth.
#[cfg(any(has_io_uring, uring_engine_only))]
pub(crate) const SEALED_CONN_MAX: usize = 64 * 1024;

/// The most close output ending in the close_notify (`close_notify` set)
/// that is exempt from [`SEALED_CONN_MAX`] and the worker's bound: room for
/// the alert and a record rustls had queued ahead of it, such as a
/// `key_update`.
#[cfg(any(has_io_uring, uring_engine_only))]
pub(crate) const SEALED_CLOSE_EXEMPT: usize = 512;

/// Append `bytes` to the sealed output in `state`, creating it if there is
/// none, add them to `total` (`Driver::sealed_bytes`), and put `conn_index`
/// on `dirty` (`Driver::sealed_dirty`) if it is not there.
///
/// Returns `false`, holding nothing, when the connection's sealed output
/// would then need more slots than `pool` has, or when it would be over
/// [`SEALED_CONN_MAX`] (or one slot, if larger) or the worker's sealed
/// output would be over the pool's total bytes. Close output that ends in
/// the close_notify and is at most [`SEALED_CLOSE_EXEMPT`] bytes is exempt
/// from the last two; a connection produces close output at most once.
/// Other close output, such as the flight the unbuffered engine encodes for
/// a server closed before its handshake finished, which has no alert, is
/// not.
#[cfg(any(has_io_uring, uring_engine_only))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn hold_sealed(
    state: &mut ConnSendState,
    pool: &SendCopyPool,
    dirty: &mut Vec<u32>,
    total: &mut usize,
    conn_index: u32,
    bytes: &[u8],
    close_notify: bool,
    receive: bool,
) -> bool {
    let slot_size = pool.slot_size() as usize;
    let pool_bytes = pool.slot_count() * slot_size;
    let held = state.sealed.as_ref().map_or(0, |s| s.bytes.len()) + bytes.len();
    if held.div_ceil(slot_size) > pool.slot_count() {
        return false;
    }
    let exempt = close_notify && bytes.len() <= SEALED_CLOSE_EXEMPT;
    if !exempt && (held > SEALED_CONN_MAX.max(slot_size) || *total + bytes.len() > pool_bytes) {
        return false;
    }
    *total += bytes.len();
    let sealed = state.sealed.get_or_insert_with(|| SealedOutput {
        bytes: Vec::new(),
        close_notify: false,
        receive: false,
        ticket: None,
        dirty: false,
    });
    sealed.bytes.extend_from_slice(bytes);
    sealed.close_notify |= close_notify;
    sealed.receive |= receive;
    if !sealed.dirty {
        sealed.dirty = true;
        dirty.push(conn_index);
    }
    true
}

/// Per-connection send queue state.
///
/// At most one stream send operation is in the kernel per connection: one SQE
/// or one coalesced `sendmsg`. While one is in flight, later sends are queued,
/// and the next is pushed from the completion handler before control returns to
/// the event loop.
pub(crate) struct ConnSendState {
    pub in_flight: bool,
    pub queue: VecDeque<BuiltSend>,
    /// The queue head could not be pushed (SQ still full after submit) and
    /// waits for `drain_send_retries`. Set with `in_flight = true` at every
    /// park site, cleared by any successful push and whenever the queue is
    /// released. `drain_send_retries` acts only while this is set, so a
    /// retry entry that outlives its park (another path pushed the head
    /// first) cannot push a second SQE alongside it. io_uring only; mio
    /// never parks (sends wait for writability, not for SQ room).
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    pub parked: bool,
    /// Teardown has been requested for this connection (peer FIN, read
    /// error, task return, or an explicit close) and is deferred until
    /// queued sends drain. Set by the driver's `close_connection` and the
    /// `DriverCtx` close on both backends, alongside `Lifecycle::Closing`.
    ///
    /// io_uring: the `Close` SQE is submitted from `try_finalize_close`,
    /// driven from the event loop's end-of-iteration drain of
    /// `pending_finalize_closes` (never inside the close request or a send
    /// or `Shutdown` completion, so the task gets its poll window —
    /// #371);
    /// each send CQE registers the connection on that list again
    /// until the serialized `submit_next_queued` cycle drains the queue and
    /// the in-flight slot. mio: `drain_pending_closes` retains the entry
    /// until the connection's sends have completed (and a TLS connection's
    /// close_notify behind them) or its close deadline has passed, then runs
    /// executor cleanup and `finish_close`. Without the deferral, queued bytes were silently
    /// truncated when the fd closed. The connection-level state is
    /// `Lifecycle::Closing` (`connection.rs`); this flag is its "waiting
    /// for the drain" sub-state.
    pub close_pending: bool,
    /// Whether the Close SQE for the current occupant has been submitted
    /// (deferred close finalized, or force-finalized). From this point any
    /// still-in-flight send CQE must not push new SQEs (resubmits, POLLOUT
    /// arms) for this connection — they would race the in-flight Close.
    /// Cleared by `reset_send_state` at slot reactivation. Distinct from
    /// `recv_finished()`, which also covers half-close (peer FIN with
    /// legitimate sends still flowing). Sub-state of `Lifecycle::Closing`:
    /// the Close SQE is committed.
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    pub close_submitted: bool,
    /// Set to `CLOSE_NOTIFY_TIMEOUT` from now by `DriverCtx::close` on a TLS
    /// connection, whether or not it queued an alert, and by
    /// `close_connection` on a connection whose handshake or connect has not
    /// completed (both backends). When the deadline passes with
    /// `close_pending` still true, the runtime closes the connection without
    /// its queued sends (on mio with a FIN if a close_notify was queued,
    /// otherwise with a reset).
    pub close_notify_deadline: Option<std::time::Instant>,
    /// Whether a `Shutdown` for the current occupant has been requested and
    /// its CQE has not arrived: the SQE is in the kernel, or parked on
    /// `Driver::pending_shutdown_retries`.
    ///
    /// `Shutdown` names its socket as the *registered-file slot*
    /// `Fixed(conn_index)`, not as an fd, so it must not execute after that slot
    /// has been closed and handed to the next accept — the kernel would FIN
    /// the connection that now holds the slot, half-closing a live connection
    /// whose next send then fails `EPIPE` (#518). Set when the FIN is
    /// requested, before the push, so it also covers an SQE parked on
    /// `Driver::pending_shutdown_retries`; cleared by its CQE, and required by
    /// `try_finalize_close` before the `Close` that frees the slot may be
    /// submitted. Cleared by `reset_send_state` at slot reactivation, like
    /// `close_submitted`.
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    pub shutdown_inflight: bool,
    /// The raw user_data of the send whose rest waits for room, which names its
    /// pool slot or slab entry and its completion path. Nothing of it is in the
    /// kernel. `in_flight` stays true, so nothing else sends meanwhile.
    #[cfg(has_io_uring)]
    pub waiting_send: Option<u64>,
    /// The connection's `SendPollOut`.
    #[cfg(has_io_uring)]
    pub send_poll: SendPoll,
    /// A `POLLOUT` arrived while the send was in the kernel. If that send
    /// comes back short, it does not have to wait for another.
    #[cfg(has_io_uring)]
    pub pollout_seen: bool,
    /// The send in the kernel was resubmitted on a `POLLOUT`.
    #[cfg(has_io_uring)]
    pub resubmitted_on_pollout: bool,
    /// The connection is on `Driver::send_backstop_list`.
    #[cfg(has_io_uring)]
    pub on_send_backstop: bool,
    /// TLS output rustls has sealed that the send pool had no slots for
    /// when it was produced ([`SealedOutput`]). `try_finalize_close` places
    /// it once the connection's own sends have drained, or drops it.
    #[cfg(any(has_io_uring, uring_engine_only))]
    pub sealed: Option<SealedOutput>,
    /// `abort` ran for the current occupant (`SendHalf::abort`). Every send
    /// started afterwards is refused with `ConnectionAborted`
    /// ([`closing_refusal`](Self::closing_refusal)), and on mio no more
    /// sends are submitted and no close_notify is queued. Cleared by `reset_send_state`
    /// at slot reactivation (io_uring) and by `finish_close` (mio).
    pub aborted: bool,
    /// The application closed the current occupant (`SendHalf::close` or
    /// `Connection::close`). Every send started afterwards is refused with
    /// `NotConnected` ([`closing_refusal`](Self::closing_refusal)), and a
    /// forward into the connection fails with `EPIPE`; what was queued
    /// before the close still goes out ahead of the end. Without it, a task
    /// that loops on awaited sends kept the close waiting for as long as it
    /// went on: each completion woke it, and its next send was queued
    /// before the queue drained (RINGLINE-223). Sends the runtime makes
    /// itself (a TLS close_notify or KeyUpdate reply, a resubmit, a parked
    /// retry) do not pass this check. Cleared by `reset_send_state` at slot
    /// reactivation (io_uring) and by `finish_close` (mio).
    pub app_closed: bool,
    /// The current occupant's `on_accept` task returned, and its return
    /// closed the connection (`close_for_ended_task`). Every send the
    /// application starts afterwards is refused with `NotConnected`
    /// ([`start_refusal`](Self::start_refusal)), and a forward into the
    /// connection fails with `EPIPE`; what was queued before the return
    /// still goes out ahead of the end. Unlike
    /// [`app_closed`](Self::app_closed), [`closing_refusal`](Self::closing_refusal)
    /// does not read it: a bounded send already waiting for send-pool
    /// capacity at the return keeps its place in the FIFO, and if it is
    /// admitted before the close is finalized, it and each later piece of
    /// it are submitted through `send_bounded`, which checks
    /// `closing_refusal` alone. Nothing holds the close for it: once the
    /// queued sends drain the close is finalized, and a send still waiting
    /// fails with `ConnectionAborted` when the slot is released. A send is
    /// "started" when it is submitted, or, for a bounded send, at its first
    /// poll (`Admission`, `BatchAdmission`). Without it, a task spawned by
    /// the connection task and looping on awaited sends kept the close
    /// waiting for as long as it went on (RINGLINE-226). Not set after a
    /// panic, whose close path is left as it was: it fails the waiting
    /// bounded sends itself, and sends started after it are not refused.
    /// Cleared with `app_closed`.
    pub task_returned: bool,
    /// The split bounded send between pieces on this slot (`Admission`,
    /// RINGLINE-72), or `None`. While it names the current occupant's
    /// generation, a non-waiting send is refused
    /// ([`split_refusal`](Self::split_refusal)), so that no send lands between
    /// two pieces. Holding the generation lets a later occupant of the slot
    /// ignore it without a reset.
    pub split_open: Option<SplitProgress>,
    /// The split bounded send that stopped between pieces and shut the
    /// write half ([`truncate_split_open`](Self::truncate_split_open)), or
    /// `None`. While it names the current occupant's generation, the `EPIPE`
    /// every later send gets names its byte counts
    /// ([`write_shutdown_refusal`](Self::write_shutdown_refusal)), unless
    /// [`closing_refusal`](Self::closing_refusal) refuses the send first, as
    /// after an explicit `close`. An explicit `shutdown_write` or `abort`
    /// does not set it.
    pub split_truncated: Option<SplitProgress>,
    /// The state of the disconnect `abort` submits on a TCP connection.
    /// io_uring only.
    #[cfg(has_io_uring)]
    pub disconnect: Disconnect,
    /// The task of a `SendHalf::writable` future that waits on this
    /// connection for room in its socket. Taken when the task is woken: on
    /// io_uring by the completion that ends the wait (a `POLLOUT`, an error,
    /// a hangup or a cancel) and by the completion or push that leaves no
    /// send queued or waiting, on mio by the `Writable` completion, by the
    /// `Send` completion that leaves nothing outstanding and by a failed
    /// send or receive (`abort_connection`), and on both by `abort`, by `close`,
    /// by a close that dropping the last half requests, and at the slot's
    /// release. The future registers again if it is polled before its wait
    /// has ended.
    pub writable_task: Option<u32>,
    /// io_uring: what ended a `writable` future's wait, for its next poll,
    /// and the task it was for. The future clears its own when it starts to
    /// wait on the socket, so only an event that arrives while it waits
    /// counts.
    #[cfg(has_io_uring)]
    pub writable_event: Option<(u32, WritableEvent)>,
    /// io_uring: the resubmit of the send that waited for room, or the plain
    /// re-send of a zero-copy send that got `ENOMEM`, is on a retry list, the
    /// SQ having had no room for it: as for a queued send, a `writable`
    /// future waits until its push goes through.
    #[cfg(has_io_uring)]
    pub resubmit_queued: bool,
    /// io_uring: the registered `writable` future waits for the
    /// connection's queued and waiting sends, not yet on the socket; the
    /// completion that leaves none wakes it.
    #[cfg(has_io_uring)]
    pub writable_blocked: bool,
    /// io_uring: the state of the connection's `SendPollProbe`, the one-shot
    /// `POLLOUT` poll a `writable` future arms while the connection's
    /// `SendPollOut` is multishot.
    #[cfg(has_io_uring)]
    pub send_probe: SendProbe,
    /// io_uring: the task of a `SockOptFuture` (`send_buffer_size`,
    /// `set_max_pacing_rate`) whose `FixedFdInstall` is in flight
    /// (`OpTag::SockOptInstall`). The completion stores `sockopt_result` and
    /// wakes it; the slot's release wakes it too.
    #[cfg(has_io_uring)]
    pub sockopt_task: Option<u32>,
    /// io_uring: the option that future reads or writes. The first install
    /// to complete while it is set performs it on the installed fd; the
    /// future clears it when it takes the result or is dropped, and an
    /// install that completes with nothing requested only closes its fd.
    #[cfg(has_io_uring)]
    pub sockopt_req: Option<crate::driver_ops::SockOptReq>,
    /// io_uring: the value that completion read (0 for a write), or the
    /// errno that failed it, for the future's next poll.
    #[cfg(has_io_uring)]
    pub sockopt_result: Option<Result<u64, i32>>,
    /// The connection's most recent send waited for room in the socket, so
    /// `SendAdmissionOrder::Budget` lets no send on it pass a waiting head.
    /// Kept only while the driver's `track_room_waits` is set.
    ///
    /// Both backends keep it by one rule. It is set as soon as a send waits
    /// for room, and at each completion that settles awaited sends it becomes
    /// whether any send since the previous such completion waited
    /// (`send_waited`). When every send on the connection is awaited, as a
    /// server's replies with `send_admitted` are, that is whether its most
    /// recent send waited. A send without an id ends nothing: its wait
    /// carries to the next awaited send, and the flag stays set meanwhile.
    ///
    /// What counts as having waited follows how each backend writes. On
    /// io_uring a send waited if an SQE of it came back short or with
    /// `EAGAIN` (`wait_for_room`); the sends queued behind it had not been
    /// submitted. On mio a send waited if it was unsettled in flight, or
    /// queued, when one of these marked the `Send` or `SendV` in flight
    /// (`Driver::mark_stopped`):
    ///
    /// - a progress completion of the operation carried `F_WAITED`;
    /// - the operation was submitted before a backend wait and was still in
    ///   flight after it, except in a `ringline_uring_backend` build, where
    ///   the backend reports `Caps::SEND_WAITED` and only `F_WAITED` counts;
    /// - neither had marked the operation, and its final completion carried
    ///   `F_WAITED`.
    ///
    /// `waited_entries` counts those sends.
    pub room_waited: bool,
    /// A send since the last completion that settled an awaited send waited
    /// for room. On io_uring `wait_for_room` sets it and
    /// `Driver::end_logical_send` moves it into `room_waited`; on mio a send
    /// that completes after waiting sets it, and an awaited one moves it.
    /// Kept only while the driver's `track_room_waits` is set.
    pub send_waited: bool,
    /// mio: how many sends at the front of the connection's sends were
    /// unsettled in flight, or queued, when a send last waited for room
    /// (`Driver::mark_stopped`); each that completes counts one off. Kept
    /// only while the driver's `track_room_waits` is set.
    #[cfg(not(has_io_uring))]
    pub waited_entries: usize,
    /// A zero-copy send on this connection that sent bytes got a notification
    /// reporting `IORING_NOTIF_USAGE_ZC_COPIED` (every loopback send does, and
    /// a NIC send can). A submission that sent nothing reports it too and does
    /// not count. From then on the connection's guard sends are copied into
    /// send-pool slots as below `send_zc_threshold`, and its TLS runs go out as
    /// copying `sendmsg`s, since a zero-copy send that the kernel copies still
    /// pins pages and costs a notification (#842). Set only on io_uring and in
    /// a `ringline_uring_backend` build, and not set with
    /// `zero_copy_copied_fallback(false)`; cleared when the slot is reused.
    #[cfg(any(has_io_uring, uring_engine_only))]
    pub zc_copied: bool,
    /// A notification on this connection reported a copy as `zc_copied`
    /// describes, whether or not `zero_copy_copied_fallback` let it set
    /// `zc_copied`; `ringline/pool` `send_zc_copied` counts it once per
    /// connection. Cleared when the slot is reused.
    #[cfg(any(has_io_uring, uring_engine_only))]
    pub zc_copied_reported: bool,
}

/// What ended a `writable` future's wait on io_uring.
#[cfg(has_io_uring)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WritableEvent {
    /// The socket reported `POLLOUT`.
    Room,
    /// A send that waited for room was resubmitted, on the `POLLOUT` the
    /// future waited for or by the backstop, or a send parked on a retry
    /// list was pushed, and it may take the room: the future looks again,
    /// from its check for queued and waiting sends, and waits for that send
    /// to leave the kernel before it arms.
    Recheck,
    /// An error, a hangup or a cancel, with its errno.
    Failed(i32),
}

/// The state of a connection's `SendPollProbe`.
#[cfg(has_io_uring)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendProbe {
    None,
    /// Queued on `Driver::pending_send_probe_retries`: the SQ was full.
    Pending,
    /// In the kernel.
    Armed,
}

/// The `IORING_OP_CONNECT` with an `AF_UNSPEC` address that `abort` submits
/// on a TCP connection: it resets the socket and purges its write queue, so
/// the zero-copy notifications of its sends land without waiting for the
/// fixed file's release.
#[cfg(has_io_uring)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Disconnect {
    /// No disconnect is pending: no abort, a Unix-domain connection, the
    /// chain carrying it was pushed, or a lone one has completed.
    None,
    /// The disconnect goes first in the `Close`'s chain:
    /// `submit_committed_close` pushes the disconnect, the close lead and the
    /// `Close` as one hard-linked chain, and retries the chain as a whole.
    WithClose,
    /// A `Shutdown` from `shutdown_write` was in flight at the abort, so the
    /// disconnect was submitted on its own: it is in the kernel or on
    /// `Driver::pending_disconnect_retries`. `try_finalize_close` holds the
    /// `Close` until its completion, which sets `None`.
    Alone,
}

/// The state of a connection's `SendPollOut`.
#[cfg(has_io_uring)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendPoll {
    None,
    /// Queued on `Driver::pending_send_pollout_retries`: the SQ was full.
    Pending,
    OneShot,
    Multi,
}

impl ConnSendState {
    pub fn new() -> Self {
        ConnSendState {
            in_flight: false,
            parked: false,
            queue: VecDeque::new(),
            close_pending: false,
            close_submitted: false,
            close_notify_deadline: None,
            shutdown_inflight: false,
            #[cfg(has_io_uring)]
            waiting_send: None,
            #[cfg(has_io_uring)]
            send_poll: SendPoll::None,
            #[cfg(has_io_uring)]
            pollout_seen: false,
            #[cfg(has_io_uring)]
            resubmitted_on_pollout: false,
            #[cfg(has_io_uring)]
            on_send_backstop: false,
            #[cfg(any(has_io_uring, uring_engine_only))]
            sealed: None,
            aborted: false,
            app_closed: false,
            task_returned: false,
            split_open: None,
            split_truncated: None,
            #[cfg(has_io_uring)]
            disconnect: Disconnect::None,
            writable_task: None,
            #[cfg(has_io_uring)]
            writable_event: None,
            #[cfg(has_io_uring)]
            writable_blocked: false,
            #[cfg(has_io_uring)]
            resubmit_queued: false,
            #[cfg(has_io_uring)]
            send_probe: SendProbe::None,
            #[cfg(has_io_uring)]
            sockopt_task: None,
            #[cfg(has_io_uring)]
            sockopt_req: None,
            #[cfg(has_io_uring)]
            sockopt_result: None,
            room_waited: false,
            send_waited: false,
            #[cfg(not(has_io_uring))]
            waited_entries: 0,
            #[cfg(any(has_io_uring, uring_engine_only))]
            zc_copied: false,
            #[cfg(any(has_io_uring, uring_engine_only))]
            zc_copied_reported: false,
        }
    }

    /// The error a new send on this connection fails with, if it is refused:
    /// `ConnectionAborted` after `abort`, and `NotConnected` once the `Close`
    /// is committed (a new send SQE would race it, and a parked one would
    /// never be re-driven) or the application has closed the connection
    /// ([`app_closed`](Self::app_closed)).
    pub(crate) fn closing_refusal(&self) -> Option<io::Error> {
        if self.aborted {
            Some(aborted_error())
        } else if self.close_submitted || self.app_closed {
            Some(io::Error::new(
                io::ErrorKind::NotConnected,
                "connection closing",
            ))
        } else {
            None
        }
    }

    /// The error a send the application starts now fails with, if it is
    /// refused: [`closing_refusal`](Self::closing_refusal)'s, or
    /// `NotConnected` once the connection's task has returned
    /// ([`task_returned`](Self::task_returned)). The public send entry
    /// points call it; a bounded send admitted from the FIFO, started
    /// before, is checked against `closing_refusal` only.
    pub(crate) fn start_refusal(&self) -> Option<io::Error> {
        self.closing_refusal().or_else(|| {
            self.task_returned
                .then(|| io::Error::new(io::ErrorKind::NotConnected, "connection closing"))
        })
    }

    /// Whether the application has ended the current occupant's sends:
    /// [`app_closed`](Self::app_closed) or
    /// [`task_returned`](Self::task_returned). A forward into such a
    /// connection fails with `EPIPE`.
    pub(crate) fn sends_ended(&self) -> bool {
        self.app_closed || self.task_returned
    }

    /// The refusal of a non-waiting send on the occupant with `generation`
    /// while a split bounded send on it is between pieces: the
    /// [`ticket_waiting_error`] a pool-taking send gets behind a waiting
    /// bounded send. `None` otherwise.
    pub(crate) fn split_refusal(&self, generation: u32) -> Option<io::Error> {
        self.split_open_on(generation).then(ticket_waiting_error)
    }

    /// Whether a split bounded send on the occupant with `generation` is
    /// between pieces ([`split_open`](Self::split_open)).
    pub(crate) fn split_open_on(&self, generation: u32) -> bool {
        self.split_open.is_some_and(|s| s.generation == generation)
    }

    /// Clear [`split_open`](Self::split_open) if it names the occupant with
    /// `generation`, and say whether it did. For an explicit `shutdown_write`
    /// or `abort`, whose later refusals keep their plain messages; a
    /// cancellation calls [`truncate_split_open`](Self::truncate_split_open).
    pub(crate) fn take_split_open(&mut self, generation: u32) -> bool {
        let open = self.split_open.is_some_and(|s| s.generation == generation);
        if open {
            self.split_open = None;
        }
        open
    }

    /// As [`take_split_open`](Self::take_split_open), and record the split
    /// send's progress in [`split_truncated`](Self::split_truncated) when it
    /// was open. Called when a split send stops between pieces (its
    /// future dropped, a piece failed or was refused, or a close) before the write half is shut: a `true`
    /// means a prefix of the message is queued, so the caller shuts the write
    /// half and the peer sees the message as truncated, not as ended cleanly.
    pub(crate) fn truncate_split_open(&mut self, generation: u32) -> bool {
        match self.split_open {
            Some(s) if s.generation == generation => {
                self.split_open = None;
                self.split_truncated = Some(s);
                true
            }
            _ => false,
        }
    }

    /// The refusal of a send made after the write half is shut, on the
    /// occupant with `generation`: `EPIPE` as [`write_shutdown_refusal`]
    /// gives it, or, when a split send that stopped between pieces shut it
    /// ([`split_truncated`](Self::split_truncated)), a `BrokenPipe` whose
    /// message names the bytes queued and the message's length
    /// ([`split_truncated_error`]). `None` while the write half is open.
    pub(crate) fn write_shutdown_refusal(
        &self,
        write: crate::connection::WriteHalf,
        generation: u32,
    ) -> Option<io::Error> {
        let e = write_shutdown_refusal(write)?;
        match self.split_truncated {
            Some(s) if s.generation == generation => Some(split_truncated_error(s)),
            _ => Some(e),
        }
    }
}

/// How far a split bounded send got: the occupant it was on, the bytes of
/// the pieces queued, and the message's length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SplitProgress {
    pub generation: u32,
    pub queued: u32,
    pub total: u32,
}

/// The `BrokenPipe` of a send refused because a split send that stopped
/// between pieces (dropped, or a piece failed or was refused) shut the write
/// half. The kind is the one the plain `EPIPE` has;
/// `raw_os_error()` is `None`, since the message is ringline's.
pub(crate) fn split_truncated_error(s: SplitProgress) -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        format!(
            "write half shut: a split send stopped after {} of {} bytes",
            s.queued, s.total
        ),
    )
}

/// The refusal of a send made after `shutdown_write`: the FIN is queued or
/// sent, so the bytes could never reach the peer in order. `None` while the
/// write half is open. A send queued before `shutdown_write` is not affected;
/// only a new one is refused, before anything is queued.
pub(crate) fn write_shutdown_refusal(write: crate::connection::WriteHalf) -> Option<io::Error> {
    if write == crate::connection::WriteHalf::Open {
        None
    } else {
        // `EPIPE` maps to `ErrorKind::BrokenPipe` on every supported target,
        // and keeps `raw_os_error()` as the docs state it.
        Some(io::Error::from_raw_os_error(libc::EPIPE))
    }
}

/// `len` as the `u32` a send completion reports, or `InvalidInput` when it
/// does not fit.
pub(crate) fn send_len(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "send batch longer than u32::MAX bytes",
        )
    })
}

/// The error of a send or receive that `abort` ended.
pub(crate) fn aborted_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "connection aborted")
}

/// Identifies a connection, from `id()` on [`Connection`](crate::Connection), its
/// halves and the protocol clients.
///
/// Encodes the connection index and generation, so an id does not match a later
/// connection in the same slot until the slot's `u32` generation wraps. It
/// compares and hashes. No public method takes one except `mark_disconnected` on
/// the protocol pools. Ids are per worker, and two workers can hold equal ids, so
/// compare them or use them as keys only on the worker that owns the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnId {
    pub(crate) index: u32,
    pub(crate) generation: u32,
}

impl ConnId {
    pub(crate) fn new(index: u32, generation: u32) -> Self {
        ConnId { index, generation }
    }

    /// The connection's slot index on its worker. A later connection can reuse
    /// the slot; use the whole `ConnId` to tell them apart.
    pub fn index(&self) -> usize {
        self.index as usize
    }
}

/// The message of a non-waiting send refused because a bounded send, or TLS
/// output the send pool had no slots for, waits on its connection.
pub(crate) const TICKET_WAITING_REFUSAL: &str = "a send waits on this connection";

/// The refusal of a non-waiting send that would take send-pool slots while a
/// bounded send, or TLS output the send pool had no slots for, waits on its
/// connection: kind `Other`, the kind of pool exhaustion.
pub(crate) fn ticket_waiting_error() -> io::Error {
    io::Error::other(TICKET_WAITING_REFUSAL)
}

/// The message of a guarded send refused because its connection holds
/// `zero_copy_hold_cap` send slab entries while the slab is over half used.
#[cfg(any(has_io_uring, uring_engine_only))]
pub(crate) const ZERO_COPY_CAP_REFUSAL: &str =
    "send slab entries held by the connection at zero_copy_hold_cap";

/// How long a close waits for its queued sends to drain before the
/// connection is closed without them: a close after a fatal encrypt error,
/// with its close_notify, and a close before the handshake completes, with
/// the rest of the handshake flight and any alert (both backends).
pub(crate) const CLOSE_NOTIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Identifies which listener a connection arrived on.
///
/// A runtime can bind several listeners — any mix of TCP and Unix — and every
/// one of them feeds the same [`on_accept`]. Without this a handler serving,
/// say, plaintext on one port and a Unix admin socket on another has no way to
/// tell the two apart.
///
/// Ids are assigned in `bind()` / `bind_unix()` call order, starting at 0, so
/// a caller that knows the order it bound in knows the id. Pair it with
/// [`Runtime::bound_addr_of`] to recover the address a given id landed
/// on — useful when binding port 0.
///
/// [`on_accept`]: crate::AsyncEventHandler::on_accept
/// [`Runtime::bound_addr_of`]: crate::Runtime::bound_addr_of
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ListenerId(pub(crate) u32);

impl ListenerId {
    /// The listener's position in `bind()` call order, from 0.
    pub fn index(&self) -> u32 {
        self.0
    }

    /// The id of the listener at `index` in `bind()` call order.
    ///
    /// Ids follow call order, so a caller that bound in a known order can name
    /// a listener before any connection has arrived, for example to pass to
    /// [`begin_listening`](crate::begin_listening). Ids are per runtime: in a
    /// process running more than one, an id names the listener at that index
    /// in the runtime it is passed to: the calling worker's runtime for the
    /// free functions, the handle's runtime for `ListenHandle` and
    /// `Runtime` methods.
    pub fn from_index(index: u32) -> Self {
        ListenerId(index)
    }
}

impl std::fmt::Display for ListenerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "listener {}", self.0)
    }
}

// ── io_uring DriverCtx + send builders ──────────────��───────────────────
//
// The entire DriverCtx implementation and SendBuilder are io_uring-specific. On
// the mio backend, a minimal DriverCtx is provided below.

/// How many send-copy-pool slots a **bounded** send of `len` bytes on
/// `conn_index` can need, or why it can never be admitted.
///
/// This is the single definition of that number, and it exists because two
/// call sites need it to agree exactly:
///
/// - `send_backpressured`'s future passes it to `SendCompletions::enqueue`,
///   which will not release the future until the pool's free count covers it;
/// - `DriverCtx::send_bounded` then reserves against it.
///
/// If the future's number were the smaller of the two, the FIFO would admit a
/// message the backend immediately refuses. On the TLS path that refusal
/// arrives *after* rustls has mutated, and by departure 1 that closes the
/// connection rather than applying backpressure. Too large only delays. So
/// the asymmetry is the same one `CiphertextCapacity` was built around, and
/// the way to honour it is one function rather than two that agree today.
///
/// Errors are `InvalidInput` and permanent: no amount of waiting makes the
/// pool bigger, so the future must reject rather than park.
pub(crate) fn bounded_send_slots(
    pool: &SendCopyPool,
    tls_table: *mut crate::tls::TlsTable,
    conn_index: u32,
    len: usize,
) -> io::Result<usize> {
    let needed = bounded_send_cost(pool, tls_table, conn_index, len)?;
    let capacity = pool.slot_count();
    if needed > capacity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "a bounded send of {len} bytes needs up to {needed} send-pool slots but the \
                 pool has {capacity} (raise Config::send_pool)"
            ),
        ));
    }
    Ok(needed)
}

/// A bounded send costing more than the pool's slots divided by this is
/// admitted in pieces (`bounded_send_piece_len`): at 2048 slots a 16 MiB TLS
/// send (P / 2) left the workers half idle, while a 4 MiB one (P / 8) did not
/// (`docs/journal/2026-12-tls-16mib-admission.md`).
pub(crate) const SPLIT_ABOVE_POOL_DIVISOR: usize = 4;

/// A bounded send of at most this many slots that fits the pool is admitted
/// whole whatever the pool's size. It binds only for pools under 128 slots
/// (where P / [`SPLIT_ABOVE_POOL_DIVISOR`] is under 32). The default
/// `SendAdmissionOrder::Budget` allowance (`SendAdmissionOrder::default`) is
/// this value.
pub(crate) const SPLIT_MIN_SLOTS: usize = 32;
const _: () = assert!(SPLIT_MIN_SLOTS <= u16::MAX as usize);

/// Each piece of a split bounded send costs at most the pool's slots divided
/// by this, so that the pieces of up to this many connections fit the pool at
/// once.
pub(crate) const PIECE_POOL_DIVISOR: usize = 16;

/// The length of each piece a bounded send of `len` bytes on `conn_index` is
/// admitted in, or `None` to admit it whole.
///
/// A send is split when its cost ([`bounded_send_cost`]) is more than the
/// pool's slot count P, or more than both P / [`SPLIT_ABOVE_POOL_DIVISOR`]
/// and [`SPLIT_MIN_SLOTS`] slots. A piece is the longest prefix
/// whose cost is at most P / [`PIECE_POOL_DIVISOR`] slots (at least one
/// slot). `None` also when no prefix fits that budget; the send is then
/// admitted whole, or refused by [`bounded_send_slots`] if it exceeds the
/// pool.
pub(crate) fn bounded_send_piece_len(
    pool: &SendCopyPool,
    tls_table: *mut crate::tls::TlsTable,
    conn_index: u32,
    len: usize,
) -> io::Result<Option<usize>> {
    let cost = bounded_send_cost(pool, tls_table, conn_index, len)?;
    let slots = pool.slot_count();
    if cost <= slots && (cost <= slots / SPLIT_ABOVE_POOL_DIVISOR || cost <= SPLIT_MIN_SLOTS) {
        return Ok(None);
    }
    let budget = (slots / PIECE_POOL_DIVISOR).max(1);
    // The cost is monotonic in the length: find the longest prefix within
    // the budget. `lo` fits (0 means none found yet); `hi + 1` does not.
    let (mut lo, mut hi) = (0usize, len);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if bounded_send_cost(pool, tls_table, conn_index, mid)? <= budget {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Ok((lo > 0 && lo < len).then_some(lo))
}

/// [`bounded_send_slots`] without the check against the pool's size: the
/// slots a bounded send of `len` bytes can need, which may exceed the pool.
/// `Admission` uses it to decide whether to split a send into pieces, each
/// of which `bounded_send_slots` then accepts. Its only error is the TLS
/// slot-size refusal.
pub(crate) fn bounded_send_cost(
    pool: &SendCopyPool,
    tls_table: *mut crate::tls::TlsTable,
    conn_index: u32,
    len: usize,
) -> io::Result<usize> {
    let slot_size = pool.slot_size() as usize;
    let needed = if tls_table.is_null() {
        len.div_ceil(slot_size)
    } else {
        // SAFETY: same single-threaded borrow-splitting contract as every
        // other `tls_table` use in this module; read-only here.
        let table = unsafe { &*tls_table };
        match table.ciphertext_capacity(conn_index, len) {
            // A TLS connection is admitted against the ciphertext bound, not
            // the plaintext length (#385).
            Some(bound) => match bound.slots(slot_size) {
                Some(n) => n,
                // No bound is expressible for this slot size. Falling back to
                // the byte formula would under-estimate the unbuffered
                // engine, which is the direction that closes connections.
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "a bounded TLS send needs a send-pool slot of at least {} bytes to \
                             hold one whole record, but Config::send_copy_slot_size is \
                             {slot_size}",
                            bound.min_slot_size()
                        ),
                    ));
                }
            },
            // The table exists but this connection is plaintext.
            None => len.div_ceil(slot_size),
        }
    };
    Ok(needed)
}

/// The refusal of a TLS send made after this side's close_notify was queued:
/// the record would follow the alert, and the peer discards it.
pub(crate) fn close_notify_sent_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "connection closing: close_notify already sent",
    )
}

/// A prepared send operation with its associated resources, ready for submission.
#[cfg_attr(not(has_io_uring), allow(dead_code))]
pub(crate) struct BuiltSend {
    /// The io_uring SQE to submit.
    #[cfg(has_io_uring)]
    pub entry: crate::backend::uring::sqe::Sqe,
    /// SendCopyPool slot index. u16::MAX if none.
    pub pool_slot: u16,
    /// InFlightSendSlab index. u16::MAX if none (only for SendMsgZc).
    #[cfg(has_io_uring)]
    pub slab_idx: u16,
}

/// A pre-classified part for scatter-gather sends via `submit_batch`.
///
/// Used to build mixed copy + zero-copy guard sends without the lifetime
/// constraints of the closure-based builder API.
pub enum SendPart<'a> {
    /// Data to be copied into the send pool on submit.
    Copy(&'a [u8]),
    /// Zero-copy guard — ownership is transferred to the kernel on submit.
    Guard(GuardBox),
}

#[cfg(uring_engine_only)]
pub use crate::backend::portable::ctx::SendBuilder;

#[cfg(has_io_uring)]
/// Part type in a scatter-gather send.
#[derive(Clone, Copy)]
enum PartSlot {
    Empty,
    Copy { slice_idx: u8 },
    Guard { guard_idx: u8 },
}

#[cfg(has_io_uring)]
/// Builder for scatter-gather sends with mixed copy + zero-copy guard parts.
pub struct SendBuilder<'b, 'a> {
    ctx: &'b mut DriverCtx<'a>,
    conn: ConnId,
    parts: [PartSlot; MAX_IOVECS],
    part_count: u8,
    copy_slices: [(*const u8, usize); MAX_IOVECS],
    copy_count: u8,
    total_copy_len: usize,
    guards: [Option<GuardBox>; MAX_GUARDS],
    guard_count: u8,
    total_len: u32,
    error: Option<io::Error>,
    /// Settled by the send's completion; see `submit_awaited`.
    send_id: Option<crate::runtime::send_completion::SendId>,
    /// Whether `zero_copy_hold_cap` refuses the send. Cleared by
    /// `forward_recv_buf` (`without_zero_copy_cap`), which `forward_hold_cap`
    /// bounds instead.
    zero_copy_capped: bool,
}

#[cfg(has_io_uring)]
impl<'b, 'a> SendBuilder<'b, 'a> {
    /// An empty builder for a send on `conn`.
    pub(crate) fn new(ctx: &'b mut DriverCtx<'a>, conn: ConnId) -> Self {
        SendBuilder {
            ctx,
            conn,
            parts: [PartSlot::Empty; MAX_IOVECS],
            part_count: 0,
            copy_slices: [(std::ptr::null(), 0); MAX_IOVECS],
            copy_count: 0,
            total_copy_len: 0,
            guards: [const { None }; crate::buffer::send_slab::MAX_GUARDS],
            guard_count: 0,
            total_len: 0,
            error: None,
            send_id: None,
            zero_copy_capped: true,
        }
    }

    /// Attach `id`: the send's completion settles it once `submit` queues
    /// the send.
    pub(crate) fn with_send_id(mut self, id: crate::runtime::send_completion::SendId) -> Self {
        self.send_id = Some(id);
        self
    }

    /// Exempt the send from `zero_copy_hold_cap`. A connection that forwards
    /// its receive buffers stops receiving at `forward_hold_cap` entries; a
    /// refusal below that would leave it receiving into its accumulator.
    pub(crate) fn without_zero_copy_cap(mut self) -> Self {
        self.zero_copy_capped = false;
        self
    }

    /// Add a copy part. The data will be copied into the send pool on `submit()`.
    /// The data reference must outlive the builder (guaranteed by the `'b` lifetime).
    pub fn copy(mut self, data: &'b [u8]) -> Self {
        if self.error.is_some() {
            return self;
        }
        if self.part_count as usize >= MAX_IOVECS {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many send parts (max 32)",
            ));
            return self;
        }
        let Some(total_len) = u32::try_from(data.len())
            .ok()
            .and_then(|len| self.total_len.checked_add(len))
        else {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "send batch longer than u32::MAX bytes",
            ));
            return self;
        };
        let idx = self.copy_count;
        self.copy_slices[idx as usize] = (data.as_ptr(), data.len());
        self.copy_count += 1;
        self.parts[self.part_count as usize] = PartSlot::Copy { slice_idx: idx };
        self.part_count += 1;
        self.total_len = total_len;
        self.total_copy_len += data.len();
        self
    }

    /// Add a zero-copy guard part. The guard keeps the memory alive until the kernel
    /// releases it via the ZC notification, or, on a Unix-domain connection, until
    /// the plain `sendmsg` that sends it completes.
    pub fn guard(mut self, guard: GuardBox) -> Self {
        if self.error.is_some() {
            return self;
        }
        if self.part_count as usize >= MAX_IOVECS {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many send parts (max 32)",
            ));
            return self;
        }
        if self.guard_count as usize >= MAX_GUARDS {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many guards (max 8)",
            ));
            return self;
        }
        let Some(total_len) = u32::try_from(guard.as_bytes().len())
            .ok()
            .and_then(|len| self.total_len.checked_add(len))
        else {
            self.error = Some(io::Error::new(
                io::ErrorKind::InvalidInput,
                "send batch longer than u32::MAX bytes",
            ));
            return self;
        };
        let gidx = self.guard_count;
        self.guards[gidx as usize] = Some(guard);
        self.guard_count += 1;
        self.parts[self.part_count as usize] = PartSlot::Guard { guard_idx: gidx };
        self.part_count += 1;
        self.total_len = total_len;
        self
    }

    /// [`submit`](Self::submit), with `id` settled by the send's completion
    /// with the total length of its parts. On `Err` nothing was queued and
    /// `id` is the caller's to cancel.
    pub(crate) fn submit_awaited(
        mut self,
        id: crate::runtime::send_completion::SendId,
    ) -> io::Result<()> {
        self.send_id = Some(id);
        self.submit()
    }

    /// Attach the awaited id, if any, to `built`, then submit or queue it.
    fn commit(&mut self, built: BuiltSend) {
        if let Some(id) = self.send_id {
            self.ctx.attach_send_id(Some(&built), id, self.total_len);
            self.ctx.parts_id_carried = true;
        }
        self.ctx.submit_or_queue(self.conn.index, built);
    }

    /// Submit the scatter-gather send.
    ///
    /// A batch with no parts, or whose parts carry no bytes, is refused with
    /// `InvalidInput` on a live connection; a stale or closing connection is
    /// reported as `NotConnected`, or `ConnectionAborted` after `abort`, as
    /// for any batch.
    pub fn submit(mut self) -> io::Result<()> {
        if let Some(e) = self.error.take() {
            return Err(e);
        }

        // Validate connection + generation.
        let conn_state = self
            .ctx
            .core
            .connections
            .get(self.conn.index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "invalid connection"))?;
        if conn_state.generation != self.conn.generation {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "stale connection",
            ));
        }
        // Aborted, or the Close already submitted — a new send SQE would
        // race it.
        if let Some(e) = self.ctx.core.send_queues[self.conn.index as usize].closing_refusal() {
            return Err(e);
        }
        if let Some(e) = self.ctx.core.send_queues[self.conn.index as usize]
            .write_shutdown_refusal(conn_state.write, self.conn.generation)
        {
            return Err(e);
        }

        // Nothing to send: build no SQE. A zero-length Send SQE completes
        // with 0, which `handle_send` reads as a failed send and drains the
        // queue behind it. A builder with an awaited id (every public one)
        // refuses the batch; one without (crate-internal) queues nothing.
        if self.part_count == 0 || self.total_len == 0 {
            if self.send_id.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty send batch",
                ));
            }
            return Ok(());
        }

        if self.ctx.core.ticket_waiting && self.takes_pool_slot() {
            return Err(ticket_waiting_error());
        }
        // Between two pieces of a split bounded send, every non-waiting send
        // is refused, a guard-only one too: it would land between them.
        if let Some(e) =
            self.ctx.core.send_queues[self.conn.index as usize].split_refusal(self.conn.generation)
        {
            return Err(e);
        }

        // TLS path: gather all data, encrypt, copy-send. Drop guards immediately.
        if !self.ctx.core.tls_table.is_null() {
            let tls_table = unsafe { &mut *self.ctx.core.tls_table };
            if tls_table.get_mut(self.conn.index).is_some() {
                return self.submit_tls();
            }
        }

        // No guards: gather all copy parts into one pool slot, submit as regular Send.
        if self.guard_count == 0 {
            return self.submit_copy_only();
        }

        // Small guard sends: ZC bookkeeping (slab entry + notification CQE) costs
        // more than a memcpy below the threshold. Gather everything — guard memory
        // included — into one pool slot and submit a plain Send. Guards drop
        // immediately (data is copied out before return). Falls through to the ZC
        // path when the pool is exhausted or the gather doesn't fit a slot.
        let threshold = self.ctx.guard_zc_threshold(self.conn.index);
        if threshold > 0 && self.total_len < threshold && self.submit_small_gather()? {
            return Ok(());
        }

        // With guards: build iovecs mixing copy pool subranges and guard
        // pointers, in a slab entry the connection may take.
        if self.zero_copy_capped && self.ctx.zero_copy_over_cap(self.conn) {
            return Err(io::Error::other(ZERO_COPY_CAP_REFUSAL));
        }
        self.submit_with_guards()
    }

    /// Whether [`submit`](Self::submit) would take a send-pool slot: on a TLS
    /// connection, for copy parts, or for a batch below the connection's
    /// guard threshold (`guard_zc_threshold`) that fits one slot, which is
    /// gathered into it. Any other batch of guards only takes a send slab
    /// entry and no slot.
    fn takes_pool_slot(&self) -> bool {
        // SAFETY: read-only probe; see the `tls_table` field's contract.
        let tls = !self.ctx.core.tls_table.is_null()
            && unsafe { (*self.ctx.core.tls_table).has(self.conn.index) };
        let threshold = self.ctx.guard_zc_threshold(self.conn.index);
        tls || self.copy_count > 0
            || (threshold > 0
                && self.total_len < threshold
                && self.total_len <= self.ctx.core.send_copy_pool.slot_size())
    }

    /// TLS fallback: gather all data into a contiguous buffer, encrypt, copy-send.
    fn submit_tls(mut self) -> io::Result<()> {
        let mut plaintext = Vec::with_capacity(self.total_len as usize);
        for i in 0..self.part_count as usize {
            match self.parts[i] {
                PartSlot::Copy { slice_idx } => {
                    let (ptr, len) = self.copy_slices[slice_idx as usize];
                    let data = unsafe { std::slice::from_raw_parts(ptr, len) };
                    plaintext.extend_from_slice(data);
                }
                PartSlot::Guard { guard_idx } => {
                    if let Some(ref g) = self.guards[guard_idx as usize] {
                        plaintext.extend_from_slice(g.as_bytes());
                    }
                }
                PartSlot::Empty => {}
            }
        }
        // Drop guards — TLS encrypted copy-send doesn't need ZC
        for g in self.guards.iter_mut() {
            *g = None;
        }
        // A guard may return a different slice than `guard` measured; the
        // completion reports the plaintext this send encrypts.
        let len = send_len(plaintext.len())?;
        let sends = self.ctx.encrypt_tls_send(self.conn, &plaintext)?;
        if let Some(id) = self.send_id {
            self.ctx.attach_send_id(sends.last(), id, len);
            self.ctx.parts_id_carried = true;
        }
        self.ctx.queue_built_sends(self.conn.index, sends);
        Ok(())
    }

    /// Copy-only path: gather all copy parts into one pool slot, return built SQE.
    fn build_copy_only(&mut self) -> io::Result<BuiltSend> {
        // `copy_in_gather` returns `None` for an oversize gather as well as
        // for an empty pool; only the second is retryable.
        if self.total_copy_len > self.ctx.core.send_copy_pool.slot_size() as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "total copy data exceeds send pool slot size",
            ));
        }
        let (slot, ptr, len) = unsafe {
            self.ctx.core.send_copy_pool.copy_in_gather(
                crate::buffer::send_copy::SlotOwner::conn(self.conn.index, self.conn.generation),
                &self.copy_slices[..self.copy_count as usize],
                self.total_copy_len,
            )
        }
        .ok_or_else(|| io::Error::other("send copy pool exhausted"))?;

        let user_data = crate::completion::UserData::encode(
            crate::completion::OpTag::Send,
            self.conn.index,
            crate::completion::UserData::send_payload(slot, self.conn.generation),
        );
        let entry = crate::backend::uring::sqe::Sqe::stream_send(
            self.conn.index,
            ptr,
            len,
            user_data.raw(),
        );

        Ok(BuiltSend {
            entry,
            pool_slot: slot,
            slab_idx: u16::MAX,
        })
    }

    /// Mixed copy+guard path: allocate pool slot + slab entry, return built SQE.
    ///
    /// The guards are moved into the slab entry before their bytes are read
    /// (`place_guards`), so the iovecs name the bytes where the entry keeps
    /// them until the send's notifications arrive.
    #[allow(clippy::needless_range_loop)]
    fn build_with_guards(&mut self) -> io::Result<BuiltSend> {
        let slot_size = self.ctx.core.send_copy_pool.slot_size() as usize;
        if self.total_copy_len > slot_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "total copy data exceeds send pool slot size",
            ));
        }

        // Copy parts into one pool slot, when there are any.
        let (slot, pool_ptr) = if self.total_copy_len > 0 {
            let (slot, pool_ptr, _pool_len) = unsafe {
                self.ctx.core.send_copy_pool.copy_in_gather(
                    crate::buffer::send_copy::SlotOwner::conn(
                        self.conn.index,
                        self.conn.generation,
                    ),
                    &self.copy_slices[..self.copy_count as usize],
                    self.total_copy_len,
                )
            }
            .ok_or_else(|| io::Error::other("send copy pool exhausted"))?;
            (slot, pool_ptr)
        } else {
            (u16::MAX, std::ptr::null())
        };

        // Copy parts' iovecs name their pool subranges; each guard part's
        // iovec is left empty for `place_guards`, which `guard_iov` tells
        // where guard `k` goes.
        let mut iovecs = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; MAX_IOVECS];
        let mut guard_iov = [u8::MAX; MAX_GUARDS];
        let mut copy_offset: usize = 0;
        for i in 0..self.part_count as usize {
            match self.parts[i] {
                PartSlot::Copy { slice_idx } => {
                    let (_src_ptr, src_len) = self.copy_slices[slice_idx as usize];
                    iovecs[i] = libc::iovec {
                        iov_base: pool_ptr.wrapping_add(copy_offset) as *mut _,
                        iov_len: src_len,
                    };
                    copy_offset += src_len;
                }
                PartSlot::Guard { guard_idx } => guard_iov[guard_idx as usize] = i as u8,
                PartSlot::Empty => {}
            }
        }

        let guards = std::mem::take(&mut self.guards);
        let (slab_idx, msg_ptr) = self
            .ctx
            .send_slab
            .allocate(
                self.conn.index,
                self.conn.generation,
                &iovecs[..self.part_count as usize],
                slot,
                guards,
                self.guard_count,
                0,
            )
            .ok_or_else(|| {
                if slot != u16::MAX {
                    self.ctx.core.send_copy_pool.release(slot);
                }
                io::Error::other("send slab exhausted")
            })?;

        // The guards' code runs from here on, and the entry is allocated: a
        // refusal or a panic releases the entry and the slot.
        let placed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.place_guards(slab_idx, &guard_iov)
        }));
        let buf_region = match placed {
            Ok(Ok(region)) => region,
            Ok(Err(e)) => {
                self.release_unsent(slab_idx);
                return Err(e);
            }
            Err(panic) => {
                self.release_unsent(slab_idx);
                std::panic::resume_unwind(panic);
            }
        };

        let user_data = crate::completion::UserData::encode(
            crate::completion::OpTag::SendMsgZc,
            self.conn.index,
            slab_idx as u32,
        );
        // A Unix socket refuses `SENDMSG_ZC`: send the entry with a plain
        // `sendmsg`, and mark it so a partial send is resent the same way.
        // The completion is handled as a zero-copy send that owes no
        // notification.
        if self.ctx.conn_is_unix(self.conn.index) {
            self.ctx.send_slab.set_plain_msg(slab_idx);
            let entry = crate::backend::uring::sqe::Sqe::send_msg(
                self.conn.index,
                msg_ptr,
                user_data.raw(),
            );
            return Ok(BuiltSend {
                entry,
                pool_slot: slot,
                slab_idx,
            });
        }

        // The registered buffer every guard lies in, when the send has no
        // copy part, there is one, and this send's kind may name it: one
        // guard goes out as `SEND_ZC`, several as `SENDMSG_ZC`. Whether a
        // kind may name the buffer depends on whether the region is in base
        // pages only.
        let allowed = self.ctx.fixed_buffer_sends;
        let single = self.part_count == 1;
        let kind = |m: crate::backend::uring::fixed_send::Modes| {
            if single { m.single } else { m.multi }
        };
        let buf_index = buf_region
            .filter(|_| slot == u16::MAX)
            .filter(|&index| kind(allowed.for_region(self.ctx.fixed_buffers.base_pages(index))));

        let entry = if let Some(buf_index) = buf_index {
            // Every iovec lies in registered buffer `buf_index` (checked by
            // `place_guards`), so the kernel takes the pages from the buffer
            // instead of looking them up and pinning them. The completion is
            // handled as the `SENDMSG_ZC` the entry describes, which a short
            // send's rest is resent as.
            crate::metrics::RING.increment(crate::metrics::ring::SEND_FIXED_BUFFER);
            if single {
                let iov = self.ctx.send_slab.iovec(slab_idx, 0);
                crate::backend::uring::sqe::Sqe::send_zc_fixed(
                    self.conn.index,
                    iov.iov_base as *const u8,
                    iov.iov_len as u32,
                    buf_index,
                    user_data.raw(),
                )
            } else {
                crate::backend::uring::sqe::Sqe::send_msg_zc_fixed(
                    self.conn.index,
                    msg_ptr,
                    buf_index,
                    user_data.raw(),
                )
            }
        } else {
            crate::backend::uring::sqe::Sqe::send_msg_zc(self.conn.index, msg_ptr, user_data.raw())
        };

        Ok(BuiltSend {
            entry,
            pool_slot: slot,
            slab_idx,
        })
    }

    /// Read the guards of slab entry `slab_idx` where the entry stores them:
    /// point their iovecs at their bytes, check each guard that names a
    /// registered region lies inside it, and set the entry's and the
    /// builder's total length from the bytes read. Returns the registered
    /// region every guard lies in, if there is one. Runs the guards' code.
    fn place_guards(
        &mut self,
        slab_idx: u16,
        guard_iov: &[u8; MAX_GUARDS],
    ) -> io::Result<Option<u16>> {
        let guard_bytes = self.ctx.send_slab.place_guards(slab_idx, guard_iov);
        let too_long = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "send batch longer than u32::MAX bytes",
            )
        };
        let total =
            u32::try_from(guard_bytes + self.total_copy_len as u64).map_err(|_| too_long())?;

        // `Some(None)`: no guard read yet; `Some(Some(r))`: every guard so far
        // lies in region `r`; `None`: no single region.
        let mut common: Option<Option<u16>> = Some(None);
        for (k, &iov) in guard_iov.iter().enumerate() {
            if iov == u8::MAX {
                continue;
            }
            let region = self
                .ctx
                .send_slab
                .guard(slab_idx, k)
                .expect("a guard is stored for each placed iovec")
                .region();
            if region == crate::buffer::fixed::RegionId::UNREGISTERED {
                common = None;
                continue;
            }
            let placed = self.ctx.send_slab.iovec(slab_idx, iov as usize);
            let len = u32::try_from(placed.iov_len).map_err(|_| too_long())?;
            self.ctx
                .fixed_buffers
                .validate_region_ptr(region, placed.iov_base as *const u8, len)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            common = match common {
                Some(None) => Some(Some(region.0)),
                Some(Some(index)) if index == region.0 => Some(Some(index)),
                _ => None,
            };
        }

        self.ctx.send_slab.set_total_len(slab_idx, total);
        self.total_len = total;
        Ok(common.flatten())
    }

    /// Release slab entry `slab_idx`, which was never submitted, and its
    /// pool slot.
    fn release_unsent(&mut self, slab_idx: u16) {
        for slot in self.ctx.send_slab.release(slab_idx) {
            self.ctx.core.send_copy_pool.release(slot);
        }
    }

    /// Copy-only path: gather all copy parts, submit or queue.
    fn submit_copy_only(mut self) -> io::Result<()> {
        let built = self.build_copy_only()?;
        self.commit(built);
        Ok(())
    }

    /// Small-send fallback: gather all parts (copy + guard memory, in part order)
    /// into one pool slot and submit as a plain `Send`. Guard memory is copied,
    /// so the guards are dropped on return instead of being held in the slab.
    ///
    /// Returns `Ok(false)` without consuming anything when the pool has no free
    /// slot or the gather exceeds the slot size — the caller falls through to
    /// the zero-copy path.
    #[allow(clippy::needless_range_loop)]
    fn submit_small_gather(&mut self) -> io::Result<bool> {
        // Build the gather list in part order, mixing copy slices and guard memory.
        let mut slices: [(*const u8, usize); MAX_IOVECS] = [(std::ptr::null(), 0); MAX_IOVECS];
        let mut n = 0usize;
        for i in 0..self.part_count as usize {
            match self.parts[i] {
                PartSlot::Copy { slice_idx } => {
                    slices[n] = self.copy_slices[slice_idx as usize];
                    n += 1;
                }
                PartSlot::Guard { guard_idx } => {
                    let g = self.guards[guard_idx as usize]
                        .as_ref()
                        .expect("guard slot must be Some in submit_small_gather");
                    let bytes = g.as_bytes();
                    slices[n] = (bytes.as_ptr(), bytes.len());
                    n += 1;
                }
                PartSlot::Empty => {}
            }
        }

        // The guards' lengths as read now, which a guard that returns different
        // bytes on each call makes differ from `total_len`.
        let gathered: usize = slices[..n].iter().map(|&(_, len)| len).sum();
        // SAFETY: every (ptr, len) in `slices[..n]` is live — copy slices borrow
        // caller data that outlives the builder, and each guard slice borrows a
        // guard in `self.guards`, which is not touched until this method
        // returns. `gathered` is the sum of the slices' lengths, so the slot's
        // `remaining` accounting matches the bytes copied in.
        let Some((slot, ptr, len)) = (unsafe {
            self.ctx.core.send_copy_pool.copy_in_gather(
                crate::buffer::send_copy::SlotOwner::conn(self.conn.index, self.conn.generation),
                &slices[..n],
                gathered,
            )
        }) else {
            // Pool exhausted or gather exceeds slot size: keep guards, use ZC path.
            return Ok(false);
        };

        let user_data = crate::completion::UserData::encode(
            crate::completion::OpTag::Send,
            self.conn.index,
            crate::completion::UserData::send_payload(slot, self.conn.generation),
        );
        let entry = crate::backend::uring::sqe::Sqe::stream_send(
            self.conn.index,
            ptr,
            len,
            user_data.raw(),
        );

        // At most the slot size, which is a `u32`.
        self.total_len = len;
        let built = BuiltSend {
            entry,
            pool_slot: slot,
            slab_idx: u16::MAX,
        };
        // Data is in the pool slot now — guards can die with `self` after return.
        self.commit(built);
        Ok(true)
    }

    /// Mixed copy+guard path: submit or queue.
    fn submit_with_guards(mut self) -> io::Result<()> {
        let built = self.build_with_guards()?;
        self.commit(built);
        Ok(())
    }
}

/// The subsystem a disk operation's user_data payload names: its top two
/// bits (`DriverCtx::disk_op_id`).
#[cfg(has_io_uring)]
#[derive(Clone, Copy)]
pub(crate) enum DiskIoKind {
    Fs = 0,
    DirectIo = 1,
    Nvme = 2,
}

/// How a mio pool submission is ordered on its file (#905).
#[cfg(not(has_io_uring))]
#[derive(Clone, Copy)]
pub(crate) enum DiskOrder {
    Write(crate::disk_order::OrderKey),
    Sync(crate::disk_order::OrderKey),
}

#[cfg(test)]
mod send_len_tests {
    use super::send_len;

    #[test]
    fn send_len_refuses_a_length_past_u32_max() {
        assert_eq!(send_len(u32::MAX as usize).unwrap(), u32::MAX);
        let err = send_len(u32::MAX as usize + 1).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
