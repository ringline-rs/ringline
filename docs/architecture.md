# Ringline architecture

Ringline is a thread-per-core asynchronous I/O runtime. Each worker owns its
I/O backend, executor, connection table, buffers, timers, and handler instance.
Tasks never migrate between workers, and there is no work-stealing scheduler.

This document describes the core `ringline` crate. Protocol crates build on its
`Connection` API, but do not change the runtime topology.

## Library outline

The Cargo workspace contains the core runtime (`ringline`), protocol clients
(`ringline-redis`, `ringline-memcache`, `ringline-ping`, and `ringline-http`),
sans-I/O protocol/state-machine crates (`ringline-h2`, `ringline-h3`,
`ringline-grpc`, and `ringline-quic`), and benchmark tools (`ringline-bench` and
`ringline-benchmarks`). The fuzz harness is a separate, excluded workspace.

Within the core crate, the main boundaries are:

- Startup and process-level control: `worker.rs`, `acceptor.rs`, `config.rs`,
  `signal.rs`, `topology.rs`, and `wakeup.rs`.
- The portable executor and async API: `runtime/`, including `Connection`, task
  slabs, timers, channels, futures, and wakers.
- Shared connection and buffer state: `connection.rs`, `accumulator.rs`,
  `recv/`, `handler.rs`, `buffer/`, and `tls/`.
- The io_uring backend: `backend/uring/`, with its ring wrapper, the UDP
  provided-buffer ring, driver, and completion-driven event loop.
- The Mio backend: `backend/portable/`, a driver and event loop that run every
  socket operation, TCP and UDP, as a completion on `MioBackend`
  (`backend/portable/mio.rs`, implementing the trait in
  `backend/completion_backend/`), which adapts mio's readiness events and,
  on Hermit with the `ringkern` feature, runs block-device reads and writes
  in Ringkern's completion ring. In a `ringline_uring_backend` build the
  same driver runs on `UringBackend` (`backend/portable/uring.rs`), which
  submits each operation to io_uring, and `backend/uring/`'s driver is not
  compiled. On Hermit with the `ringkern-backend` feature it runs on
  `RingkernBackend` (`backend/portable/ringkern.rs`), which submits each
  operation to Ringkern's ring2 kernel ring.
- Optional services: resolver, process spawner, blocking pool, filesystem,
  direct I/O, NVMe, and registered memory regions.

The principal public abstractions are `RinglineBuilder`, `Runtime`,
`AsyncEventHandler`, and `Connection`. `AsyncEventHandler::create_for_worker`
constructs one handler instance per worker. Its `on_accept` method returns the
long-lived future for an accepted connection; `on_start` is the client-only
entry point; `on_tick` is a synchronous callback inside the worker loop.

## Startup and runtime topology

`RinglineBuilder::launch` delegates common setup to `launch_inner` in
`ringline/src/worker.rs`. Startup proceeds in this order:

1. Revalidate configuration, select the worker count, check `RLIMIT_NOFILE`,
   and initialize metrics metadata.
2. Create one bounded accepted-connection channel and one wake handle per
   worker. The channel carries `(RawFd, SocketAddr)`.
3. Start configured resolver, process-spawner, and blocking pools. Mio
   (outside `ringline_uring_backend`) can also create per-worker disk-I/O
   pools.
4. Spawn `rl-work-{worker_id}` threads. Each optionally pins itself to a
   CPU, creates its handler, `Driver`, and `Executor`, calls `prepare_run`, and
   reports startup success or failure to the launching thread.
5. Wait for every worker to finish fallible preparation. Only then create the
   TCP or Unix listener and spawn its `rl-acpt-{listener_index}` thread.

The auxiliary thread names are `rl-rslv-{i}` (resolver), `rl-spwn-{i}`
(process spawner), `rl-blok-{i}` (blocking pool), and, on Mio (outside
`ringline_uring_backend`), `rl-disk-{worker_index}-{i}`, since each worker has
its own disk-I/O pool. In merged accept mode (`unstable-accept`) on io_uring,
`rl-reap` starts once a worker that stopped while the runtime ran on has
drained; it closes what reaches the stopped workers' sockets (below).
Linux keeps the first 15 bytes of a thread name. A name with one index fits
up to a 7-digit index; a disk-I/O name fits while its two indexes have 6
digits between them.

![Runtime topology](diagrams/runtime.svg)

The diagram above is generated from a checked-in, code-checked description; do
not edit the SVG by hand. In text: the caller starts N independent workers,
each containing one handler, executor, connection table, backend driver, and
backend poll object. When a stream listener is configured, one centralized
acceptor accepts from a non-blocking listener until it is empty, then waits in
`poll` on the listener and the runtime's stop signal. It sends each accepted descriptor through a
bounded per-worker channel, then wakes that worker: on io_uring it writes the
worker's eventfd, and on Mio it wakes the worker's completion backend
(`MioBackend`, or `UringBackend`, whose waker is an eventfd, in a
`ringline_uring_backend` build) through the backend's waker, which the worker
installs in its wake handle at startup. Optional
service pools return results through per-worker channels and use the same
cross-thread wake mechanism. A shared atomic shutdown flag and the per-worker
wake handles fan shutdown out to all workers. In client-only mode the listener
and acceptor are absent, and workers begin through `on_start`.

The acceptor assigns connections in configurable chunks. Its primary worker is
`(connection_count / conn_chunk_size) % worker_count`; if that worker's bounded
queue is full or disconnected, it tries adjacent workers without blocking. If
every live worker is full, it holds the connection and blocks until a queue has
room, so further connections stay in the kernel's listen queue.

A task waker encodes a connection index, or a standalone task index with
`STANDALONE_BIT`, in its low 32 bits, and its worker's id in the high 32. Woken
on that worker's thread, it pushes the index onto the thread-local
`READY_QUEUE`. Woken on any other thread, it pushes the index into the worker's
inbox and, if no wake since the worker last drained it has done so, wakes the
worker through its wake handle. A wake for a worker that has
exited is dropped. `Executor::collect_wakeups` drains both, transitions parked
tasks to ready, and appends them to the worker's `ready_queue`.

A leaf future registers its task's id, and `Executor::wake_task` wakes that task
when the leaf completes. A leaf polled with a waker other than its task's own was
polled by a combinator such as `FuturesUnordered`, which polls a child only when
that child's waker fires. `waker::pending` keeps such a waker, and `wake_task`
fires all of a task's kept wakers on each wake, and so does the task's end. A
completion does not say which leaf it was for, so every leaf in those combinators
is polled again, and a `FuturesUnordered` of N pending leaves costs N polls per
completion. A wake through a task's own waker does not fire them.
`CURRENT_DRIVER` and `CURRENT_TASK_ID` expose the current worker state only
while a future is being polled.

## Event loops and backend boundary

The backend is selected at compile time, not at runtime. For a Linux target
without `force-mio`, `ringline/build.rs` sets `has_io_uring` when the host
kernel is at least 6.8 or when the host kernel version is unavailable during
cross-compilation. `ringline/src/backend/mod.rs` then exports exactly one
`Driver` and one `AsyncEventLoop` implementation. An io_uring build checks the
running kernel at launch and refuses one older than 6.8 with
`Error::RingSetup`, since a binary built on a 6.8 host can run on an older
kernel.

The io_uring loop in `backend/uring/event_loop.rs`:

1. Collects pending task wakes and replenishes returned receive buffers.
2. Submits pending SQEs and waits for a completion only if no task is already
   ready (`min_complete` is zero for runnable work and one otherwise).
3. Drains CQEs, decodes `UserData`/`OpTag`, and dispatches receive, send,
   connect, timer, wake, and subsystem completions.
4. Drains control and retry queues, checks TLS close deadlines, collects wakes,
   and polls ready futures.
5. Flushes SQEs produced while polling, immediately drains newly posted CQEs,
   and takes a fast-path poll pass for tasks they woke.
6. Calls the synchronous `on_tick` callback.

The Mio loop in `backend/portable/event_loop.rs` fires expired timers and
connect timeouts, submits queued sends, and calls `MioBackend::wait` with a
timeout: the earliest of the next tick (`tick_timeout_us`), the earliest timer,
and the earliest TLS handshake, connect and close deadline, or no timeout with
no tick and nothing due. It then handles the completions (connect, receive,
hangup, send, writable, shutdown, close, UDP receive, the `SO_SNDBUF` read
behind `SendHalf::send_buffer_size`, and on Hermit with the `ringkern` feature
the reads and writes on block devices), drains cross-thread channels, polls
ready tasks, finishes deferred closes, and calls `on_tick`. A cross-thread wake
ends the wait without a completion, so the loop drains every channel on each
iteration. Outside `MioBackend` the driver makes no system call on a descriptor
registered with `MioBackend` (rule 6 of the contract in
`backend/completion_backend/mod.rs`), and no module outside
`backend/portable/mio.rs` names a `mio` item.

The executor, handler API, connection generations, waiters, accumulators, and
task-waker scheme are shared. The I/O mechanisms are not:

| Concern | io_uring | Mio |
| --- | --- | --- |
| Socket readiness/completion | CQEs identified by `UserData` and `OpTag` | `MioBackend` completions identified by the driver's `user_data`; the backend turns `mio::Poll` events into them |
| TCP receive | Plaintext: one-shot receive into the connection's accumulator, and a `POLLRDHUP` poll for the peer's close. TLS: one-shot receive into the TLS engine's ciphertext buffer, re-armed after each completion during the handshake and after a hangup, otherwise armed when a read parks, and a `POLLRDHUP` poll | `Recv` operations on the worker's `MioBackend`, into the accumulator (plaintext) or the TLS engine's ciphertext buffer (TLS), armed when a read parks (on a TLS connection, also after each completion during the handshake); a `Hangup` watches an idle connection, and on a TLS connection a `Hangup` that reports bytes arms a `Recv` too |
| File descriptors | Fixed-file table for connections | Registered ordinary sockets |
| Sends | Copy pool plus guarded `SendMsgZc` scatter/gather | Owned/copy pending-send buffers |
| Send retry | CQE handling, retry lists, and drain sends after `EAGAIN` | Inside `MioBackend`: a `Send` waits for room and is never short |
| Connect, shutdown, close | `CONNECT`, `SHUTDOWN` and `CLOSE` SQEs, the close behind a cancel or shutdown lead | `Connect`, `ShutdownWrite` and `Close` operations; `Close` cancels the socket's other operations first and, after `abort`, resets |
| Cross-thread wake | An eventfd the ring reads | The backend's waker (`mio::Waker`) |
| Timers | Deadline min-heap; the earliest deadline bounds `io_uring_enter` | Deadline min-heap; the earliest deadline bounds `MioBackend::wait` |
| UDP | Multishot receive with provided buffers; sends as SQEs, up to `udp_send_slots` in flight per socket | One `RecvFrom` in flight per socket, into a 64 KiB buffer; sends through `try_send_to`, synchronous |
| File/direct I/O | Submitted through the ring | Dedicated disk-I/O pool; on Hermit with the `ringkern` feature, reads and writes on a block device are `Read` and `Write` operations, which `MioBackend` runs in Ringkern's completion ring |
| NVMe and registered regions | Supported | Unsupported |

The Mio column describes `MioBackend`. In a `ringline_uring_backend` build
the portable driver runs on `UringBackend` instead: its cross-thread wake is
an eventfd, a TCP or Unix-domain socket is held only in the ring's fixed
file table (with no process descriptor, and refused when the table has no
free entry), UDP sockets and files take slots in the table when it has room,
and all filesystem, direct I/O, and NVMe operations run on the
ring (capping single-call file read and write lengths at 0x7fff_f000 bytes as
Linux does), with no disk-I/O pool. On Hermit with the `ringkern-backend` feature it runs on
`RingkernBackend`: TCP socket operations and NVMe reads and writes are
operations on one ring2 ring per worker (fsync runs on the disk-I/O pool),
the cross-thread wake is `sys_ring2_wake`, regions from
`Runtime::register_region` are registered with the ring, and UDP is not
supported.

Mio therefore does not emulate CQEs, provided-buffer rings, fixed files, or
zero-copy sends. Conversely, the io_uring loop is completion-driven rather
than a readiness loop. Both backends preserve the same user-visible ordering
and lifetime rules.

Both backends use bounded, reusable application-managed buffers; pooling is
not unique to io_uring. The io_uring backend additionally registers/provides
selected pools to the kernel so a CQE can identify the buffer chosen for a
receive. Likewise, worker-local ownership is shared architecture; one ring per
worker is the io_uring-specific mapping of that architecture.

## Connection and request lifecycle

Each connection occupies a `ConnectionTable` slot. `Connection` and `ConnId`
carry both its index and generation. Every long-lived future and completion
path must reject a generation mismatch because a slot can be reused while old
work is still completing.

![Connection request and response flow](diagrams/request-flow.svg)

This diagram is also generated and checked against code-level architecture
constraints. It uses two vertically stacked panels rather than mixing backend
terms: the io_uring lifecycle is on top and the Mio lifecycle is below. Each
panel repeats the portable connection-task stages so its backend event path can
be read independently.

Their shared text equivalent is: an accepted descriptor enters a worker's
bounded channel; the worker allocates and initializes a generation-tagged slot,
arms receive, and either starts TLS or marks the plaintext connection
established. Once established, the worker places one `on_accept(Connection)`
future in the connection task slab. That task parses buffered input immediately
or registers itself as the connection's receive waiter and parks. A backend
event makes bytes available and calls `Executor::wake_recv`; the executor wakes
the recorded owner task and polls the same future again. In the top panel, SQEs
produce CQEs. In the bottom panel, `mio::Poll` produces a readability event;
the event loop immediately drains `read`, until a read comes back short on
Linux TCP and until `WouldBlock` otherwise, then wakes the task that was waiting
for receive data. In both
panels, the subsequent poll is a poll of the owner task's Rust future, not
another operating-system readiness poll. The handler parses a request and
submits a response through the per-connection send queue. A send completion
advances that queue and, for an awaited send, settles that send's entry in the
executor's completion table, which wakes the task that awaits it.
When the handler future returns or panics, the runtime closes that connection,
clears executor state, and eventually releases the slot with a new generation.

`Connection::with_data` lends a byte slice; `Connection::with_bytes` lends a
refcounted `Bytes` value whose slices can outlive the parse callback. Their
futures complete on `ParseResult::Consumed(n)`. `NeedMore` and `Consumed(0)`
register `owner_task` and `recv_waiters` and park without spinning;
`NeedAtLeast(n)` additionally reserves accumulator capacity. EOF resolves as
zero, and a stale generation behaves as EOF rather than exposing the new slot
occupant.

A plaintext connection on io_uring, accepted or outbound, receives directly into
its accumulator (`docs/recv-direct-design.md`). A TLS connection on io_uring
receives ciphertext into its TLS engine's buffer (with `tls-buffered`, a pooled
buffer that `read_tls` copies from) and feeds it to rustls; ringline copies the
decrypted plaintext into the accumulator. `with_bytes` provides zero-copy
slicing of the accumulator, not a reference to kernel-owned ring memory.

`send` eagerly submits an owned copy and returns `SendCompletion`, which waits
for the logical send's completion; dropping it does not cancel the send.
Backend completion handling runs either way: the completion is required to
release pool or slab resources and advance the queue. The `build` and
`submit_batch` of `send_parts`, and `forward_recv_buf`, return a
`SendCompletion` the same way. On io_uring, and on mio in a
`ringline_uring_backend` build, `send_parts` can retain guarded user memory for
zero-copy sends; on mio otherwise guards are consumed by copying.

`send_backpressured` differs from all of these in *when* it is admitted. The
others decide at call time and fail if the send-copy pool is exhausted; this
one joins a per-worker FIFO and submits at its turn, when the pool can cover
the message's worst-case slot cost. That makes the peer, rather than the
pool, set the pace — the shape a proxy forwarding a fast source to a slow
sink wants. Under `SendAdmissionOrder::Strict` admission is first come first
served, so a large message cannot be starved by a stream of small ones. Under
`SendAdmissionOrder::Budget`, the default, a waiter that fits may be admitted
ahead of an older one on another connection that does not fit, while the
sends admitted that way hold at most the budget's slots. Either way the queue
will not release a waiter until the pool can satisfy the number it was
admitted with, which is why the cost is computed up front.

`send_parts().submit_batch_admitted` waits in the same FIFO for a batch's
own pool cost: one slot for a plaintext io_uring batch with copy parts, none
for guards alone, the ciphertext bound of its length on TLS and its length
on Mio. On a plaintext io_uring connection, guards alone join no FIFO except
behind a split send's pieces, where a batch counted below the connection's
guard threshold (`send_zc_threshold`; every guarded batch, once the kernel
reported copying one of the connection's zero-copy sends) that fits a slot
waits for the slot it is gathered into. Its refusal returns every part,
guards included.

Two consequences follow from that ordering. Nothing is submitted until the
future is polled, so the message is read at submission time rather than
copied when the call is made, and a future that is built and dropped without
being awaited has done nothing at all. A message whose cost is a large share
of the pool (more than the pool, or more than both a quarter of it and 32
slots) is admitted in pieces of at most a sixteenth of the pool's slots, and
at least one slot, each waiting in the FIFO as a send of its own and taking
a new place at its back. While such a message is between pieces, a second
bounded send on its connection waits behind the rest of the pieces and a
non-waiting send is refused, so the message's bytes stay contiguous on the
connection.

`send_admitted` waits the same way and resolves at admission, once the
message is queued on the connection, with a `SendCompletion` that resolves
when it settles. `send_backpressured` is `send_admitted` followed by awaiting
that `SendCompletion`. A caller that times out a `send_backpressured` also
times the bytes queued ahead of it on the connection; with `send_admitted` it
can bound the wait for capacity and the wait for the peer separately.

On a TLS connection the admitted cost is the *ciphertext* bound, not the
plaintext length, and the asymmetry there is deliberate: over-reserving
delays a caller, while under-reserving lets rustls advance its record
sequence and then run out of pool mid-message, which costs the connection.
See `docs/tls-premutation-bound-design.md`.

## TLS

TLS is implemented with rustls in the worker thread; it is not a separate
thread or executor. Inbound TLS connections create a `TlsConn` after slot
allocation but defer `on_accept` until feeding received ciphertext reports
`HandshakeJustCompleted`. An outbound `connect(addr).tls(..)` similarly resolves only after
the TCP connection and TLS handshake complete. Handshake messages and alerts
use the normal per-connection send queue.

Receive ciphertext is fed to rustls, and decrypted plaintext is copied from
rustls into the accumulator. Send plaintext is encrypted into send-copy-pool
storage. Guarded plaintext cannot remain zero-copy through encryption. All TLS
ciphertext chunks are serialized through the same connection queue: independent
io_uring SQEs are not wire-ordered, so parallel TLS record submissions can
interleave records.

On a close the application requests (`Connection::close()`, a normal last-half
drop, or a handler return), the runtime queues `close_notify` behind the
connection's queued sends and closes the socket once they drain, with no
deadline. On both backends a send made after the application's `close()` or
after a handler return (from a task the handler spawned), and a TLS send made
after the alert is queued, is refused with `NotConnected`, and no alert follows
a write shutdown.

A close the runtime makes after a receive error, a reset, a failed send, an
abort, or a panicking handler sends no alert, and neither does the close of an
outbound connection whose `ConnectFuture` was dropped. A fixed 5 s bound
applies to the drain only after a fatal encrypt error (which queues
`close_notify` while the write half is open) or before the handshake completes.
When it passes, the remaining sends fail; mio closes with a FIN if a
`close_notify` was queued and with a reset otherwise. After an abort, the
socket is closed with a reset and any remaining sends fail.
`Connection::eof_truncated` distinguishes a TCP FIN without peer `close_notify`
from a clean TLS EOF.

## Backpressure, shutdown, and failures

Backpressure is bounded and explicit at each layer:

- Accepted descriptors use bounded per-worker channels. A full primary queue
  redirects to another worker; saturation of all workers drops the new
  connection.
- Receive accumulation is bounded by configuration (`recv_accumulator_max`).
  On io_uring a connection's receive is armed when a read parks (a TLS
  connection's also during the handshake and after a hangup), so a task that
  does not read stops its peer through the TCP window.
- `ConnSendState` permits at most one in-flight send per connection and queues
  later sends in a `VecDeque`. This preserves stream and TLS order.
- Send-copy-pool, zero-copy slab, task-slab, and timer-slot exhaustion surface
  as errors. `send` reports an admission failure at once, and its caller can
  await completion. `send_backpressured` and `send_admitted` are
  the exception: copy-pool exhaustion parks them in the worker's admission
  FIFO instead of failing them.
- Short sends retain their backing and resubmit the remainder. Socket `EAGAIN`
  retains the send. On io_uring a short send or an `EAGAIN` waits behind a
  `POLLOUT` poll (see "Waiting for room" in
  [send-completion-design.md](send-completion-design.md)). On mio the queued
  sends go out in a backend `Send` or `SendV` operation of up to 1024 of
  them, which waits inside the backend for writable readiness and completes
  once all its bytes are written. Before it waits, the backend reports the
  bytes written so far, and each send whose bytes they cover settles then.
  Transient ring submission pressure is handled by retry lists where the
  operation permits it.
- On mio, the driver reuses the entry and iovec vectors of completed send
  operations (`Driver::spare_send_vecs`), so an operation of up to 64 queued
  sends normally allocates neither; a larger one allocates both each time. It
  keeps at most as many pairs as `send_slots` has entries, and none with
  capacity beyond 64 elements. An operation for the only queued send uses no
  vectors. In the `ringline_uring_backend` build, neither does a zero-copy
  send that one operation carries whole; a longer one uses them. There,
  `UringBackend` gives a copying one-slice send boxed state only when the send
  does not write all its bytes at once, or completes with a `Close` waiting. It
  reuses the boxed send state of finished operations (`spare_sends`) once none
  of its SQEs is queued or in the kernel and its zero-copy notifications have
  arrived. It keeps at most as many as the most operations it has had in
  progress at once, and none whose iovec vectors have room for more than 64
  slices. A plaintext `send` on `MioBackend` still copies its bytes into a
  `Vec` the queue owns, one allocation per send; in the
  `ringline_uring_backend` build it copies into `SendCopyPool` slots.

An application's connection future returning is a close request, not permission
to discard queued bytes. The io_uring driver marks `close_pending`, drains
queued and in-flight sends in order, cancels an armed receive, and only then
finalizes close. From the return, sends a task the handler spawned starts on
the connection are refused (`ConnSendState::task_returned`), so such a task
cannot hold the close open by looping on sends. A bounded send already waiting
for send-pool capacity at the return keeps its place, and is sent only if
capacity comes before the close is finalized; the close does not wait for it,
and otherwise it fails with `ConnectionAborted` when the slot is released. A
split send that has queued some of its pieces and not all fails, with every
bounded send waiting behind it, with `BrokenPipe`, and the peer sees the
message truncated. On TLS a waiting send fails with `NotConnected`, since it
would follow the close_notify. Stale CQEs are normal during teardown and must
release only their own backing without touching a reused connection.

`Runtime::shutdown` sets a shared atomic flag, releases the listen gates, raises
the stop signal the acceptors poll, sets `SO_REUSEADDR` and calls
`shutdown(SHUT_RD)` on each listener socket, wakes every worker, and joins the
acceptor threads. On Linux `SHUT_RD` takes the socket out of the listening
state. A listener from `RinglineBuilder::bind_fd` is left listening, since
another process, such as systemd through its fd store, may hold it. An
acceptor in `poll` wakes on the stop signal; one holding a connection no
worker has room for sees the flag within about 1 ms, and one backing off after
an accept error within 10 ms. Each listener's sockets are owned
by a shared `ListenerSockets`. Every thread that passes their fd numbers to a
syscall holds it, and the sockets close when the last holder drops it: after
shutdown, when the acceptor thread or, in merged accept mode
(`unstable-accept`), the workers and the `rl-reap` thread exit. Dropping `Runtime` invokes the same idempotent path. io_uring workers
observe shutdown after draining a CQE batch and run backend shutdown drainage;
Mio workers finish the current event/task/send/close cycle before returning.

`Runtime::stop_accepting(timeout)` stops accepting without setting the
shutdown flag. It sets the `stopping` flag in the runtime's `AcceptState`,
releases the listen gates, raises the stop signal, and calls `SHUT_RD` on the
merged-mode listeners. Each acceptor exits at its next check of the flag,
after placing a connection it holds, and calls `SHUT_RD` on its listener
unless it came from `bind_fd`. `stop_accepting` waits for the acceptor threads
to exit, then reads, for each worker, the number of connections placed in its
accept channel, and waits until the worker's count of connections taken from
the channel and installed or closed reaches it. The senders (an acceptor, or a
merged-mode worker handing a connection to another) count a placement after a
successful `try_send`; the worker counts after `install_accepted` on io_uring
and after each item of `drain_channels` on mio. The workers keep running
tasks and I/O; `Runtime::shutdown` afterwards closes what they hold.

Startup failures are returned from `launch`: workers acknowledge backend
preparation before the listener exists, and a failed worker, listener bind, or
acceptor spawn rolls back already-started workers. At runtime, task panics
follow `TaskPanicPolicy`. Under the default, `Contain`, a connection handler
panic closes that connection while preserving its worker, and standalone task,
`on_tick` and `on_notify` panics are also contained. Under `Shutdown`, a task
panic shuts the runtime down as `Runtime::shutdown` does, and each worker
that saw a panic returns `Error::TaskPanicked`. A panic in a future's `Drop`
is a task panic wherever the runtime drops the future.

A worker stops on a panic in the runtime's own event loop, or on an error from
its ring or poll, such as `EBADR` when the kernel dropped completions. It leaves
the accept rotation, closes its connections (on io_uring through
`run_shutdown`), and wakes `Runtime::wait_on_signal` with
`Signal::WorkerExited`, which shuts the runtime down so a supervisor can restart
the process. In merged accept mode (`unstable-accept`) on io_uring, its
`SO_REUSEPORT` sockets stay bound, since closing one would reorder the group
the steering program indexes. A handshake whose SYN chose such a socket before
the steering changed can finish on it after the worker has drained, so from
then on the `rl-reap` thread accepts and closes whatever reaches them, until
the runtime shuts down or stops accepting; it waits 10 ms after an
`EMFILE`-class accept error, as the acceptor does, and keeps the socket. A
worker that stops itself with `request_shutdown()` does the same, without the
`WorkerExited` signal. `Runtime::next_signal` returns the same events without shutting
down; it reads the byte it was woken by from the panic or worker-exit pipe, so
each event is returned once. Until `wait_on_signal` shuts the runtime down,
and in a process that does not call it, the other workers keep serving. A
worker is not replaced. Under
`TaskPanicPolicy::Shutdown` a stopped worker shuts the runtime down. If
`run_shutdown` panics, the worker drops its ring and leaks the heap memory its
event loop owns, which the kernel can still be using.

The acceptor stops only on `EBADF`, `ENOTSOCK` or `EINVAL` outside shutdown, logging the error at
`error` and counting `acceptor_stopped`. Errors that end one pending connection retry at once.
`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM` and errors it does not classify wait 10 ms and count
`accept_error_backoff`. In merged accept mode (`unstable-accept`) a worker's multishot accept
follows the same classification, with `ECANCELED` also terminal: an error that stops the
acceptor, or `ECANCELED`, stops that listener's accept on that worker, counting `acceptor_stopped`
outside shutdown but logging nothing, and an `EMFILE`-class error re-arms it after
10 ms and counts `accept_error_backoff`. Once a merged worker that stopped while the
runtime ran on has drained, a reaper thread (`rl-reap`) accepts and closes what still
reaches that worker's sockets, until the runtime shuts down or stops accepting. It
follows the same classification: an `EMFILE`-class error leaves that socket out of its
poll for 10 ms and counts `accept_error_backoff`, and an error that would stop an
acceptor makes it give the socket up, logging and counting nothing.

## Architectural invariants

Changes to the runtime and to the generated diagrams must preserve these
facts:

- There is one centralized stream acceptor and N independent workers; workers
  do not share a driver or executor.
- TCP accept does not use one `SO_REUSEPORT` listener per worker. Per-worker
  `SO_REUSEPORT` applies to UDP binds.
- Tasks stay on their owning worker. Kernel events wake a task through executor
  waiter/ready state; they do not normally call application code directly.
- A connection has one long-lived handler task, not one task per request.
- TLS handshake completion precedes `on_accept`.
- Connection identity is `(index, generation)` and stale completions are
  expected.
- Stream sends, partial-send retries, and TLS records are serialized per
  connection. A send whose `SendCompletion` was dropped still requires
  completion cleanup.
- SQE-referenced memory lives until its CQE, and zero-copy guard memory lives
  until the notification CQE.
- Exactly one backend is compiled into a process. Mio must not be drawn with
  CQEs, provided buffers, fixed files, `SendMsgZc`, or NVMe.
