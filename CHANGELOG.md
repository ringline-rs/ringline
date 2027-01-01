# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `ConfigBuilder::tcp_user_timeout(Duration)` sets `TCP_USER_TIMEOUT` on
  accepted TCP connections, so a connection whose peer stops reading, or
  stops acknowledging, ends with `ETIMEDOUT` once data has waited that
  long, and the sends queued on it and their `SendGuard`s are released.
  Off by default. The option is set on the TCP listener the runtime creates
  for `bind`, and accepted sockets take it from there. It also drops a peer
  that reads slowly, or pauses for longer than the timeout, while data
  waits for it. Unix-domain listeners and outbound connections are not
  affected. Linux-only, a no-op elsewhere. A zero-copy send in progress on
  io_uring fails with `ETIMEDOUT`; a copied send on io_uring (including a
  guarded send that fell back to a plain one) and any send on mio can fail
  with `EPIPE` instead, when the connection's read took the socket's error
  first. Backport of #1184, an agreed exception to this line taking only
  fixes.

- `ConfigBuilder::keep_open_after_peer_fin(bool)`, **off by default**.
  With it on, the peer's end of stream (its FIN, or on TLS its
  close_notify) ends only the read half: reads return 0 as before, but
  nothing is closed and the task is not dropped. The task can keep
  sending from any poll, whatever woke it (a timer, a channel, another
  connection's I/O such as a proxy's backend), and the sends reach the
  peer in order. An accepted connection closes when its task returns or
  a task calls `close()`. After the peer's end, a connection from
  `connect` closes on io_uring once the task that owns it has ended, even
  if another task has taken that task's id since; on mio it stays open
  until a task closes it or a send on it fails. Either kind also
  closes on a failed send (a peer that closed fully answers the first
  send with a reset, and the next send fails and closes) and on a TLS
  error. A FIN during a TLS handshake still closes, as with the flag off.
  On io_uring a reset or read error that arrives before the peer's end
  closes at once and drops the task, including a reset between a TLS
  close_notify and the FIN; on mio it only ends the read half.
  After the peer's FIN, on both backends, a reset is noticed only by the
  next send. A half-open connection whose task is idle does not spin the
  worker. **A task that never returns after the
  peer's end keeps its connection and slot open**, and so does an
  outbound connection a long-lived task keeps (a pool's) after the server
  closes it, until a task closes it or a send on it fails. Reading the
  end does not free it, and the first send after the server has closed
  usually succeeds; the next one fails and closes it. With the flag off
  nothing changes. It fixes, when on, the reply still lost on io_uring
  after #1207 (a send made in a poll something other than the connection
  woke), and on mio a reply sent after a TLS close_notify that an
  established connection read, from a later poll (20 of 20 lost with a
  50 ms timer before the reply; mio's plaintext FIN already closes
  nothing). Backport of the semantics of #809, opt-in on this line.

### Security

- `ringline-http` and `ringline-grpc` require `zstd` 0.13.4 or later (with
  the `zstd` or `compression` feature) for RUSTSEC-2026-0391 (data from an
  abandoned stream leaks into the next stream on a reused context). 0.13.4
  requires `zstd-safe` 7.4.0, which is past RUSTSEC-2026-0395 to
  RUSTSEC-2026-0406 (use-after-free, double free, heap buffer overflow,
  out-of-bounds reads and uninitialized memory in `zstd-safe`). The two
  crates also require `zstd-sys` 2.1.2 for RUSTSEC-2026-0410 (WebAssembly
  targets): `zstd-safe` 7.4.0 accepts 2.0.17, so they depend on `zstd-sys`
  directly to carry the floor to downstream resolvers. `zstd` 0.13.4,
  `zstd-safe` 7.4.0 and `zstd-sys` 2.1.2 are licensed BSD-3-Clause; the
  releases they replace were MIT or MIT/Apache-2.0. Backport of the floors
  on main.
- `Cargo.lock` moves past the yanked `pin-project-lite` 0.2.17 and
  RUSTSEC-2026-0538 (`quinn-udp` 0.5.16), RUSTSEC-2026-0486 (`rustix`
  1.1.6), RUSTSEC-2026-0649/-0650/-0659 (`serde_json` 1.0.157),
  RUSTSEC-2026-0386 (`tokio` 1.53.3) and RUSTSEC-2026-0592 (`url` 2.5.9).
  No published crate's requirement changes for these: the advised crates
  reach the published crates only through dev-dependencies or the
  unpublished benchmark crates, and `pin-project-lite` 0.2.17 is yanked
  rather than advised, which resolvers already skip, so `ringline` keeps
  its `"0.2"` requirement, as on main.

### Fixed

- io_uring: `DriverCtx::close` on a connection with
  `enable_recv_forward` left the received buffers held for `forward_held`
  in place, and the slot's next connection received them: a client got the
  previous client's bytes ahead of its own (20 of 20 runs in the test). It
  also did not cancel a `forward_to` in progress, so a forward into a sink
  that takes nothing kept the connection's slot (still held after 3 s in
  every run, plaintext and TLS, `keep_open_after_peer_fin` off and on).
  `DriverCtx::close` now runs the same receive- and forward-side teardown
  as `ConnCtx::close()`, right after the callback that called it returns:
  the held buffers go back to the ring once, and the forward's write is
  cancelled. On TLS it still sends a `close_notify`, bounded by
  `close_notify_timeout_ms`. A `forward_held` after it now resolves
  `Ok(0)`, as after `ConnCtx::close()`, where it was refused with
  `NotConnected`. The `Close` completion now also gives back any buffer
  still held, as a backstop. (RINGLINE-224)

- io_uring, with `keep_open_after_peer_fin` off (the default): a
  `forward_to` started in the poll the peer's FIN woke the task for (the
  data and the FIN arrived in one batch) now wakes the task when its
  writes complete, so the task's reply after it is delivered. The FIN had
  already requested the close, and the forward write's completion saw it
  and returned without waking the task: the close was committed, the task
  dropped and the reply lost, for file and socket sinks alike (0 reply
  bytes in most runs, 5 B to 700 KB). A short write to a socket sink was
  not resubmitted either. The close now waits for the forward, as it
  waits for sends, and is committed once its last write has completed and
  the task has been polled, even if the task goes on to wait on something
  else. With the flag on this did not happen. (RINGLINE-212)

- io_uring, with `keep_open_after_peer_fin` off: a TLS peer's
  `close_notify` that arrives while a `forward_to` is writing no longer
  stops it. The close it requested cancelled the write in flight, or
  dropped the result of one just completed; that write was not counted,
  and the next one went to the offset already written. A file sink could
  hold a corrupt or short prefix (18 of 30 runs with a 2 MB body),
  `forward_to` did not return, and the reply was lost in every run. The
  forward now runs to its end and the close waits for it, as for a forward
  started behind a FIN, so a connection whose sink does not move keeps its
  slot until the forward is dropped or `ConnCtx::close()` is called, where
  the `close_notify` used to free it. With the flag on, the
  `close_notify` ends only the read half, as before. (RINGLINE-212)

  Which closes stop a `forward_to` in progress (its write in flight is
  cancelled and no more is written): `ConnCtx::close()`, the connection
  task returning or panicking, and the first close of a connection for an
  error (a failed send, a TLS error, a read error or reset, an accumulator
  overflow). Which do not: the close the peer's FIN or a TLS
  `close_notify` requests, and an error after that close has been
  requested. A FIN that arrives while the forward has bytes to write
  requests its close only when the forward ends, so a send that fails
  before then still stops it. `DriverCtx::close` stops it too, as
  `ConnCtx::close()` does (RINGLINE-224).

- io_uring: after the application closes a connection (`ConnCtx::close()`,
  `DriverCtx::close`, the connection task returning or panicking), every
  later send on it is refused with `NotConnected`: `send`, `send_nowait`,
  `send_parts` (`build`, `submit_batch`, `submit_batch_await`),
  `send_chain`, `send_chain_nowait` and `forward_recv_buf`, plaintext and
  TLS. A `forward_held` after either close resolves `Ok(0)`, since the
  close has already given the held buffers back (`DriverCtx::close` since
  RINGLINE-224). A direct echo (`run_direct_echo`) echoes
  nothing more: it drops the bytes it receives and reports nothing. What
  was queued before the close still goes out first, unless this end closes
  with unread input (the kernel can then reset the connection) or, on
  io_uring, `DriverCtx::close` on TLS reaches `close_notify_timeout_ms`.
  With two or more sends outstanding at the close (a `send_nowait` queued
  behind a task's awaited send), each completion woke a task that loops on
  awaited sends, whose next send was accepted before the queue drained, so the
  close never took effect and the peer kept receiving for as long as the
  writer went on (4 s in the test, with `keep_open_after_peer_fin` off
  and on). With one send outstanding the close was already committed
  (#1207). `forward_held` with bytes held now also refuses after a
  committed Close or a failed send, which it did not check for before.
  mio already refused such sends from the end of the event-loop pass that
  closed. (RINGLINE-212)

- The rustdoc of `ConnCtx::close` promised a TLS `close_notify`. On
  io_uring that close sends none; `DriverCtx::close`, and both closes on
  mio, do. The rustdoc now says so, and which sends are refused after
  each close. (RINGLINE-212)

- An awaited `send` of no bytes, and on io_uring an awaited `send_chain`
  whose closure submits nothing (an empty chain, or no `finish`), resolve
  `Ok(0)` (#617). Nothing is submitted for either, so no
  completion could wake the future: with no other send in flight it hung,
  on io_uring and, for a plaintext `send`, on mio; with another awaited
  send in flight it resolved with that send's result, and that send's own
  future then hung. The future now resolves without taking the
  connection's send waiter. On mio an empty send also no longer queues an
  empty write. An empty send is still refused, as before, on a stale or
  closing connection. A `send_chain` that submits nothing resolves `Ok(0)`
  there too; on a stale connection its future used to resolve
  `ConnectionAborted`.

- io_uring: a zero-copy send (`send_parts` with guard parts) whose
  completion reports 0 bytes while bytes are left is an error
  (`WriteZero`) that ends the connection, as the copy and coalesced sends
  have been since the fix for empty `send_parts` batches below. It was
  read as the whole send: the future resolved with the send's full length
  and the sends queued behind it went out after the gap.

- A `Waker` the runtime hands to a future only worked when woken on the
  worker thread that polled it. Woken from another thread, it pushed the
  task id onto that thread's own ready queue: from a thread outside the
  runtime (a `spawn_blocking` closure, a third-party channel, mutex or
  notify completed elsewhere) the wake was lost for good, and from another
  worker it polled that worker's task at the same index instead, while the
  target task never ran. `Waker` is `Send + Sync`, so such a future hung
  silently. A waker now carries its worker's id; woken off that worker's
  thread, it delivers the task to the worker's inbox and writes the
  worker's wake descriptor, which ends the worker's wait even with
  `tick_timeout_us(0)`, on both backends. A wake after the worker has
  exited is dropped; one after the task has ended is at most a spurious
  poll of a later task at the same index. A same-thread wake takes one
  extra thread-local read: 3 user-space instructions more per wake in a
  tight wake-and-drain loop (36.3 to 39.3), with no wall-time change
  outside the noise. A cross-thread wake takes a registry read lock and the
  worker's inbox lock, and writes the wake descriptor only if no other wake
  has since the worker last drained its inbox. On io_uring such a write also
  calls `on_notify`. ringline requires a 64-bit target; a const assert now
  states this. Backport of #569 (4b7a8668).

- `ringline-redis`, `ringline-memcache`: `ShardedClient` closes a
  connection whose read reported that the server closed it. It was marked
  disconnected but left open, on mio and, with `keep_open_after_peer_fin`
  on, on io_uring, so each server close held a slot of `max_connections`
  and, once they ran out, every command failed. `ShardedClient`, `Pool`
  and `ClusterClient` in `ringline-redis` also close a connection whose
  AUTH failed. It was left open in the same cases, and, when the server
  answered AUTH with an error and did not close the connection, on both
  backends with the flag on or off. `H2AsyncConn::connect` and
  `connect_with_timeout` in `ringline-http` (and so
  `HttpClient::connect_h2`, `connect_h2_with_timeout` and an HTTP/2
  `Pool`) also close a connection whose HTTP/2 setup failed; it was left
  open when the failure did not close it, as with
  `keep_open_after_peer_fin` on, on both backends, when the server sends
  close_notify before its SETTINGS.

- `ringline-redis` and `ringline-memcache` (`ShardedClient` and `Pool`),
  `ringline-ping` and `ringline-http` (`Pool`): `connect_all` closes the
  connection it replaces in a slot that was already connected. It was
  left open, on both backends and with `keep_open_after_peer_fin` on or
  off, so each `connect_all` after the first (a retry after one that
  failed part way, say) held a slot of `max_connections` for each
  connection it replaced.

- `ringline-redis`: `Pool` closes a connection it evicts after a
  `get_stream` because `is_alive()` is false. With
  `keep_open_after_peer_fin` on, a connection the server had closed was
  evicted but left open, holding its slot until the task that held the
  pool ended.

- io_uring: with `tick_timeout_us(0)`, `request_shutdown()` from a task on
  an otherwise idle worker ends that worker. The request only set a
  per-worker flag, and the loop went on to block in its wait with nothing
  due to wake it, so the worker stayed up until an unrelated completion
  arrived (over 60 s in a test with no connection). The loop no longer
  blocks once a shutdown is pending. `ShutdownHandle::shutdown()` was lost
  the same way when it arrived while the worker was polling a task. The
  default 1 ms tick hid both.

- io_uring: a reply sent after the peer's end of stream is delivered. A
  close the peer or the runtime requested (the peer's FIN or close_notify,
  a read error) committed the Close before the task woken by the end was
  polled: at once on a connection with nothing queued, and
  from the completion of the last outstanding send when that completion
  came in the same batch as the end. A task that read to the end and then
  replied had its `send` refused: a 5-byte echo followed by a FIN lost 100
  of 100 replies, a TLS request with close_notify got none, and a reply
  after a large send that finished together with the FIN was lost in 2 of
  100 runs. The Close is now committed at the end of the event-loop pass,
  after the task's poll, so what the task sends in the poll that sees the
  end goes out first, as on mio. That includes a reply in several awaited
  sends, each made in the poll the previous one's completion woke the task
  for, a reply larger than the send pool's slot, and `send_chain`. Also on
  io_uring, a close_notify read together with the end of the TLS
  handshake closes the connection after the new task's first poll; it used
  to be ignored, so a task reading to the end and a peer waiting for the
  reply waited for each other. Backport of #372 (issue #371) and #771.
  Still lost on io_uring: a send made in a poll that something other than
  the connection woke (after a `sleep`, a channel or another connection's
  I/O) once the pass in which the connection's last send completed has
  ended, since the Close is committed then. Send the reply in the poll
  that sees the end, or in the polls its own sends' completions wake.
  `ConfigBuilder::keep_open_after_peer_fin(true)` (see Added) delivers
  it. A reply sent after a `forward_to` that was started once the peer's
  FIN had been processed is delivered with the flag off too; see the
  first entry of this section (RINGLINE-212).
  A close the application asks for (`ConnCtx::close()`, the connection
  task returning or panicking) is committed as before: at once when
  nothing is outstanding, otherwise by the completion of the last
  outstanding send, chain or shutdown. So a send made after `close()` is
  refused, and a task that loops on awaited sends is refused and the peer
  sees the end promptly, also with another send of that connection
  outstanding (RINGLINE-212, above, which says what can keep a send
  queued before the close from arriving). After the peer's FIN or
  close_notify, a task that keeps sending, each send in the poll the
  previous one's completion woke, keeps the connection open for as long as
  it does, as mio does for plaintext; until now io_uring refused its first
  send. The connection ends when the task stops sending, returns or closes
  it, or a send fails (as when the peer has closed its read side too).
- io_uring: once a send has failed, no later send on that connection is
  accepted, since the stream has a gap. That covers an error completion, a
  resubmit or parked send that gave up after three full-SQ attempts, a
  failed `send_chain`, a TLS record that failed, a TLS send that ran the
  send pool out partway through sealing (the records sealed so far are
  dropped; before, the next send in the same poll was accepted, on an open
  connection as well as after the peer's close_notify), and TLS output the
  pool could not hold while reading (or a TLS protocol error). The
  connection refuses `send`, `send_nowait`, `send_parts`, `send_chain`,
  `forward_recv_buf` and direct echo until its slot is reused, and does
  not seal a close_notify behind the gap. A failed send's completion drops
  the queue and commits the Close at once, before any task is polled. With
  the end-of-pass commit above, a send the task made in the same pass
  would otherwise have been accepted and reached the peer after the gap.
  Also, an empty send (an empty `send_parts` batch) completing with 0 no
  longer drops the sends queued behind it.
- On Linux, the blocking pool's threads (`spawn_blocking`) run at
  `SCHED_BATCH` instead of `SCHED_IDLE`. On a host whose CPUs were busy, a
  `SCHED_IDLE` pool thread inside `munmap`, `mmap` or `madvise` (freeing a
  large buffer, or exiting) held the process's memory-map lock while it
  waited seconds for CPU, and every worker that took a page fault or mapped
  memory meanwhile slept behind it: no receive completed and no task ran
  for 5 s and more, though the bytes sat in the socket. A
  thread cannot leave `SCHED_IDLE` without `CAP_SYS_NICE` or an
  `RLIMIT_NICE` of at least 20, so the policy could not be undone.
  `SCHED_BATCH` threads get the same CPU share as other threads at the same
  nice value, and a pool thread that wakes does not preempt the thread
  running on its CPU. CPU-bound closures now take CPU time from the workers
  on a busy host, and threads and processes started from a closure inherit
  `SCHED_BATCH` where they inherited `SCHED_IDLE`. Backport of #1014.

- TLS: a handshake that has not completed 60 s after it started is ended,
  on both backends. A client that connected to a TLS listener and sent
  nothing, or sent a byte every few seconds, held its slot for as long as it
  stayed, so `max_connections` such clients locked every other client out;
  the connection is now closed at 60 s, whatever it has sent. A
  `connect_tls` to a server that accepts and then stays silent fails with
  `TimedOut` at 60 s, where it waited for as long as the server kept the
  connection open. A `connect_tls_with_timeout` timeout now bounds the
  handshake as well as the TCP connect; it stopped counting once TCP
  connected. The `connect_timeout_ms` of the redis, memcache and ping pools
  and of the HTTP/2 pool is passed to it, so over TLS it now covers the
  handshake too; it is off (`0`) by default. The limit is fixed, with no setting, and 60 s is the longest
  later releases allow, so a healthy client should not reach it.
- A connection the acceptor had handed to a worker that had not yet taken it
  is closed when the runtime stops. On io_uring, 100 shutdowns during bursts
  of connects left hundreds of descriptors open until the process exited, and
  their clients saw no end; on mio, a few.
- mio: a connection whose peer closed first (with a FIN, or an error such as
  a reset) is torn down when its task returns or closes it. The close took
  the closed receive side for a close already in progress and did nothing.
  The socket stayed open, so a peer that had only shut down its write half
  never saw the end of the stream, and the slot was never released: after
  `max_connections` such connections, new ones were closed on accept. A TLS
  connection whose peer went away during the handshake has no task to close
  it, so the runtime now closes it, and a `connect_tls` waiting on it fails
  with `UnexpectedEof` or the read's error instead of never resolving.
  Backport of #370 (issue #368), except that on this line a FIN after the
  connection is established does not close it: the task does, by returning
  or calling `close`. A task spawned from `on_accept` can no longer go on
  sending after `on_accept` has returned; after a peer's FIN it could,
  because the close did nothing.
- mio: a close waits until the connection's queued sends have reached the
  socket, or a write fails, as on io_uring. It used to try once and drop the
  rest. A peer that stops reading therefore keeps its slot, its descriptor
  and the queued bytes after the task has returned, where the close used to
  release them at once; `ConfigBuilder::tcp_user_timeout` bounds this on
  Linux for accepted connections. While a close waits, further sends on the
  connection fail with `NotConnected`. Part of the backport of #370.
- mio: a TLS peer whose close_notify is read together with the end of its
  handshake ends the receive side. The task used to see the end only when the
  peer also sent a FIN, so a task that read to the end before it replied, and
  a peer that waited for the reply, waited for each other.
- io_uring: a zero-copy send that gets `-EAGAIN` waits for room and sends
  the rest. After the peer shuts down its write half and keeps reading, the
  kernel returns `-EAGAIN` to a large guarded send whose rest does not fit
  in the socket buffer; the runtime took that as a send error and closed
  the connection, so the peer got a truncated reply (3.9 MB of a 6 MB
  send). The send now waits for `POLLOUT` and is resubmitted from where it
  stopped, as copied sends already were. After a half-close the poll
  reports the peer's shutdown at once and not room, so the resubmit then
  waits 1 ms, doubling to 64 ms while that repeats, rather than spin; a
  send that makes progress starts again at 1 ms. A peer that half-closes and
  then stops reading keeps its connection open, as one that stops reading
  without a half-close does; `ConfigBuilder::tcp_user_timeout` bounds both.
- io_uring: a copied send larger than a send-pool slot, or a
  `ConnCtx::forward_held`, no longer spins the worker while a peer that has
  shut down its write half does not read. The runtime retried the send at
  once each time the socket had no room, thousands of times in a 2 s pause.
  A retry now waits 1 ms, doubling to 64 ms while there is no room, as a
  zero-copy send's does: about 30 in the same pause.
- io_uring: a peer's FIN no longer drops received bytes that
  `ConnCtx::forward_held` or a running `ConnCtx::forward_to` has yet to
  forward. The FIN closed the connection at once, and the task saw a normal
  end: an echo whose client sent its FIN right after its data came back
  short in most runs. The close now waits until the last of those bytes has
  been forwarded, the `forward_to` future is dropped, or the `on_accept`
  task returns. Until then the connection keeps its slot and the receive
  buffers, where the FIN used to free them, and does not notice a reset. On
  a connection from `connect` the task is the one that last waited on it or
  called `enable_recv_forward`; call `close()` if it stops calling
  `forward_held` before that has sent everything and goes on to other work.
  A FIN that arrives before `forward_to` is called, and a TLS peer's
  `close_notify`, request the close at once; the forward still runs to
  its end, and the close waits for it (RINGLINE-212).
- io_uring: a `ConnCtx::forward_to` started after the peer's FIN had closed
  the connection could send another connection's bytes to its sink. When the
  sink was slow, the close finished first and freed the buffer the write was
  still reading. The buffer is now kept until the write has completed.
- io_uring: a `ConnCtx::forward_to` future dropped before it resolved, for
  example by a timeout, left its write running. The rest after a short write
  or a full sink, or a whole write the worker had not yet submitted, then
  went to the sink's descriptor number, which the caller may have closed and
  reused for another file. The write is now submitted while the sink
  is still open, then cancelled and never resubmitted, and a later forward
  on the same connection no longer counts its bytes.
- io_uring: a request that failed as it was submitted, such as an fs
  operation on a path that is too long, left the requests queued behind it
  for a later submission. The kernel now takes all of them.
- A standalone task that called `TaskId::cancel` or `JoinHandle::abort` on
  itself kept running until another task got its id, and a task it spawned in
  the same poll could be dropped unrun. It now ends when that poll returns.
- io_uring: `send_chain` and `send_chain_nowait` on a `ConnCtx` whose
  connection has closed return `NotConnected`. They did not check for it, so
  once another connection held the slot the chain was submitted on that
  connection's socket.
- io_uring: a zero-copy send counts more than 255 outstanding notifications.
  Each partial send adds one, and the count was a `u8`: past 255 it wrapped,
  and the `SendGuard`s could be dropped while the kernel was still sending
  from their memory. The wait above makes many small partial sends and
  reaches that; without it no test had 25 outstanding.
- io_uring: closing a connection after `ConnCtx::cancel()` closes it.
  `cancel()` marks the receive side closed without starting a close, and the
  close took that mark for a close already under way and did nothing, so a
  connection whose task cancelled and then closed it, returned, or hit a send
  error stayed open, its slot and descriptor never released and its peer
  never told. The same holds for `DriverCtx::cancel` of a connect in
  progress.
- io_uring: a zero-copy send that fails with `-ENOMEM` is sent with plain
  `sendmsg`s. From Linux 6.15 a `SendMsgZc` from unregistered memory is
  charged to `RLIMIT_MEMLOCK` while it is in flight, and fails with
  `-ENOMEM`, sending nothing, when its pages do not fit. The runtime treated
  that as a send error: it dropped the send and every send queued behind it
  after `send_parts` had returned `Ok`, and left the connection open, so later
  bytes reached the peer after a gap. Now the rest of that send goes out as
  plain `sendmsg`s from the same memory, which stays pinned until the send
  ends; each send takes at most one `-ENOMEM`. The new `ringline/pool`
  counter `send_zc_enomem` counts them. `-ENOMEM` inside a `send_chain`
  still fails the chain. Backport of #642. A zero-copy send that fails with
  `-EOPNOTSUPP`, as every one on a Unix-domain socket does, takes the same
  fallback (not counted), so a guarded send on a Unix-domain connection now
  arrives whole and the connection stays usable; it used to fail with
  `Unsupported`, sending nothing. As on main (#829).
- io_uring: a send that fails ends the connection. The plain, coalesced,
  recv-forward and zero-copy send paths, their `POLLOUT` waits and a failed
  `send_chain` dropped the failed send and the sends queued behind it, or
  went on to send the next queued one, and left the connection open, so a
  later send reached the peer after a gap. They now close the connection,
  as a TLS send error and the retry give-up paths already did, and as the
  `send` documentation states; the reader sees the end, and bytes the peer
  sent that the runtime has not yet read from the kernel are lost with the
  connection. The mio backend already closed the connection on a write
  error. A `send_chain` with a guard part on a Unix-domain connection fails,
  as before (with `Unsupported`, or `OutOfMemory` when the pages do not fit
  under `RLIMIT_MEMLOCK`), and now also closes the connection.
- `ringline-http`: with the decompressed-size cap turned off
  (`set_max_decompressed_size(usize::MAX)` on `H1Conn` or `H2AsyncConn`), a
  gzip, zstd or brotli response body decoded as empty in release builds and
  panicked in debug builds on 64-bit targets: the decoder's limit,
  `max_size as u64 + 1`, overflowed. The limit now saturates, as in
  `ringline-grpc`. CI also runs the `ringline-http` and `ringline-grpc`
  tests with the `compression` feature. Backport of #727.
- `ringline-memcache`: a client built with `with_metrics()` and no
  `on_result` callback records the latency of `fire_*`/`recv` operations.
  Without the `timestamps` feature it read the clock only when a callback
  was set, so those operations recorded `latency_ns = 0` in `ClientMetrics`
  and `CompletedOp`. Such a client now reads the clock when an operation is
  sent (once per batch when batching) and again when its response is
  parsed, as the sequential API already did. Backport of #667 (#668).
- `ringline`: a `sleep` or `timeout` held by a connection's task gives its
  timer slot back when the connection closes. The task is dropped at
  connection teardown, outside any task poll, where the sleep could neither
  cancel its timer nor release its slot; after `timer_slots` connections
  closed while their tasks waited, `try_sleep` and `try_timeout` failed and
  `sleep` and `timeout` panicked on every worker that saw them. The slot is
  now queued and released by the event loop before its next task-poll pass,
  with the timer cancelled on io_uring; a late completion of the old timer is
  rejected by its generation. Backport of the timer-slot part of #578.
- `ringline`: a `sleep` (the future is `Send`) dropped or polled on a worker
  other than the one that armed it, such as a later runtime's worker, no
  longer touches that worker's timer slot of the same index. Polled there,
  it could resolve early on that worker's timer; it now stays pending.
- `ringline`: a `oneshot::Sender`, the last `mpsc::Sender`, an
  `mpsc::Receiver` or an `mpsc` `SendFuture` dropped with its connection's
  task wakes the task on the other end. The task is dropped at connection
  teardown, outside any task poll, where the wake was lost: the other side
  stayed parked until something else polled it (a receiver behind a 5 s
  `timeout` saw the closed channel only when the timeout fired), or for
  ever. The wake now goes on the worker's ready queue. Backport of the
  channel part of #578.
- `ringline`: an outbound connect whose `ConnectFuture` is dropped with its
  connection's task is closed. The task is dropped at connection teardown,
  outside any task poll, where the future left its waiter set, so on
  io_uring the guard that closes an abandoned connect let the connection
  through, and it stayed open with no owner until the peer closed it; mio
  had no such guard. A `ConnectFuture` dropped unresolved (at teardown or
  in a task poll) now closes a connection that has connected, or, while
  the connect is in flight, the connection is closed when the connect
  completes. On mio a connect made with `DriverCtx::connect` (no future)
  still stays open when it completes; io_uring closes such a connect, as
  before. Backport of the connect part of #578.
- `ringline` (io_uring): a `Child::wait` future dropped with its
  connection's task leaves no waiter behind, and an exit completion that
  arrives with no waiter is no longer stored. The task is dropped at
  connection teardown, outside any task poll, where the future removed
  nothing; when the child exited, its result was stored with no future to
  take it and stayed for the worker's lifetime. Backport of the wait part
  of #578.
- `ringline`: a `process::Command::spawn` future dropped with its
  connection's task removes its entry, and closes the child's pidfd if the
  spawn's result had arrived. The task is dropped at connection teardown,
  outside any task poll, where the future removed nothing, so each such
  spawn kept its child's pidfd open for the worker's lifetime (10 of 10 in
  a test). Backport of the spawn part of #578.
- `ringline`: `ConnCtx::close` called outside a task poll, such as from a
  destructor run when a connection's task is dropped at connection
  teardown, closes the connection. It did nothing there, so a connection a
  torn-down task owned and closed on drop (a proxy's upstream, say) stayed
  open. The close is now queued and made before the worker's next
  task-poll pass, as a close the application asked for.
- A stopped runtime's acceptor no longer takes a connection meant for a
  socket opened after the shutdown. `ShutdownHandle::shutdown` closed the
  listening descriptor while the acceptor thread could still use its number;
  a listener opened next could get that number, and the acceptor then
  accepted its connection and closed it. The acceptor now owns the listening
  socket. `shutdown` waits, for up to a second, for the acceptor to close it,
  so the port is free when `shutdown` returns.

## [0.6.12] - 2026-10-21

`ringline` 0.6.12 and `ringline-quic` 0.6.2 carry the `rustls-webpki` floor
below.

### Security

- `ringline` and `ringline-quic` require `rustls-webpki` 0.103.16 or later
  for RUSTSEC-2026-0382 (certificate verification may accept distrusted
  intermediates). rustls 0.23.46 accepts 0.103.14, so the two crates depend
  on rustls-webpki directly to carry the floor to downstream resolvers.
- The workspace takes `webpki-roots` 1.0.10 or later for RUSTSEC-2026-0381
  (bundled emSign ECC Root CA - G3 allows paths through distrusted emSign
  intermediates); 0.26.x has no fixed release. Only dev-dependencies and the
  unpublished ringline-benchmarks use it. Backport of #686 (#689).

## [ringline-redis 0.7.1] - 2026-10-17

Patch release of `ringline-redis` only, for ringline 0.6.

### Added

- `ringline-redis`: `ClientBuilder::get_command` and
  `ClientBuilder::set_command` set the command names a `Client` sends in
  place of `GET` and `SET`. They apply to `fire_get`, the `fire_set*`
  methods (zero-copy guard path included), the async `get` and `set*`
  methods, `Pipeline::get` and `Pipeline::set`, `set_stream` and, on
  io_uring, `get_stream`. Only the name changes: the TTL and condition forms
  send the same `EX`, `PX` or `NX` arguments under the configured name.
  Replies are parsed and counted as GET and SET replies. A client built
  without them sends the same bytes as before: resp-proto's encoders on the
  copy paths, and a hand-written prefix that produces the same bytes on the
  guard and streaming paths. `Pool`, `ShardedClient` and `ClusterClient`
  always send `GET` and `SET`.

### Fixed

- `ringline-redis`: a client built with `with_metrics()` and no
  `on_result` callback records the latency of `fire_*`/`recv` operations.
  Without the `timestamps` feature it read the clock only when a callback
  was set, so those operations recorded `latency_ns = 0` in `ClientMetrics`,
  `CompletedOp` and `RespMeta`. Such a client now reads the clock when an
  operation is sent (once per batch when batching) and again when its
  response is parsed, as the sequential API already did. Backport of #667
  (#668).

## [0.6.11] - 2026-10-14

`ringline` 0.6.11 and `ringline-quic` 0.6.1 carry both floors below.

### Security

- The `quinn-proto` floor is raised to 0.11.19 for RUSTSEC-2026-0338,
  RUSTSEC-2026-0339, RUSTSEC-2026-0340, RUSTSEC-2026-0341, RUSTSEC-2026-0342,
  RUSTSEC-2026-0343, GHSA-53rm-773f-4q8c and GHSA-wppq-2f6r-wfvm. Downstream
  resolvers respect the pin, so they cannot land on a vulnerable 0.11.x
  through ringline-quic or ringline-h3.
- The `rustls` floor is raised to 0.23.46 for RUSTSEC-2026-0346 (`Debug`
  output of client session values exposes TLS secrets), RUSTSEC-2026-0347
  (buffered application data sent to the outer server after ECH rejection),
  RUSTSEC-2026-0348 (Brotli certificate decompression can allocate up to
  1 GiB before authentication) and RUSTSEC-2026-0349 (an unauthenticated
  ServerHello can downgrade later connections to classical key exchange).
  The `ringline` crate now takes rustls from the workspace pin; its own
  requirement was `0.23`. Of the other published crates, only `ringline-quic`
  depends on rustls outside its dev-dependencies, and every `ringline-quic`
  release before 0.6.1 predates #399; 0.6.0 requires rustls 0.23.18. So the
  0.23.45 floor from #399 reached no user of the published crates.

## [0.6.10] - 2026-10-11

### Changed

- `metriken` 0.9 → 0.11.3 (`metriken-core` 0.2 → 0.3.3). The statics in
  `ringline::metrics` are `metriken` types, so they are now 0.11's
  `ShardedCounterGroup` and `Gauge`; their methods and the values they report
  are unchanged. `metriken-core` declares `links = "metriken-core"`, so a
  build holds one `metriken-core`: a dependent still on `metriken` 0.9 must
  move to 0.11 together with this release. Until it does, Cargo resolves it
  to the previous ringline release rather than failing. Backport of #649.

### Fixed

- io_uring: `ConnCtx::forward_recv_buf` took the slot's pending recv buffer
  before checking the handle's generation, so a stale handle (its
  connection closed and the slot reused), called with the new connection's
  bytes, sent the new connection's pending recv buffer to it. It now
  returns `NotConnected` first, as the copy path's send does. Once the
  connection's Close is submitted, the zero-copy branch is skipped, so the
  copy path's refusal applies and the pending buffer stays in place.
  Backport of #570 (#544).

- io_uring and mio: `ConnCtx::close` on a stale handle, one whose slot had
  been reused by a new connection, closed that new connection. It now does
  nothing on a stale handle. The same check now guards `set_recv_sink` (a
  stale handle installed its buffer as the new connection's recv sink, so
  that connection's bytes were written into it) and `take_recv_sink` (a
  stale handle removed the new connection's sink). On io_uring it also
  guards `recv_timestamp`, which returned the new connection's timestamp.
  Backport of #540 (#535).

## [0.6.9] - 2026-09-29

### Fixed

- io_uring: a `shutdown_write()` could half-close a **different, live**
  connection. `Shutdown` names its socket as the registered-file slot
  `Fixed(conn_index)`, not as an fd, and nothing pinned the slot for the
  operation's lifetime: a `Shutdown` is not a queued send, so
  `try_finalize_close` did not count it, and its completion was discarded
  (`OpTag::Shutdown => {}`). The `Close` that frees the slot could therefore be
  submitted and complete first, the next accept could register the slot, and the
  kernel could then run the FIN against that new connection — whose next send
  failed with `EPIPE` while its peer saw a clean, early end of stream. The close
  now waits on the `Shutdown` CQE, and the SQE carries its connection generation
  so a stale completion is rejected and counted as `ringline/ring`
  `shutdown_stale` rather than clearing the new occupant's state. Measured on a
  2-CPU guest at 46/400 rounds with 16 connections, 0/400 with the shutdown
  removed, and 0/400 with this fix. Backport of #523 (#518).

## [0.6.8] - 2026-09-29

### Fixed

- io_uring: a segmented reader (`segments()`, `recv_owned_segment()`)
  installed after data had arrived never saw that data: the bytes sat in
  the accumulator, which a segmented reader does not look at, and the
  reader parked forever. Entering the segmented domain now adopts them,
  and a stranded-bytes check at the top of each segmented poll recovers
  any left behind later (counted by the `segment_stranded_adopted` pool
  metric).
  Under TLS the handshake makes this race easy to lose; it is the
  intermittent `tls_echo` hang (#423, fixed by #425 on main).

- io_uring: `forward_to` skipped bytes that were already buffered when the
  forward started. The length a forward needs comes from a header read with
  `with_data`, so the body bytes that arrived with the header sat in the
  accumulator (or pinned as the zero-copy buffer), where a forward never
  reads: later bytes were forwarded as the body and the skipped ones
  surfaced after it, or the forward hung if nothing more arrived. Those
  bytes now open the forward, and the pinned buffer's bid goes back to the
  ring instead of leaking. Found on main in #415.
- io_uring: `forward_to` on a stale handle switched the slot's new
  connection into forwarding, stranding its bytes. It is now ignored.
- io_uring: five ways a forwarding connection could stop receiving for
  good, all fixed on main in #415: the throttle flag was cleared while its
  cancel was still in flight, so nothing re-armed the recv; a cancel that
  landed on a later multishot left the connection unarmed; an ECANCELED
  carrying `IORING_CQE_F_MORE` left it marked armed; the fallback recv could
  run on a segmented connection, and a late one appended to the accumulator
  a forward never reads; and a connection parked on a dry ring was only
  re-armed on a pass that had just returned buffers.

## [0.6.7] - 2026-09-29

### Fixed

- io_uring: a TLS `send`, `send_nowait` or `send_parts` that ran out of
  send pool partway through encryption left the connection open and
  corrupt. The records already sealed had spent their sequence numbers with
  no ciphertext on the wire, so every later record failed `bad_record_mac`
  at the peer. Such a send now closes the connection and returns `Err`, as
  the docs already told callers to do. With no free slot at all, the send
  is refused before encrypting and the connection is left alone; previously
  the buffered engine took the plaintext, returned `Err`, and sent it later
  anyway, so a retry duplicated it. (0.7 turns the partway case into a
  retryable refusal too, by admitting TLS sends against a ciphertext bound;
  that needs machinery this line does not have.)

## [0.6.6] - 2026-09-29

### Fixed

- io_uring: a send that could not be pushed because the submission queue
  was still full after a submit was thrown away. On an idle connection it
  was released and the caller got `Err` -- under TLS after rustls had
  already advanced its record sequence, so every later record failed
  `bad_record_mac` at the peer. From a queued tail it was worse: the head
  was popped before pushing, and on failure the head *and every queued send
  behind it* were released, `in_flight` cleared and nobody woken, so the
  prefix was on the wire, the rest silently lost, and the waiting send
  future hung. TLS handshake responses, alerts and `close_notify` ignored
  the error. The built send is now kept at the queue head and retried next
  iteration; after two failed retries the waiter fails and the connection
  closes (#376, parking half).

- io_uring: `ConnCtx::forward_held` pushed its recv-forward `sendmsg` straight
  to the ring without looking at the connection's send state, so echoed bytes
  could overtake a plain send that was queued, in flight or parked for retry,
  or an active send chain. **Behaviour change:** it now returns `WouldBlock`
  while any earlier send is outstanding, before allocating anything; the held
  buffers stay in the hold and the next call forwards them. Await the earlier
  send first. A handler that only forwards, awaiting each forward before the
  next, is unaffected.

- io_uring: plain sends and IO_LINK send chains could overtake each other on
  one connection, putting bytes on the wire out of order; parking widened the
  window. A plain send now queues behind an active chain. **Behaviour
  change:** a chain started while earlier sends are still in flight -- plain,
  or another chain -- is refused with `WouldBlock` instead of reordering, and
  releases what it built (#494).

## [0.6.5] - 2026-09-29

### Fixed

- io_uring: a copied send larger than one send-pool slot could transmit a
  prefix and then fail. Each chunk took its slot inside the send loop, so
  when the pool ran out at chunk k, chunks 1..k-1 were already queued or on
  the wire and the caller got `Err`; a retry sent that prefix twice. Every
  slot is now reserved before the first byte is copied, so the send is
  admitted whole or not at all, and a send needing more slots than the pool
  holds is `InvalidInput` (#376, the reservation half only; its SQ-pressure
  parking is a separate change).

- io_uring: a multishot recv completion carried no connection generation, so
  one for a closed connection could be attributed to the next connection to
  reuse its slot. A late error tore the new connection down for an error it
  never saw; a late `result > 0` appended the dead connection's bytes to the
  new one's data. This could happen when the multishot's cancel was dropped
  on a full submission queue and the kernel posted its terminal completion
  after the slot was reused. `RecvMulti`/`RecvMsgMultiTs` now carry the
  generation, and a completion for another occupant is discarded, returning
  its provided buffer (#382).

- io_uring: four recv entry points acted on a stale `ConnCtx` -- one whose
  slot had been closed and reused -- against whichever connection held the
  slot now. `try_with_data` could hand the caller another connection's bytes
  and advance that connection's buffer past them; it now returns `None`.
  `with_segments` switched the other connection into segmented delivery and
  stranded its reader; the switch now happens at first poll, behind the
  generation check. `end_segments` now returns `EPIPE`, and
  `enable_recv_forward` is a no-op on a stale handle (#437).

## [0.6.4] - 2026-09-29

A patch release from 0.6.3 carrying fixes from `main`. The breaking changes
on `main` since 0.6.3 are not included; they are for 0.7.0.

### Security

- The `rustls` floor is raised to 0.23.45 for RUSTSEC-2026-0285 (TLS 1.3
  handshake messages incorrectly accepted across encryption level
  boundaries). Downstream resolvers respect the pin, so they cannot land on
  a vulnerable 0.23.x through ringline (#399).

### Fixed

- A `SendMsgZc` send that completed with an error or a zero result released
  its send-slab entry at once, but the kernel still posts a notification for
  it: `IORING_CQE_F_MORE` is set on error (`io_sendrecv_fail`) and on a zero
  result (`io_sendmsg_zc`). If the next send reused the entry first, the late
  notification decremented the new send's count -- a "notification underflow"
  panic in debug, and in release an entry that wraps or is released while the
  kernel may still hold the new send's pages. Notifications are now expected
  exactly when the main CQE carries `IORING_CQE_F_MORE` (#487, #488).

- A standalone task that ran to completion leaked its task-slab slot, so
  after `standalone_task_capacity` completions `spawn()` returned `None` for
  the life of the worker, and callers fell back to running work inline on
  the event loop. A slot now reads as polling, not empty, while its future
  is out, so `remove()` frees a finished task's slot and stays idempotent
  for one that never had a task (#478).

## [0.6.3] - 2026-09-09

### Fixed

- `RLIMIT_MEMLOCK` too low for `registered_regions` used to surface as a bare
  `Cannot allocate memory` from the kernel (io_uring pins fixed buffers against
  the memlock limit unless the process holds `CAP_IPC_LOCK`; distros default it
  to 8 MiB or 64 MiB). `launch` now checks the limit before any worker starts,
  raises the soft limit when the hard limit allows, and otherwise returns
  `Error::ResourceLimit` naming the shortfall in KiB, the `ulimit -l` /
  `LimitMEMLOCK=` fix, and the capability exemption. A region added later via
  `ShutdownHandle::register_region` gets the same guidance as an `io::Error`.
  Every kernel registration in driver setup (fixed buffers, the fixed file
  table, provided buffer rings) now reports `Error::BufferRegistration` /
  `Error::ResourceLimit` with the cause instead of `Error::Io`; the
  `BufferRegistration` variant was previously never constructed. (#361)

- io_uring test binaries on a host that refuses io_uring (e.g. Rocky 10 with
  `kernel.io_uring_disabled=2`) reported the same `RingSetup` failure once per
  test after ten retries each. The test event-loop helper now retries only
  transient errors (`ENOMEM`/`EAGAIN`/`EMFILE`/`ENFILE`) and on a structural
  one prints the message once and exits the binary. (#359)

- A refused `io_uring_setup(2)` now surfaces as `Error::RingSetup` instead of
  a bare `Error::Io(PermissionDenied)`. The message names the errno and the
  cause: for `EPERM` it reads `kernel.io_uring_disabled` and says whether the
  sysctl (`2` refuses everyone including root; `1` refuses callers outside
  `kernel.io_uring_group` without `CAP_SYS_ADMIN`) or a seccomp profile is
  responsible, and gives the `sysctl` fix; `ENOSYS`/`EINVAL` point at the
  kernel. Every variant mentions the `force-mio` feature. The `RingSetup` doc
  comment and the crate-level platform notes no longer claim
  `--no-default-features` selects mio — the backend is chosen by `build.rs`
  and `force-mio` is the only opt-out (#355).

## [ringline-memcache 0.7.2] - 2026-09-09

No changes. Published alongside the v0.6.2 workspace release because the
crate's development version was already bumped past 0.7.1.

## [0.6.2] - 2026-09-09

### Added

- `ConfigBuilder::loop_diag(bool)` (default off): gates the per-worker
  `[ringline diag]` / `[ringline stall]` shutdown lines on the io_uring
  backend. Replaces the `RINGLINE_LOOP_DIAG` environment variable, and the
  `[ringline diag]` line is no longer printed unconditionally.

- `tls-unbuffered` cargo feature (default off): drives TLS through rustls'
  unbuffered record layer (`UnbufferedConnectionCommon` /
  `WriteTraffic::encrypt`) instead of the buffered `writer()`/`write_tls()`
  API, on both backends.

  **It does not change the copy count.** Application-data sends cost 2 copies
  on both engines. The copy this feature was built to remove — user bytes into
  rustls' `sendable_plaintext` — does not happen on an established connection:
  `CommonState::send_plain` buffers there only before the handshake completes
  and otherwise calls `send_plain_non_buffering`. Nor does the unbuffered API
  encrypt into the caller's destination: `write_fragments` seals each record in
  a fresh per-record buffer and then copies it into `outgoing_tls`. Verified
  against rustls 0.23.41 and confirmed by an allocation counter inside the
  measured call (263,976 bytes/op buffered vs 264,000 unbuffered at 256 KiB).

  What it does deliver, measured in isolation on Linux/io_uring: a small
  (~1–2%) send-side bookkeeping win at payloads ≥64 KiB, a 4–8% win on the
  recv path, and no throughput or latency regression. It is also the
  prerequisite for kTLS, since rustls' `dangerous_into_kernel_connection` is
  public only on `UnbufferedClientConnection`/`UnbufferedServerConnection`.

  Known costs and limitations: a payload that is an exact multiple of
  `send_copy_slot_size` costs one **extra TLS record**, because a whole record
  must fit inside one pool slot (a 16 KiB send is ~5.7% slower for this
  reason); the io_uring handshake path (ClientHello/certificates/Finished, not
  the steady-state application-data path) pays one copy more than the buffered
  engine, since `EncodeTlsData::encode` needs one contiguous output buffer that
  can exceed a pool slot; and `TlsInfo::sni_hostname()` is always `None` for
  server connections on this engine (rustls exposes no equivalent of
  `ServerConnection::server_name()` on `UnbufferedServerConnection` — would
  need a `ClientHello` callback on `ServerConfig`, tracked as follow-on work).
  TLS recv copy count is unchanged. See `docs/tls-unbuffered-design.md`.

### Changed

- Default `send_copy_slot_size` is 16448 (was 16384) so one maximum-size TLS
  1.3 record (16406 bytes) fits in a single send pool slot. Costs 0.4% more
  send pool memory at the default slot count. (#352)

## [ringline-memcache 0.7.1] - 2026-09-04

Documentation-only patch release. No change to code, tests, or behavior.

## [0.6.1] - 2026-09-04

Core-only patch release: **ringline 0.6.1**. No client crate changed since
0.6.0, so they stay at their published versions (`ringline-redis` /
`-memcache` 0.7.0; `-ping` / `-http` / `-grpc` / `-quic` / `-h2` / `-h3`
0.6.0) and pick this up through their `ringline = "0.6"` requirement.

Headline is the io_uring liveness fix below -- a worker reaped no completions
at all while any task stayed runnable, which could hang a worker outright.
`submit_batch_await` also returns.

Also carries TLS groundwork for the unbuffered send path: the `tls.rs` split
into `tls/mod.rs` + `tls/buffered.rs` with a crate-private `CiphertextBuf`
(#338, no behavior change), the design in #339, and the allocation change
under Changed below (#341).

### Added

- `AsyncSendBuilder::submit_batch_await` is back (both backends), returning a
  `SendFuture` alongside the submitted part count. 0.3.0 (#231) removed it as
  dead code along with `build_await`; it was not dead, just used out of tree
  (crucible's cache server), and nothing in the API replaces it. A caller that
  wants to know when a scatter-gather send has completed -- to pace itself
  against the wire rather than filling the per-connection send queue as fast
  as it can build responses -- has only `send()`, which copies the payload and
  so gives up the zero-copy guard path that motivates gather sends in the
  first place, or `send_chain()`, which is `#[cfg(has_io_uring)]` and so
  unavailable to anything that also builds on mio.

  This also restores the `nowait`/await symmetry the rest of the send API has
  (`send_nowait`/`send`, `send_chain_nowait`/`send_chain`); the gather path
  was the one place a caller could submit but not await.

  A batch that is empty or carries no bytes is now rejected with
  `InvalidInput` rather than returning a future that no completion could ever
  wake (the pre-0.3.0 version rejected only the empty-`Vec` case).
  `build_await` stays removed -- it really was unused.

### Changed

- `CiphertextBuf` no longer zero-fills (#341). It allocated with
  `vec![0u8; n]` and grew with `resize(n, 0)`, initializing memory the peer
  had not sent -- a per-connection `memset` and real resident memory at high
  connection counts, which also forfeits the property that large provided
  buffers are RSS-free because untouched pages stay demand-paged. Now
  `Vec::with_capacity` + `reserve_exact` for the allocation and
  `extend_from_slice` for writes, holding `buf.len() == end` as a strict
  invariant, with no `unsafe`. `capacity()` reports a tracked `reserved`
  field rather than `Vec::capacity()`, so the cap assertion pins this type's
  own arithmetic rather than allocator rounding. Crate-private type: no API
  change, and TLS connections get cheaper to set up and smaller in RSS.

### Fixed

- **io_uring: a worker starved of all completions while any task stayed
  runnable.** Two individually-sound optimizations composed into a liveness
  bug. The event loop declines to block when a task is ready
  (`min_complete = u32::from(ready_queue.is_empty())`), and the io-uring
  crate's `submit_and_wait(0)` does not set `IORING_ENTER_GETEVENTS`;
  separately, `flush()` skips its syscall when the SQ is empty, on the
  reasoning that "the next `submit_and_wait(1)`" would reap. Under
  `IORING_SETUP_DEFER_TASKRUN` (on for every non-SQPOLL ring) the kernel runs
  task_work only on a GETEVENTS enter — so a task that stays runnable without
  queueing SQEs left neither path setting the flag, and the worker reaped
  **zero** CQEs for as long as that task ran: no connections accepted, no recv
  or send completions dispatched, and so no send-pool slots recycled. A
  yield-style retry loop waiting on pool capacity would wait forever, since
  only a completion can free it.

  The loop now calls the new `Ring::submit_and_get_events()` on the
  non-blocking path, which enters with GETEVENTS in the same single syscall
  (delegating to the old behavior on SQPOLL rings, which cannot enable
  DEFER_TASKRUN and post completions eagerly). `flush()`'s shortcut is
  unchanged and now genuinely holds: every event-loop ring entry carries
  GETEVENTS.

  Caught by the new `tests/ready_queue_fairness.rs`, which fails on io_uring
  before this change and passes after; the mio backend was never affected.

- Documentation: `poll_ready_tasks` in both event loops claimed that entries
  appended to `ready_queue` mid-pass come from "wake_task() called from within
  a polled future, which pushes directly to executor.ready_queue". That is true
  only of the *internal* `wake_task` path. A `std::task::Waker` -- what a
  future gets from its `Context`, and so what any yield-style self-wake uses --
  pushes onto the thread-local queue in `runtime/waker.rs` instead, and reaches
  `executor.ready_queue` only via `collect_wakeups()` after the pass has ended.
  The comment read as though a self-woken task is re-polled within the same
  pass, monopolizing the worker; it is not, and that misreading sent the
  starvation diagnosis above down the wrong path at first.

## [0.6.0] - 2026-09-03

Coordinated breaking release carrying four batched API changes (see Changed)
and memcache binary protocol support. Crate versions: **ringline 0.6.0**;
**ringline-redis / -memcache 0.7.0**;
**ringline-ping / -http / -grpc / -quic / -h2 / -h3 0.6.0**.

### Added

- `ringline-memcache`: **binary protocol support**, via
  `ClientBuilder::build_binary()`, which returns a new `BinaryClient`.
  `fire_get`/`fire_set`/`fire_set_with_guard`/`fire_delete` frame requests
  with the memcache binary protocol and responses are parsed from the 24-byte
  binary header, mapped back into the existing response representation so
  `recv()`, timing, and callbacks stay protocol-agnostic. Request/response
  correlation is FIFO (opaque is always 0), matching the ASCII path, and the
  zero-copy guarded-SET path is supported. This makes binary-only servers
  reachable and benchmarkable.

  The binary protocol implements the fire/recv pipelining API only, and that
  boundary is enforced by the type system: `BinaryClient` exposes just that
  API, so the ASCII request/response methods (`get`, `set`, `gets`, `add`,
  `replace`, `incr`, `decr`, `append`, `prepend`, `cas`, `delete`,
  `flush_all`, `version`, `set_with_guard`, `set_stream`, `get_stream`,
  `get_cas`) are absent from it rather than failing at runtime. `Client` is
  unchanged and stays ASCII; `build()` still returns one.

### Changed

- **Breaking (batched for the next release):** `ConnCtx` is no longer `Send` or
  `Sync`. Ringline is thread-per-core: each worker owns its own driver and
  `ConnectionTable`, and a `ConnCtx` is an `(index, generation)` pair into
  *that* worker's table. Moving one to another worker did not fail loudly —
  the index is still in bounds there, so it resolved against a different
  table, and a matching generation meant I/O landed on an unrelated
  connection: a silent wrong-socket write. That is now a compile error. It
  also makes capturing a `ConnCtx` in a `spawn_blocking` closure a compile
  error, which is correct (its pool threads have no driver); `spawn` is
  unaffected, as it requires only `'static`, not `Send`. No runtime cost —
  the opt-out is a zero-sized `PhantomData<*const ()>` field, which is how a
  type declines these auto traits on stable Rust (`impl !Send` remains
  nightly-only, rust-lang/rust#68318). Code that legitimately needs to reach
  another worker should send the data, not the handle.

- **Breaking (batched for the next release):** `PoolConfig` in `ringline-ping`,
  `ringline-redis`, `ringline-memcache`, and `ringline-http` is now opaque:
  construct with `PoolConfig::new(...)` (required parameters) plus chained
  setters (`connect_timeout_ms`, `tls_server_name`, and for redis
  `password`/`username`) instead of struct literals. Aligns the client crates
  with the workspace's no-public-fields API principle; adding a pool option is
  no longer a breaking change.

- **Breaking (batched for the next release):** `ringline-h2`'s `H2Error` and
  `H2Event`, and `ringline-http`'s `HttpError`, `Protocol`, `Body`, and
  `StreamingResponse`, are now `#[non_exhaustive]`, matching the other
  protocol crates' error/event enums and grow-prone value enums — adding a
  variant is no longer a breaking change. External matches on these enums
  need a wildcard arm (construction is unaffected). `ErrorCode` and `Frame`
  stay deliberately exhaustive (RFC-fixed; unknown wire values fold to
  `InternalError` / `Frame::Unknown`), and `ringline-h2`'s wire-level value
  structs (`FrameHeader`, `Priority`, `Settings`, `HeaderField`) keep their
  public fields as a documented sans-IO stance.

- **`recv_accumulator_max` now defaults to 1 GiB (was unbounded).** A peer
  that streams data without ever completing a message now gets its connection
  closed at the cap instead of growing a worker's memory without limit. The
  default is deliberately above Redis's `proto-max-bulk-len` default
  (512 MiB) because the protocol clients (`ringline-redis`,
  `ringline-memcache`) parse whole replies from the accumulator — a reply
  larger than the cap (including a large aggregate like `MGET`/`LRANGE`)
  closes the connection. Raise the cap (or restore `usize::MAX`) via
  `ConfigBuilder::recv_accumulator_max` if you expect replies above 1 GiB;
  servers facing untrusted peers should set something much smaller. Values
  below `recv_buffer_size` are now rejected at config validation.

### Fixed

- `ringline-memcache`: binary mode skipped client-side key validation, so the
  documented `MAX_KEY_LEN` (250) / `Error::KeyTooLong` contract silently did
  not hold in binary mode. Binary framing writes the key length into a
  `u16` header field, so an over-long key wasted a round trip and a key of
  64 KiB or more wrapped that field while the full key still went on the wire
  — desyncing the connection permanently. All four binary request paths
  (`fire_get`, `fire_set`, `fire_delete`, and the guarded-SET prefix) now
  validate the key before appending any bytes, so a rejected request leaves no
  partial frame in the write buffer and registers no guard or pending op.

- `ringline-grpc`: `max_message_size = usize::MAX` (the "cap disabled" idiom)
  made the gzip/zstd decompression limit wrap to zero in release builds —
  every compressed message silently decoded as an empty payload (debug builds
  panicked on the overflow). The limit now saturates.

- io_uring: after a connection's Close SQE is submitted, no new send SQEs are
  pushed for it: late CQEs (partial resubmits, POLLOUT arms) release their
  resources and fail the waiter, and new sends/`shutdown_write` from handler
  callbacks are rejected with `NotConnected` instead of racing the in-flight
  Close. The `close_submitted` flag distinguishes this from half-close (peer
  FIN with legitimate sends still flowing), which is unaffected.
- io_uring: send-family CQEs are now validated against the connection
  *generation* before touching per-connection state, closing a
  misattribution window where a Send CQE that outlived its connection slot
  (a close racing an in-flight send) could be credited to whatever
  connection reused the index — worst case resubmitting the dead
  connection's bytes onto the new occupant's socket, or spuriously
  failing/draining its sends. Pool-slot ops (`Send`/`TlsSend`/`SendPollOut`)
  carry a truncated generation in the UserData payload; slab-backed ops
  (`SendMsgZc`, coalesced, recv-forward) record it in the slab entry.
  Per-connection send state is now also reset when a slot is reactivated:
  previously a reused slot could inherit `in_flight`/`close_pending` from
  its prior occupant's orphaned close — cleanup that had accidentally
  depended on the very misattribution these checks remove.
- io_uring: closed the two producers of such orphaned CQEs. `close_connection`
  no longer cancels an active `send_chain`'s accounting — the deferred Close
  now waits for the chain's in-kernel SQEs to drain. `DriverCtx::close` no
  longer forces `in_flight = false` and submits Close directly; it defers
  through the same `close_pending` path as `close_connection`, so queued and
  in-flight sends drain first (queued bytes now reach the wire instead of
  being dropped). TLS `close_notify` is serialized through the per-connection
  send queue instead of raw linked SQEs, and its timeout deadline —
  previously dead code — now force-closes a connection whose drain is stuck.
- mio backend: a plaintext connection that overflowed `recv_accumulator_max`
  dropped the overflowing bytes and kept the connection alive in a
  read-and-discard spin instead of closing it. Overflow now closes the
  connection, matching the io_uring backend and the mio TLS path. (Latent —
  unreachable with the previous unbounded default.)

## [0.5.5] - 2026-08-19

Coordinated client release picking up parser fixes from the protocol crates.
Core `ringline` has no functional change this cycle; it is bumped to carry the
release. `ringline-redis` 0.6.7, `ringline-memcache` 0.6.6, `ringline-ping`
0.5.3. Other crates unchanged (h2/h3/quic/http/grpc 0.5.2).

### Fixed

- `ringline-redis`: `resp-proto` 0.0.2 fixes RESP line framing. Both scanners
  inspected only the first `\r` in the buffer and gave up if it was not
  followed by `\n`, so a complete, CRLF-terminated line containing a stray `\r`
  reported `Incomplete` forever and stalled the connection. Reachable in
  practice: Redis keys are binary-safe and error replies echo user-supplied
  arguments. 0.0.2 also bounds protocol line length, so a peer that never sends
  a newline can no longer make the parser buffer without limit.
- `ringline-redis`, `ringline-memcache`: `ketama` 0.0.2 rejects ring
  configurations that previously misrouted or panicked -- more than `u16::MAX`
  nodes silently wrapped shard indices, and a ring whose nodes all had weight 0
  built successfully and then panicked inside `route`.
- `ringline-memcache`: `memcache-proto` 0.0.5 makes `ParseOptions::max_line_len`
  saturate instead of overflowing.
- `ringline-ping`: `ping-proto` 0.0.2 bounds response line length.

## [0.5.4] - 2026-08-19

Coordinated release covering a core startup-lifecycle fix, an HTTP/1.1 framing
overflow found by the new fuzz CI, and a memcache ASCII parser fix pulled in
from `memcache-proto` 0.0.4. Core `ringline` 0.5.4, `ringline-http` 0.5.3,
`ringline-memcache` 0.6.5. Other client crates unchanged (`ringline-redis`
0.6.6; ping/h2/h3/quic/grpc 0.5.2).

### Added

- Fuzzing: eight cargo-fuzz/libFuzzer targets covering the wire-facing parsers
  (h2 frame/HPACK/connection, h3 frame/QPACK, gRPC message/connection, HTTP/1.1
  response), in an excluded `fuzz/` workspace with committed seed corpora, plus
  a daily fuzz CI workflow with cross-run corpus persistence (#263, #303,
  #305, #307).
- `ringline-http`: off-by-default `fuzzing` feature exposing `#[doc(hidden)]`
  wrappers for the crate-private HTTP/1.1 parsers; no internal types are
  exported and there is no behavior change without the feature (#263).

### Fixed

- `ringline-memcache`: bumped `memcache-proto` to 0.0.4, which fixes an ASCII
  response framing bug on the `ResponseBytes` path this crate uses. A response
  line containing a bare `\r` was never framed -- `find_crlf` inspected only the
  first `\r` and gave up if it was not followed by `\n` -- so a complete,
  CRLF-terminated line reported `Incomplete` forever and stalled the connection.
  0.0.4 also bounds response line length, so a peer that never sends a newline
  can no longer make the parser buffer without limit.
- `ringline` (core): listener creation is delayed until every worker has
  completed its fallible backend preparation. A startup failure now rolls back
  partial workers and runtime descriptors before `launch()` returns, allowing a
  caller to retry safely without having exposed a listening socket. Listener
  errors consequently surface only after worker startup and teardown, so errors
  such as `AddrInUse` may take longer to return than before. Errors from a worker
  event loop after the listener becomes live remain observable through its join
  handle.
- `ringline-http`: chunked-decoding arithmetic overflow on a chunk-size line
  near `usize::MAX` (e.g. `FFFFFFFFFFFFFFFc\r\n`). Reachable when
  `set_max_chunk_size` is raised to disable the cap (the default 16 MiB cap
  rejects such sizes first): debug builds panicked on peer-controlled input;
  release builds silently wrapped the chunk length. The framing offsets now use
  checked arithmetic and reject the chunk as invalid. Found by the first
  persistent-corpus fuzz CI run (#308).

## [0.5.3] - 2026-07-23

Coordinated release of two `io_uring` correctness fixes surfaced by the cachecannon
valkey-search harness (cachecannon/cachecannon#116). Core `ringline` 0.5.3 fixes a
multi-chunk send-completion wake race; `ringline-redis` 0.6.6 lifts the recv-side
collection cap. Other client crates are unchanged (`ringline-memcache` stays 0.6.4;
`-ping` / `-h2` / `-h3` / `-quic` / `-http` / `-grpc` stay 0.5.2).

### Fixed

- `ringline` (core): send-completion wake race for a logical send larger than one
  send-copy pool slot (16 KiB). Such a send is split into several chunks serialized
  through the per-connection send queue, but a connection has a single send waiter;
  it was woken on the *first* chunk's completion (a short byte count) and consumed, so
  the remaining chunks' completions found no waiter and were dropped, hanging a caller
  awaiting the full logical send. Each logical send's final chunk now carries an
  `end_of_send` marker and the waiter is woken exactly once, on that completion, with
  the whole logical byte count — while independent pipelined sends on one connection
  still each wake with their own count. Timing/kernel-sensitive: deterministic on
  Linux 6.1 aarch64, masked on 6.12 x86. (#299)
- `ringline-redis`: `read_value` (behind `Client::cmd` and `Pipeline::execute`) no
  longer caps array replies at resp-proto's 1024-element default, which surfaced as a
  `CollectionTooLarge` protocol error that closed the connection on a large `LRANGE`,
  an `FT.SEARCH` with large `k`, or a `SCAN` batch that overshot `COUNT`. The
  collection caps are lifted to a bounded `1 << 20` — not `usize::MAX`, since array
  parsing pre-allocates `Vec::with_capacity(announced_len)`, so an uncapped limit
  would be an OOM vector on a hostile announced length. (#298)

## [ringline-redis 0.6.5] - 2026-07-22

Per-crate patch release (`ringline-redis` only; other crates unchanged). Adds
RESP3 null handling to the GET reply parser so a `HELLO 3` connection classifies
a GET miss correctly instead of erroring.

### Fixed

- `ringline-redis`: `parse_get_header` now treats the RESP3 null header (`_\r\n`)
  as a GET miss (`GetHeader::Nil`), matching the RESP2 `$-1\r\n` behavior.
  Previously a GET miss on a RESP3 (`HELLO 3`) connection hit the catch-all and
  surfaced as `UnexpectedResponse`, poisoning the connection on the borrow/segments
  path. Waiting for the CRLF means all three GET drain paths (io_uring state
  machine, mio drain, sequential borrow) consume the 3-byte frame exactly, so no
  call-site changes were needed. SET/DEL were already correct via `read_value`
  (RESP3 null decoded through resp-proto's `resp3` feature). (#294)

## [0.5.2] - 2026-07-21

Coordinated minor release (additive — no breaking API changes). Core `ringline` 0.5.2 lands segmented zero-copy recv (Modes A/B/C) + occupancy; `ringline-redis` and `-memcache` 0.6.4 add the streaming/borrow clients (`recv_meta`, `get_stream`/`set_stream`, `OpKind`/`RespMeta`, memcache `get_cas`). Other client crates unchanged since 0.5.1 (`ringline-ping` / `-h2` / `-h3` / `-quic` / `-http` / `-grpc` stay 0.5.2).

### Added

- `ringline-redis`: streaming GET — `Client::get_stream(key) -> Option<ValueStream>`
  (single-connection `Client` only). The value body is delivered over the
  runtime's segmented-recv API instead of being materialized: `ValueStream`
  exposes `len()`, `discard()` (consume without a gather copy), `next_segment()`
  (owned chunks), and `collect()` (the one materialization). Bounded to the
  parsed bulk length with an error on a short FIN; dropping a stream mid-value
  poisons (closes) the connection. io_uring only. Pooled/sharded/cluster `get`
  stay materialized. (`recv_streaming` fire/recv integration is deferred.)
- `ringline-memcache`: streaming GET — `Client::get_stream(key) -> Option<StreamValue>`
  (single-connection `Client` only). Mirrors the redis streaming API for the
  memcache wire format (`VALUE <key> <flags> <bytes>\r\n<data>\r\nEND\r\n`):
  the client parses the `VALUE` header, then streams the `<bytes>` value body
  over the runtime's segmented-recv API. `StreamValue` exposes `flags()`, `len()`,
  `discard()` (consume without a gather copy), `next_segment()` (owned chunks),
  and `collect()` (the one materialization). Bounded to the parsed length with an
  error on a short FIN; dropping a stream mid-value poisons (closes) the
  connection. A miss (bare `END\r\n`) returns `Ok(None)`. io_uring only. The
  multi-key `gets(keys)` stays eager; pooled/sharded `get` stay materialized.
- `ringline-memcache`: streaming get-with-CAS —
  `Client::get_cas(key) -> Option<CasStreamValue>` (single-connection `Client`
  only). The CAS-carrying mirror of `get_stream`: issues `gets <key>`, parses the
  5-token `VALUE <key> <flags> <bytes> <cas>\r\n` header (CAS exposed via
  `CasStreamValue::cas()`), then streams the value body exactly like `get_stream`
  (bounded to `<bytes>`, `\r\nEND\r\n` trailer, short-FIN error, undrained-drop
  poison). A miss (bare `END\r\n`) returns `Ok(None)`. io_uring only.
- `ringline-redis` / `ringline-memcache`: streaming SET — `Client::set_stream`
  writes a large value from a caller-provided `SegmentSource` (a synchronous
  chunk-yielding trait, blanket-implemented for `Iterator<Item = Bytes>`) without
  gathering it into one contiguous buffer. The command framing declares the value
  length up front; the client streams chunks, then reads the reply. `len` is the
  authoritative contract: if the source yields fewer or more bytes, the connection
  is closed and `Error::LengthMismatch` is returned (a partial frame is already on
  the wire — the same poison discipline as the read side). Single-connection
  `Client` only; works on both backends (v1 copies each chunk into the send pool —
  zero-copy guarded streaming is a later optimization).
- `ConnCtx::end_segments()` — end segmented-recv delivery and restore the default
  `with_data`/`with_bytes` read path (gathering any still-held segments into the
  accumulator). io_uring only.
- `ConfigBuilder::forward_hold_cap` (default 64, 2× `MAX_IOVECS`) — per-connection
  held-buffer cap for Mode A `forward_to`. When a forwarding connection's held
  buffers reach the cap (a slow/high-latency sink, or a very large object), its
  multishot recv is cancelled so its TCP receive window closes and the source
  stops sending; the recv is re-armed once writes drain the hold below the cap.
  This bounds one slow forward so it cannot deplete the shared per-worker recv
  ring and `ENOBUFS`-starve other connections. New `forward_throttled` pool metric
  counts throttle events. io_uring only.

## [0.5.1] - 2026-07-17

Coordinated patch release. The fix is in core `ringline`; all client
crates are rebuilt against it and republished (`ringline-redis` 0.6.3,
`ringline-memcache` 0.6.3, and `ringline-ping` / `-h2` / `-h3` /
`-quic` / `-http` / `-grpc` 0.5.2). No client-crate API changes.

### Fixed

- `RecvAccumulator`: receiving a large response streamed across many recv
  completions no longer re-copies the entire accumulated buffer on every
  chunk (O(N·K) for an N-byte value in K chunks). Two causes: (1)
  `put_back()` now drops the empty `buf`'s handle to the allocation it
  shared with the frozen remainder (left behind by `take_frozen()`'s
  `split_to`), so `unfreeze()`'s `try_into_mut()` can recover the
  allocation and append only the new bytes instead of falling back to a
  full-remainder copy; (2) hot-path emptiness checks (`dispatch_cqe`
  zero-copy fast path, `WithDataFuture`, wait-readable) use a new
  non-merging `AccumulatorTable::is_empty()` instead of
  `data().is_empty()`, which forced a merge per recv CQE. This also makes
  the in-place-recovery path that `NeedAtLeast` (0.5.0) added to
  `unfreeze` actually reachable — until now `try_into_mut` always failed,
  so the reserve-honoring merge branch never ran. Measured with
  ringline-redis GETs of 64 MiB values (c8gn.16xlarge pair, io_uring):
  69 GB memcpy'd to receive 4.8 GB, single-connection fetch 197 ms
  (2.7 Gbps) → after the fix 0 full-remainder copies, 56 ms (9.5 Gbps,
  the per-flow wire cap); 32 connections: 15.8 → 200 Gbps (NIC line
  rate). 128 KiB pipelined workloads are unaffected (within noise).

## [0.5.0] - 2026-07-17

Coordinated release. Core `ringline` takes a breaking `ParseResult`
change; all client crates are rebuilt against it and republished
(`ringline-redis` 0.6.2, `ringline-memcache` 0.6.2, and
`ringline-ping` / `-h2` / `-h3` / `-quic` / `-http` / `-grpc` 0.5.1).

### Changed (BREAKING)

- `ParseResult` gains a `NeedAtLeast(usize)` variant and is now
  `#[non_exhaustive]`. A length-prefixed parser that has seen its header
  can announce the remaining byte count; the runtime reserves the recv
  accumulator once at full size instead of doubling through a multi-MB
  message arriving in chunks (~2× the payload in avoided memcpy). Only
  code that exhaustively matches `ParseResult` is affected — closures
  that construct it are untouched.

### Added

- `RecvAccumulator::reserve` / `AccumulatorTable::reserve`: record a
  high-water size target honored by every growth site (`append` and the
  freeze-merge path), clamped to `max_size` and cleared when the
  contents drain.
- Graceful degradation for responses larger than the provided recv ring
  (io_uring backend). A connection whose multishot recv parks on
  `ENOBUFS` with a partial message already accumulated now degrades to
  one-shot fallback recvs into pool-owned memory instead of stalling
  until buffers recycle — a parked receiver stops draining the socket,
  so the TCP window closes and the sender stalls for the park's
  duration. Plaintext accumulator-path connections only (TLS, recv
  sinks, zero-copy forward, and direct echo keep the park-until-
  replenish behavior). New metrics: `pool/recv_fallback` submissions
  and `bytes/fallback_received`; the shutdown `[ringline diag]` line
  gains `fallbacks=`. Rig-validated (64KiB ring): 4MB GET 30→216 req/s,
  16MB 1→22 req/s.
- Starved connections holding an unconsumed zero-copy buffer
  (`pending_recv_bufs`) now have the hold flushed to the accumulator on
  the replenish pass, returning its bid to the ring instead of waiting
  for the task to consume it.
- `pool/recv_parked` metric (+ `parks=` in the shutdown diag line) and a
  fix for the `ringline/ring` counter group being undersized (the
  `cqe_unknown_tag` slot never counted).

### ringline-redis 0.6.2

- Incomplete bulk-string replies return `ParseResult::NeedAtLeast`
  computed from the RESP `$<len>\r\n` header, so multi-MB values reserve
  their accumulator once instead of regrowing per chunk.

### Other client crates

- `ringline-memcache` 0.6.2, `ringline-ping` / `ringline-h2` /
  `ringline-h3` / `ringline-quic` / `ringline-http` / `ringline-grpc`
  0.5.1: rebuilt against core 0.5.0. No API changes.

## [ringline-memcache 0.6.1] - 2026-07-16

### Fixed

- Values larger than 1 MiB are no longer rejected client-side. The
  `validate_value` / `validate_value_len` checks (and the
  `MAX_VALUE_LEN` constant) were removed from the encode path —
  memcached's `-I` item-size limit is a tunable server knob, so an
  oversized value now goes on the wire and the server replies with a
  clean `SERVER_ERROR object too large for cache` instead of the client
  second-guessing it. The 250-byte `MAX_KEY_LEN` check is retained (an
  oversized key corrupts the command frame).

### Removed

- `Error::ValueTooLong` variant and the `MAX_VALUE_LEN` constant.
  Non-breaking: `Error` is `#[non_exhaustive]` and the constant is a
  `pub const` downstream can redefine.

## [ringline-redis 0.6.1] - 2026-07-16

### Fixed

- Bulk-string responses larger than 1 MiB no longer fail. `read_value()`
  switched from resp-proto's default `Value::parse_bytes` (which caps bulk
  strings at `DEFAULT_MAX_BULK_STRING_LEN`, 1 MiB) to
  `Value::parse_bytes_with_options` with `max_bulk_string_len: usize::MAX`.
  Previously a larger value from a real Redis server (Redis 7's
  `proto-max-bulk-len` defaults to 512 MiB) hit `BulkStringTooLong` →
  `Error::Protocol` → a deliberate connection close. The runtime
  `RecvAccumulator` capacity remains the genuine backstop.

## [0.4.1] - 2026-07-16

### Security

- Bumped `crossbeam-epoch` 0.9.18 → 0.9.20 in the committed lockfile for
  RUSTSEC-2026-0204 (dev-dependency via criterion; does not affect
  downstream consumers of the published crates).

## [0.4.0] - 2026-07-06

Coordinated breaking release carrying the 2026-07 full correctness audit
(~35 fixes across 11 PRs), two performance phases, and a hardware-verified
NVMe passthrough path. Crate versions: **ringline 0.4.0**;
**ringline-redis / -memcache 0.6.0**;
**ringline-ping / -http / -grpc / -quic / -h2 / -h3 0.5.0**.

### Breaking

- **Breaking:** `nvme_read` / `nvme_write` are now `unsafe fn` — the caller
  must guarantee the buffer is valid, aligned, and outlives the returned
  future. The previous safe signatures allowed safe code to hand the kernel
  a dangling buffer.
- **Breaking:** `sleep` / `timeout` now panic on timer-pool exhaustion, as
  their documentation always stated; use `try_sleep` / `try_timeout` for
  fallible acquisition.

### Fixed

- NVMe passthrough was entirely non-functional: `NVME_URING_CMD_IO` was `0`
  instead of the kernel ioctl encoding (`0xC048_4E80`), so every command
  returned `ENOTTY`. Now hardware-verified (byte-exact LBA reads vs the
  block device) with a read-only smoke test in `examples/nvme_smoke.rs`.
- Executor: waking a parked task via a cloned `std::task::Waker` was fully
  broken (lost wakeups / self-wake deadlock); mpsc channel waiters are now
  FIFO with `Receiver` drop cleanup; cancelled futures deregister their
  waiters.
- TLS (io_uring): ciphertext is serialized through the per-connection send
  queue — concurrent sends could interleave TLS records on the wire
  (`bad_record_mac` at the peer); >64 KiB sends encrypt interleaved with
  draining instead of failing at rustls's buffer cap; `EAGAIN` arms POLLOUT
  instead of dropping records.
- TLS (mio): fixed the long-standing >16 KiB busy-spin; TLS output is
  queued through pending sends with correct close-path flushing.
- Connection lifecycle: deferred-close now finalizes ZC / recv-forward
  sends (fd leaks), retry backoff re-pushes instead of wedging, accept4 is
  woken at shutdown (prompt-relaunch `EADDRINUSE`), pidfd leaks on
  `Spawn` / `WaitFuture` drop are fixed, and NOFILE sizing accounts for all
  workers on mio.
- Disk / NVMe completions: CQE keys are sequence-tagged (stale-slot
  collisions), NVMe completions with positive status words are errors
  instead of silent success, fs `stat` results are keyed consistently.
- UDP: GRO-coalesced datagrams split correctly in `recv_from` /
  `with_datagram`; recv-buffer bids replenish on error CQEs; connect
  timeout CQEs check the connection generation.
- Protocol clients: responses could be misattributed after a direct send
  (`flushed_count`); cluster topology refresh continues past dead nodes;
  TTFB is stamped after the read; redis closes the connection on protocol
  errors.
- io_uring submit: `EINTR` retries, `EBUSY` treated as backpressure.

### Added

- `ConnCtx::eof_truncated()` — distinguishes a peer FIN mid-message from a
  clean close.
- `ConfigBuilder::no_fs()` and `close_notify_timeout_ms`.
- `examples/nvme_smoke.rs` — read-only NVMe passthrough hardware check.
- `docs/send-completion-design.md` — why CQE-skip is unsound for pool-backed
  sends, MSG_WAITALL rationale, and io_uring zero-copy-RX scoping.

### Performance

- Accumulator rewind: `with_bytes` put-back is O(1) via refcounted
  remainders (pipelined parse microbenchmarks −43% to −92%); "0-copy recv"
  now holds for pipelined parsing.
- Guard batching: `MAX_GUARDS` 4→8 and chained sub-threshold guard sends
  fold into copied sends — measured **−10% client CPU at NIC line rate** on
  guarded 8 KiB SET pipelines.
- TLS sends encrypt directly into send-pool slots (3 copies → 2).
- `MSG_WAITALL` on stream sends: short sends retry in-kernel (5.19+)
  instead of a CQE → resubmit → CQE round trip.
- Event-driven `ENOBUFS` re-arm ends recv-starvation spinning; buffer
  replenishment is flushed before blocking waits.
- mio backend: per-iteration O(n) scans (pending sends, completions, both
  timer scans) replaced with dirty-lists and a timer min-heap.
- Sharded / cluster clients reuse encode buffers and use `itoa` on hot
  paths.
- SMT-aware worker pinning: one worker per physical core regardless of
  sibling enumeration order.

### Changed

- On io_uring, `udp_recv_queue_capacity` is clamped to the recv ring size —
  queued datagrams pin ring buffers, so the excess depth was unusable
  (overload now surfaces as counted drops instead of a silent stall).
- `core_offset` indexes physical cores when `core_offset + workers` fits
  the machine's physical core count (raw logical ids otherwise).

## [0.3.0] - 2026-06-25

Coordinated breaking release. Crate versions:
**ringline 0.3.0**; **ringline-redis 0.5.0**, **ringline-memcache 0.5.0**;
**ringline-ping / -http / -grpc / -quic / -h2 / -h3 0.4.0**.
Headline: the public API surface is simplified and made opaque (see Breaking),
on top of the 0.2.1 performance-audit work.

### Breaking

- **Breaking:** removed the unused `AsyncSendBuilder::build_await` and
  `AsyncSendBuilder::submit_batch_await` methods (use `build` / `submit_batch`
  with an awaited `SendFuture` if needed), and unexported the internal
  `MAX_IOVECS` / `MAX_GUARDS` constants (they are no longer part of the public API).
- **Breaking:** `Config` fields are now private; construct and configure it via
  `ConfigBuilder` (e.g. `ConfigBuilder::new().workers(8).tcp_nodelay(true).build()?`).
  Direct struct construction / field mutation and `ConfigBuilder::config_mut()` are
  removed. This ensures `Config::validate()` always runs. `Config::default()` is unchanged.
- **Breaking:** `Error` and `UdpSendError` are now `#[non_exhaustive]` (match arms must include `_`).
- **Breaking:** `TlsInfo` fields are private; read them via accessor methods
  (`protocol_version()`, `cipher_suite()`, `alpn_protocol()`, `sni_hostname()`).
- **Breaking:** construct `TlsConfig` / `TlsClientConfig` via `::new(...)` instead of struct literals;
  their fields are now private.
- **Breaking:** `WorkerConfig` and `RecvBufferConfig` are no longer exported; configure workers and
  recv buffers via the `ConfigBuilder` setters (`workers`, `pin_to_core`, `core_offset`, `recv_buffer`).

## [0.2.1] - 2026-06-13

Coordinated release of the 2026-06 performance audit:
**ringline 0.2.1**, **ringline-redis 0.4.0**, **ringline-memcache 0.4.0**.

### Removed

- The `ringline-momento` client crate has been removed.

### Added

- The memcache client gained an opt-in write-coalescing layer (`ClientBuilder::max_batch_size`):
  multiple `fire_*` commands batch into a single send, matching the redis client. Defaults to 1
  (no coalescing) so existing behavior is unchanged.
- `Config::send_zc_threshold` (and `ConfigBuilder::send_zc_threshold`) — guard
  sends with total length below this threshold (default 4096 bytes, `0` =
  always zero-copy) are gathered into the send copy pool and submitted as a
  plain `Send` instead of `SendMsgZc`.
- The send copy pool now increments the `send_exhausted` pool metric when it has
  no free slot, giving visibility into send-side backpressure (previously the
  pool returned empty silently).

### Changed

- TLS recv decrypts directly from rustls into the connection accumulator via
  `BufRead::fill_buf`/`consume`, removing the per-worker 16 KiB scratch buffer and
  one copy of every received plaintext byte (was rustls -> scratch -> accumulator,
  now rustls -> accumulator).
- redis/memcache clients gained `ClientBuilder::zc_threshold` (default 4096): `fire_set_with_guard`
  values below the threshold are copied into the coalescing send buffer so they batch like plain
  SETs instead of taking the scatter-gather guard path (which flushed every few ops), recovering
  ~17% throughput on small pipelined SET workloads. Larger values keep the zero-copy guard path.
- The io_uring event loop skips the `io_uring_enter` syscall in `flush()` when no
  SQEs are queued; deferred task_work and completions are reaped by the next
  `submit_and_wait`, removing a redundant syscall on iterations that produce no sends.
- The mio-backend TLS send path encrypts directly into the owned send buffer
  instead of encrypting into shared scratch and cloning, removing one ciphertext
  copy per TLS send.
- ringline-redis and ringline-memcache encode paths no longer heap-allocate per
  request: commands encode into a reusable per-client buffer (or directly into
  the coalescing write buffer), guard-SET prefixes append in place, and integer
  formatting uses `itoa`. Wire format is byte-identical (golden-tested).
- Small guard sends no longer pay zero-copy bookkeeping (in-flight slab entry
  plus a ZC notification CQE per send). For small values the memcpy is cheaper
  than the two-completion lifecycle, removing a small-value `SET` throughput
  plateau observed in benchmarks. Sends at or above the threshold, sends that
  don't fit a send pool slot, and TLS sends are unchanged.
- Event-loop wall-clock stall instrumentation (the `[ringline stall]` shutdown
  report) is now opt-in via the `RINGLINE_LOOP_DIAG` environment variable. The
  per-iteration `Instant::now()`/`elapsed()` reads it required are skipped by
  default, removing ~4 clock reads per event-loop iteration on the hot path.
  The `[ringline diag]` iteration-mix counters remain always-on.
- `with_bytes` zero-copy parsing avoids a per-parse heap allocation when
  stashing the unconsumed remainder: `take_frozen()` detaches via `split_to`,
  so the prepended remainder reuses the allocation's tail capacity instead of
  allocating a fresh buffer. `WithBytesFuture` also drops two redundant
  connection-table lookups per poll.
- `CancellationToken` futures register as a waiter once instead of rescanning
  the waiter list on every poll (O(1) vs O(n)).
- io_uring event-loop memory traffic reductions on the hot path: the CQE drain
  batch no longer carries the unused 16-byte `big_cqe` extended payload per CQE;
  the six per-tick send-retry drains reuse a swap-buffer instead of heap-
  allocating a fresh `Vec` whenever retries are pending (SQ-full backpressure);
  and consumed provided recv buffers are now replenished to the kernel ring at
  the end of `drain_completions` (same iteration they were consumed) instead of
  at the top of the next tick, keeping the buffer ring fuller under burst.
- The executor de-duplicates ready-queue entries per poll batch, avoiding
  redundant task-poll passes when many completions target the same connection
  in one drain.

## [0.2.0] - 2026-06-08

### Breaking

- Worker thread count now defaults to **physical core count** (read from sysfs
  topology on Linux) rather than logical CPU count. On hyperthreaded systems
  this halves the default worker count, eliminating HT contention and
  significantly improving per-core throughput. Deployments that relied on the
  logical-CPU default should set `Config::workers(n)` explicitly to restore the
  previous count. `ringline::physical_core_count()` is exported as a public
  helper for callers that want to replicate the new default. (#202)

### Fixed

- `tick_timeout_armed` is now only set to `true` when `submit_tick_timeout`
  actually succeeds. Previously the flag was set unconditionally, so a full
  submission queue at arm time would silently leave the event loop without a
  periodic wakeup timer until the next real CQE arrived.

### Added

- Event-loop diagnostics now emit a `[ringline stall]` line at shutdown alongside
  the existing `[ringline diag]` line. It reports per-worker counts and worst-case
  durations for both the kernel-wait phase (`submit_and_wait`) and the userspace
  work phase (drain, task polling, `on_tick`), split into ≥1 ms / ≥5 ms / ≥10 ms
  buckets. Useful for diagnosing tail latency from OS scheduler preemption or SQ
  contention.

## [0.1.2] - 2026-04-26

### Added

- Safe `read_into` / `write_from` interface for fs io. (#126)

## [ringline-h3 0.2.1] - 2026-04-24

### Fixed

- `H3Connection::send_data` no longer drops body bytes when the peer's flow-control window is tight. Previously the `usize` returned by `QuicEndpoint::stream_send` was ignored, so any partial-write remainder went silently into the void; now it's queued and flushed on subsequent `QuicEvent::StreamWritable` events. `stream_finish` is deferred until the queue drains. (#119)

### Added

- `H3Connection::has_pending_writes(stream)` reports whether queued bytes are waiting for flow-control credit. (#119)
- `H3Connection::send_data_bytes(stream, data: Bytes, fin)` — end-to-end zero-copy send for callers that already hold a `Bytes`. The DATA frame header is the only fresh allocation on the wire path; partial writes and queue spills stay refcounted (no `extend_from_slice`). (#120)

### Changed

- Internal send queue is now `VecDeque<Bytes>`; queued bytes stay refcounted on backpressure (no memcpy on partial writes). All control-stream and request-stream sends route through the same chunks-based path. (#120)
- `ringline-quic` dependency bumped to `0.2.1` for `stream_send_chunks` and the `WriteError` re-export.

## [ringline-quic 0.2.1] - 2026-04-24

### Fixed

- `StreamReadable` is now emitted alongside `StreamOpened` when a stream opens with data in the first frame. quinn-proto's `on_stream_frame` suppresses the Readable event in that exact case; applications waiting on `StreamReadable` before reading would hang for short one-shot messages. (#117)

### Added

- `QuicEndpoint::flush()` drains pending transmits on all connections — call it after `stream_send` / `open_*` so frames don't sit buffered until the next inbound datagram. (#117)
- `QuicEndpoint::stream_send_chunks(conn, stream, &mut [Bytes])` wraps quinn-proto's `SendStream::write_chunks` for scatter-gather zero-copy sends; partial chunks are advanced in place via `Bytes::split_to`. (#120)
- Re-exports `quinn_proto::WriteError` so downstream crates can match on `WriteError::Blocked` without taking quinn-proto as a direct dependency. (#119)

### Changed

- `QuicConfig` now derives `Clone`. All inner state is `Arc`-backed, so cloning stays cheap and one config can drive multiple per-worker endpoints. (#115)

## [0.1.1] - 2026-04-24

### Added

- `UdpCtx::send_ready()` awaits a free UDP send slot. (#116)
- `Config::udp_send_slots` controls per-socket UDP send pipeline depth (default 64). (#115)
- `Config::udp_recv_buffer` configures the dedicated provided buffer ring for UDP multishot recv. (#118)

### Changed

- UDP sends are now pipelined on the io_uring backend — up to `Config::udp_send_slots` datagrams in flight per socket. (#115)
- UDP recv now uses multishot `recvmsg` with a provided buffer ring on the io_uring backend, eliminating per-datagram SQE resubmission and the 65 KiB per-socket recv buffer. (#118)
- Upgraded `metriken` to 0.9 and switched to its built-in `ShardedCounterGroup`; the metrics module now exposes counter groups (e.g. `metrics::UDP.increment(udp::DATAGRAMS_SENT)`) instead of standalone counters. (#114)

### Fixed

- `shutdown_write` is deferred until the per-connection send queue drains, preventing FIN from racing pending sends. (#111)

### Removed

- **Breaking:** `UdpSendError::SendInFlight` variant. The slot ring made it unreachable; exhaustion now uniformly returns `UdpSendError::PoolExhausted`.

## [ringline-redis 0.2.1] - 2026-04-18

### Changed
- `max_batch_size` knob on `ClientBuilder` controls fire command coalescing. Default is 1 (each `fire_*` sends immediately, matching pre-v0.1 behavior). Set higher for pipelined workloads to coalesce multiple commands into a single send.

## [0.1.0] - 2026-04-18

### Added
- **Cross-platform mio backend** — ringline now compiles and runs on macOS and Linux without io_uring. The backend is selected automatically via `build.rs` (io_uring on Linux 6.0+, mio elsewhere). Use `--features force-mio` to opt into mio on Linux. The public API is identical across backends. (#94–#102)
- `ringline::backend()` returns `Backend::IoUring` or `Backend::Mio` for runtime detection (#95)
- `nvme_flush()` async free function for NVMe flush operations (#93)
- Per-command byte metrics (`tx_bytes`, `rx_bytes`), `latency` on `CompletedOp`, and TTFB tracking for redis, memcache, and momento clients (#91)

### Changed
- Backend selection is automatic — no feature flags needed. `io-uring` is a target-conditional dependency (Linux only). `futures-io` is always enabled. (#95)
- **ringline-redis**: `fire_*` commands are now coalesced into a single send per pipeline batch, reducing TCP segments from N to 1 under deep pipelining. Guard values remain zero-copy via scatter-gather I/O. (#104)
- CI now tests both io_uring and mio backends, including Redis, Memcache, and public server integration tests on mio (#96–#102)

### Fixed
- Correct `send_ts` for TTFB calculation in momento multiplexed recv (#92)
- Add retry with backoff for crates.io rate limits in CI (#90)

## [0.0.5] - 2026-04-09

### Fixed
- Skip Momento integration tests in CI when `MOMENTO_ENDPOINT` secret is not configured
- Pass secrets to reusable CI workflow in release pipeline (`secrets: inherit`)

## [0.0.4] - 2026-04-09

### Fixed
- Treat empty `MOMENTO_ENDPOINT` and `MOMENTO_REGION` env vars as unset in `Credential::from_env()`
- Update workspace dependency in `tag-release.yml` dev version bump

## [0.0.3] - 2026-04-09

### Added
- Async filesystem module with native io_uring file I/O
- Async process spawning with `Command` builder
- `spawn_blocking` for offloading blocking work to a thread pool
- `CancellationToken` for structured cancellation
- `ConnStream` with `AsyncRead`/`AsyncWrite`/`AsyncBufRead` traits
- `JoinHandle` for `spawn_with_handle`
- Async oneshot and mpsc channels
- Signal handling for graceful shutdown
- Dedicated DNS resolver pool
- Unix domain socket support
- Zero-copy recv/send paths and benchmark suite with standalone bench binaries
- HTTP compression support (gzip, zstd, brotli)
- gRPC per-message compression support (gzip, zstd)
- Fire/recv pipelining API for redis, memcache, and momento clients
- `send_request()` for client-side HTTP/3 on `H3Connection`
- `ringline-http` crate with HTTP/2 and HTTP/1.1 async client
- `ringline-grpc` sans-IO gRPC client framing layer
- `ringline-h2` sans-IO HTTP/2 client framing layer
- `ringline-momento` multiplexed Momento cache client
- `ringline-ping` client crate
- `ringline-bench` benchmark suite
- Kernel `SO_TIMESTAMPING` support behind `timestamps` feature
- `sqpoll_idle_ms` option in `ConfigBuilder`
- `PingAcknowledged` event on HTTP/2 PING ACK
- Streaming response support for `ringline-http`
- Extensive test coverage: property-based CQE dispatch tests, fault injection, buffer exhaustion stress tests, TLS end-to-end, connect timeout, parse error, and integration tests

### Changed
- TLS (rustls) is now always-on; removed feature flag
- Hardened `MemoryRegion`, `RegionId`, and `UserData` types
- Audited and cleaned up `#[allow(dead_code)]` annotations; gated test-only methods with `#[cfg(test)]`
- Reduced per-request allocations in `ringline-momento` (send 4→1 copies, recv 1→0 copies)
- Use `VecDeque` for gRPC event queue

### Fixed
- Chunk oversized data in copy send path
- Handle SQE submission failures instead of silently discarding
- Correct partial send offset and validate `buffer_size` in `SendRecvBuf`
- Conditional `inc_pending_notifs` in shutdown ZC handler
- Reset streams above `last_stream_id` on GOAWAY
- Add generation check to send retry resubmission
- Drop `DiskIoFuture` waiter entry on future drop
- Mark connection disconnected on send failure in redis/memcache
- Split DATA frames exceeding remote `MAX_FRAME_SIZE` in HTTP/2
- Clear pending on error and fix HPACK table size target in momento/h2
- Consume trailer section in chunked transfer encoding
- Prevent `num_blocks=0` underflow in NVMe read/write commands
- Wake send waiter on copy retry failure
- Replenish recv buffer on stale connection CQE
- Fix non-ZC and ZC chain send resource leaks
- Retry partial ZC send resubmission on next tick when SQ full
- Unregister provided buffer ring before munmap on shutdown
- Return errors from TLS connection creation instead of panicking
- Handle timer pool exhaustion gracefully instead of panicking
- Clear waiter flags when `SendFuture`/`ConnectFuture` are dropped
- Clear pending queue on `recv()` read error in redis/memcache
- Retry accept on `ECONNABORTED`/`ECONNRESET`/`EPERM`
- Retry eventfd re-arm on SQ-full failure
- Check both flow control windows before consuming either in HTTP/2
- Only increment ZC `pending_notifs` on successful send
- Set `recv_mode` to Multi for plaintext outbound connections
- Track UDP send errors and drain ZC slab on shutdown
- Use `read_unaligned` for cmsghdr and timespec parsing
- Drop projected `Pin<&mut F>` before overwriting `MaybeDone`
- Avoid Stacked Borrows violation in `poll_ready_tasks`
- Prevent duplicate error events on frame decode failure in HTTP/2
- Propagate pool exhaustion during TLS output flush
- Return parse error on malformed HTTP/1.1 response headers
- Close connection on intermediate TLS send failure
- Wake waiters before closing connection on TLS recv error
- Return `Consumed(len)` on fatal parse errors to prevent task hang

## [0.0.2] - 2026-02-21

### Added
- `ringline-redis` — Redis client with RESP protocol, sharded pools, and Redis Cluster support
- `ringline-memcache` — Memcache client with binary protocol and ketama-based sharded pools
- `ringline-quic` — QUIC transport layer
- `ringline-h3` — HTTP/3 framing layer (QPACK, Huffman, QUIC frame codec)
- Instrumented client wrappers for Redis and Memcache with per-request latency callbacks and optional histogram metrics
- Zero-copy SET operations via `SendGuard` for both Redis and Memcache clients
- `direct_io_write` and `nvme_write` async free functions

### Changed
- Replaced local `resp-proto`, `memcache-proto`, and `ketama` crates with published crates.io dependencies

### Fixed
- Added `workflow_call` trigger to CI for reusable workflow support
- Resolved clippy `type_complexity` warnings in instrumented clients

## [0.0.1] - 2026-02-21

### Added
- Initial release
- Thread-per-core io_uring runtime with CPU pinning
- `AsyncEventHandler` trait with RPITIT `on_accept` for one-task-per-connection
- `ConnCtx` async API: `send()`, `send_nowait()`, `with_data()`, `with_bytes()`
- `ParseResult` enum for recv closure return values
- Outbound TCP connections via `connect()` and `connect_with_timeout()`
- UDP support via `on_udp_bind()` and `UdpCtx`
- Timer primitives: `sleep()`, `timeout()`, `sleep_until()`, `timeout_at()` with fallible variants
- Standalone tasks via `spawn()`
- Zero-copy sends with `SendGuard` trait and `GuardBox` inline storage
- Scatter-gather sends via `send_parts()` builder
- `ConfigBuilder` with builder pattern and `build()` validation
- `RinglineBuilder` for launching workers with optional TCP listener
- TLS via rustls (always enabled)
- NVMe passthrough via io_uring
- Direct I/O (O_DIRECT) file reads via io_uring
- `select()` / `select3()` and `join()` / `join3()` combinators
