# 2026-11: Audit of the send and receive paradigms

- **Status:** open — 28 confirmed findings (F1 to F28), 10 plausible (PL1 to PL10), 23 documentation findings (D1 to D23) and 18 design limitations put to the owner as questions (L1 to L18). Fixed, chosen by the owner from this record: F1 (#849), F2 (#850), PL10 (#886; its trailing open item closed by #903), and L18 answered with a handshake timeout (#868); F27, F28, L18 and PL10 were found while reviewing those fixes. Fixed later, citing this record: F3 (#1010), F27 and F28 (#1012), F4 and L10 (0.7.0-alpha.189: `SendGuard::as_bytes` replaces `as_ptr_len`, read after the guard is stored in its slab entry), F6 (#1008); after the f03eb85d reconciliation, F21 (#1035) and F17, F18 and D23 item 1's rustdoc half (#1036), F24 and D14 (#1038), PL4 (#1039), L12 (#1040), PL7, D17 and L2 (RINGLINE-23 (#1064); L2 by owner decision on 2026-12-04), L17 item 1 (#1041), L17 item 2 and the non-UTF-8 half of item 3 (#1044), F10 and F20 (#1049), F7, L17 item 4 and F23 (#1050; F23's io_uring `ConnectionAborted` did not reproduce at bab3b0cd on Linux 6.12 or 7.3; the failed-send arm is fixed on both backends), F16, PL9 and D12 (#1051), PL1, PL2 and the zero-copy half of PL6 (#1052), F25, PL3 and L16, with L13 implemented by owner decision and L14 measured (RINGLINE-18; see its section at the end; kept as-is by owner decision on 2026-12-07 after RINGLINE-48 evaluated keeping order), D6, D8, D9, D11, D13, D15, D20 and D22 (RINGLINE-29, documentation; D10 left by owner decision), and by the same task completed D1 (#921, #925, #955), D5 (#986), D18 (#1006), D19 (#952), F22 (#965, #986) and F26 (#952, #986, #1016); D16 (RINGLINE-29 and RINGLINE-49, documentation); F15, completing #921 and #925 (RINGLINE-20, #1076); F9, F11 and D21, with L11 decided by the owner (RINGLINE-16; see its section at the end). Fixed by PRs that did not cite this record: F5 (#928), F8 (#857), F14 (#921), D4 (#965), PL8 (#1028). No longer applies: D7 (`send_chain` removed, #986); F12, F13, D15 as written, and the plaintext halves of L4 and L5 (mio's receive rework, #1026). Partly fixed or partly removed: F24 (#965; completed by #1038), PL6 (#954; completed by #1052), D23 (#1006, #1007). Reconciled against `main` at 146025cc on 2026-11-15, at 97597ea8 on 2026-11-22, at b826b824 (#1016) on 2026-11-24 and at f03eb85d on 2026-12-03, by reading. Open at f03eb85d: 16 confirmed findings, 8 plausible, 21 documentation findings and L1 to L9, L11 to L17 (L12 and L17 item 1 since fixed), with no owner decision recorded on the limitations; the io_uring arm of F23 and PL6's trigger need a Linux run (F23's arm since traced on Linux in #1050; PL6's trigger: none on mainline, from reading kernel source before the owner's 2026-12-07 rule; not verified by measurement). The invariant list was confirmed by three agents, not agreed line by line with the owner. The TLS halves of L4 and L5 were put to the owner as a proposal (RINGLINE-27); the owner chose receiving only for a parked reader, with a bounded receive before a TLS connection's `Close`, on 2026-12-07, amended the same day to receive to the end with no reader once the peer's FIN arrives; RINGLINE-57 implemented it, which closes the TLS halves of L4 and L5 on both backends
- **Span:** 2026-11-09 to 2026-11-10 · tree 6851de26 (`main`, 0.7.0-alpha.68) · PRs: #849 (F1), #850 (F2), #868 (L18), #886 (PL10); without citing this record: #857 (F8), #921 (F14; F15 and D1 in part), #925 (F15 and D1 in part), #955 (D1 in part), #928 (F5), #952 (F26 and D19 in part), #954 (PL6 in part), #903 (PL10's open item), #965 (D4; F22 and F24 in part), #986 (D7; F22, F26 and D5 in part), #1028 (PL8), #1026 (F12, F13, D15; L4 and L5 in part), #1007 (D23 in part); citing it: #1006 (D18 and D23 in part), #1008 (F6), #1010 (F3), #1012 (F27, F28), #1016 (F4, L10, F26's adds), #1035 (F21), #1036 (F17, F18, D23 in part), #1038 (F24, D14), #1039 (PL4), #1040 (L12), #1041 (L17 item 1), #1044 (L17 items 2, 3) · reconciled 2026-11-15 at 146025cc, 2026-11-22 at 97597ea8, 2026-11-24 at b826b824 (#1016) and 2026-12-03 at f03eb85d

## Goal

Audit the public ways to send and receive in the `ringline` crate, taken as a
set, against the contract each one states, on both backends. No diff was
under review. Five questions: correctness, ordering and stale completions,
failure and teardown, resource bounds, and whether the docs state what the
code does. Performance was not a question.

Method (`cs:audit`):

1. Scope and invariants written first. The owner agreed the scope (the
   entry points as a set with each one's stated contract; UDP and Unix
   domain sockets included). The owner did not review the invariant list
   line by line: they accepted the draft on assumption and asked for
   subagents to confirm it. Three fresh agents checked the draft against the
   docs, rustdoc and test names, corrected it, and added the stated
   properties the draft had missed. The list below is their corrected list.
   The long lists they produced (RM, SM, UM, UX, RL, the Q1 and Q2 tables)
   are in [the lists file](2026-11-send-recv-paradigms-audit-lists.md).
2. A state map of the receive and send paths on both backends.
3. Eleven fresh read-only reviewer agents in parallel, one per concern:
   io_uring receive mechanism; readers and the accumulator; TLS receive, the
   mio receive path and `ConnStream`; forwards; send contracts per entry
   point; the 45 commits since the send-path audit against that audit's
   invariants; send and receive together (half-close, close, two tasks);
   UDP; Unix domain sockets; docs against code for receive; docs against
   code for send. No reviewer built or ran ringline. The Unix reviewer ran
   five python socket probes on the audit host for kernel behaviour; where
   any other reviewer's claim depends on kernel behaviour, the reviewer
   recalled it.
4. The auditor then built both backends on one host and wrote a
   reproduction for each finding that claims a failure and can be run: 10
   integration test files (44 tests) and 17 unit tests added to the lib
   test modules, none checked in. Host: Linux 7.2.6 arm64, rustc 1.98.1;
   io_uring is the default build there and mio is `--features force-mio`.
   This is the first audit of these paths in which io_uring findings were
   run; the two 2026-11-07 audits ran on macOS, where io_uring cannot be
   built.
5. Findings that are statements about documentation, or whose trigger the
   auditor could not produce, went to three more fresh agents as second
   readers, each told to check the quoted text and the cited path against
   the tree and to try to refute the finding. A second reader's agreement is
   a second reading, not a run, and the findings say which they rest on.

Unless a finding says otherwise, a reproduction was run once per backend.
The tests are deterministic in structure (fixed peers, fixed sleeps), and
each one that shows a failure has a control that passes; where a result
could depend on timing it was run five times and the finding says so.

## Scope

The `ringline` crate's public send and receive entry points on both backends
(io_uring, and mio with `--features force-mio`):

- TCP and Unix stream connections: `Connection`, `RecvHalf`, `SendHalf`,
  `ConnStream` (`ringline/src/runtime/io.rs`, `ringline/src/runtime/stream.rs`).
  - Receive: `with_data`, `with_data_result`, `with_bytes`, `try_with_data`,
    `recv_ready`, `forward_to_conn`, `ConnStream::poll_read`/`poll_fill_buf`,
    `peer_closed`, `eof_truncated`, `recv_arrival`, `is_recv_direct`.
  - Send: `send`, `send_nowait`, `send_parts` (`build`, `submit_batch`,
    `submit_batch_await`), `send_backpressured`, `send_chain`,
    `send_chain_nowait`, `forward_recv_buf`, `ConnStream::poll_write`/
    `poll_flush`/`poll_close`, `shutdown_write`, and `close` where a reader
    or sender observes it.
- UDP: `UdpSocket`, `UdpRecvHalf`, `UdpSendHalf`: `recv_from`,
  `with_datagram`, `recv_batch`, `recv_batch_timed`, `send_to`,
  `send_to_gso`, `send_ready`.

Receive was audited in full: mechanism and contracts. It had not been
audited since direct receive (#684), half-close (#809) and `defer_recv_arm`
(#814) landed. Send internals were audited on 2026-11-07 at `6ea67e6c`
([send-path audit](2026-11-send-path-audit.md)); here the send side is the
per-entry-point contracts, and the 45 commits since `6ea67e6c` checked
against that record's invariants. The close path was audited the same day
([close audit](2026-11-connection-close-audit.md)).

Out of scope: the close path except where a read or send observes it, the
acceptor, disk I/O, NVMe, QUIC, the protocol client crates' own buffering.

File references below are at `6851de26`. `uring/` and `mio/` mean
`ringline/src/backend/uring/` and `ringline/src/backend/mio/`; `io.rs` is
`ringline/src/runtime/io.rs`; other bare names are under `ringline/src/`.

## Invariants

Source tags: D design doc or CLAUDE.md, C rustdoc or code comment, T a test
asserts it, I inferred by the auditor. The file and line of each source is in
the lists file. RL numbers refer to the recorded limitations there: design
limitations the owner had already accepted before this audit. A reviewer who
met one reported it as recorded, not as a finding, unless the code did
something worse than the record says.

Not agreed line by line with the owner; see Method step 1.

### Receive mechanism, io_uring

- R1a (D). A connection has at most one `RecvDirect` in flight.
- R1b (D). A plaintext receive is armed only from `park_recv`, at once or
  (with `defer_recv_arm`) after the worker's next wait, never at connect or
  at a completion.
- R1c (D). A TLS receive is armed from `park_recv`, and re-armed at each
  completion during the handshake and after `hangup_seen` until the end is
  read.
- R1d (D, C). No receive is armed when `recv_finished()`, while a park is
  pending, or while `forward_recv_over_cap` holds the connection.
- R2 (D). While a plaintext `RecvDirect` is in flight its buffer is owned by
  its `Driver::direct_recvs` entry, the accumulator is empty, and the entry
  is removed only by `handle_recv_direct`. Close and park do not free it. At
  worker exit `run_shutdown` waits for every entry to empty, up to the
  shutdown bound (the bound running out is recorded limitation RL1).
- R3 (D). A `RecvDirect` CQE whose entry generation differs from the slot's
  changes nothing on the slot's occupant; its buffer goes to `recycle_direct`
  (plaintext) or is dropped (TLS) and `STALE` is counted. One for the same
  generation with lifecycle not `Open` clears only that connection's armed
  and held bookkeeping. A `HangupPoll` or `HangupPeek` CQE whose payload
  generation differs changes nothing.
- R4 (I). Bytes reach readers in arrival order, each exactly once, unless
  discarded by `close()` with unread bytes, by the cap, or handed to a
  forward's sink. This holds across detach/attach, `with_bytes` take and
  put-back, `keep_spent` reuse, pool borrow, compaction, the
  `forward_recv_buf` whole-accumulator take, `prepend` after a failed forward
  submit, the mio/TLS `append` path with the frozen-remainder merge, TLS
  plaintext stashed during the handshake, bytes past a forward's `len`, and a
  park hand-off.
- R5a (D, io_uring plaintext). Each receive length is at most
  `recv_accumulator_max` minus the bytes buffered.
- R5b (D, both backends, plaintext and TLS). When buffered bytes would pass
  the cap the connection closes, `with_data_result` returns `QuotaExceeded`
  after the buffered bytes, and `with_data` returns `0`.
- R6 (D). (a) A FIN or close_notify sets `ReadHalf::Eof`, wakes the reader and
  requests no close. (b) A reset or socket error sets `ReadHalf::Error`,
  reports to the reader and closes. (c) Buffered bytes are delivered before
  the `0` or the error. (d) `with_data_result` reports the error once, then
  `Ok(0)`; `with_data` returns `0` in both cases.
- R7a (D, io_uring). Once the hangup poll is armed, a FIN, reset or socket
  error is recorded on the read half without a read parking, after any
  buffered bytes are read.
- R7b (D). Readers receive every byte that arrived before the end before `0`
  or the error.
- R7c (I, from D parts). A parked reader has a receive in flight, a recorded
  end, or one of the documented holds, each with a wake: a deferred arm
  queued, a pending park (`rearm_direct_after_park`), or the
  `forward_hold_cap` hold (`resume_forward_recvs`). Exception: a reader
  displaced by another task's `recv_ready` (RL3).
- R8 (D). A hangup poll that cannot be pushed is retried from
  `hangup_poll_retries`, and a peek from `hangup_rechecks`. A receive that
  cannot be pushed closes the connection, wakes the reader, and
  `with_data_result` returns the error. All three count
  `ring::RECV_ARM_FAILURES`.
- R9 (D). `DirectPool` holds at most `recv_direct_pool_max` free bytes and
  never keeps a buffer larger than that. A borrowed buffer goes back through
  `DirectPool::put` when its connection has nothing buffered and no `Bytes`
  from it is alive, at `release` on close, or through `recycle_direct` from a
  stale completion.

### Receive, TLS and mio

- R10a (D). The memory a TLS receive writes into is not freed or moved until
  its CQE, including at close.
- R10b (C). A record the engine cannot process closes the connection and
  `with_data_result` returns `InvalidData`.
- R10c (C). close_notify gives `Ok(0)` with `eof_truncated() == false`.
- R10d (C). A FIN without close_notify gives `Ok(0)` with
  `eof_truncated() == true`.
- R10e (C). A TLS engine with no room for ciphertext closes with
  `QuotaExceeded`.
- R11a (D). mio `handle_readable` reads until `WouldBlock` or `0`, except
  that on Linux TCP, for an event that reports neither a closed read side nor
  urgent data, a read that leaves the buffer unfilled ends the drain.
- R11b (C). An append past `recv_accumulator_max` closes with
  `QuotaExceeded`.
- R11c (C). A `forward_to_conn` source stops reading while the sink has
  `forward_hold_cap` sends queued and resumes when the sink drains.
- R11d (D). Once `recv_finished()`, a readable event reads nothing.

### Reader contracts

- P1a (C). Each parser call sees every byte buffered for the connection.
- P1b (C). `Consumed(n)` with `0 < n <= len` removes exactly `n` bytes. (No
  source says what `n > len` does; report what the code does.)
- P1c (C). `NeedMore`, `Consumed(0)` on non-empty data and `NeedAtLeast` park
  when the read half is open.
- P1d (C). Once the read half has finished, the parser is called with what is
  buffered, possibly nothing; the call resolves with what the parser
  consumed, `0` if nothing, and never parks. (The `with_bytes` rustdoc has no
  end-of-stream text.)
- P2 (I). For one byte stream and a parser whose output does not depend on
  chunking, the concatenation of consumed bytes and the terminal result (`0`
  or the error kind) are equal across `with_data` and `with_bytes`, both
  backends, plaintext and TLS.
- P3 (D). `try_with_data` never parks or arms. It returns `None` while a
  receive holds the buffer and on a stale handle.
- P4 (C). `recv_ready` consumes nothing and resolves when bytes are buffered
  (including `recv_direct_held`) or the read half has finished; a stale
  future resolves. (F20: since #1049 it counts the accumulator only; held bytes
  do not count.)
- P5 (C, I for plain `with_data`). Dropping a pending `with_data`,
  `with_data_result`, `with_bytes`, `recv_ready` or `forward_to_conn` future
  removes no bytes from the connection, except a forward chunk already
  submitted, and the next reader sees them. On io_uring the dropped read's
  receive stays in flight and `try_with_data` returns `None` until it
  completes.
- P6 (code only; question for the owner). `ConnStream::poll_read` and
  `poll_fill_buf` deliver buffered bytes, then `Ok(0)` once `recv_finished()`
  or on a stale handle; a read error is reported as `Ok(0)`. No doc states
  the last clause.
- P7 (C). `forward_to_conn`: (a) forwards `min(len, bytes before FIN)` in
  order, result `< len` means FIN first; (b) `EBUSY` if a forward is running
  on the source, `EPIPE` if source or sink is stale, `EPROTOTYPE` for a TLS
  sink, with nothing installed; (c) the sink's generation is checked before
  every write, `EPIPE` mid-forward; (d) io_uring: a drop lets a submitted
  chunk go out and leaves the rest buffered, a failed submit resolves the
  forward with the error and leaves the chunk buffered; mio: queued bytes
  stay queued and no further bytes are taken; (e) bytes past `len` stay for
  the next reader. (No source says what a forward returns when the source
  read fails.)
- P8 (C). `recv_arrival` is when the bytes consumed by the most recent reader
  call arrived. `with_data`, `with_data_result`, `with_bytes` and
  `try_with_data` set it; forwards and `ConnStream` do not. `None` until a
  reader call has consumed a byte, after a call that consumed none or
  resolved at end of stream, and once the connection is torn down.
- RM1–RM71. Further stated properties, listed with sources in
  [the lists file](2026-11-send-recv-paradigms-audit-lists.md), grouped: reader callbacks and
  re-entrancy; `NeedAtLeast`; after close, abort or on a stale handle;
  arming limits; hangup detection; metrics; accumulator and buffers; arrival
  log; `ConnStream`; backend and TLS differences; forward and wake.

### Send contracts

- Q1 (D). The S, O, C, T, W and F invariants of
  `docs/journal/2026-11-send-path-audit.md`, in the wording of the Q1 table
  in the lists file, and that record's close_notify row, hold at `6851de26`.
- Q2 (C). Each claim in the Q2 contract table (the lists file) holds on both backends, or on the backend the row names.
- Q3a (D). Bytes of `send`, `send_nowait`, the three `send_parts` submits,
  `forward_recv_buf` and a TLS `send_chain` on one connection reach the wire
  in call order. One call's bytes are contiguous; TLS records neither
  interleave nor gap.
- Q3b (D). A `send_backpressured` takes its place at the poll that submits
  it; a plain send made while it waits goes ahead of it.
- Q3c (D, C). A plaintext `send_chain` whose `finish` finds a send queued, in
  flight or parked, or another chain active, returns `WouldBlock` and submits
  nothing; a send made while a chain is active goes out after it.
- Q3d (D, io_uring). `forward_to_conn` chunks are ordered with other sends on
  the sink. (The mio doc has no ordering sentence.)
- Q3e (D). The FIN of `shutdown_write` follows every send queued or in
  flight, and every part of a chain active, at the call; a send made after
  the call has no promised order against the FIN.
- Q3f (D). Between two tasks the order is the order their calls ran.
- Q4 (D, PRINCIPLES.md:83). Every observable difference between io_uring and
  mio in a send or receive entry point (availability, error kinds, limits,
  order, what a drop does, copy count) is stated in that entry point's
  rustdoc or a document it links.
- SM1–SM20. Further stated properties, in the lists file.

### Across send and receive

- A1a (D, T). A send can be submitted and can complete while a read on the
  same connection is parked, and a read can park and resolve while a send
  waits for room or capacity, with the halves in one task or in two tasks on
  the worker.
- A1b (C, D). A send completion wakes the task that last polled that send's
  future. A receive completion, EOF or read error wakes the one task that
  last parked a read or `recv_ready` on the connection. No wake goes to the
  other task or is lost (except RL3).
- A2a (D, T). After the peer's FIN or close_notify: `is_alive()` stays true,
  `peer_closed()` is true, sends go to the wire; a peer that only shut its
  write side reads the reply; to a fully closed peer the next send reports
  the reset, the connection aborts with that error, and a reader on
  `with_data_result` sees it.
- A2b (D). After `shutdown_write`: reads continue; a waiting or new
  `send_backpressured` resolves `BrokenPipe`; `send`, `send_nowait` and
  `send_parts` are accepted, and after an accepted Shutdown fail `EPIPE`,
  which closes the connection and reports to a reader on `with_data_result`,
  on both backends.
- A2c (D). After `close()`: queued sends drain, then close_notify on TLS
  unless a write shutdown preceded, then the FIN; the calling task runs to
  its next `.await`; the connection's task parked elsewhere is dropped
  unpolled; a read polled before the close completes resolves `0` without
  parking; a `SendFuture` held by another task resolves with its own result;
  a waiting `send_backpressured` resolves `ConnectionAborted` or
  `NotConnected`; a new send returns `NotConnected` on io_uring once the
  Close is submitted (or on TLS once close_notify is queued), and on mio is
  queued and flushed or discarded with the connection.
- A2d (D, C). Stale handle: `send` returns `NotConnected`; a read resolves
  `Ok(0)`; `close` does nothing; a pending `SendFuture` resolves
  `ConnectionAborted`.
- A2e (D, T). Runtime abort on a write error: `with_data_result` reports the
  write's error once, then `Ok(0)`.
- A3 (D). One check per document or entry point: the CLAUDE.md copy tables
  and Domain Invariants, `docs/syscalls-and-copies.md`,
  `recv-direct-design.md`, `half-close-design.md`,
  `recv-arrival-times-design.md`, `connection-state-model-design.md`,
  `send-while-receiving-design.md`, `send-completion-design.md`,
  `write-half-design.md`, `half-closed-send-wait-design.md`,
  `send-backpressured-design.md`, `send-capacity-fifo-design.md`,
  `send-completion-slots-design.md`, `copied-send-reservation-design.md`,
  `connection-handle-ownership-design.md`, the `stream.rs` module doc, and
  the rustdoc on the entry points and on `WriteHalf`, `SendFuture`,
  `BackpressuredSendFuture`, `AsyncSendBuilder`, `SendChainBuilder`,
  `ChainPartsBuilder`, `SendGuard` state what the code does.

### UDP

- U1a (D). When a UDP multishot (`RecvMsgUdp` or `RecvUdp`) ends with
  `-ENOBUFS`, the handler submits nothing and records the socket in
  `udp_awaiting_buffers`; `return_udp_buffers` re-arms it only when that
  socket's ring has a free buffer.
- U1b (C). A re-arm whose submit fails leaves the socket in
  `udp_awaiting_buffers`, and `may_block` does not block while
  `udp_rearm_due()` is true.
- U1c (C). `-ECANCELED` ends the multishot with no re-arm.
- U1d (code). Every other end of the multishot re-arms at once. (No bound on
  repeats is stated.)
- U2a (C). Each UDP recv CQE that selected a buffer calls `on_handout` once,
  and its bid reaches `udp_pending_replenish` exactly once: at once on a
  parse failure, a truncated name or payload, or a full queue; otherwise when
  the consumer finishes the queue entry.
- U2b (C, T). A GRO entry's bid is returned once, after its last segment is
  consumed or a panicking callback drops the entry.
- U2c (C). No receive future stores a bid between polls.
- U2d (D). A bid of a datagram left in the queue is held until worker exit.
- U3a (C, T; order is I). A queued datagram is handed to the consumer at most
  once, with the source address the kernel reported (unconnected) or the
  connected peer (connected), in arrival order per socket.
- U3b (D). A datagram is dropped only by a full queue (counted), a truncated
  name or payload on io_uring (not counted), or the kernel receive buffer
  (not counted).
- U3c (D). Under GRO, `recv_from` and `with_datagram` return one segment per
  call, batch callbacks run once per segment, and every segment is
  `segment_size` bytes except the last.
- U3d (C, T). `send_to_gso(peer, data, seg)` puts `data` on the wire split at
  every `seg` boundary with a shorter final datagram.
- U4a (D). Each accepted `send_to` or `send_to_gso` on io_uring holds one
  per-socket `UdpSendSlot` and one `SendCopyPool` slot from submit to its
  CQE, and the send handler releases each exactly once whatever the result.
- U4b (C). Every `Err` return of `udp_send_to` leaves `send_freelist` and the
  copy pool as they were.
- U4c (C, T). Each send CQE that returns a send slot wakes the socket's one
  `send_ready` waiter.
- UM1–UM43. Further stated properties, in the lists file.

### Unix domain stream sockets

- UX1–UX19, in the lists file. In short: UX1–UX3 a waiting
  send against a Unix peer's `SHUT_WR`, full shutdown and `SHUT_RD`; UX4
  zero-copy guarded sends deliver their bytes (I, unverified); UX5 no
  `TCP_NODELAY`; UX6 reset semantics (I); UX7 direct receive; UX8 hangup poll
  and peek (I); UX9 mio reads to `WouldBlock`; UX10 `PeerAddr::Unix`; UX11
  acceptor thread; UX12 TLS (none on `connect_unix`; terminated on a
  `bind_unix` listener when process-wide TLS is set); UX13 connect timeout;
  UX14 `connect_unix` fails on mio; UX15 park; UX16 `bound_addr` is `None`;
  UX17 unlink before bind; UX18 full backlog is `EAGAIN`; UX19 path
  truncation.
- UXdoc (D, PRINCIPLES.md:83). Each of UX3 (the up-to-1 s delay), UX4, UX5,
  UX12 (accepted side), UX14 and UX19 is stated on the doc comment of the
  public item it affects.

## Verdict per invariant

"holds" is a reviewer's reading unless a finding number is given; the
reviewers' confidence levels and the lines they read are in the working
reports (see Reproductions). A finding number in a cell means the auditor
ran it or a second reader checked it, as that finding says. "n/a" means the
invariant is about the other backend.

| Invariant | io_uring | mio |
|---|---|---|
| R1a, R1b, R1d | holds | n/a |
| R1c | holds (TLS arm bodies not read) | n/a |
| R2 | holds; a comment misstates the drop order (F26) | n/a |
| R3 | holds as worded; the same-generation `Closing` branch is the cause of F3 | n/a |
| R4 | **broken** (F3 loses bytes; F2 frees them under a live slice) | **broken** (F13) |
| R5a | holds | n/a |
| R5b | holds | holds for the stated sequence; the cap is reached with no reader (L5) |
| R6a | **broken** before the TLS handshake completes (F1); holds once established | same (F1) |
| R6b | holds | holds |
| R6c | **broken** (F3) | not held for a task parked on something other than a read (L4) |
| R6d | holds | **broken** (F7) |
| R7a | holds for the triggers shown; one return leaves nothing armed (PL1) | n/a |
| R7b | **broken** (F3) | see L4 |
| R7c | **broken** (F15) | **broken** for the forward hold (F13) |
| R8 | holds | n/a |
| R9 | **broken** (F16) | n/a |
| R10a, R10b, R10c | holds | holds |
| R10d | **broken** before the handshake completes (F1) | same (F1) |
| R10e | holds | see PL8 |
| R11a, R11b, R11d | n/a | holds |
| R11c | n/a | **broken** (F12) |
| P1a | holds; a reader that finds the buffer detached parks without calling the parser (F20) | holds |
| P1b | holds for `0 < n <= len`; `n > len` is in D12 | same |
| P1c, P1d | **broken** for `with_bytes` in one sequence (F21) | same (F21) |
| P2 | **broken** (F21) | **broken** (F21; L5) |
| P3 | holds | holds |
| P4 | holds as written; F20 | holds as written; L3 |
| P5 | holds; F20 is the io_uring clause's consequence | **broken** for a dropped forward (F13) |
| P6 | holds as written; whether it should is L1 | same |
| P7a | holds for a FIN; a failed read gives the same result (L2) | holds for a FIN; on a reset the task is dropped (L2, L4) |
| P7b, P7e | holds | holds |
| P7c | generation check holds; the error kind is D17 | holds |
| P7d | holds | **broken** (F13) |
| P8 | holds | holds |
| Q1 | S1–S3, O1–O5, C1–C4, W1–W3, F3, F4 and the close_notify row hold; F1 and F2 (that record's numbering) **broken** by this record's F14; S4, S5, T3 not checked; T1 and T2 hold for `send`, `send_bounded` and `SendBuilder::submit` only | F1 (that record's) **broken** by this record's F7; the rest as io_uring where it applies |
| Q2 | **broken** for the rows in F5, F22 and D4 | **broken** for the rows in F5, F22 and D4 |
| Q3a–Q3f | hold | hold (Q3d has no mio statement) |
| Q4 | **broken** (F8, F9, F22, F23 and the documentation group) | same |
| A1a, A1b | hold | hold |
| A2a | holds | **broken** in "reported once" (F7); depends on SIGPIPE disposition (F6) |
| A2b | a `send` after `shutdown_write` reached the peer in 5 of 5 runs (L6) | fails `EPIPE` as stated, and raises SIGPIPE (F6) |
| A2c | holds | holds except after a flush error (F7) |
| A2d | holds | holds |
| A2e | holds | **broken** (F7) |
| A3 | **broken** (documentation findings D1–D23) | same |
| U1a, U1b, U1c | hold | n/a |
| U1d | holds; no bound on repeats (L9) | n/a |
| U2a | holds for `RecvUdp`; `RecvMsgUdp` see PL2 | holds |
| U2b, U2c, U2d | hold | hold |
| U3a | **broken** (F11; F9 for connected sockets) | **broken** (F11) |
| U3b | **broken** for connected sockets (F9) | holds |
| U3c | **broken** (F11; F9 for connected sockets) | **broken** (F11) |
| U3d | holds | holds on success; error path differs (D20) |
| U4a | holds while the worker runs; worker exit see PL3 | n/a |
| U4b | holds | holds |
| U4c | holds as worded; not sufficient for the documented loop (F10) | holds |
| UX1 | holds | n/a |
| UX2, UX3 | hold | the mio counterpart does not hold (F19); on Linux it holds since RINGLINE-14, on macOS the kernel does not fail the send before the peer closes |
| UX4 | **broken** (F8) | holds |
| UX5–UX16, UX18 | hold | hold (UX14: `connect_unix` fails on mio, as recorded) |
| UX17, UX19 | **broken** (F17, F18) | **broken** (F17, F18) |
| UXdoc | **broken** (D23) | **broken** (D23) |

Long lists:

- RM1–RM71: no item found broken as worded except RM62's third clause on
  mio (PL7). Not checked by any reviewer: RM4, RM5, RM15, RM36, RM37, RM38,
  RM55, RM56, RM59, RM60; RM51 only for the push path; RM31 only against
  the SQE definitions, not the kernel.
- SM1–SM20: SM1 broken for a guard that points into its own storage (F4);
  SM5 broken across workers (F5); SM8 broken on mio (F7); SM20 extends to
  every `SendHalf` entry point (F24). SM10 not checked on io_uring; SM11 not
  checked.
- UM1–UM43: UM11, UM17 and UM19 broken for connected sockets on io_uring
  (F9); UM14 broken after a segment-wise read (F11). Not checked: UM7, UM10,
  UM27, UM40, UM41, UM42; UM28 and UM43 only at one site each. UM30 holds on
  io_uring only (D20).

## Findings

Status: **confirmed** = a test or measurement at `6851de26` shows it, with
the backend and the number of runs given, or (where marked "by reading") the
quoted text is the whole finding; **plausible** = the code path is real and
the trigger was not produced. F1, F2, F5, F8, F14 and PL10 are fixed; F15,
F26 and PL6 in part; every other finding is open at 146025cc (the
reconciliation section at the end says how that was checked). Findings are
ordered by consequence as the auditor judges it; the owner ranks.

### F1 — A peer FIN before the TLS handshake completes leaves the connection with no task; an outbound `connect().tls()` never resolves (R6a, R10d). Confirmed (run, both backends).

`uring/event_loop.rs:1350–1365` and `mio/event_loop.rs:861–878` handle a
FIN on a TLS connection by calling `note_eof` and `wake_recv`. Neither
checks `established`. Before #809 (`90d81de6`, 2026-11-09) both arms called
`close_connection`; #809 removed that so an established connection survives
a half-close, and the not-yet-established case went with it. `git tag
--contains 90d81de6` is empty, so no release has this.

- Inbound: with `max_connections(1)`, a plain TCP client connects and
  closes; 500 ms later a TLS client's echo fails with `ConnectionReset`
  because the slot is still held. Control: an established TLS connection closed with close_notify after
  one echo frees the slot and the second echo passes. Both
  backends, one run each (`audit_tls_fin_before_handshake.rs`).
- Outbound: `connect(addr).tls("localhost")` to a peer that accepts and
  closes was unresolved after 3 s on both backends, one run each
  (`audit_tls_connect.rs`).

Consequence: any peer that connects to a TLS listener and closes without
sending a ClientHello (a TCP health check, a port scan) holds a connection
slot until the process exits. No `on_accept` task exists for it, so no
handler timeout can release it.

Proposed fix: at both arms, when the connection is not established, treat
the FIN as a failed handshake: wake the connect waiter with an error and
close. io_uring's error arm beside the FIN arm does both
(`uring/event_loop.rs:1375–1389`). mio's read-error arm beside the FIN arm
(`mio/event_loop.rs:887–896`) calls `fail_recv` and `close_connection` and
has no `wake_connect`; the mio arm that wakes the connect waiter with an
error is the TLS feed-error arm (`:984–997`).

Fixed in #849, merged as f73022d0. At both FIN arms, a connection that is not
established wakes the connect waiter with `UnexpectedEof` and is closed.
Tests: two unit tests per backend and `ringline/tests/tls_handshake_fin.rs`,
red without the check on both backends, green with it and with both TLS
engines. Reviewed by a fresh agent twice (first verdict "fix first", for
two false comments; second "merge"). The review settled the `Closed`
question left open under "What the audit did not cover": ringline-tls
0.1.2 records a close_notify only once `may_receive_application_data` is
set, so no close_notify produces `TlsRecvResult::Closed` before the
handshake completes. It also measured L18.

### F2 — `forward_recv_buf` frees the bytes its caller's slice points to (io_uring; R4, RM7). Confirmed (unit test and public-API run).

`io.rs:1244–1258`: on io_uring, when the accumulator is a frozen remainder,
the forwarded slice is the whole accumulator and no close is pending
(`io.rs:1227–1235`), `forward_recv_buf` takes it into an `AccumulatorGuard` and sends it. Below
`send_zc_threshold` the send copies and the guard is dropped before
`forward_recv_buf` returns, while the `with_data` closure that called it
still holds `data: &[u8]` into that memory.

- Unit test with a `Bytes::from_owner` drop flag: a 99-byte forward frees
  the owner before the call returns; a 5000-byte forward (zero-copy path,
  control) does not.
- Public API only: `with_bytes` consumes 1 of 100 bytes, then
  `with_data(|d| tx.forward_recv_buf(d))`, with a test allocator that fills
  freed blocks with `0xEE`. After `forward_recv_buf` returned `Ok`, the
  closure's slice read `0xEE`. Control (first read through `with_data`, so
  the accumulator is not a frozen remainder): unchanged. mio: unchanged in
  both. One run each.

Consequence: safe code reads freed memory. The sequence needs a `with_bytes`
read that leaves a remainder, followed by a `forward_recv_buf` of fewer than
4096 bytes from a `with_data` closure.

Proposed fix: keep the taken remainder alive until the reader callback
returns. The reviewer's suggestion is a per-connection driver field next to
`forward_zc_consumed`, cleared where `take_forward_zc_consumed` runs and in
`close_connection`.

Fixed in #850, merged as bdcf1242 on 2026-11-11.
The driver holds the detached bytes in `forward_zc_held` until a delivery
path reads a non-zero forwarded count after the closure returns, or until
`handle_close` releases the slot. It is not cleared in `close_connection`,
as proposed above, because a closure can call `close()` after the forward
and still hold the slice; a test checks that. A TLS forward had the same
defect at any size, because encryption consumes the guard (unit test, red
without the fix). Tests: four unit tests and
`ringline/tests/forward_recv_buf_slice.rs`. Reviewed by a fresh agent
twice (verdict merge both times); its test and wording findings were
applied, and F27 and F28 are its pre-existing findings.

### F3 — A failed send discards received bytes the reader has not seen (io_uring; R6c, R7b, R4). Confirmed (unit tests; one live run with a control).

`handle_recv_direct` treats a receive CQE as live only when the generation
matches and the lifecycle is `Open` (`uring/event_loop.rs:1161–1163`), and
recycles the buffer otherwise (`:1191–1200`). A failed send calls
`abort_connection` (`:3128–3139`), which moves the connection to `Closing`
in the same generation. A receive that completes after that, with bytes,
is recycled.

- Unit tests: receive CQE handled first (control), the closure sees
  `[4, 8]`. Failed-send CQE first, receive result 4: the closure sees
  `[4, 0]` and the read returns `Err(BrokenPipe)`. Failed-send first,
  receive `-ECANCELED` with 4 bytes held: `[4, 0]`.
- Live: the peer sends a 4-byte message and resets while the handler
  sleeps. With no send before the read: "closure saw [4]; read Ok(4)".
  With `send_nowait(b"reply")` before the read: "send Ok(()); closure saw
  [0]; read Err(ConnectionReset)". One run each.

Consequence: a handler that writes before it reads (any pipelined or
proxying handler) loses the peer's last message when the peer has reset.
`with_data_result`'s rustdoc says "Buffered bytes are always delivered
before the error is surfaced" (`io.rs:2800`).

Proposed fix: discard only when the generation differs. For the same
generation in `Closing`, attach the bytes and wake the reader without
re-arming. This needs a check that the accumulator of a `Closing`
connection is not released before the reader's next poll.

### F4 — `SendGuard` is a safe trait, and the zero-copy path sends from a pointer taken before the guard is moved (io_uring; SM1). Confirmed (run).

`SendGuard` (`guard.rs:5–14`) is a safe trait. `build_with_guards` reads
`g.as_ptr_len()` (`handler.rs:3983`) and then moves the guard into the slab
(`handler.rs:4003–4004`); `GuardBox` stores the guard inline
(`guard.rs:26`). A guard whose bytes live inside the guard value therefore
hands the kernel the address of the value's old location.

`audit_guard_send.rs`: a guard holding a 48-byte array, total length above
`send_zc_threshold`, io_uring plaintext. The peer received 48 bytes of
`0xCD`, which the test had written over the dead stack frame; the guard's
address at `as_ptr_len` differed from its address at drop. Controls: the
same guard below the threshold, and on mio, pass. One run.

Not run, by reading only: the length is read twice on one path, and a guard
returning a null pointer with length 0 reaches `from_raw_parts`.

Consequence: a safe implementation of a safe trait sends memory it does not
own. Guards that point at heap memory (`Bytes`, `Vec`, `Arc<[u8]>`) are not
affected.

Proposed fix: this is a question (L10). Either declare `pub unsafe trait
SendGuard` with the obligation written down (the pointer is non-null, valid
for `len` until drop, the same on every call, unchanged by a move), or read
the pointer after the guard is in its final location.

### F5 — `SendFuture` is `Send`, and polled on another worker it resolves with that worker's send result (both backends; SM5, Q2). Confirmed (run).

`SendFuture` (`io.rs:4131–4147`) holds two `u32`s and a state, is `Send`,
and has no worker check. `BackpressuredSendFuture` (`io.rs:3912–3918`) holds
the same two ids plus a borrowed `&'a [u8]`. `RecvReadyFuture` carries `PhantomData<*const ()>`
(`io.rs:3799–3800`).

`audit_guard_send.rs`: a future created on worker A and polled on worker B
resolved `Ok(8)`, the length of a send B had made on its own connection;
B's own future had not resolved 2 s later. Both backends, one run each.

Consequence: one task gets another connection's result and the other waits
forever. The send-path audit's F1 fixed the same hand-off between tasks on
one worker; across workers the completion table is a different table.

Proposed fix: add the `!Send` marker to both futures, as `RecvReadyFuture`
has, with `compile_fail` doctests. This removes an auto trait from two
public types, so it belongs in the next breaking release.

Fixed in #928, merged as d1567241 on 2026-11-14, as part of the
send-admission work (`docs/send-admission-design.md`); the PR does not cite
this finding. `SendFuture` is now `SendCompletion` and
`BackpressuredSendFuture` is `BackpressuredSend`; both carry
`PhantomData<*const ()>` with a `compile_fail` doctest (`io.rs:4451–4459`
and `4387–4392` at 146025cc), and `ForwardFuture` and `AsyncSendBuilder`
are marked the same way. Recorded as a breaking change under Unreleased.

### F6 — The mio flush uses `writev`, so a write to a shut-down socket raises SIGPIPE (mio on Linux; A2a, A2b, SM7). Confirmed (run).

`mio/driver.rs:917` calls `libc::writev`, which cannot carry
`MSG_NOSIGNAL`. `audit_sigpipe.rs` sets SIGPIPE to `SIG_DFL`, and the
handler calls `shutdown_write()` then `send(b"x")`. mio: nextest reports
"test aborted with signal 13: SIGPIPE". io_uring: passes. One run.

Not run: the reset-then-send path, macOS, and the other write sites
`finish_close` reaches.

Consequence: a mio process that has not ignored SIGPIPE is killed by a
sequence the docs describe as returning `EPIPE`. Rust binaries ignore
SIGPIPE by default; a `cdylib`, or a binary that restores the default, does
not.

Proposed fix: `sendmsg` with `MSG_NOSIGNAL` over the same iovecs; on macOS,
`SO_NOSIGPIPE` at accept and connect.

### F7 — mio's `abort_connection` has no `close_requested()` guard, so a flush error after a local close is reported to the reader (mio; A2e, R6d, SM8). Confirmed (unit test and run).

io_uring's `abort_connection` returns early when a close is already
requested (`uring/event_loop.rs:3127–3140`). mio's does not.

- mio unit test: after `close_connection` and an `EPIPE` flush, the read
  half is `Error` and a receive error is recorded.
- mio integration (`audit_interplay.rs`): "s1 awaited Err(BrokenPipe); r1
  Err(BrokenPipe); s2 awaited Err(BrokenPipe); r2 Err(BrokenPipe)", where
  `io.rs:2803–2804` says the second `with_data_result` is `Ok(0)`. This test calls
  `shutdown_write()` and then sends twice; it never calls `close`, so the
  local-close case in the title rests on the unit test. One run of this
  version of the test (`repro-interplay2-mio.log`).

Consequence: on mio a read error can be reported more than once, and a
reader sees an error for a connection its own task closed.

Proposed fix: the same early return in mio's `abort_connection`.

Fixed in #1050 (2026-12-03, after the f03eb85d
reconciliation), as proposed: mio's `abort_connection`
(`backend/portable/event_loop.rs`) returns when `close_requested()` is set.
It still wakes a `writable` gate, because the failed send's queue is gone and
nothing else wakes it. Two mio unit tests drive
`fail_connection_on_send_error`:
`a_send_error_after_a_local_close_is_not_reported_to_the_reader` (close,
then `EPIPE`: the read half stays `Open` and no receive error is recorded)
and `a_second_send_error_is_not_reported_again` (`EPIPE`, then
`ECONNRESET`: the first is reported and the second is not). Both fail with
the check removed (macOS, `cargo nextest run -p ringline --features
force-mio send_error`).

### F8 — A zero-copy guarded send on a Unix connection fails with `EOPNOTSUPP` (io_uring; UX4). Confirmed (run, Linux 7.2.6).

A guarded batch goes to `SendMsgZc` when its total is at or above
`send_zc_threshold` (default 4096; 0 sends every guarded batch zero-copy),
and below it when `submit_small_gather` finds no free pool slot or the
gather does not fit one (`handler.rs:3868–3874`, `4117`). Nothing in the
choice looks at the socket family. The only fallback from a failed `SendMsgZc` is the
`-ENOMEM` arm (`uring/event_loop.rs:3510–3512`).

`audit_unix.rs`: a 64 KiB `SendPart::Guard` through `submit_batch_await` on
a `bind_unix` connection resolved
`Err(Os { code: 95, kind: Unsupported, message: "Operation not supported" })`
and the peer read 0 bytes. Control over TCP: `Ok(65536)`. mio on Unix:
passes. One run.

Not run: `forward_recv_buf` above the threshold, `forward_to_conn` to a Unix
sink, and `send_chain` with a guard on a Unix connection. By reading they
build the same SQE.

Consequence: every guarded send at or above `send_zc_threshold` on a Unix
connection, and a smaller one that falls through to the zero-copy path,
fails and aborts the connection. `ringline-redis` and `ringline-memcache`
`set_with_guard` over a Unix socket would hit it; neither was run.

Proposed fix: decide at submission. Mark a connection whose socket is
`AF_UNIX` at accept and in `connect_unix`, and route its guards through the
copy path, in `send_parts` and in the chain builder.

Fixed in #857, merged as 655e86a7 on 2026-11-10, for issue #829; the PR does
not cite this finding. Not as proposed: the socket family is read at
submission (`conn_is_unix`, `handler.rs:474–478` at 146025cc), and a guard
part on a Unix connection goes out as a plain `sendmsg` of the same iovecs
instead of `SendMsgZc` (`handler.rs:3767–3769`, `3835`, `4504`, `4584`; the
resubmit path at `uring/event_loop.rs:3192–3195`), so the guard is held
until the CQE and there is no gather copy; the kernel copies the bytes.
At 146025cc, `ringline/tests/unix_guard_send.rs` covered mixed and
guard-only `send_parts` and an io_uring `send_chain` with a guard;
`forward_recv_buf` to a Unix sink was not tested. The rustdoc of `SendGuard` and `SendBuilder::guard`, CLAUDE.md and
`docs/syscalls-and-copies.md` state the behaviour.

### F9 — A connected UDP socket on io_uring coalesces GRO segments, delivers a truncated datagram as a whole one, and drops empty datagrams (io_uring; U3a, U3b, U3c, UM11, UM17, UM19). Confirmed (run).

One mechanism: a connected socket is armed with multishot `recv`
(`uring/driver.rs:1236–1240`, `2605–2607`), not `recvmsg`. With `udp_gro`
enabled, `UDP_GRO` is set on every socket, connected or not
(`uring/driver.rs:2277–2293`), a plain `recv` has no cmsg to
carry the segment size (`uring/event_loop.rs:4257–4259` writes
`segment_size: 0`), `handle_recv_udp` has no truncation check
(`:4190–4274`), and it returns on `result <= 0` (`:4200–4217`).
`config.rs:346–348` says GRO "has no effect" on connected io_uring sockets.

`audit_udp.rs`, each with a control on an unconnected socket that passes,
one run each:

- GRO: the peer sends 3000 bytes with `UDP_SEGMENT` 1000. `recv_from`
  lengths `[3000]`; unconnected `[1000, 1000, 1000]`.
- Truncation: `udp_recv_buffer(16, 256)`, the peer sends 1500 bytes then
  10. Lengths `[256, 10]`. The unconnected control passes; its assertion
  accepts `[10]` or `[1500, 10]`, and `[10]` is in the working log only
  (the saved log does not print it).
- Empty datagram: the peer sends 0 bytes then 5. Lengths `[5]`;
  unconnected `[0, 5]`.

mio passes all three connected.

Proposed fix: one of two. Skip the `UDP_GRO` setsockopt for a connected
socket (which makes `config.rs` true) and separately handle truncation and
empty datagrams in `handle_recv_udp`; or arm connected sockets with
multishot `recvmsg`, which fixes all three and costs the per-datagram
header parse the connected path was built to avoid. Which is a question for
the owner (L11).

### F10 — `send_ready` resolves while `send_to` still returns `PoolExhausted`, so the documented loop spins without yielding (io_uring; U4c). Confirmed (run).

`UdpSendReadyFuture::poll` checks only the socket's `send_freelist`
(`io.rs:6026`). `send_to` also needs a `SendCopyPool` slot and returns
`PoolExhausted` after giving the send slot back (`uring/driver.rs:2465–2468`).
The rustdoc at `io.rs:5610–5613` tells the caller to await `send_ready` when
`send_to` returns `PoolExhausted`, "rather than busy-looping".

`audit_udp.rs`, `send_pool(16, 16384)` with the default 64
`udp_send_slots`: 16 datagrams sent, then `send_ready` resolved 100 000
times in a row with `send_to` returning `PoolExhausted` or
`SubmissionQueueFull` each time (the test's bound; its match arm takes
either and does not record which. By reading it is `PoolExhausted`: the
pool has 16 slots and the SQ has 64 entries). The task never returns `Pending`, so the worker never
handles the send CQEs that would free a slot. Control (`udp_send_slots(4)`):
2000 sent. mio passes. One run.

Consequence: with fewer copy-pool slots than UDP send slots, the documented
loop hangs the worker.

Proposed fix: `send_ready` is ready only when the freelist is not empty and
the copy pool has a free slot; wake `send_ready` waiters when the pool
releases.

### F11 — `for_each_segment` ignores `consumed`, so a datagram already returned by `recv_from` is delivered again by `recv_batch` (both backends; U3a, U3c, UM14). Confirmed (unit test).

`runtime/mod.rs:117` chunks the payload from offset 0. `recv_from` and
`with_datagram` take one segment, set `entry.consumed` and push the entry
back (`io.rs:5759–5770`); `recv_batch` then calls `for_each_segment` on it
(`io.rs:5940`).

Unit test: an entry of 2500 bytes with `segment_size` 1000 and `consumed`
1000 yields `[1000, 1000, 500]`; expected `[1000, 500]`. Both backends.
The callers were read; they were not run together.

Proposed fix: start the chunking at `consumed`.

### F12 — mio reads a forward source whose sink is at `forward_hold_cap` (mio; R11c). Confirmed (unit test).

`handle_readable` reads before it checks `forward_sink_full`
(`mio/event_loop.rs:1031`, `1047–1059`). Unit test with
`forward_hold_cap = 1`: the sink's queue goes from 1 to 2 entries on a
readable event; the control below the cap passes.

Consequence: each readable event on a held source adds one read to the
sink's queue, so the cap bounds nothing when the source keeps sending.

Proposed fix: test the hold before reading.

### F13 — After a `forward_to_conn` is dropped while held, the source connection is never read again (mio; P5, P7d, R7c). Confirmed (run).

`drain_forward_resumes` skips a source that no longer has a forward and
clears its resume flag (`mio/event_loop.rs:765–768`).
`audit_forward.rs`, `forward_hold_cap(1)`, a sink that never reads, the
forward under a 500 ms `timeout`: the handler logged "forward Err(Elapsed)"
and the `with_data` after it returned nothing in 5 s with 5 291 520 bytes
written by the peer. io_uring passes. Two mio runs of two versions of the
test; the quoted line is from the second (`repro-forward2-mio.log`).

Proposed fix: when the source has no forward, clear the flag and still run
`handle_readable` for it.

### F14 — `drain_send_retries` gives up on a send without `abort_connection`, so the reader is not told (io_uring; the send-path record's F1 and F2). Confirmed (unit test).

`uring/event_loop.rs:4763–4765` calls `drain_conn_send_queue`, `wake_recv`
and `close_connection`. The other three give-up arms (`drain_zc_retries`
`:4523–4535`, `drain_coalesced_retries` `:4602–4618`, `drain_copy_retries`
`:4673–4687`) call `abort_connection`. #794's message names "the three retry give-up
arms"; `drain_send_retries` is a fourth, and #794 has no hunk in it.

Unit test with three forced push failures: the read half is `Open` and no
receive error is recorded; expected `Error` and a recorded error.

Consequence: `with_data_result` returns `Ok(0)` for a connection the
runtime closed after dropping a send. CLAUDE.md Domain Invariant 7 says a
parked send is "never dropped" (D1).

Proposed fix: call `abort_connection` there, as the other three do.

Fixed in #921, merged as 1007e9d7 on 2026-11-13, for issue #830; the PR does
not cite this finding. Not as proposed: the give-up is removed rather than
made to abort. `drain_send_retries` re-parks a send whose push is refused,
with no cap (`uring/event_loop.rs:4762–4800` at 146025cc); the same PR
removed the cap from the three other retry drains. #955 (59dde742) then
merged those three into `drain_resubmit_retries`, whose only abandon runs
when the connection's identity no longer matches or its Close is submitted.
CLAUDE.md's Domain Invariant 7 was reworded to match (D1).

### F15 — `may_block` ignores the send retry lists and a pending park drain (io_uring; R7c, RM24, liveness of O4 and O5). Confirmed for the state (unit tests); the live sequence was not produced.

`may_block` (`uring/event_loop.rs:1101–1109`) checks the ready queue,
`pending_finalize_closes`, `deferred_recv_arms`, `udp_rearm_due()` and
shutdown. It does not check the four send retry lists or
`park_drain_pending`. `drive_park_drains` (`:1920–1925`) counts loop
iterations, and `tick_timeout_us = 0` means the wait has no timeout
(`config.rs:1093–1094`).

Unit tests: with one send parked after a refused push, `may_block()` is
true (at the default `tick_timeout_us` of 1000); with a park drain pending,
a reader parked and nothing armed, `may_block()` is true (with
`tick_timeout_us = 0`). Each test first asserts that an idle worker may
block; there is no separate control test.

Not shown: a refused push on a live ring, and the race that leaves a park
drain pending (a receive CQE with bytes arriving ahead of the cancel during
`begin_park`, under `AcceptMode::Merged`). With a nonzero tick the wait is
bounded by the tick, so the cost is latency, not a hang.

Proposed fix: `may_block` returns false while any retry list or
`park_drain_pending` is non-empty.

Partly fixed. The retry lists: #921 (1007e9d7) made `may_block` false while
a retry was owed, and #925 (e34d0015, 2026-11-14) replaced that with a
deadline. `push_retries_pending` (`uring/driver.rs:1659–1667` at 146025cc)
counts the retry lists, a refused submit and due re-arms; `next_deadline`
(`:1625–1629`) includes the backoff deadline while that count is positive;
`wait_bound` (`uring/event_loop.rs:1122–1132`) bounds the wait by it. So a
parked send bounds the wait at `tick_timeout_us = 0`. The park drain is
open: `may_block` (`:1177–1184`) still checks the ready queue,
`pending_finalize_closes`, `deferred_recv_arms` and shutdown, and
`park_drain_pending` is in neither it nor `next_deadline`. The default tick
is 10 ms since #911, so at the default a drain of 64 iterations on an idle
worker takes up to 640 ms (`config.rs:1351–1352` says a park drain lasts 64
loop iterations, so 64 ticks on an idle worker). By reading,
`config.rs:1347–1349` still says a send deferred by a full SQ waits one
tick; since #925 it waits the push-retry backoff.

### F16 — `DirectPool` keeps a buffer larger than `recv_direct_pool_max` (io_uring; R9). Confirmed (unit test).

`AccumulatorTable::release` puts `acc.buf` into the pool whenever the
connection holds a borrowed buffer (`acc.own.is_some()`,
`accumulator.rs:557–566`, io_uring only; `DirectPool::put` at `:434–440`).
`spent` is not tested there. When `spent` is also set, `acc.buf` is a tail
of a larger shared allocation, and the pool counts the tail's capacity.
Unit test: a 1000-byte first receive, then a message of 3 MiB + 1 byte,
2 MiB pool cap: "4194304 allocated, 1048575 counted in the pool". Control (1 MiB
message) passes. `config.rs:985` says "A buffer larger than this is never
kept".

Proposed fix: in `release`, clear `frozen`, recover the buffer from `spent`
as `detach_for_recv` does, and pool that or nothing.

Fixed by RINGLINE-21 (2026-12-03, after the f03eb85d reconciliation;
#1051). `AccumulatorTable::release` drops
`frozen` and `spent` before it gives `buf` to the pool, so `DirectPool::put`
finds the tail the only handle and `try_reclaim` moves it back to the start
of the allocation, which is then counted whole. `DirectPool::put` refuses a
buffer that shares its allocation with another handle
(`freeze().try_into_mut()` fails), since its `capacity()` counts only its
own part; this covers every caller of `put` on both backends, including a
slice the parser still holds at release. The unit test
`release_counts_the_whole_borrowed_allocation_or_keeps_nothing` runs the
audit's sequence at pool caps of 2 MiB and 8 MiB, with and without a held
slice. Before the fix it counted 1048575 bytes for the 4 MiB allocation;
with either half of the fix removed it fails (mio, macOS; io_uring in
SystemsLab experiment 01a23e81-abeb-7103-9c48-5a588423347a, mutations M1
and M2).

### F17 — A Unix path longer than 107 bytes is truncated without an error (both backends; UX17, UX19). Confirmed (run).

`unix_path_to_sockaddr` copies `min(len, 107)` bytes and returns no error
(`backend/sockaddr.rs:88–89`). `audit_unix.rs`: `bind_unix` with a 120-byte
file name: `launch` returned `Ok`, nothing exists at the path given, and the
directory holds one entry with an 87-byte name. Both backends, one run each.
By reading, `connect_unix` truncates the same way, and at the next launch
the unlink targets the full path while the bind hits the stale truncated
one.

Proposed fix: return `InvalidInput` for a path that does not fit, from
`launch` and from the `connect_unix` future.

Fixed by #1036 (2026-12-03, after the f03eb85d reconciliation).
`unix_path_to_sockaddr` returns `InvalidInput` for a path longer than
`sun_path` less one byte (103 bytes on macOS, 107 on Linux).
`create_unix_listener` builds the address before it unlinks anything, so an
over-long `bind_unix` path fails `launch` and removes nothing. On io_uring
`start_connect_unix` builds it before taking a connection slot; no test
covers that path, since mio does not implement `connect_unix`.
`tests/echo.rs` `bind_unix_rejects_a_path_that_does_not_fit` and the unit
test `unix_path_too_long_is_invalid_input` fail with the check removed.

### F18 — `bind_unix` deletes a regular file at the path (both backends; UX17). Confirmed (run).

`worker.rs:2399–2400` runs `remove_file(path)` unconditionally; the rustdoc
(`worker.rs:968`) says "Any existing socket file at the given path is
unlinked before binding." `audit_unix.rs`: a regular file at the path is
gone after `launch`. Both backends, one run each. By reading, the socket
file is not removed at shutdown, and no doc says so.

Proposed fix: unlink only when the path is a socket; otherwise let `bind`
fail. Whether that is wanted is L12.

Fixed by #1036 (2026-12-03, after the f03eb85d reconciliation), as proposed:
`create_unix_listener` unlinks the path only when `symlink_metadata` reports
a socket, and `bind` fails with `EADDRINUSE` on any other file. The
`bind_unix` rustdoc says so. `tests/echo.rs`
`bind_unix_does_not_delete_a_regular_file` fails with an unconditional
unlink. L12 was decided and fixed by #1040; see L12.

### F19 — On mio a send waiting on a Unix peer is not failed when the peer shuts down (mio; counterpart of UX2 and UX3). Confirmed (run).

`mio/event_loop.rs:329–334` calls `handle_writable` for an established
connection only on a writable event. `audit_unix.rs`: an 8 MiB send stalled
on a Unix connection did not fail within 3 s of the peer's
`shutdown(Both)`, nor of `shutdown(Read)`. io_uring fails both with
`BrokenPipe` (0.3 s and 1.0 s). One run.

Proposed fix: run the flush once when the event reports a closed side and
sends are queued; for `SHUT_RD`, add the periodic retry io_uring has, or
state the difference.

RINGLINE-14 (2026-12-04) splits the finding by kernel. Since #1029 the mio
backend (`backend/portable/mio.rs`) sets a slot's writable flag on a
writable, write-closed or error event, so a send waiting for room is
retried on any of those.

- Linux, `shutdown(Both)`: the peer's full shutdown makes epoll report
  `EPOLLHUP`, which mio reports as write-closed, and the retried write fails
  with `EPIPE`. This passed with and without the fix below
  (`a_unix_peers_full_shutdown_fails_the_send`, both tick variants).
- Linux, `SHUT_RD`: no event; every write fails with `EPIPE`. Before the fix
  the send waited until the peer closed. Fixed: `MioBackend` now has a send
  backstop, `SEND_BACKSTOP_INTERVAL` (1 s) after a `Send` or `SendV` stops
  for room. It marks every slot whose first send-side operation waits for
  room as writable and writes again, and the deadline bounds `wait`. A
  retry that gets `EAGAIN` sets the next deadline and posts nothing. Tests:
  `a_unix_peers_shut_rd_fails_a_waiting_send_through_the_backstop` (lib,
  Linux) and `a_unix_peers_shut_rd_fails_the_send*` in
  `tests/half_closed_send_wait.rs`, now run on both backends.
- macOS, `SHUT_RD` and `shutdown(Both)`: a kernel limitation. A raw
  non-blocking write on a Unix socketpair returns `EAGAIN` after the peer's
  `shutdown(Both)` or `shutdown(Read)`, and kqueue reports only
  `EVFILT_READ` with `EV_EOF` (for `Both`, the same as for the peer's
  `SHUT_WR` alone, so the writer cannot tell the two apart). Only the
  peer's close reports `EVFILT_WRITE` with `EV_EOF`, after which the write
  fails with `EPIPE`. No retry can fail the send earlier. The Unix shutdown
  tests assert that on macOS: the send still waits 1.5 s after the shutdown
  and fails with `EPIPE` within 3 s of the close.
- TCP, `shutdown(Both)`: `a_tcp_peers_full_shutdown_fails_the_send_by_its_close`.
  macOS fails the next write with `EPIPE` about 13 ms after the shutdown.
  Linux sends nothing for `SHUT_RD`, so the peer's window stays closed and
  the send was still waiting 1.5 s later on both backends; the peer's close,
  with unread data, resets the connection and fails it. This is flow
  control and the same on io_uring.

Other states a waiting mio send could miss, by reading: a reset, a
retransmission or keepalive timeout and a peer close all post an error or
hangup event (`writable_after_a_peer_reset_reports_it_and_leaves_it_for_recv`
covers a reset). The `POLLOUT`-threshold gap behind io_uring's backstop
(Domain Invariant 9) does not arise the same way: the backend writes until
`EAGAIN`, and a socket that returned `EAGAIN` is woken when room appears; the
backstop now covers it regardless. A local `ShutdownWrite` is queued behind
the sends, and a `Close` cancels a waiting send
(`close_cancels_a_send_waiting_for_room`).

Linux results: SystemsLab experiment 01a2405b-9273-7191-e49a-47d3d4fa0ccc
(Debian 13, 6.12.116, one run). With the backstop removed, the two new lib
tests and both `a_unix_peers_shut_rd_fails_the_send*` tests failed, and the
full-shutdown and TCP tests passed. With only the wait bound removed, the
wait-bound lib test and the no-tick `SHUT_RD` test failed, and the 1 ms
tick variant passed.

### F20 — After a dropped read, `recv_ready` resolves while no reader can see the bytes it counted (io_uring; P4, P5, RL17). Confirmed (run).

`recv_ready` counts `recv_direct_held` (`io.rs:3813–3817`,
`uring/driver.rs:1488–1494`). After a parked `with_data` is dropped by a
timeout with part of a message received, `audit_forward.rs` logged: "first
Err(Elapsed); recv_ready resolved true; try_with_data None; with_data
Some(Err(Elapsed))" with 100 bytes received and the peer idle. mio: the test passes;
`Consumed(100)` is in the working log only (the saved log prints nothing,
and the assertion accepts two outcomes). One run.

RL17 records that `try_with_data` returns `None` in this state. It does not
record that `with_data` does not resolve (it had not after 1 s here; the
peer never sent again, so what a later send does was not run), or that
`recv_ready` says otherwise. The `recv_ready` rustdoc (`io.rs:2843–2845`)
says "a reader started after it resolves sees the same bytes". By reading,
this is plaintext only: a TLS receive does not detach the accumulator
(`uring/event_loop.rs:1171`). The TLS case was not run.
`tests/recv_direct.rs:546` shows the `recv_ready` result is intended.

Proposed fix: a question (L3). Either `recv_ready` does not count held bytes
while the receive that holds them is in flight, or a reader that parks with
held bytes and no room requirement is given them.

### F21 — `with_bytes` parks where `with_data` resolves `0` when the callback closes the connection (both backends; P1c, P1d, P2). Confirmed (run).

`with_data` reads `recv_finished()` after the callback (`io.rs:2074–2082`);
`with_bytes` uses the value from before it (`io.rs:2157–2167`,
`2269–2272`). `audit_forward.rs`: the callback calls `tx.close()` and
returns `NeedMore`. `with_data` resolved `0`; under `with_bytes` the
task was dropped before the read resolved (a `Drop` marker fired). Both
backends, one run each. The `close` rustdoc allows code after `close()` to
stop at its next `.await`, so `with_bytes` is inside that contract; the
finding is that the two differ.

Proposed fix: read `recv_finished()` again after the callback in
`WithBytesFuture::poll_current`.

Fixed by #1035 (2026-12-03, after the f03eb85d reconciliation).
`WithBytesFuture::poll_current` now reads
`recv_finished()` after the callback, as `WithDataFuture::poll_current`
does. Reachable on both backends: the callback runs inside the task's poll,
and `SendHalf::close` calls `close_connection`, which sets
`Lifecycle::Closing` at once, so `recv_finished()` turns true during the
callback. `SendHalf::abort` sets `read` to `ReadHalf::Error` directly
(`ConnCtx::abort`). `shutdown_write` changes only `write`
(`DriverCtx::shutdown_write` on both backends), which `recv_finished()`
does not read. I did not trace whether a send made in the callback can close
the connection synchronously; the re-read covers that case too. No
completion is processed during a task poll on either backend: the event
loops drain completions (`drain_completions` on io_uring, the readiness
handlers on mio) between polls. The state can only become finished
during a callback, never open again, so the stale value could park a reader
that should resolve `0` but could not resolve `0` early. The other readers
do not have the pattern: `with_data` (and `with_data_result`, which wraps
it) read the state after the callback; the empty-buffer arms of both
readers run the callback only after deciding to resolve; `try_with_data`
does not read the state; `recv_ready` and `forward_to_conn` run no user
callback. `tests/close_in_reader_callback.rs` closes the connection in an
`on_accept` reader's callback: on mio, `with_bytes` gave `Dropped` (the task
was dropped when the close released the slot) before the fix and resolved
`0` after; `with_data` resolved `0` both times. In an `on_start` task the bug
does not show: the close wakes the parked reader and the next poll reads the
state afresh. Not run on io_uring.

### F22 — `send_parts` behaves differently by backend in two unstated ways (Q2, Q4). Confirmed (run).

`audit_contracts.rs`, one run each:

- 33 parts through `submit_batch`: io_uring `Err(InvalidInput)`, 0 bytes;
  mio `Ok(33)`, 33 bytes. The rustdoc (`io.rs:3195–3196`) gives the limit
  with no backend.
- A `build` closure that does not call `.submit()`: io_uring `Ok`, 0 bytes
  on the wire; mio `Ok`, 1 byte on the wire. On mio `build` sends what the
  closure accumulated (`io.rs:1795–1799`) and `MioSendBuilder::submit`
  returns `Ok(())` (`io.rs:1899–1901`).

Also, by reading: `SendHalf` says "Available on both backends."
(`io.rs:3118`) and `send_chain`/`send_chain_nowait` are
`#[cfg(has_io_uring)]`.

Proposed fix: state the limits and the `build` difference per backend, or
make `MioSendBuilder::submit` set a flag `build` requires. Correct line
3118.

### F23 — The error a reset during an outbound TLS handshake resolves differs by backend and by when the reset lands (Q4). Confirmed (run, both backends, two reset timings).

`audit_tls_connect.rs`, a peer that accepts and resets: io_uring
`Err(ConnectionAborted)` 5 of 5, mio `Err(ConnectionReset)` 5 of 5. The
counts are from the working log; one run per backend was saved
(`repro-tlsconnect-uring.log`, `repro-tlsconnect-mio.log`). The reviewer who raised this predicted the opposite direction from reading the
mio arm; see Refuted. The io_uring path that produces `ConnectionAborted`
was not traced.

Proposed fix: give the connect waiter the socket's error on both backends:
add `wake_connect` to mio's TLS read-error arm, and trace the io_uring arm
that produces `ConnectionAborted`.

The F1 fix's reviewer measured the backends the other way round with the
reset at a later point: a peer that leaves the ClientHello unread and
closes, or reads it and closes with `SO_LINGER 0`, gives `ConnectionReset`
on io_uring and `ConnectionAborted` on mio, 5 of 5 per backend in each
form. Rerun of `control_tls_connect_to_a_peer_that_resets` at `6851de26`
(accept, then reset at once): io_uring `ConnectionAborted` 5 of 5, mio
`ConnectionReset` 5 of 5. Both results hold. Which error a connect sees
depends on the backend and on when the reset lands, and neither backend
gives the socket's error in both cases. The mio TLS read-error arm
(`mio/event_loop.rs:887–896` at `6851de26`) calls `close_connection` with no
`wake_connect`, which accounts for mio's `ConnectionAborted` in both of the
reviewer's forms (by reading; the wake path was not traced).

Traced and closed in #1050 (2026-12-03, after the f03eb85d
reconciliation). `ringline/tests/tls_connect_reset.rs` runs 20 outbound TLS
connects against a peer that resets (`SO_LINGER {on, 0}`) as soon as it
accepts, and 20 against one that reads the ClientHello and then resets,
and asserts each resolves `ConnectionReset` or `BrokenPipe`.
`experiments/tls-connect-reset-trace.toml` ran it on bab3b0cd in SystemsLab
context `01a23e7b-f6cc-7082-9b0c-11f7d472ba8f`: 6.12.116+deb13-amd64
`01a23e7c-0b39-71d7-0287-713ec456258c` and 7.3.4-mainline
`01a23e7c-0baa-7198-4360-512f422effb9`, amd64. The prediction committed in
the spec was that the reset-on-accept form would still resolve
`ConnectionAborted` on io_uring through a failed ClientHello send in
`abort_connection`. The run refuted it:

- io_uring, three runs per kernel: 40 of 40 connects per run resolved
  `ConnectionReset` in both forms.
- A diagnostic build (`eprintln` in io_uring's `abort_connection`, in
  `Executor::wake_connect` and in `ConnectFuture`'s generation check), one
  run per kernel: all 40 connects were resolved by `wake_connect` with
  errno 104 and a waiter registered, which is the TLS receive-error arm
  (`backend/uring/event_loop.rs`, the `ReadHalf::Error` branch of the TLS
  receive completion). `abort_connection` and the generation mismatch were
  never reached. (The count printed was 38: two lines began with the test
  harness's `test ... ` prefix and did not match `^DIAG`.)
- mio on Linux, three runs per kernel: 40 of 40 `ConnectionReset`, as on
  macOS.

So at bab3b0cd neither timing produces `ConnectionAborted` on this host
class. The audit's 5 of 5 `ConnectionAborted` was on arm64, Linux 7.2.6, at
6851de26. I did not bisect which change removed it. The TLS receive path
was rewritten in between: a TLS connection now receives directly into its
engine's buffer, and the receive-error arm calls `wake_connect`.

The arm the finding proposed fixing is still reachable by reading: a send
that fails while the handshake runs (the ClientHello's write after the
reset has arrived) reaches `abort_connection`, which on both backends
closed the connection without `wake_connect`, so the close recycled the
slot and `ConnectFuture` resolved `ConnectionAborted`. Both backends'
`abort_connection` now give a connection that is not established a
`wake_connect` with the error, and close it. Tests:
`a_send_error_before_the_handshake_completes_fails_the_connect_with_it`
(mio) and `handle_tls_send_error_during_the_handshake_fails_the_connect_with_it`
(io_uring). Each failed with its branch disabled: mio on macOS and on both
Linux kernels (mutation MM1), io_uring on both Linux kernels (MU1). The
integration test does not tell the fixed and unfixed code apart on either
backend: it passed with every mutation, because the receive arm reports
the reset first at both timings.

### F24 — A value whose `Drop` calls `send`, `send_nowait` or `shutdown_write` panics when the worker drops its tasks at exit (both backends; SM16, SM20). Confirmed (run for `send_nowait`; `send` and `shutdown_write` by reading).

`drop_tasks` runs with no driver state installed, and `with_state` expects
it (`io.rs:208–210`). `audit_interplay.rs`: a task-held value whose `Drop`
calls `send_nowait`, alive at `shutdown()`. The worker prints "ringline:
task drop panicked: called outside executor". Under the default policy the
join returns `Ok`; under `TaskPanicPolicy::Shutdown` it returns
`Err(task panicked: called outside executor)`. Both backends, one run each.
SM20 recorded this for `shutdown_write` only.

Proposed fix: the `SendHalf` entry points check for driver state first and
return `Err(NotConnected)` when there is none. `close` already checks
(`io.rs:1531–1536`) and returns without acting.

Fixed by #1038 (2026-12-03, after the f03eb85d reconciliation). The
`ConnCtx` methods behind `send`, `shutdown_write`, `forward_recv_buf`,
`forward_to_conn`, `tls_info`, `send_pool_held`, `zero_copy_capped`,
`eof_truncated`, `try_with_data`, `peer_addr`, `listener` and
`is_outbound`, and `AsyncSendBuilder::build` and `submit_batch` on both
backends, use `try_with_state`. With no driver, the `io::Result` methods
return `NotConnected` ("ringline worker has exited"), the error the crate
already uses for a closed connection; the future from `forward_to_conn`
resolves `EPIPE`; `shutdown_write` does nothing; `send_pool_held` returns
0; the others return `false` or `None`, and `try_with_data` does not call
its closure. The public methods' rustdocs say so. Before the fix the panic
was caught (`TaskSlab::clear` drops each task through `drop_caught`): the
rest of the `Drop` did not run, and under `TaskPanicPolicy::Shutdown` the
worker's join returned an error. `tests/drop_at_worker_exit.rs` drops a
task whose `Drop` calls `send`, `send_parts().build`, `submit_batch`,
`forward_recv_buf`, `shutdown_write`, `eof_truncated`, `tls_info`,
`send_pool_held`, `peer_addr`, `listener`, `is_outbound` and
`try_with_data`, under `TaskPanicPolicy::Shutdown`; on mio it fails with
`io.rs` reverted, and with only `peer_addr` or only `send_pool_held`
reverted. The io_uring arms are the same edits and were not built locally.
`close`, `abort`, `is_alive`, `peer_closed` and `is_recv_direct` already
used `try_with_state`. Not changed: UDP `send_to`, the NVMe functions,
`spawn_with_handle` and `TaskId::cancel` still call `with_state`.

### F25 — Two UDP unit tests assert nothing (tests). Confirmed (mutation).

`handle_send_msg_udp_error_releases_pool_slot` and
`handle_send_msg_udp_wakes_send_ready_waiter`
(`uring/event_loop.rs:11726–11728`, `11759–11761`) return early when the
test loop has no UDP socket, and `make_test_loop` configures none.
Replacing each `return` with a panic makes both fail with the panic's
message. No test asserts on the handling of a failed UDP send CQE;
`tests/udp.rs:2772` may produce one on io_uring and asserts only
`send_to`'s return.

Proposed fix: build both loops with a UDP bind and remove the early
returns.

Fixed by RINGLINE-18 (2026-12-04): both tests build their loop with a UDP
bind (`udp_loop`) and assert. The error test now dispatches a failed CQE
(`-EIO`). Removing the pool-slot release fails
`handle_send_msg_udp_error_releases_pool_slot`, and removing the
`send_ready` wake fails `handle_send_msg_udp_wakes_send_ready_waiter`
(mutations M10, M11; SystemsLab 01a242af-7f28-7116-6ccb-aebe4b742f47).

### F26 — Small items confirmed by reading

- `uring/driver.rs:405` and `:3128–3129` say `ring` drops last. It is the
  first field and drops first; the test at `:3176` asserts that order. The
  same wording is in five more places (D19). A corrected comment should say
  only what the code shows: the ring drops first, and `run_shutdown` waits
  for or leaks the memory in-flight operations reference. One reviewer's
  replacement sentence described how the kernel tears a ring down, which
  nobody verified.
- `self.total_len += len` (`handler.rs:3787`) is an unchecked `u32` add: a
  debug build panics on overflow and a release build wraps. Reaching it
  needs parts (copy and guard) that total 4 GiB. The same unchecked add is
  at `handler.rs:3756`, `4266`, `4483`, `4515` and `4849`. Not run. Proposed fix:
  `checked_add` with `InvalidInput`.

The drop-order comments were fixed in #952, merged as a4e08f6a on
2026-11-15, for issue #848, filed beside this audit on 2026-11-10 with the
same observation. `uring/driver.rs:566–573` at 146025cc says the ring is
declared first and drops first, and that `run_shutdown`, not the field
order, makes the memory in-flight operations reference safe to free; no
"drops last" remains in `ringline/src`, CLAUDE.md or `docs/` outside this
entry's quotations of the old comments. The test is
still named `ring_drops_after_buffer_pools` (`:3898`), the opposite of what
it asserts (D19). The `total_len` adds are open: six unchecked `u32` adds at
`handler.rs:3490`, `3522`, `4018`, `4229`, `4261` and `4613`.

### F27 — A forward followed by `close()` in the same closure makes the delivery path consume past the end of the accumulator (io_uring). Confirmed (run, by the F2 fix's reviewer, at `6851de26` and on the fix).

In a `with_data` or `try_with_data` closure: `forward_recv_buf(data)` of
the whole accumulator, then `close()`, then return
`ParseResult::Consumed(data.len())`. `close_connection` zeroes
`forward_zc_consumed` (`uring/driver.rs:1418`), so the delivery path calls
`accumulators.consume(conn, len)` on the empty accumulator. A debug build
panics, `consume(99) exceeds buffer length 0` (`accumulator.rs:281`); a
release build clamps the consume to the accumulator's length (0). From
#403, in no release.

Proposed fix: zero the count in `handle_close`, next to the
`forward_zc_held` clear, not in `close_connection`. The reviewer ran this
change against the lib tests (840 passed), not the full suite. The F2
fix's close test returns `NeedMore` to avoid this.

Open at 146025cc: `close_connection` still zeroes the count
(`uring/driver.rs:1837`) and `handle_close` (`uring/event_loop.rs:4111`)
clears only `forward_zc_held`. #939 added `Driver::abort`
(`uring/driver.rs:2251`), which zeroes the count as `close_connection`
does, and a public `abort()` on `Connection` and `SendHalf`; by reading, a
closure that forwards, calls `abort()` and returns `Consumed(len)` reaches
the same assert. Not run.

### F28 — A whole-accumulator forward made outside a reader closure leaves a forwarded count the next read subtracts (io_uring). Mechanism confirmed (run against crate internals, by the F2 fix's reviewer); the public-API sequence was traced, not run.

The zero-copy branch of `forward_recv_buf` (`io.rs:1227–1260`) recognises
the whole accumulator by pointer and length only. A parser that keeps
`rest = b.slice(1..)` from a `with_bytes` callback returning `Consumed(1)`
holds a slice with the same range `put_back` stores. Calling
`tx.forward_recv_buf(&rest)` after the `.await`, outside any closure,
detaches the accumulator and sets `forward_zc_consumed` to 99, and no
delivery path reads it. The next `with_data` returning `Consumed(6)`
consumes `6.saturating_sub(99) = 0`, and those 6 bytes are delivered again.
From #403, in no release. Since the F2 fix the 99 bytes are also held until
that read.

Proposed fix: take the zero-copy branch only inside a reader callback for
the same connection (`READER_CALLBACK_CONN == conn_index`).

## Plausible findings

The code path is real; the trigger was not produced.

- **PL1** `handle_hangup_peek` returns on `ECANCELED`, `EAGAIN` or `EINTR`
  (`uring/event_loop.rs:1535–1541`) with no poll, recheck or retry left. A
  unit test that dispatches a `HangupPeek` CQE of `-EAGAIN` on an open
  connection shows nothing armed afterwards. Whether the kernel returns
  `-EAGAIN` for a peek that follows a poll completion was not shown. If it
  does, the connection's FIN or reset is not seen until a reader parks
  (R7a).

  Fixed in #1052 (2026-12-03, after the f03eb85d reconciliation). A `MSG_PEEK |
  MSG_DONTWAIT` receive with nothing queued completes with `-EAGAIN` instead of
  waiting (recv(2)), and io_uring completes the peek that way instead of polling
  (from reading kernel source before the owner's 2026-12-07 rule; not verified
  by measurement). A hangup poll still fires with nothing to peek in two ways:
  `EPOLLERR` is reported while the socket's error queue is non-empty
  (`IP_RECVERR` ICMP reports, TX timestamps), which a receive without
  `MSG_ERRQUEUE` does not read; and a send can take the pending socket error
  between the poll and the peek. Neither was reproduced by measurement.
  `EINTR` was not expected on this path, and is treated as `-EAGAIN`.
  `-ECANCELED` comes only from the close's cancel lead, after which the
  connection is `Closing`, and from `run_shutdown`'s cancels, so it still
  changes nothing. `handle_hangup_peek` now passes `-EAGAIN` and `-EINTR` to
  `rearm_hangup_after_eagain`, which arms the hangup poll again unless a park
  is pending or the poll is armed. Since `EPOLLERR` cannot be masked, a poll
  on a socket whose error queue stays non-empty completes at once; so a second
  such peek in a row (`ConnectionState::hangup_peek_eagain`) defers the re-arm
  to `Driver::hangup_rearms`, armed at `hangup_rearm_at`, which is
  `HANGUP_REARM_DELAY` (1 s, a guess) later and bounds the worker's wait
  through `next_deadline`. Tests:
  `a_hangup_peek_that_finds_nothing_rearms_the_hangup_poll` and
  `a_cancelled_hangup_peek_arms_nothing`. In SystemsLab experiment
  01a23e7d-febe-71a8-3a71-5edd8a4a31b9 (context
  01a23e7d-dd46-705e-4dc7-32e99259c42f, Debian 13, Linux 6.12.116,
  `experiments/completion-results-verify.toml`) the tests pass on io_uring,
  clippy is clean, and the first test fails with the re-arm removed (M1) and
  with the deferral removed (M2). Experiment
  01a23f08-d5c8-7193-2613-3f97b14b60e3 at the PR head (ccbff397) also ran
  every ringline integration test: all pass, and M1–M4 each fail their test.
- **PL2** `handle_recv_msg_udp` returns on `result <= 0`
  (`uring/event_loop.rs:4040–4047`) without returning a selected buffer. A
  unit test dispatching `-EINVAL` with `IORING_CQE_F_BUFFER` and bid 3 leaves
  `udp_pending_replenish` empty; the same CQE under `RecvUdp` queues `(0, 3)`.
  Whether the kernel posts an error CQE that carries a buffer for a multishot
  `recvmsg` was not shown. If it does, each one leaks a buffer from the
  socket's ring (U2a).

  Fixed in #1052 (2026-12-03). On mainline an error completion of a multishot
  `recvmsg` was found to carry no buffer, and a result of 0 was not expected,
  since the result counts the header length even for an empty datagram (from
  reading kernel source before the owner's 2026-12-07 rule; not verified by
  measurement). No error completion that carries a buffer was produced on a
  Linux host. The handler now returns a reported buffer on any `result <= 0`, as
  `handle_recv_udp` does, so the fix guards against a kernel that differs rather
  than a path seen on mainline. Test: `a_recvmsg_udp_error_returns_its_buffer`,
  which fails with the fix reverted (M3 in the PL1 run).
- **PL3** At worker exit `run_shutdown` does not cancel or wait for UDP
  sends: `handle_shutdown_cqe` has no arm for the UDP tags
  (`uring/driver.rs:2788`), the exit condition does not count them
  (`:2933–2935`), and the leak of the slab and the copy pool, where UDP
  send payloads live, runs only when the send slab has entries in flight
  (`:2961–2964`), so a UDP send in flight alone does not trigger it. Whether a UDP send can still be in flight when the
  driver's memory is freed was not shown; a UDP send to a local socket
  completes inline (U4a, CLAUDE.md Domain Invariant 1). A second reader
  agreed with the path: UDP sockets are fixed files at
  `max_connections + udp_idx` (`uring/driver.rs:1068`) and are not covered
  by the per-connection cancel, and the UDP multishot receive is not
  cancelled either while its buffer ring is unregistered at
  `uring/driver.rs:2966–2973`. Proposed fix: count UDP sends in flight in
  the exit condition and give `handle_shutdown_cqe` arms for `SendUdp` and
  `SendMsgUdp`; without the arms the wait runs to the shutdown bound every
  time.

  Fixed by RINGLINE-18 (2026-12-04). `run_shutdown` pushes an
  `ASYNC_CANCEL` of every request on each UDP socket's fixed file, which
  ends the multishot receive and any send waiting for room, and retries a
  refused push. It returns the slots of resends on `udp_resend_retries`
  and drops waiting re-arms. `handle_shutdown_cqe` releases a
  `SendUdp`/`SendMsgUdp` completion's slots, and a receive completion
  without `IORING_CQE_F_MORE` clears the new `UdpSocketState::recv_armed`.
  The exit loop also waits for `!udp_ops_in_flight()`. A UDP operation
  still in flight at the 10 s bound leaks the copy pool, the UDP sockets'
  `msghdr`s and the provided buffer rings, and a ring whose receive is
  still armed is not unregistered. Tests:
  `shutdown_waits_for_an_in_flight_udp_send`,
  `shutdown_cancels_the_udp_multishot_receive`,
  `shutdown_releases_a_udp_resend_waiting_for_a_push` (mutations M1 to
  M4). The leak path has no test.
- **PL4** mio stops draining a UDP socket on any error other than
  `ECONNREFUSED` (`mio/event_loop.rs:1265`, `1303–1304`). With an
  edge-triggered registration, a datagram queued behind an ICMP error other
  than port-unreachable would wait for the next edge. The ICMP error was
  not produced.

  Fixed by #1039 (2026-12-03, after the f03eb85d reconciliation). Both mio
  UDP drain loops (`recv_from` and the GRO `recvmsg`)
  ask `udp_drain_action` in `backend/mio/event_loop.rs`: `WouldBlock` stops,
  `EINTR` retries, and the errnos Linux reports once, on the next receive,
  for a hard ICMP error on a connected socket are skipped (`ECONNREFUSED`,
  `EHOSTUNREACH`, `ENETUNREACH`, `ENOPROTOOPT`, `EHOSTDOWN`, `ENONET`,
  `EPROTO`, `EMSGSIZE`, `EACCES`; the list, and that each error is reported
  once, are from reading kernel source before the owner's 2026-12-07 rule;
  not verified by measurement). Any
  other error is logged at `warn` and stops the drain, so a persistent
  error (`EBADF`, `ENOTSOCK`, `ENOMEM`) cannot spin the worker. So do 16
  errors with no datagram between them (`MAX_DRAIN_ERRORS`), since a
  security module that denies the read returns `EACCES` on every call (from
  reading kernel source before the owner's 2026-12-07 rule; not verified by
  measurement). The unit
  test `udp_drain_action_by_errno` fails with only `ECONNREFUSED` skipped
  and `EINTR` stopping. No integration test produces these errors.
  `probe_closed_peer` in `tests/udp.rs` covers the `ECONNREFUSED` path. No
  release was affected: mio has connected a connected bind's socket only
  since #573, which is not released.
- **PL5** After an ICMP port-unreachable, a connected `send_to` is retried
  once on mio (`io.rs:5651–5658`) and on io_uring fails in its CQE with the
  caller already holding `Ok(())` (`uring/event_loop.rs:4171–4173`). Which
  operation the kernel gives the error to was not shown.
- **PL6** A zero-copy send CQE with result 0 is settled as `WriteZero`,
  counted, and followed by the next queued send
  (`uring/event_loop.rs:3560–3573`, `3587–3593`). A TLS-chunk send CQE with
  result 0 is followed by the next queued send with nothing settled or
  counted (`:3943–3944`, `3952–3954`). Neither aborts the connection;
  `handle_send` aborts on 0 (`:2850–2856`). If the kernel ever completes
  one of these sends with 0, the bytes behind the failed send go out after
  a gap in the stream. No trigger was found: a stream send of a non-empty
  buffer is not expected to return 0. Proposed fix: treat `result <= 0` as
  the failure at `:3587`, `:3943` and `:3952`.

  The TLS-chunk half was fixed in #954, merged as 4509097c on 2026-11-15,
  for issue #846, which does not cite this finding: `handle_tls_send` is
  gone, `TlsSend` completes through `handle_send` (`uring/event_loop.rs:2949`
  at 146025cc), which aborts on a result that is not positive and maps 0 to
  `WriteZero` (`:3082`, `:3360–3366`); the test is
  `handle_tls_send_zero_bytes_closes_connection`. The zero-copy half is open:
  at `:3818–3828` a result of 0 settles the send `WriteZero`, and
  `:3842–3845` then counts `total_len` as sent and submits the next queued
  send.

  The zero-copy half was fixed in #1052 (2026-12-03). A zero-copy send
  (`SEND_ZC` or `SENDMSG_ZC`, fixed-buffer or not, and a Unix connection's plain
  `SENDMSG`) was expected to return 0 only for an empty message (from reading
  kernel source before the owner's 2026-12-07 rule; not verified by
  measurement), and ringline sends nothing empty zero-copy (smaller than
  `send_zc_threshold` goes through the copy path). So no trigger exists on
  mainline, and none was run. `handle_send_msg_zc` now submits the next queued
  send only for `result > 0`; a 0 drains the queue and aborts the connection
  with `WriteZero`, as `handle_send` does. Test:
  `handle_send_msg_zc_result_zero_closes_the_connection`, which fails with the
  fix reverted (M4 in the PL1 run): the send settles `WriteZero` and the
  connection stays open.
- **PL7** On mio a forward keeps reading its source into a sink whose
  write has failed until the close is processed at the end of the loop pass
  (`mio/driver.rs:767–771`; order at `mio/event_loop.rs:374–382`), so bytes
  are taken from the source after the forward has in effect ended (RM62,
  third clause). A second reader agreed by reading. It was not run, and it
  needs the second write to a reset socket to fail, which is kernel
  behaviour. Proposed fix: `forward_push` refuses a sink for which
  `close_requested()` is true, and `forward_take_accumulated`
  (`mio/driver.rs:792–812`) tests the sink before it consumes.

  Fixed by RINGLINE-23 (#1064, 2026-12-04). `forward_push` (`backend/portable/driver.rs`)
  also refuses a sink whose `close_requested()` is true, which a failed
  write sets through `fail_connection_on_send_error` without setting
  `aborted`. `forward_take_accumulated` already called `forward_push`
  before it consumed, so a refused push leaves the bytes in the source's
  accumulator, as the second reader required. Test:
  `a_forward_into_a_sink_whose_write_failed_is_refused` (portable unit
  test), which fails with the `close_requested()` clause removed. The
  refusal resolves the forward `EPIPE`, as teardown already did.
- **PL8** When the mio unbuffered TLS engine has no room for a record it
  reports `InvalidData` (`tls/unbuffered/mod.rs:684–689`,
  `tls/backend_mio.rs:71–72`). io_uring reports the same condition
  (`tls_recv_arm` returns `None`) as `QuotaExceeded`
  (`uring/driver.rs:195–203`). Whether the mio branch can be reached with
  a valid peer was not shown (R10e).
- **PL9** A parser that panics inside `with_bytes` drops every buffered
  byte: the buffer is taken before the call (`io.rs:2218`) and put back
  after it (`:2238`, `:2261`), with no guard for the unwind. For a
  connection task the panic closes the connection
  (`uring/event_loop.rs:967`), so nothing reads again. A standalone task
  that panics is dropped without a `close_connection`
  (`uring/event_loop.rs:908–920`), so another holder of the handle would
  read with the bytes gone. That sequence was not traced or run. Proposed
  fix: a guard that calls `put_back` on unwind.

  Fixed by RINGLINE-21 (2026-12-03, #1051). `with_bytes` runs the callback under `catch_unwind`, puts the
  view back on a panic and resumes the unwind. The same change found a
  second unwind hazard on io_uring: a `with_data` or `try_with_data`
  callback that zero-copy forwards the whole accumulator
  (`forward_recv_buf`) and then panics left `forward_zc_consumed` set, so
  the next read consumed less than its closure reported and delivered those
  bytes again. Both readers now clear it on a panic. `tests/reader_bounds.rs`
  catches each panic in the handler and reads again: the `with_bytes` test
  timed out before the fix on mio; the forward tests are controls on mio,
  where the forward copies, and were checked on io_uring by mutation (M4 to
  M6 in experiment 01a23e81-abeb-7103-9c48-5a588423347a).
- **PL10** On both backends, a TLS connection closed before its handshake
  completes (#849's FIN arm, the feed-error arms, and the
  `tls_handshake_timeout` expiry) is not torn down while handshake
  ciphertext is unsent. On io_uring, `try_finalize_close` returns while
  `in_flight` is set (`uring/driver.rs:1712`), and the close deadline is
  armed only by the `DriverCtx` close path (`handler.rs:1155`). On mio,
  `drain_pending_closes` defers `finish_close` while `pending_sends` is
  non-empty (`mio/event_loop.rs:1423–1428`). This is the pre-handshake
  case of the connection-close audit's L4, the unbounded close deferral;
  it matters here because these closes exist to free a stalled peer's
  slot. A server flight larger than the client's receive buffer and the
  server's send buffer together, sent to a client that never reads, would
  hold the slot until a write fails. Found while reviewing the L18 change,
  by reading; no such client was run. Proposed fix, on both backends: arm
  a close deadline on these paths, or call `force_finalize_close` on
  io_uring and, on mio, let `drain_pending_closes` tear these connections
  down without waiting for `pending_sends`.

  Confirmed after the audit, on both backends, and fixed in #886, merged as
  4cf6d4bb. A one-slot server with a flight of about 2 MB and a peer with a
  minimal receive buffer that stopped reading after its ClientHello: the
  slot stayed held after a handshake timeout and after the peer's FIN. On
  loopback a 0.5 MB flight was taken in full and a 1 MB one was not. A
  first fix tore the connection down at once; on io_uring a peer that was
  still reading then lost most of the flight and the alert, and the owner
  required the alert be delivered. The merged fix keeps the drain and
  bounds it: `close_connection` sets the close deadline
  (`CLOSE_NOTIFY_TIMEOUT`, 5 s) on a connection that is not established, on
  both backends, and mio's `finish_close` writes no close_notify while
  sends remain queued. One item was left open: on io_uring with
  `tick_timeout_us(0)` the deadline was checked only when a worker timer
  woke the loop. #903 (6552c751, 2026-11-12) closed it: `wait_bound` takes
  the earliest of the next tick, the timer heap and `Driver::next_deadline`,
  which includes every armed close deadline (`uring/event_loop.rs:1122–1132`
  at 146025cc). #903's body says the stall was not produced and the change
  has no failing test.

## Documentation findings

Each item compares a sentence in the rustdoc, a design doc, `CLAUDE.md`,
`CHANGELOG.md` or a comment with the code at `6851de26`. A reviewer read
each one, and a second reader, told to refute it, read it again. None was
run unless the item cites a run. Where the second reader corrected the
reviewer, the corrected form is given here and the correction is listed
under Refuted and corrected. At 6851de26 every item was open; at 146025cc
D1 (three statements of four) and D19 (the `Driver` doc) are fixed in part,
and D23 item 5's premise has changed, as each item and the reconciliation
section say. Together they are the breaks of A3 and most of the breaks of
Q4.

Send:

- **D1** `CLAUDE.md:238` (Domain Invariant 7) says a queued send whose SQE
  cannot be pushed is "never dropped". `drain_send_retries` gives up after
  two retries, drains the queue and closes (`uring/event_loop.rs:4752–4766`).
  `docs/send-completion-design.md:152–155`, `uring/driver.rs:1848–1853` and
  `io.rs:3156–3159` state the give-up. Fix: reword the invariant to "retried
  twice, then the send fails and the connection closes". F14 is the code
  half.

  Overtaken by the owner's decision on #830, recorded in #921: the cap is
  removed (#921, #925, #955). At 146025cc three of the four statements are
  reworded and true:
  CLAUDE.md:261 ("retried, never dropped, with no cap on the attempts
  (#830)"), `docs/send-completion-design.md:151–159` and
  `uring/driver.rs:918–923`. The `SendHalf::send` rustdoc at
  `io.rs:3272–3274` still says persistent submission-queue starvation
  resolves the `SendCompletion` `Err` and closes the connection, which no
  longer happens.
- **D2** `io.rs:3313` says of `shutdown_write`: "Plain `send` is unaffected
  either way." `connection.rs:75–83` says such a send fails with `EPIPE`.
  Measured, 5 runs per backend: on io_uring a `send(b"x")` issued after
  `shutdown_write()` resolved `Ok(1)` and the peer read `x` then EOF; on mio
  it resolved `Err(BrokenPipe)` and the peer read nothing before EOF. In
  one run of a different handler mio also aborted the connection. By
  reading, with no send queued io_uring submits the Shutdown SQE unlinked
  (`handler.rs:1205–1217`) and the later send is an independent Send SQE;
  with sends queued the shutdown is deferred (`handler.rs:1199–1204`).
  Neither sentence describes both backends. The replacement depends on the
  answer to L6.
  **Fixed (RINGLINE-26)** with L6: the three sentences (`io.rs` twice,
  `connection.rs`) now say what L6's decision makes true.
- **D3** The `ConnStream` module doc (`stream.rs:1–23`, `34–46`) names no
  error behaviour.
  - Read side: with nothing buffered, `poll_read` and `poll_fill_buf`
    return `Ok(0)` or an empty slice when `recv_finished()` is true
    (`stream.rs:87–92`, `136–137`, `171–173`), which includes a failed read
    and the accumulator cap, and when the handle is stale (`:125–127`,
    `:163–165`).
    Measured on both backends: after a peer reset `with_data_result`
    returns `Err(ConnectionReset)` and `ConnStream::read` returns `Ok(0)`.
    The error value cannot be reached through `ConnStream`;
    `send_half().is_alive()` tells a connection closed by an error from a
    FIN.
  - Write side (`stream.rs:203–241`), by reading: `poll_write` never
    returns `Pending`. It writes at most one slot (`:217`) and returns
    `send_nowait`'s result, which with a full pool is
    `Other("send copy pool exhausted")` on io_uring (`handler.rs:587`) and
    an unbounded queue on mio (`handler.rs:2697`, `2712`). `poll_flush`
    always returns `Ready(Ok(()))`. `poll_write` after `poll_close` returns
    `Ready(Ok(n))`.
  Fix: state these in the module doc. Whether to change them is L1.
- **D4** A stale handle gives different results by entry point and
  backend. Zero-byte batch, with the Close committed or the slot released:
  io_uring `build(|b| b.submit())` returns `NotConnected`, io_uring
  `submit_batch(vec![])` returns `Ok(0)`, mio `build` returns `Ok(())`, mio
  `submit_batch` returns `Ok(parts.len())` (`handler.rs:3820–3848`,
  `io.rs:1691–1693`, `1796`, `1823`). `send_backpressured` resolves
  `ConnectionAborted` when the slot was released (`io.rs:3969–3974`), where
  `send` returns `NotConnected` (`handler.rs:541–546`). Rustdoc states the
  io_uring `NotConnected` results (`handler.rs:3812–3814`,
  `io.rs:3189–3191`, `3202`) and `ConnectionAborted` for
  `send_backpressured` (`io.rs:3894–3895`). No rustdoc states the mio
  results, or that io_uring `submit_batch(vec![])` returns `Ok(0)`. Fix:
  return `NotConnected` from each zero-byte batch, or state the results
  per entry point.
- **D5** The `ConfigBuilder` rustdoc for `send_pool` (`config.rs:1043–1046`),
  `send_zc_threshold` (`:1065`), `send_slab_slots` (`:1071`) and
  `max_chain_length` (`:1107`) names no backend. On mio the pool bounds
  only `send_backpressured` admission (`handler.rs:2717–2726`, `2782`);
  `send`, `send_nowait` and `send_parts` queue a `Vec` with no slot. The
  slot size also caps one `ConnStream::poll_write` (`stream.rs:217`).
  `send_slab_slots` is validated (`config.rs:561`) and otherwise unused on
  mio, and `send_zc_threshold` and `max_chain_length` have no effect there.
  Also `config.rs:169–170` (a `pub(crate)` field doc) says a `send()` must
  fit one slot, and `send` takes one slot per chunk (`handler.rs:583–584`,
  `613`). Fix: add the backend scope to each knob; correct the field doc.
- **D6** The `send` rustdoc (`io.rs:3125–3159`):
  - "On mio a plaintext send never fails for pool reasons"
    (`:3149–3150`) leaves mio TLS unstated; a mio TLS `send` uses no pool
    either (`tls/backend_mio.rs:151–168`). A replacement must be scoped to
    `send` and `send_nowait`, because mio `send_backpressured` does use
    pool admission.
  - An empty `send` resolves `Ok(0)` (`handler.rs:614–619`, `2702–2705`).
    Not stated.
  - `SendFuture` and `BackpressuredSendFuture` panic when polled after
    completion (`io.rs:4184`, `3952`). `CHANGELOG.md:633–634` records it
    for `SendFuture` only; the rustdoc does not.
- **D7** The `send_chain` rustdoc (`io.rs:3332–3368`) omits two errors
  `finish` returns: the submit-queue errors
  (`uring/engine/uring.rs:255–274`, `284–301`, `805–832`; `handler.rs:4359`,
  `4366`) and `NotConnected` (`handler.rs:4325–4339`). By reading, not run:
  `Config::validate` (`config.rs:586`) does not relate `sq_entries` to
  `max_chain_length` (default 16, `config.rs:448`), so with `sq_entries(8)`
  a 9-part chain would fail "SQ too small for chain" on every call. Fix:
  list the errors; reject `sq_entries < max_chain_length` in `validate`.
- **D8** `CLAUDE.md:269` gives 1 copy for `send_parts` with copy parts, and
  the note at `:306` says only that on mio "all of these degrade to copy
  sends". On mio `send_parts` pays 2: the gather (`io.rs:1886`) and the copy
  into the queued `Vec` (`handler.rs:2697`).
  `docs/syscalls-and-copies.md:202` already says so; only `CLAUDE.md` needs
  the correction.
- **D9** Stale lines in send design docs:
  - `docs/half-closed-send-wait-design.md:236–238` says "The FIN closes
    each connection when its send finishes"; the test it describes
    (`tests/half_closed_send_wait.rs:271–313`) asserts the peer reads the
    whole payload.
  - `docs/public-context-types-design.md:62–64` describes, as "Today", the
    types `ForwardToFuture` and `ForwardToConnFuture`, which do not exist.
  - `docs/copied-send-reservation-design.md:319` and
    `docs/send-backpressured-design.md:156` name tests that do not exist
    (`send_retry_cap_fails_the_waiter_and_closes`,
    `mio_half_close_completes_submitted_send_and_cancels_capacity_waiter`);
    the rename list at `docs/send-completion-slots-design.md:133–142` does
    not cover them. `docs/backpressured-sends-series-design.md:246` has
    the same kind of reference.
  - At 146025cc all five lines are unchanged
    (`half-closed-send-wait-design.md:241`,
    `public-context-types-design.md:62–63`,
    `copied-send-reservation-design.md:327`,
    `send-backpressured-design.md:156`,
    `backpressured-sends-series-design.md:247`), and the
    `copied-send-reservation` paragraph also describes the retry cap #921
    removed.

Receive:

- **D10** Three sentences in `CHANGELOG.md` `Unreleased` (`:526–528`,
  `:545–548`, `:551–552`) say a FIN closes the connection. The entry at
  `:275–290` and the code say it does not (`uring/event_loop.rs:1233–1241`,
  `1573–1587`; `mio/event_loop.rs:1032–1040`). These would ship in the
  0.7.0 notes.
- **D11** The `HANGUP` metric rustdoc (`metrics.rs:346–347`) and
  `docs/recv-direct-design.md:669–671` call it a count of closed
  connections. It is incremented at `uring/event_loop.rs:1572`, before the
  branch on the peek result; the FIN branch closes nothing.
- **D12** `Consumed(n)` with `n > len`, and the call at end of stream. Both
  readers call the closure once with empty input when the read half is
  finished and nothing is buffered, and return its `n`; only the
  `with_data_result` rustdoc says so (`io.rs:2804–2808`). For `n > len` on
  buffered data both readers return the unclamped `n`, and on io_uring
  both record it as `largest_message` (`io.rs:2057`, `2252`;
  `accumulator.rs:832–836`); `with_data` reaches a `debug_assert!` in
  `consume` first in a debug build (`accumulator.rs:266–271`). By reading,
  on io_uring the next receive armed with bytes buffered and less than
  half a region spare then requests a buffer of up to
  `recv_accumulator_max` (`accumulator.rs:773–787`). mio does not record
  the value. `ParseResult`, `with_data` and `with_bytes` rustdoc are
  silent; `docs/recv-arrival-times-design.md:153–157` records the clamp
  and the assert in `consume`. Fix: clamp `n` to `len` in both readers
  before it is recorded, and state the rule on `ParseResult`. The clamp
  must exclude the empty-input call, or the `with_data_result` rustdoc
  must change with it.

  Fixed by RINGLINE-21 (2026-12-03, #1051). `clamp_consumed` in `runtime/io.rs` clamps `n` to the length
  shown in `with_data` (and so `with_data_result`), `with_bytes` and
  `try_with_data`, before the reader consumes, calls `note_consumed` or
  returns, on both backends. The clamp includes the empty-input call: it
  returns `0` whatever the closure returns, and the `with_data_result`
  rustdoc changed with it (it now says `Ok(n)` is at most the bytes shown).
  The rule is on `ParseResult::Consumed`, and
  `docs/recv-arrival-times-design.md` names `clamp_consumed`. The four
  `*_clamps_an_over_long_consumed` tests in `tests/reader_bounds.rs` fail
  without the clamp: on the `consume` assert in a debug build, and with
  `first: 105` for 5 bytes and `eof: 100` in a release build (mio, macOS;
  io_uring: mutation M3 in experiment 01a23e81-abeb-7103-9c48-5a588423347a).
- **D13** `try_with_data` (`io.rs:3062–3063`) states one of the cases that
  return `None`. Unstated: a stale handle; on io_uring, a plaintext
  receive in flight (the accumulator is detached; a TLS receive does not
  detach it); and that it panics outside the executor. The
  `RecvReadyFuture` rustdoc (`io.rs:3784–3787`) says the bytes are "in its
  accumulator", and `recv_ready` (`io.rs:2840–2845`) says "buffered for the
  connection"; on io_uring the count includes bytes inside a receive in
  flight (`uring/driver.rs:1488–1494`). F20 is the measured consequence.
- **D14** `eof_truncated` panics outside the executor (`io.rs:1505`,
  `210`). Its rustdoc (`io.rs:3003–3013`) has no Panics section, and
  `peer_closed` and `is_recv_direct` beside it return `false` there and
  say so.
  Fixed by #1038: `eof_truncated` uses
  `try_with_state` and returns `false` with no driver; its rustdoc says so
  (see F24).
- **D15** With unread bytes buffered, `peer_closed` and `is_alive` change
  at different times by backend. io_uring defers the hangup until the task
  has read the buffered bytes (`uring/event_loop.rs:1551–1565`); mio
  records a FIN on the readable event and closes on a read error at once
  (`mio/event_loop.rs:1032–1040`, `1082–1093`). No rustdoc says the
  backends differ. The io_uring half rests on what the kernel returns for
  the peek, which was not verified.
- **D16** `CLAUDE.md:168` describes a receive completion as an accumulator
  append. On io_uring that now holds only for TLS plaintext: a plaintext
  receive goes straight into the detached accumulator buffer
  (`accumulator.rs:722–822`). `CLAUDE.md:252` gives that receive 0 copies
  and omits the copy when the buffer grows or moves
  (`accumulator.rs:794–805`); `:210` and `:256` omit the conditional
  copies in `reclaim` (`accumulator.rs:681–685`) and, on mio, in `unfreeze`
  when a slice is still alive (`accumulator.rs:226–238`).
  `docs/syscalls-and-copies.md:181` has the growth clause and `:183` has
  the same omission as `CLAUDE.md:256`. `CLAUDE.md:244` says the two
  documents are kept in sync.
- **D17** The `forward_to_conn` rustdoc:
  - `io.rs:2423`: "A result `< len` means the peer sent FIN first."
    Measured: after a reset the forward resolved `Ok(10)` on io_uring, the
    same as after a FIN; see L2.
  - `io.rs:2444`: "Resolves `Err(EPIPE)` if the sink connection closes
    mid-forward." By reading (two readers), on io_uring a failed chunk
    send resolves the forward with that send's errno (`io.rs:3664–3673`);
    the generation still matches because the Close is deferred to
    `pending_finalize_closes` (`uring/driver.rs:1454–1463`). mio resolves
    `EPIPE` (`mio/event_loop.rs:1435–1438`). The body of the `SendMsgZc`
    error handler was not read.
  - The mio section (`io.rs:2465–2471`) does not say what dropping the
    future does; a comment at `io.rs:3553–3561` does.

  Fixed by RINGLINE-23 (#1064, 2026-12-04). The rustdoc (`RecvHalf::forward_to_conn`,
  `runtime/io.rs`) says `Ok(n)` with `n < len` is a clean end of the
  source's read half (FIN, close_notify, a truncated TLS FIN, or a local
  close) and that a failed source resolves `Err(ForwardError)` (L2). The
  sink paragraph names the backends: io_uring resolves with the failed
  send's error, or `EPIPE` once the sink's slot is released; mio resolves
  `EPIPE`, from the sink's failed write on (PL7). A paragraph outside the
  backend sections says dropping the future stops the relay.
- **D18** Stale receive design docs, comments and test names:
  - `docs/recv-direct-design.md`. Lines 350–352, 434 and 705–706 say the
    end of the stream closes the connection; line 380 of the same document
    says "A FIN closes nothing". Lines 427–429, 444, 572, 595, 835–837 and
    859–860 describe a TCP multishot or provided-ring receive path that the
    header note (`:11–12`) says was removed. Lines 619–621 name `segments`,
    `recv_owned_segment`, `with_segments` and `with_bytes_segments`, which
    name no item in `ringline/src`, and a public `forward_to`; the only
    `forward_to` is crate-private (`io.rs:1273`, `1319`). Lines 636–638 say
    a TLS connection receives through the provided-buffer ring; it receives
    in `handle_tls_recv_direct` (`uring/event_loop.rs:1339`). Line 643
    describes a connection-level `cancel`, which does not exist. Lines
    854–858 name `ForwardToFuture` and `forward_progress`, which have no
    hits. Lines 14–16 and 647–648 are incomplete next to the header note,
    not false.
  - Recorded limitation RL19 (and `docs/recv-direct-design.md:854–858`,
    which it came from) no longer describes the code: a dropped or closed
    forward clears `direct_forwarding` (`uring/event_loop.rs:3842–3848`,
    `io.rs:3617–3625`). `tests/echo.rs:7743–7745` also names
    `forward_progress`.
  - `docs/recv-arrival-times-design.md:80–85` gives the record sites as
    `handle_recv_multi` and `handle_recv_fallback`, which have no hits in
    `ringline/src`. The live sites are `uring/event_loop.rs:1203`, `1398`,
    `1418`, `2353` and `mio/event_loop.rs:902`, `912`, `1044`. Fourteen
    later lines name removed identifiers (`segment_hold`, `segment_pinned`,
    `pending_recv_bufs`, `RecvSegment` and the segment readers). The
    document's header notes say some of these were removed; they do not
    name `segment_pinned` or `pending_recv_bufs`.
  - The comment at `uring/event_loop.rs:1351–1353` says a truncated TLS
    end resolves reads as `UnexpectedEof`. No code constructs that kind;
    the read resolves `0` with `eof_truncated()` true.
  - Two tests in `tests/recv_direct.rs` (`:1378`, `:1466`) have "closes"
    in their names and assert only that the end is seen.
- **D19** Smaller rustdoc and doc faults:
  - The `Connection` type-doc example "Zero-Copy with `with_bytes`"
    (`io.rs:2579–2617`) builds its value with `Bytes::copy_from_slice`,
    which copies; the comment at `:2596` says it returns `Bytes::slice()`.
  - `docs/syscalls-and-copies.md:80` says a plaintext connection arms the
    hangup poll. A TLS connection arms it too
    (`uring/event_loop.rs:3751`, `uring/driver.rs:320–321`).
  - The drop-order wording in F26 appears in five more places:
    `uring/driver.rs:3179`, `3197`, `3202`, the test name
    `ring_drops_after_buffer_pools` (`:3158`), and the doc at `:411`,
    which names a test `driver_field_order` that does not exist. The
    `Driver` doc and the module comments were corrected in #952 (a4e08f6a),
    and the doc names the test module `field_order_tests`
    (`uring/driver.rs:575` at 146025cc); the test name
    `ring_drops_after_buffer_pools` (`:3898`) still says the opposite of its
    assertion. The other two bullets are unchanged.

UDP:

- **D20** The `send_to_gso` rustdoc says that on mio "the observable
  behavior is identical to applications" (`io.rs:5690–5692`, `5712`). By
  reading, four differences. mio sends chunk by chunk and returns at the
  first failure with the earlier chunks already sent (`io.rs:5728–5733`);
  io_uring rejects before sending (`uring/driver.rs:2434–2444`). mio has no
  slot-size limit on the total. A retry after `PoolExhausted` resends the
  chunks already sent. `DATAGRAMS_SENT` moves once per chunk on mio and
  once per call on io_uring.
- **D21** `recv_batch` and `recv_batch_timed` say the callback runs "up to
  `max` times — once per queued datagram" and that they return "the count
  of datagrams drained" (`io.rs:5559–5561`, `5893–5894`). The loop counts
  queue entries (`io.rs:5931–5942`), and with GRO one entry holds several
  datagrams, so the callback runs more than `max` times and the return
  value is smaller than the number of calls. `config.rs:331–339` does not
  say so either.
- **D22** Three more UDP sentences:
  - `io.rs:5584–5588` (`recv_batch`): "the buffer is released back to the
    kernel after `f` returns and before the next datagram is dispatched".
    `with_datagram` (`io.rs:5515–5516`) says "released as soon as the
    callback returns". The release is queued and returned to the ring once
    per loop pass (`uring/event_loop.rs:471`).
  - `io.rs:5512–5515` says the call "does not allocate a `Vec` for the
    payload". mio copies each datagram with `to_vec()`
    (`mio/event_loop.rs:1246`, `1328`).
  - `io.rs:5625–5629` (`send_to`) says "fire-and-forget" and that the call
    submits an SQE. It does not say that `Ok(())` means only that, or that
    a kernel failure appears only in the `SEND_ERRORS` counter; see L13.

Unix domain sockets:

- **D23** The Unix-specific behaviours are not on the rustdoc of the public
  items, and two public statements are wrong:
  1. `connect_unix` always fails on mio, with kind `Other` and the text
     "I/O error: mio connect_unix not yet implemented"
     (`handler.rs:3022–3030`). `CHANGELOG.md:861–862` and
     `docs/ring-emulator-design.md:47–49` say so; the rustdoc
     (`io.rs:741–755`, `800–804`) and `README.md:124` do not.
  2. `README.md:124` says `connect_unix()` has `.tls()` on its builder.
     `impl UnixConnect` (`io.rs:810–818`) has `timeout` only.
  3. `io.rs:744–746` says the driver terminates TLS on `SocketAddr`
     connections only. A connection accepted on a `bind_unix` listener
     takes the process-wide TLS config when one is set
     (`tls/mod.rs:537–545`, `uring/event_loop.rs:2380`,
     `mio/event_loop.rs:561`). A handshake over a Unix socket was not run.
  4. `config.rs:841` says `tcp_nodelay` applies to "all connections"; it is
     skipped for Unix (`worker.rs:1890–1891`).
  5. `config.rs:1065` (`send_zc_threshold`) is silent on Unix, where the
     zero-copy path fails (F8). Since #857 the path does not fail, and that
     PR put the Unix behaviour on `SendGuard`, `SendBuilder::guard`,
     CLAUDE.md and `docs/syscalls-and-copies.md`; the `send_zc_threshold`
     rustdoc (`config.rs:1310` at 146025cc) is still one line and says
     nothing of Unix, where the threshold chooses between a plain `sendmsg`
     of the iovecs and a gather copy.
  6. A send waiting on a Unix peer that has shut down its read side is
     retried once a second on io_uring
     (`uring/event_loop.rs:3037–3040`). Only
     `docs/half-closed-send-wait-design.md:93–95` says so.
  7. No doc gives the path length limit (F17).

## Design limitations (questions for the owner, not fixes)

In each of these the code does what it was written to do, or no source
says what it should do. The evidence is a run where one is cited and a
reading otherwise.

- **L1** `ConnStream` reports a failed read, the accumulator cap and a
  stale handle as `Ok(0)`, and its write side does not follow what an
  `AsyncWrite` caller expects (D3). Should `poll_read` return the error,
  should `poll_write` return `Pending` on a full pool, and should
  `poll_flush` wait for queued sends?
- **L2** `forward_to_conn` resolves `Ok(n)` with `n < len` for a FIN, a
  failed source read and a local close of the source. Measured: after a
  FIN, both backends, "forward Ok(10); eof_truncated false; next read
  Ok(0)"; after a reset on io_uring, "forward Ok(10); eof_truncated false;
  next read Err(ConnectionReset)"; after a reset on mio the task was
  dropped before it recorded a result, and the run does not show which
  await it was parked on. Should a failed read resolve the forward with
  the error?

  Owner decision (2026-12-04): yes. A forward returns
  `Result<usize, ForwardError>`. `ForwardError` has opaque fields with
  `forwarded()` (bytes forwarded before the error) and `error()` (the
  source's or the sink's `io::Error`), implements `std::error::Error`, and
  converts to `io::Error` so `?` works in an `io::Result` function. A clean
  FIN stays `Ok(forwarded)`. The change is breaking, on main's next minor.

  Implemented by RINGLINE-23 (#1064, 2026-12-04). Both backends read the error
  `with_data_result` would return, `Executor::take_recv_error` for the
  source's generation, when the source ends: io_uring in
  `DirectForward::poll` (`backend/uring/conn_io.rs`) when the source has
  `recv_finished()` or its slot is stale, mio at teardown in
  `drain_pending_closes` and in `ForwardFuture::poll`'s stale-slot branch
  (`backend/portable/`). A FIN records no error, so it resolves `Ok`. The
  forward takes the error, so a read after it does not return it again.
  `From<ForwardError> for io::Error` returns the inner error unchanged (the
  count is dropped), so callers that matched `raw_os_error()` keep the
  errno. In the new test the mio task is not dropped on the reset: the
  source is an outbound connection, whose teardown wakes the task that
  owns it, and that task reads the recorded result. Tests:
  `ringline/tests/forward_result.rs`, both backends: a source that sends
  10 bytes and resets resolves `Err` with `forwarded() == 10` and
  `ECONNRESET`; one that sends 10 bytes and a FIN resolves `Ok(10)`. On
  mio the reset test fails with the teardown change reverted (it reports
  `Ok(10)`), and the FIN test fails when the FIN path is mutated to report
  an error. io_uring (SystemsLab `01a241b0-5f12-71be-2fd1-a04897460450`,
  Debian 13, Linux 6.12.116, one run): both tests pass, and so do the lib
  suite (1243 passed), every ringline integration test and the three
  clippy runs. With the L2 change reverted, the reset test fails reporting
  `Ok(10)` and the FIN test passes. With the FIN branch made to resolve
  `Err`, only the FIN test fails. An earlier run,
  `01a241a9-477e-710b-1e00-cb79069446d8`, gave the same test and mutation
  results, but its clippy and lib builds failed on an io_uring-only unit
  test that still read the errno directly.
- **L3** `recv_ready` resolves when unread bytes exist, including bytes a
  parser has already declined. A loop of `recv_ready().await` then
  `try_with_data`, with a 200-byte message arriving in two writes 200 ms
  apart, ran 1 000 000 iterations without the message on both backends
  (the test's bound). F20 is the io_uring-only case where the bytes are
  inside a receive in flight. Is `recv_ready` meant to be level-triggered
  on "bytes buffered", or to resolve on new bytes?
- **L4** On mio a reset closes the connection and drops its task wherever
  the task is parked, with received bytes unread
  (`mio/event_loop.rs:1082–1092`, `1422–1459`). Measured: the peer sends 4
  bytes and resets while the handler sleeps; on io_uring the handler then
  reads the 4 bytes, and on mio the task was dropped and no reader saw
  them. `with_data_result`'s "Buffered bytes are always delivered before
  the error is surfaced" (`io.rs:2800`) holds on mio only for a task
  parked on a read. Is that the intended mio behaviour, to be documented,
  or should mio defer the close as io_uring does?
  The plaintext half no longer applies (#1026). For the TLS half, which by
  reading also applies to io_uring once its hangup poll fires, see
  "RINGLINE-27" at the end of this file: implemented by RINGLINE-57, which
  closes it on both backends.
- **L5** mio reads a connection whose task is not reading, up to
  `recv_accumulator_max`, and then closes it
  (`mio/event_loop.rs:1025–1031`, `1061–1071`); io_uring arms a receive
  only when a read parks. Measured with a 64 KiB cap, a handler that reads
  one 1 KiB request and sleeps 10 ms, and 200 pipelined requests:
  io_uring "200 requests, then Ok(0)"; mio "1 requests, then the task was
  dropped". The handler saw neither the buffered requests nor
  `QuotaExceeded`. The rustdoc (`io.rs:671`, `704–705`) does not say the
  cap can be reached with no reader. By reading, io_uring TLS after the
  hangup poll fires has the same shape; that was not run. Should mio stop
  reading at the cap and leave the bytes in the socket?
  The plaintext half no longer applies on mio (#1026). For the TLS half on
  both backends see "RINGLINE-27" at the end of this file: implemented by
  RINGLINE-57, which closes it on both backends.
- **L6** What should a `send` do after `shutdown_write`? Measured:
  io_uring delivers it (5 of 5); mio fails it with `EPIPE` (5 of 5). In one
  run each, mio also aborted the connection and raised SIGPIPE with the
  signal at its default disposition (F6). By reading, on io_uring the
  Shutdown SQE is not linked to the later Send SQE when no send is queued;
  that their order in the kernel is a race is inferred, not verified.
  `send_backpressured` refuses in that state.
  **Decided by the owner on 2026-12-07 and implemented (RINGLINE-26):** after
  `shutdown_write`, every send entry point fails at once with `EPIPE`
  (`BrokenPipe`) on both backends, before anything is queued, and the
  connection stays open; the API types are unchanged. `send`, `send_parts`
  (`build`, `submit_batch`) and `forward_recv_buf` return the error from the
  call; `send_admitted`, `send_backpressured`, `submit_batch_admitted` and
  `forward_to_conn` with the shut connection as the sink resolve to it on
  their first poll; `ConnStream::poll_write` returns it. A send queued
  before `shutdown_write` is not affected. The check is
  `handler::write_shutdown_refusal`, called after `closing_refusal` in the
  `DriverCtx` send entry points of both backends and in the admission
  futures; `forward_to_conn` refuses a shut sink at the call on both
  backends, and mio's `Driver::forward_push` refuses one too. Tests:
  `ringline/tests/send_after_shutdown_write.rs` (eight entry points; on
  mio, with the check and the forward refusal removed, seven return `Ok`
  and the forward times out) and the mio lib test
  `a_send_after_shutdown_write_is_refused`. `ringline/tests/send_sigpipe.rs`
  now draws `EPIPE` from the socket by sending to a peer that reset the
  connection, since a send after `shutdown_write` no longer reaches the
  socket; on macOS it dies of SIGPIPE with `SO_NOSIGPIPE` removed. On
  Linux 6.12.116 (SystemsLab run 01a25358-8e91-711a-6e6a-c1215155694f, at
  65295ebd) the io_uring lib suite (1187) and integration tests (183), the
  force-mio lib and integration tests (1067) and clippy on both backends
  passed; with `ringline/src` at the parent of the fix the new test fails
  on io_uring (`["ok" x4, "BrokenPipe without EPIPE" x3, "timed out"]`).
- **L7** `fail_recv` overwrites a stored receive error that an earlier
  generation's reader has not taken (`runtime/mod.rs:865–871`), and
  `take_recv_error` compares generations (`:876–888`), so a late reader of
  a reset connection whose slot was reused gets `Ok(0)`. By reading, two
  readers. Is a lost error for a handle that outlived its connection
  acceptable?
- **L8** With `recv_accumulator_max(usize::MAX)`, a parser's
  `NeedAtLeast(n)` reaches the allocator unclamped: on io_uring when bytes
  are buffered (`accumulator.rs:770`, `803`, `422`), on mio at
  `accumulator.rs:132–134`. An `n` above `isize::MAX` is expected to panic
  in `Vec` (recalled `std` behaviour, not read); a smaller `n` the
  allocator cannot satisfy aborts the process. On io_uring at the default
  the panic is inside the task poll and, for a connection task, closes the
  connection; with `defer_recv_arm(true)` (`uring/event_loop.rs:1114–1135`)
  and on mio (`mio/event_loop.rs:1061`) it is outside the task poll and
  ends the worker. Should `NeedAtLeast` have a bound when the cap is
  disabled?
- **L9** A UDP multishot receive that ends with any errno other than
  `ECANCELED` or `ENOBUFS` is re-armed with no bound and no counter
  (`uring/driver.rs:2555–2564`, `2595–2618`). Whether any errno repeats
  without a peer action is kernel behaviour and was not checked.

  Checked on 2026-12-03 for RINGLINE-17 against 7.4-rc5 and not run (from
  reading kernel source before the owner's 2026-12-07 rule; not verified by
  measurement). The owner chose to classify the errnos as mio does
  (RINGLINE-42). Errnos that end the multishot with no peer action, and repeat
  on every re-arm: `EINVAL` for an invalid receive request, `EFAULT` when a provided buffer is smaller than the
  header, name and control space, `EBADF` or `ENOTSOCK` for a fixed file that is
  gone, and `EACCES` or `EPERM` when a security module refuses the receive.
  Errnos reported once per ICMP message, as a pending socket error: the set
  mio's `udp_drain_action` skips (#1039). An empty datagram also ends the
  multishot, but with a positive result, which the success path re-arms. A
  connected socket's `RECV` completes with 0 for an empty datagram;
  `handle_recv_udp` queues and counts that datagram before `on_udp_recv_ended`
  re-arms (RINGLINE-45).
- **L10** `SendGuard` is a safe trait with an obligation the runtime
  depends on (F4). Should it be an `unsafe trait`, which is a breaking
  change, or should the runtime stop depending on the pointer being stable
  across a move?
- **L11** A connected UDP socket on io_uring is armed with `recv`, not
  `recvmsg`, which is the cause of F9. Is the saved header parse worth the
  three differences, or should connected sockets use `recvmsg`?

  Owner decision (2026-12-07): connected sockets receive through the same
  multishot `recvmsg` path as unconnected ones and keep `UDP_GRO`. Fixed by
  RINGLINE-16.
- **L12** `bind_unix` removes any non-directory file at the path (F18) and
  leaves the socket file at shutdown. Should it refuse a non-socket, and
  should shutdown remove the file?

  Owner decision (2026-12-03): keep removing a stale socket, never take a
  live one, and remove the runtime's own file when it stops accepting.
  Fixed by #1040. `create_unix_listener` makes a nonblocking `connect(2)` to
  an existing socket (`probe_unix_socket`): a connection, or `EAGAIN` (a
  full backlog on Linux), fails the launch with `AddrInUse`; `ECONNREFUSED`
  removes the file; anything else leaves it for `bind`. The probe is
  nonblocking because a blocking connect waits on a full Linux backlog; the
  `EAGAIN` result was measured on 6.8, 6.12 and 7.3 (SystemsLab context
  01a23d6b-cbc6-7021-2c2c-5a254bcee492). A listener that refuses counts as
  stale: on macOS one with a full backlog (measured on macOS: every connect
  after the first refused), and one bound with `defer_listen` not yet
  opened. `ListenerSockets` records the file's device and inode after
  `bind`, and `shut_down` (runtime shutdown, `stop_accepting`, acceptor
  exit, launch rollback) removes the path only if they still match. Tests
  in `tests/echo.rs`: `bind_unix_does_not_take_a_live_socket`,
  `bind_unix_replaces_a_stale_socket`,
  `bind_unix_removes_its_socket_at_shutdown` and
  `bind_unix_keeps_a_replacement_socket_at_shutdown` each fail with their
  part reverted (mio); `bind_unix_does_not_take_a_socket_with_a_full_backlog`
  is Linux only and was not run locally.
- **L13** UDP `send_to` returns `Ok(())` at submission. A send the kernel
  then fails moves `SEND_ERRORS` and nothing else
  (`uring/event_loop.rs:4171–4172`); `DATAGRAMS_SENT` was already counted.
  The same holds for a GSO send the kernel rejects. mio returns the error
  from the call. Is the counter the intended report on io_uring?

  Owner decision (2026-12-04): defer the error. `send_to` stays
  synchronous and batched; a completion error is stored on the socket
  (the first since the last report), and the next `send_to` or the new
  `take_error()` returns and clears it; `DATAGRAMS_SENT` counts a
  successful completion; an `EMSGSIZE` known from the length is returned
  at once; mio's `take_error()` reads `SO_ERROR`. Implemented by
  RINGLINE-18; see its section at the end.
- **L14** Each UDP `send_to` on io_uring is its own SQE with no
  per-socket queue and no link (`uring/driver.rs:2484–2549`), so the order
  of two sends on the wire is not fixed by ringline. No doc states an
  order. Should one be stated, either way?

  Owner decision (2026-12-04): measure first; do not change send ordering.
  Measured by RINGLINE-18 on Linux 6.12 and 7.1: with a full send buffer,
  sends from one socket arrive out of order. See its section at the end.

  Evaluated by RINGLINE-48 (2026-12-07): a queue, link chains, an adaptive
  mix and one send slot measured, and the refused and overtaken sends
  counted with bpftrace (every inversion overtook a send the socket had
  refused for room). Owner decision (2026-12-07): keep as-is; the
  `send_to` rustdoc documents `udp_send_slots(1)` as the way to keep order,
  with its measured cost. See its section at the end.
- **L15** The `UdpSocket` rustdoc (`io.rs:5346–5347`) recommends `send_to`
  from inside a `with_datagram` closure. That call makes a second
  `&mut Driver` from the thread-local pointer while the first is still in
  use (`io.rs:208–216`, `5834–5835`, `5856`, `5884`).
  `docs/send-writer-design.md:313–317` records the TCP equivalent
  (`send_nowait` inside `with_data`) as "has not been checked". Neither was
  run under Miri here; the docs note Miri cannot set up a ring. Is this
  aliasing accepted, or should `with_state` be made re-entrant-safe?
- **L16** io_uring discards the result of `setsockopt(SO_REUSEPORT)` on a
  UDP socket (`uring/driver.rs:2263–2271`); mio returns the error
  (`mio/driver.rs:1067–1082`). The consequence (a second worker's bind
  failing with `EADDRINUSE`) is kernel behaviour and was not run.

  Fixed by RINGLINE-18 (2026-12-04): `setup_udp_socket` returns the error
  of `set_reuseport`, as mio does. The test
  `set_reuseport_reports_a_failure` calls `set_reuseport` on a pipe
  (`ENOTSOCK`); it fails when `set_reuseport` ignores the result (M9). No
  test makes the call inside `setup_udp_socket` fail, so the propagation
  there rests on reading.
- **L17** Unix connections, four smaller behaviours, by reading:
  - `connect_unix(path).timeout(d)` against a listener with a full backlog
    would resolve `WouldBlock` before `d` if the kernel completes the
    connect with `-EAGAIN` (`uring/event_loop.rs:3609–3661`,
    `config.rs:784–785`). Not run.

    Measured 2026-12-03 (RINGLINE-35; owner decision of the same day:
    measure before choosing a mapping). The probe is
    `ringline/tests/unix_connect_backlog.rs` (`#[ignore]`d, prints `RESULT`
    lines, asserts nothing), run by `experiments/unix-connect-backlog.toml`
    at 4004913f in SystemsLab context `01a23d6b-cbc6-7021-2c2c-5a254bcee492`.
    A std `UnixListener` re-listened with backlog 1 never accepts; one
    worker makes four `connect_unix` calls in turn, each under
    `ringline::timeout` of 2 s through a pinned future, so a connect still
    pending at the timeout would be kept and polled again after the
    listener accepts. A plain nonblocking `connect(2)` to the same listener
    is the control. The prediction, committed in the spec before the first
    run (af525ef7), was outcome (a): connects 3 and 4 resolve `WouldBlock`
    within milliseconds and nothing is pending at the accepts; (b) a wait to
    the 2 s timeout, or (c) a wait ended by an accept, would refute it.

    | Kernel (image) | Experiment | Connects 1, 2 | Connects 3, 4 | Control | Pending at accepts |
    | --- | --- | --- | --- | --- | --- |
    | 6.8.0-142-generic (`ubuntu-24.04-6.8`) | `01a23d6d-7d0c-713c-0767-86174ad746d2` | Ok, 0 ms | `Err(WouldBlock)`, errno 11, 0 ms | `EAGAIN` | none |
    | 6.12.116+deb13-amd64 (`debian-13-6.12`) | `01a23d6b-e02c-7142-7d92-a2a9c5504354` | Ok, 0 ms | `Err(WouldBlock)`, errno 11, 0 ms | `EAGAIN` | none |
    | 7.3.4-mainline (`debian-13-7.3-mainline`) | `01a23d6b-e233-7161-04c3-b6a774e7ef16` | Ok, 0 ms | `Err(WouldBlock)`, errno 11, 0 ms | `EAGAIN` | none |

    Outcome (a) on all three kernels, one run each: `IORING_OP_CONNECT`
    posts `-EAGAIN` at once, the connect never waits, so a `.timeout(d)` on
    it never comes into play, and process CPU during each failed connect was
    at most 0.5 ms (no poll re-arm loop). The listener accepted the two
    completed connections and no others. Not observed: whether io_uring
    posts the `-EAGAIN` from its inline issue or after a poll arm and a punt
    to io-wq; the prediction's account of that path is from reading and the
    result does not distinguish them. The probe's timeout and
    pending-then-complete branches never ran, so they are untested.

    Recommendation: keep the errno passthrough and document it on
    `connect_unix`: a full backlog resolves at once with `WouldBlock`
    (`raw_os_error() == Some(EAGAIN)`), independent of `.timeout`, and the
    caller retries with backoff. Evidence: the result is immediate on every
    kernel run, so there is no hang for a mapping to fix; it is what
    `connect(2)` returns for the same state (the control); and tokio 1.54's
    `UnixStream::connect` returns the same error, since mio's
    `connect_addr` (`sys/unix/uds/stream.rs`) passes any errno but
    `EINPROGRESS` through. Mapping to `ConnectionRefused` would lose the
    raw errno, because an `io::Error`'s kind is derived from its errno, and
    would make a full backlog look the same as a missing listener. The
    mapping is unchanged by this measurement.

    Fixed in #1041 (RINGLINE-37; owner decision 2026-12-03, after the
    measurement): with a connect timeout, a Unix connect that completes
    with `-EAGAIN` is resubmitted for the same slot and generation until
    the timeout runs out, then resolves `TimedOut`; without one it resolves
    `WouldBlock` at once as before, and TCP is unchanged. The waits follow
    the refused-push backoff's schedule (`PUSH_RETRY_BACKOFF_MIN` 50 µs
    doubling to `PUSH_RETRY_BACKOFF_MAX` 10 ms), kept per connect in
    `Driver::unix_connect_retries`, and bound the worker's wait through
    `Driver::next_deadline`; they are not counted in `push_retries_pending`,
    whose warning after 1 s says the ring refused submissions.
    `AsyncEventLoop::retry_unix_connects` drops an entry whose slot no
    longer holds the connect and closes the connection of one whose
    `ConnectFuture` was dropped. The probe became the regression test
    `ringline/tests/unix_connect_backlog.rs` (three cases: timeout with
    nobody accepting, timeout with an accept after 100 ms, no timeout), run
    on Linux by `experiments/unix-connect-backlog.toml` in SystemsLab
    context `01a23d98-afd2-70f9-b869-390a6aa59fb5`: 6.8.0-142-generic
    `01a23d9d-4daf-7130-ca97-496b3b0a3e13`, 6.12.116+deb13-amd64
    `01a23d9d-4e65-71ec-96e8-c7f49547ad58`, 7.3.4-mainline
    `01a23d9d-4ee4-71d1-a3c8-efa85606a81e`, one run each. On each kernel
    the three tests, the uring connect unit tests and `cargo clippy
    --all-targets -- -D warnings` passed. With the retry removed (the
    condition `c.connect_deadline.is_some()` replaced by `false`) the two
    timeout cases failed and the no-timeout case passed; with a retry
    regardless of timeout (`true`) only the no-timeout case failed.
  - With `tcp_nodelay` set (the default), mio calls `set_nodelay` on an
    accepted Unix descriptor and ignores the result
    (`mio/event_loop.rs:516–518`). Fixed by #1044: `install_accepted`
    calls it only for a `PeerAddr::Tcp` peer.
  - The peer address of an abstract or non-UTF-8 Unix name is
    `PeerAddr::Unix("")` (`backend/sockaddr.rs:34–61`). Fixed in part by
    #1044: a non-UTF-8 path keeps its bytes (`unix_path_from_bytes`;
    `unix_peer_path_keeps_non_utf8_bytes` fails with the old conversion).
    An abstract name, whose first byte is NUL, is still empty, since the
    path is cut at the first NUL.
  - After a failed send, a reader gets the send's errno
    (`abort_connection`: `uring/event_loop.rs:3128–3139`,
    `mio/event_loop.rs:742–749`): on io_uring only if no close was already
    requested, on mio always.
    Fixed in #1050 with F7: mio's `abort_connection`
    returns when a close is already requested, as io_uring's does.

- **L18** The TLS handshake has no deadline, inbound or outbound
  (`TcpConnect::timeout` covers the TCP connect only). A peer that connects
  and sends nothing holds an inbound connection slot, with no `on_accept`
  task to time it out, and an outbound `connect(..).tls(..)` does not
  resolve. A peer that sends a warning-level close_notify before the
  handshake completes, on a connection that is not TLS 1.3, and keeps the
  socket open has the same effect: ringline-tls 0.1.2 ignores that alert
  (`process_alert`, `common_state.rs:617–638`). Measured by the F1 fix's
  reviewer on both backends: outbound connect unresolved after 3 s, inbound
  slot held after 5 s. Should the runtime bound the handshake, and with what
  default?

  The owner chose a bound of at most 60 s, default 10 s:
  `ConfigBuilder::tls_handshake_timeout`, in #868, merged as 8a33af77. A
  connection whose handshake has not completed within it is closed, and an
  outbound `connect(..).tls(..)` resolves `TimedOut`; inbound, the timeout
  starts when the worker registers the connection, outbound when the TCP
  connect completes. `metrics::conn::TLS_HANDSHAKE_TIMEOUT` counts the
  closes. Tests in `ringline/tests/tls_handshake_timeout.rs`, both backends.
  The first review of the change found that on io_uring a `tick_timeout_us`
  longer than the timeout delayed the close by up to one tick (with a 300 ms
  timeout under a 3 s tick, the reviewer's run counted the close at 2.81 s),
  that the deadline queue was unbounded behind one stalled handshake, and a
  clock read on every loop iteration; all three were fixed in #868. It also
  found PL10.

## Refuted and corrected

Refuted by a run:

- A reviewer read the mio arm and reported that a socket error during an
  outbound TLS handshake resolves `ConnectionAborted` on mio in place of
  the socket error. Measured 5 of 5 per backend for a peer that accepts
  and resets: mio resolves `ConnectionReset` and io_uring resolves
  `ConnectionAborted`. The direction is refuted for that trigger; the
  difference is F23. For a reset after the ClientHello is sent, the F1
  fix's reviewer measured mio `ConnectionAborted`, as the reviewer had read
  it (F23).

Reviewer statements a second reader or a run corrected. The finding
stands in the corrected form given above:

- "A plain send after `shutdown_write` fails with `EPIPE` on both
  backends" (the proposed replacement for `io.rs:3313`). False on
  io_uring by the run in D2.
- "An empty batch returns different results after `close`". The condition
  is a stale handle (D4), not any `close`.
- "`connect_unix` on mio is stated only in the CHANGELOG".
  `docs/ring-emulator-design.md:47–49` states it too (D23).
- "`ConnStream` exposes `eof_truncated` and `is_recv_direct` and not
  `peer_closed` or `with_data_result`". `send_half()` gives `peer_closed`
  and `is_alive` (D3).
- "No document states either" (the two readers' `n > len` behaviour).
  `docs/recv-arrival-times-design.md:153–157` states the clamp and the
  assert in `consume`. That both readers return the unclamped `n` is
  stated nowhere (D12).
- "All five identifiers on `docs/recv-direct-design.md:619–621` have no
  hits". `forward_to` has five, as a crate-private method; the doc line is
  still wrong.
- The mio plaintext reset arm is `mio/event_loop.rs:1082–1092`; the
  reviewer cited the TLS arm at `887–894` (L4).
- A reviewer's figure of 16.8 MiB for the mio queue in a `ConnStream` copy
  loop is 16.06 MiB by the second reader's arithmetic. Neither was
  measured, and the record does not use the figure.

Checked and not a finding (reviewer and second reader agree):

- `docs/syscalls-and-copies.md:5–6` ("`ceil(R/B)` for batched io_uring
  with multishot receive") is attributed by that document to the
  analytical model in `io-uring-primer.md`. It is not a claim about
  ringline.

Proposed fixes a second reader found incomplete:

- PL3: waiting for the UDP send freelist to refill needs `SendUdp` and
  `SendMsgUdp` arms in `handle_shutdown_cqe`; without them the wait always
  runs to the shutdown bound.
- PL7: making `forward_push` refuse a closing sink also makes
  `forward_take_accumulated` (`mio/driver.rs:792–812`) drop the bytes it
  has already consumed; it must test the sink first.
- D12: a clamp must exclude the empty-input end-of-stream call, or the
  `with_data_result` rustdoc (`io.rs:2804–2808`) must change with it.
  RINGLINE-21 took the second branch: the clamp includes that call and the
  rustdoc changed.
- D16: `docs/syscalls-and-copies.md:183` needs the same correction as
  `CLAUDE.md`.
- F26: the drop-order wording is in five more places (D19).

## What the audit did not cover

Platforms and kernels:

- macOS. Every mio result is mio on Linux 7.2.6. F6's `SO_NOSIGPIPE` half,
  and any mio behaviour that differs under kqueue, was not looked at.
- Kernels other than 7.2.6. F8 (`SendMsgZc` on `AF_UNIX`), F9 and the
  five-run results in F23 and L6 are measurements on that kernel only.
  CLAUDE.md's Domain Invariant 8 describes different close behaviour before
  6.13; nothing here ran there.
- One architecture (arm64), one host, loopback and Unix sockets only. No
  NIC, so GRO and GSO were exercised only as the loopback path implements
  them.

Not run by the auditor:

- The kernel triggers for PL1–PL9 and the live sequences for F15. PL10's
  trigger was run later, in #886.
- F4's two reading-only parts, F26's overflow, and the io_uring cause of
  F23.
- F6 on the reset-then-send path and at the other write sites `finish_close`
  reaches.
- F8 through `forward_recv_buf`, `forward_to_conn` to a Unix sink, and
  `send_chain` with a guard; the client crates' `set_with_guard` over a Unix
  socket.
- F11 through `recv_from` followed by `recv_batch` on a live socket (the
  unit test calls `for_each_segment` on a constructed entry).
- io_uring TLS receive after the hangup poll, and every TLS variant of the
  reader findings (F20, F21) and of the forward findings (F12, F13; F2's
  TLS variant was tested by its fix only).
- Any reproduction under load, with more than two workers, or repeated
  enough to find an intermittent failure. A single passing run of a control
  is the evidence that a control passes.
- The documentation findings (D1–D23), the limitations L7–L17, and the
  items marked "second reader": those were checked by reading twice, not
  run, apart from the runs D2, D3 and D17 cite. The second readers' own
  lists of what they did not verify are carried into the items: the
  kernel's result for the hangup peek (D15), the body of the `SendMsgZc`
  error handler (D17), `Vec` behaviour above `isize::MAX` (L8), and a TLS
  handshake over a Unix socket (D23).

Code no reviewer read, by the reviewers' own lists:

- The TLS engines: `tls/buffered.rs` send halves, most of
  `tls/unbuffered/mod.rs`, `tls/backend_uring.rs:330–540`,
  `tls/backend_mio.rs`, `tls/ciphertext.rs:500–747`. R1c, R10 and the TLS
  rows of Q2 rest on the arm call sites and the receive feeds only. Whether
  ringline-tls 0.1.2 can record a peer's close_notify before the handshake
  completes was settled after the audit, by the F1 fix's review: it cannot
  (see F1).
- `run_shutdown`'s handling of slab entries and guards at worker exit
  (read for UDP only, PL3).
- `buffer/send_copy.rs`, `buffer/send_slab.rs`, `engine/uring.rs`
  (`push_sqe128`, when a push is refused), `handle_connect`.
- `worker.rs` UDP bind and address code (UM40–UM43).
- `recv/arrival.rs:330–501` (the merge at the 1024-entry cap, RM51, and
  `trim`).
- Most test bodies. Reviewers cited tests by name from the invariant list;
  for one commit only (#804) did a reviewer check that the test fails with
  the fix reverted. Whether the existing tests reach what their names say
  was not audited, apart from F25.
- Of the 45 commits since `6ea67e6c`, four diffs were read (#804 in full,
  #784, #792 and #794 in part). For the rest the reviewer compared the
  commit message with the code at `6851de26`.

Invariants and stated properties left unchecked:

- Q1 rows S4, S5 and T3 of the send-path record; T1 and T2 for the chain
  builders.
- RM4, RM5, RM15, RM36, RM37, RM38, RM55, RM56, RM59, RM60; SM10 on
  io_uring, SM11; UM7, UM10, UM27, UM40, UM41, UM42. RM36–RM38 are the
  receive metrics: no reviewer checked that a counter moves when its event
  happens.
- CLAUDE.md Domain Invariants 1, 2 and 4 against the code; 3 and 6 in part.
- Docs not compared with the code beyond the lines named in the working
  reports: `docs/write-half-design.md`, `docs/half-close-design.md`,
  `docs/half-closed-send-wait-design.md`, `docs/send-backpressured-design.md`,
  `docs/send-capacity-fifo-design.md`, `docs/copied-send-reservation-design.md`,
  `docs/connection-handle-ownership-design.md`,
  `docs/tls-unbuffered-design.md`, `docs/syscalls-and-copies.md` outside the
  receive rows and three send rows, `README.md` and `CHANGELOG.md` outside
  the lines the findings cite. The measured numbers in the docs were not
  checked against anything.
- Q4 across backends for `forward_recv_buf`, `send_backpressured` past its
  first poll, and `submit_batch_await` beyond the empty-batch check.

Out of scope, so not looked at: the close path as such, the acceptor, disk
I/O, NVMe, QUIC, and the client crates' buffering.

The invariant list itself was not reviewed by the owner (Method step 1), so
a property the owner needs and no document states is not in it.

## Reproductions

The audit adds only this record and the lists file to the repository.

- The reproduction tests are a patch against `6851de26`, 14 files: unit
  tests added to the test modules of `ringline/src/accumulator.rs`,
  `ringline/src/backend/mio/event_loop.rs`,
  `ringline/src/backend/uring/event_loop.rs` and
  `ringline/src/runtime/mod.rs`, two existing UDP tests in
  `uring/event_loop.rs` changed for the F25 mutation (each `return` replaced
  by a panic), and ten new files
  `ringline/tests/audit_{contracts,forward,guard_send,interplay,recv_cap,sigpipe,tls_connect,tls_fin_before_handshake,udp,unix}.rs`.
  The audit tests assert the expected behaviour and fail at `6851de26`.
  The controls pass, as do three others:
  `a_forward_ended_by_a_reset_is_told_apart_from_a_fin` and
  `a_send_after_shutdown_write_does_not_report_success`, and
  `a_send_after_shutdown_write_does_not_raise_sigpipe`, which asserts
  nothing and prints what it saw.
- The patch, the run logs and the reviewers' working reports are on the
  auditor's host under `~/.cache/ringline-audit-6851de26/`
  (`audit-repro.patch`, `repro-*.log`, `working/`). They are not in the
  repository. A fix PR for a finding should carry that finding's test.
- Run with `cargo nextest run -p ringline --locked --test <name>
  --no-fail-fast -j 2` for the integration files and `--lib audit_` in place
  of `--test <name>` for the unit tests, adding `--features force-mio` for
  mio. `-j 2` keeps
  the io_uring tests under `RLIMIT_MEMLOCK` on this kernel.

## Reconciled against `main` at 146025cc (2026-11-15)

Every finding was checked against `main` at 146025cc (0.7.0-alpha.140, 84
commits after 6851de26) by five fresh agents, each given a group of
findings and told to read the code, `git log -S`, `git blame` and the PR
bodies. Nothing was built or run; the host was macOS, which cannot build the
io_uring backend. The `file:line` references in the findings above stay at
6851de26; where a paragraph gives a line at 146025cc it says so. Merge
dates are UTC.

| Disposition | Findings |
|---|---|
| Fixed, chosen by the owner from this record | F1 (#849), F2 (#850, merged 2026-11-11 as bdcf1242), PL10 (#886; its trailing open item closed by #903), L18 (#868) |
| Fixed by a PR that did not cite this record | F5 (#928), F8 (#857, issue #829), F14 (#921, issue #830) |
| Partly fixed | F15 (send retry lists bounded by #921 and #925; park drain open), F26 (drop-order comments by #952, issue #848; `total_len` adds open), PL6 (TLS half by #954, issue #846; zero-copy half open), D1 (three statements of four, by #921, #925 and #955), D19 (drop-order doc by #952; test name, example and copies doc open) |
| Open; code or text unchanged, lines moved | F3, F4, F6, F7, F9 to F13, F16 to F25, F27, F28; PL1 to PL5, PL7 to PL9; D2 to D18, D20 to D23 (item 5's premise changed by #857; its rustdoc is unchanged) |
| No owner decision recorded | L1 to L17 |

The PRs that fixed or partly fixed a finding trace to issues filed beside
the audit (#829 for #857, #830 for #921, #846 for #954, #848 for #952) or
to a design doc (#927 for #928); none names a finding here, so a search of
PR bodies for this record would have missed them. Changes near an open
finding that do not close it: #939's
`Driver::abort` zeroes `forward_zc_consumed` as `close_connection` does, so
F27 has a second entry point, the public `abort()`; #939's mio
`forward_push` refuses a sink the new `abort` API aborted, not one whose
write failed (PL7); #890's `peer_closed` rustdoc states when a close_notify
is seen and leaves the buffered-bytes difference of D15; #948 edited
`docs/recv-direct-design.md` near but not on the lines D18 cites.
`docs/recv-arrival-times-design.md`, `runtime/stream.rs`,
`backend/sockaddr.rs`, `tls/unbuffered/mod.rs` and `tls/backend_mio.rs`
have no commits since the audit, and no UDP line in `io.rs` or
`runtime/mod.rs` changed.

Not settled by this pass: whether the comment at
`uring/event_loop.rs:1426–1428` (D18) is wrong at 146025cc, since
`tls/mod.rs:905` constructs `UnexpectedEof` and its caller was not traced;
and the ringline-tls claim in F1, since the fork is not in this tree.

## Reconciled against `main` at 97597ea8 (2026-11-22)

Every finding still open at 146025cc was checked against `main` at
97597ea8 (0.7.0-alpha.177, 40 commits after 146025cc). Four fresh agents
did the checking, one each for F3 to F13, F15 to F28, PL1 to PL9 with L1
to L17, and D1 to D23. Each was told to read the code at 97597ea8 and to
use `git log -S`, `git log -L` and the PR bodies, and to cite the code, not
a PR title, for any claim that something was fixed or removed. I re-read
the code for every disposition other than "unchanged" before writing it
here. Nothing was built or run. Line references in this section are at
97597ea8, and merge dates are UTC.

Three commits in the range changed findings:

- #965 (b9285189, merged 2026-11-16) removed the fire-and-forget sends, so
  every send on a TCP or Unix connection returns a `SendCompletion`.
- #986 (a4cd6a4e, 2026-11-20) removed `send_chain`, its builders and
  `ConfigBuilder::max_chain_length`.
- #999 (7e00bf09, 2026-11-21) built the mio backend for Hermit and added a
  CHANGELOG line that D23 now covers.

The fixed-buffer sends (#987, cebcbb29; #989, 2a81d0f3; #998, 8cf5d4a5)
widen PL6 and touch F4 and L10. Apart from #962, the previous
reconciliation, none of the 40 commits names a finding in this record.

| Disposition at 97597ea8 | Findings |
|---|---|
| Fixed at 146025cc (not rechecked in this pass) | F1, F2, F5, F8, F14, PL10, L18 |
| Fixed since 146025cc | D4 (#965) |
| No longer applies since 146025cc | D7 (#986) |
| Partly fixed or partly removed | F15 (park drain open), F22 (`build` fixed by #965, `send_chain` item gone with #986, part limit open), F24 (`send_nowait` gone with #965; `send` and `shutdown_write` open), F26 (four of six `total_len` adds gone with #986; two open), PL6 (zero-copy half open, and now covers fixed-buffer sends), D1 (one statement of four open, extended by #965), D5 (`max_chain_length` gone with #986; rest open), D19 (as at 146025cc) |
| Open; code changed, finding stands | D3 |
| Open; code or text unchanged, lines moved | F3, F4, F6, F7, F9 to F13, F16 to F21, F23, F25, F27, F28; PL1 to PL5, PL7 to PL9; D2, D6, D8 to D18, D20 to D23 |
| No owner decision recorded | L1 to L17 (the code behind L1, L6, L7, L10 and L15 changed, below) |

**D4 fixed by #965.** The zero-byte results D4 compared belonged to the
fire-and-forget `build` and `submit_batch`. At 97597ea8, both backends'
`submit_batch` and mio's `build` refuse a batch that carries no bytes with
`InvalidInput` (`runtime/io.rs:1808`, `:2010`, `:2070`), and their rustdoc
says so (`:1788`, `:1947`, `:1988`). io_uring's `build` checks the handle
first and returns `NotConnected` for a stale or closing connection, as
`SendBuilder::submit` states (`handler.rs:3874–3877`). The results still
differ by entry point, and each rustdoc states its own, which was D4's
alternative fix.

**D7 no longer applies.** #986 removed `send_chain` and
`max_chain_length`, and neither name appears in `ringline/src`,
`CLAUDE.md` or `README.md`. Domain Invariant 7 in `CLAUDE.md` names connect
and UDP sends as the operations that return the push error; it does not
mention chains.

**F15.** The send retry lists stay covered, as at 146025cc. `park_drain_pending`
is still read by neither `may_block` (`uring/event_loop.rs:1207–1215`) nor
`next_deadline` (`uring/driver.rs:1694–1719`). #969 added a
`writable_close_wakes` check to `may_block`; it does not cover park drains.
`config.rs:1500–1505` still says a send deferred by a full SQ waits one
tick.

Fixed by RINGLINE-20 (2026-12-05, #1076): `next_deadline` includes a pending park
drain at 1 ms from now, so the drain no longer waits a tick per iteration.

**F22.** #965 gave mio's `MioSendBuilder` a `submitted` flag. On both
backends, `build` now returns `InvalidInput` ("the build closure submitted
no send") when the closure submitted nothing (`runtime/io.rs:1762–1768`
io_uring, `:1962–1967` mio). That is stricter than the entry proposed,
because io_uring also stopped returning `Ok` with nothing sent. The
"Available on both backends" item went with `send_chain` in #986. The part
limit is unchanged:

- io_uring refuses a 33rd part (`handler.rs:3804–3809`);
- mio's `submit_batch` concatenates any number of parts (`runtime/io.rs:1991–2025`);
- the `send_parts` rustdoc gives the limit without naming a backend (`:3393–3394`).

**F24.** `send_nowait` went with #965. `send` and `shutdown_write` still go
through `with_state` (`runtime/io.rs:1434`, `:1505`), which panics with
"called outside executor" (`:206`). So do `forward_recv_buf`,
`send_parts().build` and `submit_batch`. `drop_tasks` still runs without
driver state (`worker.rs:1842`). `WritableFuture`, `BatchAdmission` and
`SendBufferSize`, added since 146025cc, tolerate a missing driver in their
`Drop`, as `Admission` and `SendCompletion` already did.

**F26.** The adds at 146025cc's `handler.rs:4018`, `4229`, `4261` and
`4613` were in `SendChainBuilder` and `ChainPartsBuilder`, which #986
removed. Two unchecked `u32` adds remain in `SendBuilder`: `handler.rs:3816`,
which also casts `data.len()` to `u32`, and `:3848`. The test
`ring_drops_after_buffer_pools` (`uring/driver.rs:4038`) still has a name
opposite to what it asserts.

**PL6.** In `handle_send_msg_zc` (`uring/event_loop.rs:3928`), a result of
0 settles the send `WriteZero` (`:4075`). The `result >= 0` branch
(`:4089–4092`) then counts `total_len` as sent and submits the next queued
send. Since #987 and #989, a guard-only send whose guards lie in one
registered region goes out as `SEND_ZC` or `SENDMSG_ZC` on that region's
buffer, still tagged `OpTag::SendMsgZc` (`handler.rs:4206–4239`), so it
completes through the same branch. I don't know whether the kernel ever
completes a fixed-buffer `SEND_ZC` with 0.

**D1.** The `SendHalf::send` rustdoc (`runtime/io.rs:3372–3376`) still says
that persistent submission-queue starvation resolves the `SendCompletion`
`Err` and closes the connection. Since #921, neither happens. #965 added
the sentence "With the future dropped, it surfaces only as the connection
closing" (`:3375`), which repeats the claim.

**D3, open; its code changed.** #965 changed `ConnStream::poll_write`
(`runtime/stream.rs:217–222`) to call `send` and drop the `SendCompletion`
instead of calling `send_nowait`; the module doc's "does not wait"
predates it. The module doc still names no error. A write returns
whatever `send` refuses with: `Other` on io_uring when the pool is full,
and, since #1001 (9215b52b), `Other` on both backends while a bounded send
waits on the connection. `poll_flush` still returns `Ready(Ok(()))`.

**D5.** `max_chain_length` went with #986. The `send_pool`,
`send_zc_threshold` and `send_slab_slots` rustdocs (`config.rs:1359–1387`,
`:1442`) still name no backend. mio plain sends take no pool slot
(`handler.rs:2726`). The new `zero_copy_hold_cap` rustdoc (#980) does state
its mio behaviour.

**D18 settled.** The comment at `uring/event_loop.rs:1460–1462` says a FIN
without a prior close_notify is "a truncation, which reads resolve to as
`UnexpectedEof`", and it is wrong. The only `UnexpectedEof` on the TLS read
path that reaches a caller is `tls::handshake_eof()` (`tls/mod.rs:888–893`), which is passed to
`wake_connect` only before the handshake completes. An established
connection's reads resolve `0`, with `eof_truncated()` true. Of the doc
lines D18 cites, the end-of-stream, `segments`, TLS, `cancel` and
`ForwardToFuture` lines moved with #964's and #967's edits, to
`docs/recv-direct-design.md:371`, `493`, `679–681`, `696`, `703`, `766` and
`928–932`; the multishot-path lines were not relocated in this pass.

**D23, a second wrong statement.** #999 added a CHANGELOG `Unreleased` line
(`CHANGELOG.md:23–24`) saying `connect_unix` "returns `Unsupported` as on
every mio target". mio's `start_connect_unix` returns `io::Error::other`
(`handler.rs:3049–3057`), and `ConnectFuture` wraps it in `io::Error::other`
again (`runtime/io.rs:5785`), so the kind a caller sees is `Other`. Items 2
to 7 are unchanged.

**F4, near but not closed.** `build_with_guards` still reads `as_ptr_len()`
before it moves the guards into the slab (`handler.rs:4074` then `:4095`;
`:4158` then `:4189`). A guard that names a registered region does not
reach the stale address, because `validate_region_ptr` rejects a pointer
outside the region. A guard that returns `RegionId::UNREGISTERED` reaches
it as before.

**Design limitations whose code changed:**

- **L1:** `poll_write` drops a `SendCompletion` instead of calling
  `send_nowait`, so a waiting `poll_flush` could now be built on the
  completions. Nothing builds one.
- **L6:** `writable` (#969) and `submit_batch_admitted` (#978) refuse a send
  after `shutdown_write` with `BrokenPipe`, as `send_backpressured` does.
  Plain `send` and `send_parts` still accept it (`connection.rs:73–81`),
  and the comment at `runtime/io.rs:4784–4786` still says that policy is
  open.
- **L7:** #969 added a second reader of the stored receive error,
  `recorded_error` (`runtime/io.rs:4309`). Like `take_recv_error`, it
  returns nothing once a later generation's error has overwritten the slot.
- **L10:** since #987 a guard-only send from one region names that
  region's registered buffer in the SQE (`handler.rs:4218–4240`); the
  pointer check against the region (`:4160–4167`) predates the range.
- **L15:** `docs/send-writer-design.md:311–315` now names `send` where it
  named `send_nowait`, and still says nesting has not been checked.

Not settled by this pass:

- the io_uring path that resolves `ConnectionAborted` in F23;
- whether F4's pre-move pointer read also occurs in the forward and
  `submit_batch` paths;
- whether a plaintext receive in flight still detaches the accumulator
  after #964 (D13);
- the ringline-tls claim in F1, as at 146025cc.

## Reconciliation, 2026-11-24

F3 is fixed by #1010, and F27 and F28 by #1012. F4 and L10 are fixed in
0.7.0-alpha.189. L10's answer is a safe trait: `SendGuard::as_bytes(&self)
-> &[u8]` replaces `as_ptr_len`, so a safe implementation can only return
memory it borrows, and a guard over memory Rust does not track builds the
slice in its own `unsafe` block. On io_uring, `build_with_guards` reads each
guard's bytes after the guard is stored in its `InFlightSendSlab` entry
(`InFlightSendSlab::place_guards`), and `leak_in_flight` leaks the entries
at worker exit with the guards in them. A send whose length is past `u32::MAX`
is refused with `InvalidInput` on both backends: `send`, the bounded sends,
`send_parts` and the protocol clients' guarded sets. `GuardBox` is no longer `Sync`.

The question left open above, whether F4's pre-move read also occurred in
the forward and `submit_batch` paths: on io_uring both build through
`SendBuilder::guard` and `build_with_guards`, so they had it and the change
covers them. The tests `an_inline_guard_is_sent_from_where_the_slab_entry_stores_it`
and `place_guards_reads_an_inline_guard_where_the_entry_stores_it` fail when
the guards are read before the move.

## Reconciled against `main` at f03eb85d (2026-12-03)

Every item open at 97597ea8 was checked against `main` at f03eb85d
(0.7.0-alpha.201, #1033, 28 commits after 97597ea8). Four fresh agents read
the code, one each for the mio and cross-backend findings, the io_uring, UDP
and Unix findings, PL1 to PL9 with the limitations, and D1 to D23. Each was
told to cite the code at f03eb85d, not a PR title, for a claim that
something was fixed. I re-read the cited lines for every fixed or
no-longer-applies disposition and for a sample of the open ones. Nothing was
built or run; the host was macOS. Line references in this section are at
f03eb85d, and paths are relative to `ringline/src/` unless they start with
`docs/`, `CHANGELOG.md` or `README.md`.

The commits that changed the record:

- #1006 fixed part of D18 and part of D23; #1007 fixed more of D23.
- #1008 fixed F6.
- #1010 fixed F3; #1012 fixed F27 and F28; #1016 fixed F4 and L10 and the
  remaining `total_len` adds of F26 (recorded in the 2026-11-24 section).
- #1024 to #1026, #1028 and #1029 moved mio's stream receive and send onto
  a per-operation backend over mio
  (`backend/completion_backend/mio_backend.rs`). mio now receives a
  plaintext connection only while a read is parked or a forward runs, as
  io_uring does. This removed F12, F13 and the plaintext half of L4
  and L5, fixed PL8, and carried F16 and (by reading) F20 to mio.
- #1032 changed mio's send settlement; it closes no finding.

UDP on mio still uses the driver's own registrations, so the mio UDP
findings are unaffected.

### Dispositions

| Item | At f03eb85d | Evidence |
|---|---|---|
| F3 | Fixed, #1010 | 2026-11-24 section |
| F4 | Fixed, #1016 | 2026-11-24 section |
| F6 | Fixed, #1008 (kept by #1029) | `write_iovecs` sends with `sendmsg(.., MSG_NOSIGNAL)` on Linux and Android (`backend/completion_backend/mio_backend.rs:359–375`); `SO_NOSIGPIPE` on Apple targets (`:333–346`, `:995`); test `ringline/tests/send_sigpipe.rs` |
| F7 | Fixed (#1050) | portable `abort_connection` returns when `close_requested()` (it still wakes the `writable` gate); tests `a_send_error_after_a_local_close_is_not_reported_to_the_reader`, `a_second_send_error_is_not_reported_again` |
| F9 | Open; fixed later by RINGLINE-16: connected sockets receive with multishot `recvmsg` | `UDP_GRO` set with no connected-socket check (`backend/uring/driver.rs:3204–3219`); `handle_recv_udp` has no truncation check and sets `segment_size: 0` (`backend/uring/event_loop.rs:4751–4765`, `:4809`) |
| F10 | Fixed (RINGLINE-15): `UdpSendReadyFuture` also requires `send_copy_pool.free_count() > 0`, and `wake_capacity_if_released` wakes UDP send-ready waiters; test `udp_send_ready_waits_for_a_copy_pool_slot` (io_uring; mio never queues, unchanged) | `UdpSendReadyFuture::poll` reads only `send_freelist` (`runtime/io.rs:7545`); `send_to` returns `PoolExhausted` when `send_copy_pool.copy_in` fails (`backend/uring/driver.rs:3392–3398`) |
| F11 | Open, both backends; fixed later by RINGLINE-16: `take_segments` starts at `consumed` | `for_each_segment` chunks from offset 0 and ignores `consumed` (`runtime/mod.rs:112–121`); `recv_batch` calls it (`runtime/io.rs:7459`, `:7516`) |
| F12 | No longer applies, #1026 | `handle_readable` is gone; `arm_recv` checks `forward_sink_full` before it arms a receive (`backend/mio/driver.rs:1189–1195`) |
| F13 | No longer applies, #1026 | a parked reader arms its own receive (`park_recv`, `runtime/io.rs:2148`); dropping the forward clears `forward_conn` (`:4022`). Not run |
| F15 (park drain part) | Fixed (RINGLINE-20, #1076) | `Driver::next_deadline` returns `PARK_DRAIN_POLL` (1 ms) from now while `park_drain_pending` is non-empty, so on an idle worker a drain is abandoned within about 64 ms (sooner at a tick below 1 ms); `may_block` is unchanged, because a zero bound would run the drain's 64 iterations back to back at full CPU and give a handler microseconds to re-offer. Test `pending_park_drain_bounds_the_wait`; `tick_timeout_us` rustdoc updated |
| F16 | Open, and since #1026 on mio too; fixed later by RINGLINE-21 (#1051) | `AccumulatorTable::release` pools `acc.buf` without checking `spent` (`accumulator.rs:555–561`); mio's `arm_recv` now calls `detach_for_recv` (`backend/mio/driver.rs:1215–1217`). RINGLINE-21: `release` drops `frozen` and `spent` first, and `DirectPool::put` refuses a shared buffer |
| F17 | Open | `unix_path_to_sockaddr` truncates to `sun_path - 1` with no error (`backend/sockaddr.rs:87–89`); the limit is 103 bytes on macOS, where `sun_path` is 104 (`sys.rs:28`) |
| F18 | Open | `create_unix_listener` calls `remove_file(path)` unconditionally (`worker.rs:3337`) |
| F19 | Fixed on Linux (RINGLINE-14, #1062): `MioBackend` retries a send waiting for room once a second (`SEND_BACKSTOP_INTERVAL`, `run_send_backstop`), so a Unix peer's `SHUT_RD` fails it with `EPIPE`; a peer's `shutdown(Both)` already did, through `EPOLLHUP`. On macOS the kernel returns `EAGAIN` until the peer closes, so the send waits for the close; tests `a_unix_peers_shut_rd_fails_the_send*`, `a_unix_peers_full_shutdown_fails_the_send*`, `a_tcp_peers_full_shutdown_fails_the_send_by_its_close`, `a_unix_peers_shut_rd_fails_a_waiting_send_through_the_backstop`; see the F19 section | `backend/portable/mio.rs`: `run_send_backstop`, `bound_by_backstop`, `send_backstop_at`; before the fix a waiting send was retried only on a writable, write-closed or error event |
| F20 | Fixed (RINGLINE-15) on both backends: `RecvReadyFuture` reads `Driver::recv_readable` (accumulator only); tests `recv_ready_ignores_bytes_a_direct_receive_holds` (io_uring), `recv_ready_ignores_bytes_an_in_flight_receive_holds` (mio, fails with the fix reverted) | `RecvReadyFuture::poll` resolves on `recv_buffered > 0` (`runtime/io.rs:4282`), which counts `recv_direct_held` (`backend/uring/driver.rs:2112–2119`); mio's `recv_buffered` now adds `backend_conns[..].held` (`backend/mio/driver.rs:712–714`) |
| F21 | Open | `WithBytesFuture::poll` reads `recv_finished()` before the callback (`runtime/io.rs:2393`) and uses that value after it (`:2498–2501`) |
| F22 (part limit) | Open; fixed later by RINGLINE-29 | io_uring refuses more than `MAX_IOVECS` parts (`handler.rs:4091`, `:4125`); mio's `submit_batch` and `build` take any number (`runtime/io.rs:1995–2062`); `send_parts` rustdoc names no backend (`:3454–3455`) |
| F23 | Fixed (#1050), failed-send arm | Both backends' `abort_connection` give an unfinished connect the send's error through `wake_connect`; unit tests `a_send_error_before_the_handshake_completes_fails_the_connect_with_it` (portable) and `handle_tls_send_error_during_the_handshake_fails_the_connect_with_it` (io_uring). The audit's io_uring `ConnectionAborted` at reset-on-accept did not reproduce at bab3b0cd (6.12 and 7.3): every connect resolved `ConnectionReset` through the TLS receive-error arm |
| F24 (`send`, `shutdown_write`) | Open | both go through `with_state` (`runtime/io.rs:1468–1469`, `:1539–1540`), which panics outside the executor (`:212–214`); `drop_tasks` runs without driver state (`worker.rs:1842`) |
| F25 | Open; fixed later by RINGLINE-18 | both tests still return early when `udp_sockets.is_empty()` (`backend/uring/event_loop.rs:15117–15123`, `:15155–15160`) |
| F26 | Adds fixed, #1016; test name fixed later by RINGLINE-29 | `SendBuilder::copy` and `guard` use `checked_add` and refuse with `InvalidInput` (`handler.rs:4098–4107`, `:4139–4147`); `ring_drops_after_buffer_pools` (`backend/uring/driver.rs:4285`) still asserts the ring drops first (`:4301–4303`) |
| F27, F28 | Fixed, #1012 | 2026-11-24 section |
| PL1 | Open | `handle_hangup_peek` returns on `ECANCELED`, `EAGAIN` or `EINTR` with nothing re-armed (`backend/uring/event_loop.rs:1743–1748`) |
| PL2 | Open | `handle_recv_msg_udp` returns on `result <= 0` before reading the buffer id (`backend/uring/event_loop.rs:4590–4596`) |
| PL3 | Open; fixed later by RINGLINE-18 | `handle_shutdown_cqe` (`backend/uring/driver.rs:3624–3748`) has send arms only for the stream sends (`Send`, `TlsSend`, `SendMsgCoalesced`, `SendMsgZc`, `SendMsgZcDrain`), none for `SendUdp` or `SendMsgUdp`; the exit condition in `run_shutdown` does not count UDP sends (`:3997–4001`) |
| PL4 | Open | mio's UDP drain continues on `ConnectionRefused` and breaks on any other error (`backend/mio/event_loop.rs:1556–1557`, `:1601–1603`) |
| PL5 | Fixed, RINGLINE-44 (#1063) | a send to the connected peer (`UdpSendSlot::to_connected_peer`) that completes with `ECONNREFUSED` is sent again once from its slot (`handle_send_msg_udp`, `Driver::push_udp_send`; a refused push waits on `udp_resend_retries`), the condition under which mio retries its `send`; only a second failure counts in `SEND_ERRORS`. Tests: `udp_connected_bind_sends_after_peer_was_unreachable`, `a_connected_udp_send_refused_by_an_earlier_icmp_error_is_sent_again_once`, `a_udp_send_is_sent_again_only_for_econnrefused_to_the_connected_peer`, `a_refused_udp_resend_is_retried` |
| PL6 (zero-copy half) | Open; needs a Linux run to see a 0 result | `handle_send_msg_zc` settles 0 as `WriteZero` (`backend/uring/event_loop.rs:4252`) and then, under `result >= 0`, counts `total_len` sent and submits the next send (`:4266–4269`) |
| PL7 | Open; code rewritten by #1026 and #1029; fixed later by RINGLINE-23 (#1064): `forward_push` also refuses a sink with `close_requested()` | mio `forward_push` refuses only a stale generation, a missing `stream_fd` or an `aborted` queue (`backend/mio/driver.rs:1654–1668`); a sink write error reaches `close_connection` without setting `aborted` |
| PL8 | Fixed, #1028 | when `tls_recv_arm` has no room, mio aborts the receive with `QuotaExceeded` (`backend/mio/driver.rs:1199–1211`), as io_uring does |
| PL9 | Open; fixed later by RINGLINE-21 (#1051) | `with_bytes` calls the callback between `take_frozen` and `put_back` with no unwind guard (`runtime/io.rs:2440–2490`). RINGLINE-21: `catch_unwind` puts the view back; `with_data` and `try_with_data` clear a forward's count on a panic (io_uring) |
| D1 | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | `SendHalf::send` rustdoc still says starvation resolves `Err` and closes the connection (`runtime/io.rs:3433–3437`) |
| D2 | Open | `runtime/io.rs:1538` and `:3798` say plain `send` is unaffected by `shutdown_write`; `connection.rs:73–81` says it fails with `EPIPE` on both backends, which the audit measured false on io_uring |
| D3 | Open at f03eb85d; fixed by RINGLINE-28 (2026-12-07): the `ConnStream` module doc states the read error, write and flush behaviour | `runtime/stream.rs:1–22` stated no error behaviour; `poll_flush` returns `Ready(Ok(()))` (`:225–228`) |
| D5 (rest) | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | `send_pool`, `send_zc_threshold`, `send_slab_slots` rustdocs name no backend (`config.rs:1401–1429`, `:1484–1488`); mio plain sends take no slot (`handler.rs:2892–2906`) |
| D6 | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | `runtime/io.rs:3422–3423` leaves mio TLS unstated; the empty send and the poll-after-completion panic (`:5624`, `:5782`) are in no rustdoc |
| D8 | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | `CLAUDE.md:297` gives 1 copy for copy-only `send_parts`; mio gathers into a `Vec` (`runtime/io.rs:2042–2048`) and copies again (`handler.rs:2892`) |
| D9 | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | none of the five design docs changed in the range (e.g. `docs/half-closed-send-wait-design.md:237–238`) |
| D10 | Left, by owner decision (2026-12-04): the released sections say what shipped at those versions, so they are not edited | `CHANGELOG.md:1269–1270`, `:1275–1276`, `:1521–1522` still say a FIN closes the connection |
| D11 | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | `HANGUP` counted before the `result == 0` branch that closes nothing (`backend/uring/event_loop.rs:1779–1781`); rustdoc `metrics.rs:421–423` says "connections closed" |
| D12 | Open, and now on mio; fixed later by RINGLINE-21 (#1051) | no reader clamps `n` (`runtime/io.rs:2252`, `:2279–2285`, `:2434`); since #1026 mio records an over-long `n` in `note_consumed` too (`accumulator.rs:831–834`). RINGLINE-21: `clamp_consumed` in every reader, the end-of-stream call included |
| D13 | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | `try_with_data` rustdoc names only the empty case (`runtime/io.rs:3347–3348`) |
| D14 | Open | `eof_truncated` goes through `with_state` (`runtime/io.rs:1563–1564`); its rustdoc (`:3281–3291`) has no Panics section |
| D15 | No longer applies as written, #1026; the replacement sentence fixed by RINGLINE-29 (2026-12-04) | mio plaintext now arms a receive on a waiting byte only for a reader, a forward or TLS (`backend/mio/event_loop.rs:1424–1435`), so both backends behave alike; the `peer_closed` rustdoc still says mio receives whenever the socket is readable (`runtime/io.rs:3300–3302`) |
| D16 | Open at f03eb85d; partly fixed by RINGLINE-29 (2026-12-04); the rest fixed by RINGLINE-49 (2026-12-05) | `CLAUDE.md:195` still says "recv → accumulator append"; the growth copy is missing from the io_uring row (`:279`) and, since #1026, the mio row (`:281`) |
| D17 | Open; fixed later by RINGLINE-23 (#1064): the rustdoc states the FIN/error split and each backend's sink error | `runtime/io.rs:2652` (`< len` means FIN) and `:2673` (`EPIPE` on sink close) unchanged; io_uring returns the send's errno (`:4123–4131`) |
| D18 | Partly fixed, #1006; the rest fixed by RINGLINE-29 (2026-12-04) | the TLS truncation comment is fixed (`backend/uring/event_loop.rs:1502–1504`); `docs/recv-direct-design.md:371–372`, `:493`, `:679–681`, `:696`, `:703`, `:766–767`, `:928–932`, `docs/recv-arrival-times-design.md:78`, `:81`, `:125–138`, `:432–459`, `ringline/tests/echo.rs:7754` and the `ringline/tests/recv_direct.rs:1378`, `:1466` test names are unchanged; `docs/recv-direct-design.md:699–701` still says mio reads into an 8 KiB per-worker buffer and appends it (`handle_readable`), a path #1026 removed |
| D19 | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | `with_bytes` example uses `Bytes::copy_from_slice` (`runtime/io.rs:2859`) while saying `Bytes::slice()` (`:2838`); `docs/syscalls-and-copies.md:80` against `:76`; test name as F26 |
| D20 | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | `runtime/io.rs:7203–7211`, `:7230–7232` say mio behaves identically; mio sends chunk by chunk and stops at the first failure (`:7234–7254`) |
| D21 | Open; fixed later by RINGLINE-16: `max` counts datagrams and the rustdoc says so | `recv_batch` rustdocs promise one callback per datagram (`runtime/io.rs:7076–7079`, `:7411–7413`); the loop counts queue entries and fans out GRO segments (`:7449–7460`) |
| D22 | Open at f03eb85d; fixed by RINGLINE-29 (2026-12-04) | release is queued on `udp_pending_replenish` (`runtime/io.rs:7398–7404`); mio still calls `to_vec()` (`backend/mio/event_loop.rs:1538`, `:1626`) |
| D23 | The CHANGELOG statement found at 97597ea8 fixed by #1006 (`CHANGELOG.md:36`); item 1's README half and item 2 fixed by #1007 (`README.md:124`); rest open | the `connect_unix` rustdoc (`runtime/io.rs:759–778`) still does not say it fails on mio (`handler.rs:3238–3243`); items 3 to 7 unchanged (e.g. `config.rs:1067`, `acceptor.rs:284`) |
| L1 | Open at f03eb85d; decided by the owner on 2026-12-07 and implemented by RINGLINE-28: `poll_read` and `poll_fill_buf` return the stored receive error once instead of `Ok(0)`, and `poll_flush` waits for the stream's last send; `poll_write` is unchanged (it still never returns `Pending`); a stream polled after its connection's slot was released takes the error recorded for its generation too | `runtime/stream.rs` had no commits in the range; `poll_read` returns `Ok(0)` (`:126`, `:137`) |
| L2 | Open; decided by the owner on 2026-12-04 and implemented by RINGLINE-23 (#1064): `Result<usize, ForwardError>`, `Err` on a source or sink error | io_uring resolves `Ok(forwarded)` when the source `recv_finished()`, FIN or error (`runtime/io.rs:4161–4168`, `:4207`); mio records `Ok` at teardown (`backend/mio/event_loop.rs:1745–1748`) |
| L3 | Open | `recv_ready` is level-triggered on `recv_buffered > 0` (`runtime/io.rs:4281–4283`) |
| L4 | Plaintext half no longer applies, #1026; TLS half open | mio plaintext reads only for a parked read (`backend/mio/event_loop.rs:1424–1434`); a TLS connection reads with no reader and a reset drops the task with decrypted bytes unread (`:1310–1318`) |
| L5 | Plaintext half no longer applies on mio, #1026; TLS half open on both backends | mio TLS reads with no reader (`backend/mio/event_loop.rs:1428–1434`); io_uring TLS re-arms after each completion once the hangup poll fired (`backend/uring/event_loop.rs:1655–1659`) |
| L6 | Open | `runtime/io.rs:4885–4886` says the policy is open; `connection.rs:73–81` unchanged |
| L7 | Open at f03eb85d; decided by the owner on 2026-12-07 and implemented by RINGLINE-28: `fail_recv` keeps the first error stored for a generation; an error for a newer generation on a reused slot still replaces an older generation's | `fail_recv` overwrote the stored error (`runtime/mod.rs:952–958`) |
| L8 | Documented (#1051); the owner chose no bound | `detach_for_recv` has no bound when the cap is `usize::MAX` (`accumulator.rs:783–787`); mio now reaches it through `arm_recv`. The `ParseResult::NeedAtLeast` and `ConfigBuilder::recv_accumulator_max` rustdoc say so |
| L9 | Open; fixed later by RINGLINE-42 (#1056): errnos are classified as mio does | `on_udp_recv_ended` re-arms on any errno other than `ECANCELED` or `ENOBUFS` (`backend/uring/driver.rs:3484–3492`) |
| L10 | Fixed, #1016 | 2026-11-24 section |
| L11 | Open; decided by the owner on 2026-12-07 (`recvmsg`, keep GRO) and implemented by RINGLINE-16 | connected UDP sockets are armed with `RecvUdp` (`backend/uring/driver.rs:3543–3547`) |
| L12 | Fixed, #1040 | probe before removing; own file removed when the acceptor exits |
| L13 | Open; decided by the owner on 2026-12-04 (defer the error) and implemented by RINGLINE-18 | `DATAGRAMS_SENT` counted at submit (`backend/uring/driver.rs:3416–3418`) |
| L14 | Open; measured by RINGLINE-18 (reorders with a full send buffer); documented in the `send_to` rustdoc by owner decision; RINGLINE-48 evaluated keeping order; owner decision (2026-12-07): keep as-is, `udp_send_slots(1)` documented in the `send_to` rustdoc | each `udp_send_to` is its own SQE with no link or queue (`backend/uring/driver.rs:3342–3480`) |
| L15 | Open at f03eb85d; RINGLINE-28 (2026-12-07) added `udp_send_to_inside_with_datagram_echoes_intact` (`tests/udp.rs`), which passes on mio (macOS) and on io_uring (run in the RINGLINE-28 section); the rustdoc recommendation stays. The test shows the receive buffer is not written; it does not settle whether the nested `&mut ActiveDriver` is sound | `runtime/io.rs:6865–6866` recommended sending, through `split`, from inside `with_datagram`; `docs/send-writer-design.md:314` says it has not been checked |
| L16 | Open; fixed later by RINGLINE-18 | the `setsockopt(SO_REUSEPORT)` result is discarded (`backend/uring/driver.rs:3188–3198`) |
| L17 | Items 1 (#1041) and 2 (#1044) fixed, 3 in part (#1044: non-UTF-8 paths; abstract names still empty); 4 fixed (#1050, as F7) | `handle_connect` maps `EAGAIN` to `WouldBlock` (`backend/uring/event_loop.rs:4321`); `set_nodelay` on Unix descriptors (`backend/mio/event_loop.rs:637–639`); `from_utf8(..).unwrap_or("")` (`backend/sockaddr.rs:53–55`); portable `abort_connection` returns when `close_requested()` (as F7) |

No owner decision on L1 to L9 or L11 to L17 is recorded in the docs, the
CHANGELOG or the PR bodies in the range.

### Totals at f03eb85d

- Fixed since 97597ea8: F3, F4, F6, F27, F28, PL8, L10, F26's adds, D18's
  comment, and D23's CHANGELOG statement, the README half of item 1, and item 2.
- No longer applies: F12, F13, D15 as written, and the plaintext halves of
  L4 and L5.
- Still open, in whole or part: 16 confirmed (F7, F9, F10, F11, F15, F16,
  F17, F18, F19, F20, F21, F22, F23, F24, F25, F26's test name), 8
  plausible (PL1 to PL7, PL9), 21 documentation (D1 to D3, D5, D6, D8 to
  D14, D15's replacement sentence, D16 to D23) and 16 limitations (L1 to
  L9, L11 to L17). The documentation count includes the partly fixed D1, D5,
  D18, D19 and D23; the 97597ea8 count of 18 left partly fixed items out, so
  no documentation finding was reopened.
- Needs a Linux run: the io_uring arm of F23, and whether a zero-copy or
  fixed-buffer `SEND_ZC` ever completes with 0 (PL6).

## RINGLINE-18: io_uring UDP shutdown, send errors and send order (2026-12-04)

Closes F25, PL3 and L16, implements L13 as the owner decided, and measures
L14. Branch `task/ringline-18`, from `main` at ece6f6a9. Built and run on
Linux through SystemsLab context 01a242a1-e124-70f4-e334-9a1dd4b95e5d.

### PL3, F25, L16

The fixes are recorded inline under each finding. Verification,
`experiments/udp-shutdown-errors-verify.toml` on debian-13-6.12
(01a242af-7f28-7116-6ccb-aebe4b742f47) and debian-13-7.1
(01a242af-7f91-71f1-6696-46107f6f040c): the new tests pass, then one
mutation per fix is applied and the named tests run.

| Mutation | What it breaks | Fails |
|---|---|---|
| M1 | exit loop ignores UDP operations | `shutdown_waits_for_an_in_flight_udp_send`, `shutdown_cancels_the_udp_multishot_receive` |
| M2 | no cancel of the UDP sockets' requests | `shutdown_cancels_the_udp_multishot_receive` |
| M3 | resends on `udp_resend_retries` not released | `shutdown_releases_a_udp_resend_waiting_for_a_push` |
| M4 | no `SendUdp`/`SendMsgUdp` arm in `handle_shutdown_cqe` | `shutdown_waits_for_an_in_flight_udp_send` |
| M5 | a failed completion stores nothing | both L13 unit tests and the integration test |
| M6 | a failed send counted in `DATAGRAMS_SENT` | `a_failed_udp_send_is_reported_by_a_later_call` |
| M7 | an `ECONNREFUSED` being resent stores an error | `a_udp_send_error_is_stored_only_for_the_final_attempt` |
| M8 | no `EMSGSIZE` check at submit | `an_oversized_udp_datagram_is_refused_with_emsgsize` |
| M9 | `set_reuseport` ignores the result | `set_reuseport_reports_a_failure` |
| M10 | a UDP send CQE keeps its pool slot | `handle_send_msg_udp_error_releases_pool_slot` |
| M11 | a UDP send CQE wakes no `send_ready` waiter | `handle_send_msg_udp_wakes_send_ready_waiter` |

On both kernels every mutation failed its tests, clippy passed on
io_uring, mio and the stub engine, the lib suite passed (1256, 2 ignored)
and every integration test passed. Both runs applied the task's commits
through bf18eca4 to ece6f6a9; the patch also carried one fork-only change to
`experiments/arrival-log-ab.toml`, which no test reads. An earlier 6.12 run of ece6f6a9..0ed94dc9
(01a242a1-fdbf-713d-caa2-01690bd55284) failed two unit tests that sent
again after a stored error; bf18eca4 takes the error between sends.

### L13 (owner decision: defer)

- `Driver::udp_send_to` returns a stored error first and sends nothing,
  then refuses a payload above `udp_max_payload` (65,507 bytes to IPv4 or
  an IPv4-mapped peer, 65,527 to other IPv6) with `EMSGSIZE`, then
  submits. `DATAGRAMS_SENT` is no
  longer counted there.
- `handle_send_msg_udp`, after #1063's resend check, counts
  `DATAGRAMS_SENT` for a result `>= 0`, and for a negative one counts
  `SEND_ERRORS` and stores the errno with `store_udp_send_error`, which
  keeps the first. An `ECONNREFUSED` being resent returns before that, so
  only the resend's failure is stored.
- `UdpSendHalf::take_error` / `UdpSocket::take_error` return
  `io::Result<Option<io::Error>>` through `DriverIo::udp_take_error`. On
  mio it reads `SO_ERROR` (`MioBackend::take_socket_error`). Measured on
  macOS: the worker's armed receive on a connected socket takes an ICMP
  error before `take_error` can, so on mio it usually returns `Ok(None)`;
  the unit test `take_socket_error_returns_a_pending_error_once` reads it
  on a socket with no receive armed. The rustdoc says so.
- Integration test `tests/udp_send_errors.rs` (own binary, since it reads
  `DATAGRAMS_SENT`): an IPv4 socket sends to `[::1]:9`, which the kernel
  refuses with `EAFNOSUPPORT` in the completion on io_uring. It checks the
  call returns `Ok`, `datagrams_sent` does not move, `take_error` returns
  the error once, the next `send_to` returns the next one and sends
  nothing, and a good send is counted once it completes. On mio it checks
  each send returns its own error.
- GSO sends still count one `DATAGRAMS_SENT` per send on io_uring, while
  mio counts one per segment. That predates this change and was left.

### L14 (owner decision: measure, do not change)

`tests/udp_send_order.rs` (ignored by default) sends 200,000 numbered
1,200-byte datagrams from one ringline UDP socket (256 send slots) to a
local `std` receiver and counts inversions: a datagram arriving after one
with a higher number. `experiments/udp-send-order.toml` runs it.

The send buffer must fill for sends to wait in the kernel. On loopback
with the default `noqueue` qdisc it never does: no send waited for room. The first
attempt used `netem delay 1ms` (01a242a1-fe36-7151-d913-00a6a1f76d61 on
6.12, 01a242a1-ff04-719a-a3ba-2caa163c9d87 on 7.1). Its elapsed time
matched the control's (about 1.15 s) and no send waited for room, so the
buffer did not fill. Those runs
still showed 0 to 118 inversions per run, with no send waiting, so loopback
with a timer-driven qdisc reorders after the send path. That attempt does
not measure L14.

The second attempt uses `tbf rate 2gbit burst 64kb limit 8mb`, under which
sends waited for room. Run time rose from about 0.63 s to about 1.0 s
(less the receiver's 0.5 s idle timeout), the 2 Gbit/s rate, and no
datagram was lost unpinned, so the socket was held at its send buffer.
Controls: no qdisc, and the same datagrams from one thread with blocking
`std` sends, which leave the socket in order. Each case ran unpinned and
under `taskset -c 0` (sender, completions and receiver on one CPU, which
removes reordering between CPUs' receive backlogs).

| Case | 6.12 (01a242ae-da18-71ab-8c9c-285294c0fefb) | 7.1 (01a242ae-da93-71f0-1e16-4431e42f9b14) |
|---|---|---|
| no qdisc, ringline, 3 runs | 0 inversions in 600,000 | 0 in 600,000 |
| tbf, ringline, 20 runs | 5 in 4,000,000, max displacement 4 | 12 in 4,000,000, max 4 |
| tbf, std, 5 runs | 0 in 1,000,000 | 2 in 1,000,000, max 7 |
| tbf pinned, ringline, 20 runs | 340,767 in 2,759,586 received (12%), max 1,309 | 125,937 in 4,000,000 (3.1%), max 2,053 |
| tbf pinned, std, 5 runs | 2 in 896,853 received, max 1 | 0 in 1,000,000 |

The pinned 6.12 runs lost about 31% of ringline's datagrams and 10% of
std's at the receiver, which shared the CPU; a drop removes a datagram and
cannot make an inversion.

Result: with a full send buffer, io_uring UDP sends from one socket arrive
out of order on both kernels. Pinned, the rate is 3 to 12% of datagrams
against at most 2 in about 900,000 for the in-order sender. A displacement
above the 256 send slots means a send waiting for room was overtaken by
more sends than were ever in flight at once: later sends kept finding room
before the waiting one was retried. Unpinned the counts are near the std
control's (12 against 2 on 7.1) and are not attributed to the send path.
Correction (RINGLINE-48): the release-build runs there measured 2.2% to
13.5% unpinned with tbf, against 1 to 7 in 1.2 million for the std sender,
and the unpinned trace runs place that reordering in the send path.
The mechanism (io_uring retrying a send that got `EAGAIN` from its poll
wakeup while newer SQEs find room on first issue) is inferred from the
counts, not traced. Sends that never wait for room (no qdisc) showed no
inversion in 1.2 million datagrams. #1063's resend also reorders a resent
datagram behind later sends; these runs used no unreachable peer.

No send ordering was changed. The options for the owner: state in the
`send_to` rustdoc that io_uring does not keep order when the socket's send
buffer is full, or keep order (a per-socket queue that holds later sends
while one waits, or `IOSQE_IO_LINK` chains).

Owner decision (2026-12-04): document now. The `send_to` rustdoc has an
"Ordering" section and `send_to_gso` points to it; the CHANGELOG has no
entry, since the behaviour did not change. RINGLINE-48 evaluated a
per-socket queue, link chains and leaving it as is; the owner kept it as
is (see its section at the end).

## RINGLINE-29: documentation findings (2026-12-04)

Text, comments and test names only, checked against the code at ff5423b9
and again after merging dcf6c1a5 (#1070).
No behaviour changed.

- D1: the `SendHalf::send` rustdoc says a refused push is retried with no
  limit, not that starvation closes the connection.
- D5: `send_pool`, `send_zc_threshold` and `send_slab_slots` rustdocs name the
  backend; the `send_copy_slot_size` field doc says a `send()` takes one slot
  per chunk.
- D6: the `send` rustdoc scopes "never fails for pool reasons" to mio
  plaintext and TLS `send`, states the empty send resolves `Ok(0)`, and
  `SendCompletion` and `BackpressuredSend` document the panic when polled
  after completion.
- D8: `CLAUDE.md` gives 2 copies on mio for `send_parts`.
- D16: `CLAUDE.md` notes the accumulator growth copy in both plaintext
  receive rows and words the completion-dispatch line without "append". The
  conditional copies in `unfreeze` and `AccumulatorTable::reclaim` were left;
  RINGLINE-49 below.
- D9: five design docs corrected or annotated (a FIN closes nothing; removed
  future types; a test renamed by #619 whose successor #921 removed, and
  one that never existed).
- D10: left. The released CHANGELOG sections record what shipped.
- D11: the `HANGUP` metric counts hangup peeks that found the stream ended;
  a FIN closes nothing and an error closes the connection. Same wording in
  `docs/recv-direct-design.md`.
- D13: the `try_with_data` rustdoc lists the stale handle and the in-flight
  plaintext receive.
- D15: the `peer_closed` rustdoc states mio's arm rule after #1026.
- D18: `docs/recv-direct-design.md` (end closes the connection, also in the
  completion list and the hangup test summary; `-EAGAIN`; the multishot
  reference and the ring-path comparisons; TLS provided-ring,
  `handle_readable`, removed segment readers, `cancel`, the
  dropped-forward limitation, the removed provided ring) and
  `docs/recv-arrival-times-design.md` (record sites, `segment_hold`,
  `segment_pinned`, segment readers); two `recv_direct.rs` tests renamed from
  `..._closes_a_connection_read_once` to `..._is_seen_by_a_connection_read_once`;
  the `forward_progress` mention in a `tests/echo.rs` comment.
- D19: the `with_bytes` example slices a `Bytes`; `docs/syscalls-and-copies.md`
  says a TLS connection arms the hangup poll after connect too.
- D20: the `send_to_gso` rustdoc lists the mio and io_uring differences.
- D22: the `with_datagram` and `recv_batch` rustdoc say mio copies the
  datagram into a `Vec` when it is received, and io_uring queues the buffer
  after the callback for its last datagram and returns it once per loop pass.
- F22: the `send_parts` rustdoc states the 32 part and 8 guard limit is
  io_uring only, and that mio has none.
- F26: the test is `ring_drops_before_buffer_pools`.
- From the #1069 review: the `ringline-quic` examples (`src/lib.rs`,
  `README.md`) ignore the `send_to` result per packet instead of using `?`.

Not changed: `docs/half-close-design.md` and `docs/ktls-design.md` name
`handle_readable` in historical text; they were outside the findings.

## RINGLINE-49: the rest of D16 (2026-12-05)

Text only, checked against the code at 388066ee. The `with_bytes` rows of
`CLAUDE.md` and `docs/syscalls-and-copies.md` now name the copies made when a
remainder held by `put_back` is merged (`unfreeze`, from `data()`,
`take_frozen` and `reclaim`) and when `detach_for_recv` reclaims a remainder
another `Bytes` still references, with the bytes each copies. Two of these
copy where no parser slice is involved: the bytes appended behind a held
remainder (TLS plaintext, for example), and the second copy
`detach_for_recv` makes when it grows the exact-size buffer `reclaim` made of
a shared remainder, which a forward's chunk can cause as well as a parser
slice. On plaintext nothing is appended behind a held remainder: the receive
writes behind it in place after `reclaim`. The summary sentences in both
files give the plaintext and TLS cases separately.

Read while checking, not changed: the slow-path comment in `prepend`
(`accumulator.rs`) says a non-empty `buf` after `unfreeze` cannot happen in
the single-threaded runtime, but `unfreeze` leaves the merged remainder in
`buf`, so `prepend` takes that path whenever a remainder was held.

## RINGLINE-27: should TLS receive only for a parked reader? (proposal and owner decision, 2026-12-07)

Decision (owner, 2026-12-07): the recommendation below. TLS receives only
for a parked reader on both backends, with a bounded receive before a TLS
connection's `Close`. Amended by the owner the same day: the pools in
ringline-redis, ringline-memcache, ringline-http (h1, h2) and ringline-ping
check `tx.is_alive() && !rx.peer_closed()` before handing out a connection,
and with no receive until a read parks they would not see a TLS server that
closed an idle connection cleanly, and would hand out a dead connection. So
before the peer's FIN a TLS connection receives only for a parked reader;
once the FIN (or a reset) has arrived it receives and decrypts to the end
with no reader. RINGLINE-57 implemented this (PR opened by the lead). What
it changed, at c720d331 plus that change:

- mio: `complete_hangup` arms a `Recv` only for a parked read, a forward,
  or once the peer's end has arrived (`Driver::tls_rearms`). `MioBackend`'s
  `Hangup` completes with 1 at the first waiting byte, so it cannot report a
  FIN that arrives after it completed. A new completion-backend operation,
  `Op::ReadClosed` (`Caps::READ_CLOSED`), completes at the peer's FIN, reset
  or a socket error whether or not bytes wait; the portable driver submits
  it when a TLS handshake completes (`Driver::submit_read_closed`), and its
  completion arms the receive with no reader. `MioBackend` implements it
  with a flag set from mio's read-closed and error events (edge-triggered
  epoll and kqueue registrations report them whether or not a receive
  waits); `UringBackend` with a `POLLRDHUP` poll; `RingkernBackend` with a
  ring2 `POLL` for `POLLRDHUP | POLLHUP | POLLERR`. Under mio's poll selector
  (Hermit without `ringkern-backend`) interest in reading is armed only
  while a receive waits, so `MioBackend` does not set the cap there, and a
  FIN behind TLS bytes nothing has read is seen when a read reaches it.
  Ringkern's `Hangup` completes with 0 after a FIN even with bytes waiting,
  but only if it is in flight when the FIN arrives; one that completed with
  1 earlier leaves nothing to report a later FIN, so Ringkern needed
  `ReadClosed` too.
- io_uring: `rearms_after_completion` stays as it was on main
  (`!established || hangup_seen`): the hangup poll of an established TLS
  connection arms a receive that is re-armed after each completion until it
  reads the end. io_uring therefore needed no receive-rule change.
- Both backends: a receive error on an established TLS connection whose
  accumulator holds plaintext no task has read ends the read half with the
  error and leaves the connection open, so the task reads the plaintext and
  then the error. Before, the connection closed and the task was dropped
  with the plaintext unread, which a receive with no reader after the FIN
  or a reset makes reachable. A later error on that connection, such as a
  send to the reset socket, fails only the sends (`abort_connection` on
  both backends): before that rule, a send the task made before reading
  closed the connection on both backends and the task lost the plaintext
  (found by adding a send to
  `a_reset_behind_an_unread_record_loses_no_plaintext`; the io_uring gate's
  mutation step `info_uring_send_after_reset` failed too). That send also
  shuts the write half (`WriteHalf::Shutdown`, no `shutdown(2)` issued), so
  later sends fail at once with `EPIPE` instead of each being sealed,
  queued and failed on the socket, and a `writable` future waiting behind
  the failed queue is woken (io_uring woke nothing there before).
  `is_alive()` is false once the read half has ended with the error. The
  test asserts all three; each fails with its part reverted.
- The bounded receive before the `Close` (item 2 below), on a graceful
  close of an established TLS connection whose read half is open, reads
  and discards at most `CLOSE_DRAIN_BYTES` (16 KiB, `backend/mod.rs`).
  io_uring: a `MSG_DONTWAIT` `RECV` hard-linked between the close lead and
  the `Close` (`Ring::submit_close_draining`, `OpTag::CloseDrain`); it
  waits for nothing. mio: `CloseDrain` (`backend/portable/driver.rs`)
  holds the descriptor after the slot is released, waits for the `Hangup`
  or `Recv` in flight (one receive-side operation at a time, contract 3),
  submits one `Recv`, and closes at its completion or after
  `CLOSE_DRAIN_TIMEOUT` (10 ms). The drains are kept in deadline order and
  indexed by connection (`CloseDrains`), and at most `close_drain_cap`
  descriptors held by a drain (the smaller of `max_connections` and 256)
  may wait for their `Close` (`Driver::drains_outstanding`); a close past
  the cap closes at once. With `ReadClosed` the backend's in-flight bound
  becomes 9 operations per connection plus 5 per drain, and launch adds
  the cap per worker to the RLIMIT_NOFILE it requires on mio with TLS
  configured (`nofile_requirement`). An `abort` and
  worker exit close without it: on io_uring `run_shutdown`; on mio
  `Driver::drop` cancels a drain's receive and the backend closes the
  descriptor when it drops (`end_close_drains` closes them only in
  `close_ring`, when the event loop is leaked). Once the FIN has arrived the read half usually ends before the
  close, so the drain matters for records, a close_notify without a FIN, or
  tickets left unread.
- A clean TLS close (close_notify, then FIN) turns `peer_closed` true while
  the connection is idle; a close_notify without a FIN is reported only
  when a read reaches it (`tests/tls_echo.rs`:
  `a_tls_peer_close_is_seen_while_nothing_reads`,
  `a_tls_close_notify_without_a_fin_is_seen_at_the_next_read`,
  `a_bare_tls_fin_is_seen_while_nothing_reads`).
- Tests: `ringline/tests/tls_unread.rs` (both backends: nothing decrypted
  with no reader and no FIN; after the FIN an idle connection reads to the
  end; a reset behind an unread record, with or without a FIN between them,
  loses no plaintext; unread records followed by a large reply and a task
  that returns without reading end in a FIN, with the whole reply and this
  side's close_notify); `ringline-memcache/tests/pool_idle_close_tls.rs`
  (a TLS pool replaces a connection the server closed cleanly while idle);
  the `ReadClosed` contract tests (`completion_backend/contract.rs`); unit
  tests in each driver's event loop. The large-reply test can fail only on
  Linux: macOS does not reset a close with unread data. It uses a reply
  much larger than the client's 32 KiB receive buffer, read slowly, so that
  most of the reply is still in the server's send buffer when the server
  closes: an RST then discards it, which shows as `ECONNRESET` or a short
  reply even when a `shutdown(SHUT_RDWR)` lead (Linux before 6.13) has
  queued a FIN behind it. The earlier version of the test, a 3-byte reply,
  read a FIN on 6.12 with the drain removed, because the shutdown lead
  sends the FIN before the `Close` resets the connection.
- Under mio's poll selector (CI job `Test (mio, poll selector)`, `--cfg
  mio_unsupported_force_poll_poll`, with and without `--cfg
  ringline_hangup_staging`) there is no `ReadClosed`, so six tests that
  rely on it failed on the first CI run of the PR. The FIN tests have
  poll-selector variants (`under_the_poll_selector_an_unread_tls_fin_is_seen_at_the_next_read`,
  and `a_tls_peer_close_is_seen_while_nothing_reads` expects the end at the
  read there); the reset tests are ignored under the poll selector, with
  the reason. Probed on macOS: with a record unread and then a reset, the
  task's first send reaches the reset (`EPIPE`), and the ordinary send-error
  path closes the connection with the record still in the socket, so the
  task's read gets no bytes and `BrokenPipe`. A send made right after the
  `writable` future resolved with `BrokenPipe` was accepted, and the
  connection closed on a later pass (a 20 ms sleep after it found the task
  dropped). From the code, not traced: the future resolves from the
  `Writable` probe's `POLLHUP` before the send's failure is processed. On
  main at 7786586d under the poll selector the same test also loses the
  record: the receive decrypts it, the receive error closes the connection,
  and the task is dropped before it reads. So the branch loses no more there
  than main did; it does lose idle detection of a FIN behind unread TLS bytes,
  which main had because it read whatever arrived.

The text below is the proposal as written, before the change; "What each
backend does now" describes the code before RINGLINE-57.

The TLS halves of L4 and L5, put to the owner as a proposal. RINGLINE-27
itself changed no code; the change is RINGLINE-57. Read at
880a074f (`main`). Paths are relative to `ringline/src/`. "mio" is the
portable driver (`backend/portable/`); the backend it runs on does not
change anything below, except that on Ringkern a `Hangup` after the peer's
FIN or a reset completes with 0 even with bytes waiting
(`backend/portable/ringkern.rs:32–37`, `:216–222`), so the `Recv` it arms reads them
with no reader. Claims are from reading the code unless marked
measured.

### What each backend does now

| | mio (portable driver) | io_uring |
|---|---|---|
| Handshake | `Recv` re-armed after each completion (`Driver::tls_rearms`, `backend/portable/driver.rs:1441`) | same (`Driver::rearms_after_completion`, `backend/uring/driver.rs:549`) |
| Established, no reader, before the peer's FIN | a `Hangup` that completes with 1 at the first waiting byte arms a `Recv` because the connection is TLS (`complete_hangup`, `backend/portable/event_loop.rs:1397–1405`); after the completion `queue_recv_idle` arms the next `Hangup` | nothing reads; the `POLLRDHUP` hangup poll waits |
| Established, no reader, after the FIN or a reset | as above | the hangup poll sets `hangup_seen` and arms a receive, re-armed after every completion until the close_notify, 0 or an error (`handle_hangup_poll`, `backend/uring/event_loop.rs:1600`; `handle_tls_recv_direct`, `:1546–1549`) |
| A plaintext connection, for comparison | `Recv` only for a parked read or a forward; a `Hangup` of 1 sets `data_waiting`, and no `Hangup` is armed again while it is set (`arm_hangup`), so a FIN or reset behind unread bytes is seen when a read reaches it | `RECV` only for a parked read or a forward; the hangup poll is followed by a `MSG_PEEK` (`handle_hangup_peek`), and an end behind queued bytes stays unseen until a read reaches it |

So io_uring TLS already receives only for a reader until the peer's FIN or
reset; mio TLS receives whatever arrives. The bytes a TLS connection can
receive with no reader are the peer's application data and the protocol
records rustls consumes: close_notify and other alerts, a TLS 1.3
KeyUpdate, and on a client connection NewSessionTicket.

### The reset loss, and whether it can be fixed on its own

Both backends close the connection on a receive error without looking at
the accumulator. mio: `complete_tls_recv`'s error arm calls `fail_read`,
which calls `close_connection` (`backend/portable/event_loop.rs:960–971`,
`:1280–1288`). io_uring: `handle_tls_recv_direct`'s error arm calls
`fail_recv` and `close_connection` (`backend/uring/event_loop.rs:1486–1505`).
The close tears down through `drain_pending_closes` (mio) or `handle_close`
(io_uring, `:4041`), both of which call `Executor::remove_connection` and
drop the task wherever it is parked. A record decrypted before the reset
sits in the accumulator, and no reader sees it.

mio reaches this with no reader at all: the `Hangup` reports the record, the
`Recv` decrypts it, the next `Hangup` completes with 0, and the `Recv`
that 0 arms returns the reset. io_uring reaches it only after the hangup poll fires,
but a reset fires it: the re-armed receive returns the queued record first
(the kernel keeps the receive queue after an RST; the plaintext arm of L4
measured that on io_uring), then `-ECONNRESET`. So the TLS half of L4
applies to io_uring too; that is by reading and was not run.

Measured on mio (macOS, unbuffered engine), with a unit test in
`backend/portable/event_loop.rs` that was run and not committed: on an
established TLS connection with no reader (`install_handshaked_tls`), the
peer sends one 4-byte application-data record; the loop is pumped until
`recv_buffered` is 4; the peer sets `SO_LINGER {on, 0}` and closes. The
loop then requested the close with `recv_buffered` still 4 and `read =
ReadHalf::Error`. The task drop that follows, in `drain_pending_closes`,
was not observed in that test; it is by reading.

This can be fixed without changing when TLS receives. io_uring plaintext,
in `handle_hangup_peek`, leaves the end unrecorded while bytes are buffered
(keeping a peek error in `hangup_error`), and records it, closing on an
error, once they are read. The fix proposed for TLS records the end at
once and defers only the close: on an established connection
whose receive fails while `recv_buffered > 0`: set `read = ReadHalf::Error`,
store the error with `Executor::fail_recv`, wake the reader, and do not call
`close_connection`. `recv_finished()` is then true, so a reader gets the
buffered bytes, then the error once (`with_data_result`'s contract, which
`take_recv_error` already implements), then `Ok(0)`; the connection closes
when the task returns or drops its halves. Unlike today, a task parked away
from the connection (on a channel or a timer) then keeps the slot until it
reads, sends or returns; after a reset the socket cannot send, so this is
not the same as the state after a peer FIN. The send path needs the same
rule. A send that fails after the reset, including one queued before it,
reaches `abort_connection` (`backend/uring/event_loop.rs:3146`, which skips
the abort drain for a TLS connection because it is not `recv_direct`;
`backend/portable/event_loop.rs:864`), and that closes the connection
without looking at the accumulator. `abort_connection` would set `read =
ReadHalf::Error` and not close while `recv_buffered > 0`, and keep the
first stored error: `Executor::fail_recv` overwrites it
(`runtime/mod.rs:956`), so the reader would otherwise see the send's `EPIPE`
in place of `ECONNRESET`. The fix is then two changes per backend: the
receive error arm, and `abort_connection`, which both a failed send and
`TlsRecvResult::Error` after good records (a decrypt failure behind valid
plaintext) reach. Not checked: whether the buffered engine
(`tls-buffered`) can hold plaintext inside rustls, outside the accumulator,
when the `recv_buffered` check runs. The measured test
above, with its assertions reversed (no close requested, `recv_buffered`
still 4, the reset stored for the reader), would fail before the fix and
pass after it; that was not run. The io_uring test needs SystemsLab.

Under the parked-only rule proposed below, what the fix still needs differs
by backend.

- io_uring: the receive-error half is not needed. Under the proposal the
  hangup poll on a TLS connection is handled with a peek, which leaves the
  end unrecorded while bytes are buffered, so no receive runs with no
  reader. The `abort_connection` half is needed: one receive can return
  more records than the parser takes, and a send that fails after a reset
  then closes the connection with them unread.
- mio: both halves are needed. `complete_tls_recv` ends with
  `queue_recv_idle` (`backend/portable/event_loop.rs:1010–1018`), which, on
  an established connection with no forward, queues a `Hangup` that
  `arm_hangups` arms before the next wait; `arm_hangup`
  (`backend/portable/driver.rs:1484–1498`) does not check `recv_buffered`.
  A reset completes that `Hangup` with 0 and keeps the error for the next
  `Recv` (`backend/portable/mio.rs:897–912`). The 0 arms a `Recv` with no
  reader (`0 => true`, `backend/portable/event_loop.rs:1406–1417`), the
  `Recv` returns the error, and `complete_tls_recv`'s error arm calls
  `fail_read`, which closes. mio therefore needs the receive-error change
  described above: on an established connection with `recv_buffered > 0`,
  set `read = ReadHalf::Error`, store the error with `Executor::fail_recv`,
  wake the reader, and do not call `close_connection`. The end must be
  recorded there, not left for later: a failing `Recv` clears the
  backend's stored error (`backend/portable/mio.rs:899–902`, or `:913–916`
  where the peek left the socket's error in place).

A plaintext connection has the same losses today: through `abort_connection`
on both backends (io_uring's abort drain reads the socket but still drops a
task parked elsewhere), and through the hangup path on mio. That is
RINGLINE-58, not part of the TLS change.

### What receiving only for a parked reader would change

The proposal: a TLS connection, once established, receives only while a
read is parked or a forward from it runs, on both backends, as a plaintext
connection does. On mio, `complete_hangup` drops `|| tls` from its arm
condition. On io_uring, `rearms_after_completion` becomes "handshake not
complete", and the hangup poll on a TLS connection is handled as on a
plaintext one: a peek, with an end behind queued bytes left for a read.
Two differences from plaintext: ciphertext buffered in the TLS engine
(`CiphertextBuf`) counts as buffered, which `recv_buffered` does not see,
and a FIN without close_notify records the end as truncated, as
`handle_tls_recv_direct` does.

Costs, per item:

1. close_notify. A clean close sends close_notify and then the FIN, so there
   is always a record queued ahead of the FIN. The end would be seen only
   when a read reaches it, on both backends. Today `peer_closed()` turns true
   at the close_notify on mio and at the FIN on io_uring while the task does
   other work. A FIN or reset with nothing queued would still be seen at
   once (mio's `Hangup` completes with 0; io_uring's peek returns 0 or the
   error). The `peer_closed` rustdoc (`runtime/io.rs:2729–2742`) would then
   give one rule for both kinds of connection.
2. A reset at close in place of a FIN. Linux sends an RST in place of a FIN when
   a socket is closed with unread data in its receive queue, and discards the
   socket's send queue; `backend/uring/driver.rs:3743–3745` already notes this.
   Today a task that returns without reading after the peer's close_notify and
   FIN closes with a FIN on both backends, because the runtime read them. With
   the change it closes with an RST: the task's close_notify, and any data not
   yet transmitted, are discarded, and data already in flight is not
   retransmitted, so the peer may get a truncated response, with or without the
   close_notify. This is from the kernel's behaviour, not measured here. A peer
   that half-closes after its request and keeps reading the response would see
   the response cut short. I don't know how common that pattern is over TLS. On
   io_uring the same RST already happens today when tickets, a KeyUpdate, or a
   close_notify without a FIN are unread at close. Avoiding it needs a bounded
   receive before the `Close` of a TLS connection whose read half has not ended,
   discarding what it reads. On io_uring that is one more request in
   `try_finalize_close`'s chain (Domain Invariant 8): a `MSG_DONTWAIT` receive,
   hard-linked so that its `-EAGAIN` on an empty socket does not cancel the
   `Close`, into a buffer held until its CQE. From 6.13 the lead is an
   `ASYNC_CANCEL`, which does not cancel a request ahead of it in its own chain,
   so the receive must not block. Worker exit closes through `run_shutdown`'s
   own cancel-lead chain (`backend/uring/driver.rs:3730–3762`, and `:3898` for
   connections that held slab entries or whose Close push was refused), which
   this does not cover. On mio, `Recv` waits for bytes and `Close` cancels every
   other operation on the fd (`backend/completion_backend/mod.rs:215–217`,
   `:254–258`), so a `Recv` queued with the `Close` is cancelled without
   reading. The driver would submit the `Close` once that `Recv` completes, once
   a `Hangup` reports nothing waiting, or after a short bound. The alternative
   is a non-waiting receive in the completion backend contract, on all three
   backends. Bytes that arrive after that receive and before the `Close`, or
   data that arrives after the `Close`, still make the kernel send an RST, as
   data after a `Close` does today.
3. KeyUpdate. A peer's KeyUpdate is processed when a read decrypts it; with
   `update_requested`, rustls queues its reply and sends it ahead of the next
   record the task writes (`perhaps_write_key_update`, see
   `tls/unbuffered/mod.rs:881`). A task that only sends would never reply,
   and the peer keeps decrypting this side's records under the old key. RFC
   8446 section 4.6.3 sets no deadline for the reply, and the requester's
   own sending key is already rotated, so this is not a protocol error.
   io_uring has this today; it is a change on mio only. rustls's own
   key update near the confidentiality limit is on the send side and is
   unaffected.
4. Session tickets. A TLS 1.3 server usually sends NewSessionTicket after
   it reads the client's Finished, so the tickets reach a ringline client
   after its handshake has completed and its receive has stopped re-arming.
   (RFC 8446 section 4.6.1 also lets a server that does not ask for a client
   certificate send them with its own Finished; the handshake's receive then
   stores them, on both backends.) The
   builder's `TlsClientConfig` keeps rustls's default in-memory `Resumption`
   for TCP (`ringline-tls-config/src/lib.rs:428–437`), so tickets are stored
   when a read decrypts them. A client task that reads at least once stores
   them then; one that never reads never stores them. io_uring has this
   today; it is a change on mio only. Unread tickets at close are also item
   2's RST.
5. Alerts. A fatal alert from the peer is seen at the next read, which is
   what io_uring does today until the FIN.

What it removes:

- L5's TLS half on both backends. With no reader the bytes stay in the
  socket and TCP flow control holds the peer, so the accumulator does not
  grow to `recv_accumulator_max` (default 1 GiB) and the connection is not
  closed with `QuotaExceeded` while its task is parked elsewhere. On io_uring
  that path exists only after the FIN, bounded by what the peer sent before
  it.
- Part of L4's TLS half: nothing is decrypted without a parked reader,
  except on Ringkern after the peer's FIN or a reset (see above). A
  receive can still return more records than the parser takes. Those are
  lost when a failed send reaches `abort_connection` (both backends), or
  when a reset reaches mio's receive error arm through the `Recv` a
  `Hangup` of 0 arms. The fix needs the changes described under "The reset
  loss" for those paths.
- Decryption work for connections whose tasks drop them without reading.
- The difference between plaintext and TLS receive rules, on both backends.

### Alternatives considered

- Keep io_uring's rule (read to the end once the FIN or reset arrives) and
  bring mio to it. mio cannot do that within the completion backend
  contract: `Hangup` completes with 1 at the first waiting byte, or waits for
  the FIN (`backend/completion_backend/contract.rs:786–807`), so behind a queued
  close_notify it cannot report the FIN without reading. It would need a
  contract change, for example a `Hangup` that reports read-closed
  separately (mio's `Event::is_read_closed`, EPOLLRDHUP or `EV_EOF`), on all
  three backends of the portable driver. This keeps item 2's FIN after a
  clean peer close and leaves L5's io_uring TLS half unfixed.
- Document the current behaviour and change nothing, beyond the reset fix.

### Recommendation

Receive only for a parked reader on both backends, together with the
bounded receive before a TLS connection's `Close` (item 2). Without that
receive, a clean peer close followed by a task that returns without reading
turns the close into an RST, which is a regression on io_uring for the
common close sequence. With it, the remaining costs are that `peer_closed()`
reports a clean TLS close only once a read reaches it, and that on mio
KeyUpdate replies and ticket storage wait for the first read, which io_uring
already does. Of the reset fix, the `abort_connection` change is still
needed on both backends, and the receive-error change on mio; on io_uring
the receive-error change is not needed. The plaintext side of
the same losses is RINGLINE-58.

Not chosen: if the owner did not want the extra close-path request, the second choice
is the status quo plus the reset fix on both backends, and documenting L5's
TLS half: mio reads with no reader up to `recv_accumulator_max`, and
io_uring does so after the FIN.

## RINGLINE-16: F9, F11, L11 and D21 (2026-12-07)

L11 was decided by the owner: a connected UDP socket on io_uring receives
through the multishot `recvmsg` path unconnected sockets use, with `UDP_GRO`
left on. `OpTag::RecvUdp`, `handle_recv_udp`,
`Ring::submit_multishot_recv_udp` and `sqe::Op::RecvMulti` are removed;
`handle_recv_msg_udp` handles every socket. The send side is unchanged: a
send to the connected peer without GSO still uses `SendUdp`
(`use_send_fast_path`). That closes F9's three cases on io_uring with one
mechanism: the `UDP_GRO` control message gives the segment size, `MSG_TRUNC`
drops a truncated datagram (U3b, as on an unconnected socket), and an empty
datagram completes with the header length and is queued. The peer address
comes from the `recvmsg` name, which the kernel fills for a connected socket
too. The `udp_connect_peers` and `bind_udp_connected` rustdocs no longer
claim a 4 µs saving, which was measured for the receive and send opcodes
together; the saving left on the send side alone was not measured. The cost
of the change is the per-datagram header parse the connected path skipped;
it was not measured either.

F11 and D21: `PendingUdpDatagram::for_each_segment` is replaced by
`take_segments(max, f)`, which starts at `consumed`, stops after `max`
datagrams and advances `consumed`. `recv_batch` and `recv_batch_timed` pass
what is left of `max`, so `max` counts datagrams, a GRO entry that `max` ends
inside goes back to the front of the queue holding its buffer, and the
return value equals the number of callbacks. This changes the behaviour to
match the rustdoc's promise ("up to `max` times — once per queued
datagram"), rather than the rustdoc to match the old loop; the rustdoc now
also says that a GRO receive holds several datagrams and that each counts.

Tests (`ringline/tests/udp.rs`): `udp_gro_splits_a_coalesced_datagram`, no
longer ignored on io_uring; `udp_connected_drops_a_truncated_datagram`;
`udp_recv_batch_after_recv_from_hands_out_each_gro_segment_once` (`recv_from`
then `recv_batch(2, ..)` twice on a four-segment GSO send, which the audit
had not run on a live socket). `udp_connected_receives_a_zero_length_datagram`
was already passing: `handle_recv_udp` queued an empty datagram before this
change.
Unit tests: `take_segments_*` in `runtime/mod.rs`,
`a_connected_udp_socket_rearms_a_multishot_recvmsg` in the io_uring event
loop.

Linux, one run of a8d66657 applied to 880a074f (Debian 13, kernel
6.12.116, SystemsLab experiment 01a25270-464e-710e-14fe-5057b8c1eb13, spec
`experiments/udp-connected-gro-verify.toml`): clippy `-D warnings` clean on
io_uring and force-mio; `tests/udp.rs` 44 passed on io_uring and 43 on
force-mio; the lib's `udp`, `take_segments` and `engine` tests pass. With
the fix reverted (`ringline/src` restored, the new tests kept), all three
integration tests above fail on io_uring: the GSO send arrived as one
300-byte datagram, the truncated datagram as 256 bytes before `small`, and
`recv_batch` handed out `a` again and ran four callbacks for one returned
count. On force-mio only the `recv_batch` test fails, with the same
events; the truncation test is skipped there (`UdpRecvBufferRing` is false).

Linux, one run of the branch rebased onto c720d331 (5d77dc99 applied to
c720d331; Debian 13, kernel 6.12.116,
SystemsLab experiment 01a252f1-f50e-7101-c3c5-38e4647a4c8c): clippy
`-D warnings` clean on io_uring and force-mio; `tests/udp.rs` 44 passed on
io_uring and 43 on force-mio; the full ringline lib suite 1189 passed (2
ignored) on io_uring and 902 passed (1 ignored) on force-mio. With the fix
reverted, the same three tests fail on io_uring and only the `recv_batch`
test fails on force-mio, as in the first run.

Consequences recorded from the review, not measured:

- A connected socket's buffer now holds the 144-byte header and address
  region (176 with GRO), so its largest datagram is `buffer_size` minus
  that, as on an unconnected socket; it was `buffer_size`. The connected UDP
  benchmark clients (`udp.rs`, `udp_remote.rs`) size buffers at
  `(msg_size + 4096).min(65535)`, and their unconnected servers at least
  that; above 65391 bytes the server already dropped the datagram before
  this change.
- The source address `recv_from` reports on a connected io_uring socket is
  the kernel's `msg_name`, as on mio, not `connected_peer`. They differ for a
  socket connected to an unspecified address.
- `ringline-benchmarks`' HTTP/3 benchmark turns on `udp_gro` for messages
  of 4096 bytes or more and calls `recv_batch_timed(8, ..)`, so a coalesced
  receive of many segments now takes several passes of its loop instead of
  one. Compare that benchmark across this change before quoting numbers
  from it.
- M7 in `experiments/udp-rearm-errno-verify.toml` and M1 in
  `udp-zero-length-verify.toml` address `handle_recv_udp`, which is removed.
  M3 in `completion-results-verify.toml` addresses `handle_recv_msg_udp` but
  anchors its sed range on a comment naming `handle_recv_udp`, which this
  change rewrote. Run against a ref at or after this change, M7 and M3
  report `APPLIED_NOTHING`, M1 reports `CHANGED_OTHER_THAN_ONE_LINE`, and M2
  of `udp-zero-length-verify`, which runs only after M1 applies, does not
  run; the other mutations still apply. With the patch each spec was written
  for, all of them apply.

## RINGLINE-48: keeping UDP send order on io_uring (2026-12-07)

Decision (owner, 2026-12-07): keep as-is; `udp_send_slots(1)` is
documented in the `send_to` rustdoc.

Evaluates L14's options after RINGLINE-18 measured the reordering: a
per-socket queue, `IOSQE_IO_LINK` chains, or leaving it as documented.
Branch `task/ringline-48` from `main` at 880a074f. Everything was built and
run on Linux through SystemsLab context
01a25259-2cd7-70d7-3339-4c19263429b6 (debian-13-6.12, kernel
6.12.116+deb13-amd64; debian-13-7.1, kernel 7.1.13+deb13-amd64). No
behaviour of `main` changed. The prototype was in the branch history at
d9efe2e9 (off unless `RINGLINE_UDP_ORDERED` is set) and was removed from the
driver before merge; it is not proposed for merge as written. Each
experiment applied `git diff 880a074f..<commit>` to 880a074f: 01a2526d
applied 102ed8e6, 01a25274 applied f4549af6 and 01a2527f applied bfc88d06.
The driver code at those three commits is identical to d9efe2e9's; to rerun
them, use d9efe2e9, which the tag `ringline-48-prototype` on
brayniac/ringline keeps reachable. 01a25262 applied an earlier commit of the
branch with only the queue and link-chain modes.

### What was observed

ringline pushes each UDP send with `msg_flags` 0 (`Ring::submit_sendmsg`,
`submit_send_udp`), so the send does not carry `MSG_DONTWAIT`. send(2)
documents `EAGAIN` for a send that would block on a full send buffer. The
in-kernel mechanism by which io_uring retries such a send, and why the two
kernels differ below, was not established; this section reports only what
was counted.

The counts come from a bpftrace script, not kept in the tree, that
recorded each datagram's sequence number and whether its send attempt
returned `-EAGAIN`, plus the `io_uring:io_uring_poll_arm` tracepoint
(opcode 9, sendmsg); its output is recorded here. A datagram that leaves the send path
numbered below the highest already sent is a sent-order inversion. Each
inversion is classified by whether the overtaken ("late") datagram, and the
one holding the highest number ("leader"), had a refused attempt first.
The probes slow the sender below 2 Gbit/s, so the traced runs use
`tbf rate 500mbit`; one run of 200,000 datagrams per row, trace-only
experiments 01a25274-7659-71d5-1251-f2471c16cf32 (6.12) and
01a25274-76cb-713c-20ff-23f37f56f669 (7.1).

| Kernel, case, mode | `-EAGAIN` attempts | poll arms | sent-order inversions | late refused, leader refused | late refused, leader fresh | late fresh | receiver inversions |
|---|---|---|---|---|---|---|---|
| 6.12 pinned, as-is | 560,566 | 560,566 | 168,758 | 168,758 | 0 | 0 | 168,758 |
| 6.12 unpinned, as-is | 556,968 | 556,968 | 169,085 | 169,085 | 0 | 0 | 169,085 |
| 7.1 pinned, as-is | 593,306 | 593,306 | 143,176 | 0 | 143,176 | 0 | 143,176 |
| 7.1 unpinned, as-is | 570,522 | 570,522 | 139,918 | 127 | 139,791 | 0 | 139,918 |
| 6.12 unpinned, queue | 1,418,196 | 2 | 173,856 | 0 | 173,856 | 0 | 173,856 |
| 7.1 unpinned, queue | 1,610,320 | 5 | 176,217 | 0 | 176,217 | 0 | 176,217 |
| 6.12 unpinned, link chains | 24,018 | 2 | 0 | 0 | 0 | 0 | 0 |
| 7.1 unpinned, link chains | 26,265 | 6 | 0 | 0 | 0 | 0 | 0 |
| 6.12 unpinned, adaptive | 24,335 | 2 | 62 | 0 | 62 | 0 | 62 |
| 7.1 unpinned, adaptive | 26,772 | 3 | 59 | 0 | 59 | 0 | 59 |

What the trace shows:

- As-is, every `-EAGAIN` attempt was followed by a poll arm, and every
  inversion has a late datagram that had been refused. No datagram sent on
  its first attempt was ever overtaken.
- The receiver's inversion count equals the sent-order count in every row.
  All of the reordering in these runs happens before the datagram leaves
  the send path, none in the qdisc or on receive.
- The two kernels differ in which datagram overtakes. On 6.12 the leader
  had also been refused; on 7.1 the leader went out on its first attempt.
  I do not know why the kernels split this way.
- RINGLINE-18 inferred the mechanism as "io_uring retrying an EAGAIN send
  from its poll wakeup while newer SQEs find room". The 7.1 counts fit
  that. On 6.12 the datagram that overtakes had itself been refused first.

### Prototypes

At d9efe2e9, in `ringline/src/backend/uring/` (`UdpSendOrder` in
`driver.rs`, `note_ordered_udp_completion` in `event_loop.rs`), selected by
`RINGLINE_UDP_ORDERED` at driver construction:

- Mode 1, queue: sends carry `MSG_DONTWAIT` (send(2): fail with `EAGAIN`
  rather than block), and the trace shows io_uring then completing them
  with `-EAGAIN` instead of arming a poll (2 and 5 poll arms against 1.4
  and 1.6 million refused attempts). From the first `-EAGAIN` the socket
  is blocked: `send_to` holds new sends in ringline; once every earlier send has
  completed, the oldest waiting send is pushed alone without
  `MSG_DONTWAIT` (the head, which waits in the kernel for room), and when
  it completes the rest are pushed in order. Waiting sends are kept in
  `send_to` order by a per-slot sequence number.
- Mode 2, queue and link chains: as mode 1, but the waiting sends are
  pushed as one `IOSQE_IO_LINK` chain (last entry unlinked), so a send's
  `-EAGAIN` completes the rest of its chain with `-ECANCELED` and those go
  back to the queue in order. A socket has at most one chain or head in the
  kernel, and `send_to` holds every send made while one is.
- Mode 3, adaptive: mode 1 until a send gets `-EAGAIN`, then mode 2 until
  8 chains in a row (`UDP_CLEAN_CHAINS`) complete without one.

Unit tests for each mode are in `event_loop.rs` at d9efe2e9
(`ordered_udp_sends_wait_in_order_after_eagain`,
`linked_ordered_udp_sends_requeue_a_cancelled_chain_in_order`,
`adaptive_ordered_udp_sends_link_after_eagain`,
`shutdown_releases_held_ordered_udp_sends`). Every experiment ran
`cargo clippy -p ringline --all-targets -D warnings` and the lib's `udp`
unit tests on io_uring before measuring; both passed on both kernels.

Not covered by the prototype: a push refused partway through a chain splits
it at the engine's submit-to-make-room, after which the two parts are not
ordered against each other; mode 3's threshold of 8 was not tuned.

### Measurements

`experiments/udp-send-order-ab.toml` runs `tests/udp_send_order.rs`
(release build; RINGLINE-18 used a debug build, so its percentages are not
comparable) with 200,000 numbered 1,200-byte datagrams, 256 send slots.
Each round runs as-is, queue, as-is again (the A-vs-A floor), link chains
and adaptive in that order, then a blocking std sender in the tbf cases;
6 rounds per case. Cases: no qdisc and `tbf rate 2gbit burst 64kb limit
8mb` on lo, each unpinned and under `taskset -c 0`. Share is inversions
over datagrams received. send ms is the sender's time from first to last
`send_to`; krate/s is datagrams received per second of the receiver's span.
Both are means of 6 runs with the range in brackets. The logs of 01a2526d
and 01a2527f also hold one traced run per tbf case at 500 Mbit/s, without
`run=`; it is not in these means.

6.12, experiment 01a2526d-e1fc-7146-b088-582c928d259f:

| Case | Mode | Received | Inversions | Share | Max displacement | send ms | krate/s |
|---|---|---|---|---|---|---|---|
| no qdisc | as-is | 1,200,000 | 0 | 0 | 0 | 543.0 [525.5–560.0] | 368.5 [357.1–380.5] |
| no qdisc | as-is again | 1,200,000 | 0 | 0 | 0 | 547.9 [520.9–582.9] | 365.4 [343.0–383.8] |
| no qdisc | queue | 1,200,000 | 0 | 0 | 0 | 547.2 [518.8–569.5] | 365.9 [351.1–385.4] |
| no qdisc | link chains | 1,200,000 | 0 | 0 | 0 | 755.7 [748.2–764.5] | 264.3 [261.3–267.0] |
| no qdisc | adaptive | 1,200,000 | 0 | 0 | 0 | 531.3 [524.7–552.7] | 376.4 [361.8–381.1] |
| no qdisc, pinned | as-is | 537,433 | 0 | 0 | 0 | 776.1 [773.0–785.1] | 115.7 [115.2–116.6] |
| no qdisc, pinned | as-is again | 538,764 | 0 | 0 | 0 | 777.4 [774.6–780.4] | 115.8 [114.7–117.2] |
| no qdisc, pinned | queue | 539,365 | 0 | 0 | 0 | 775.1 [772.5–777.5] | 116.3 [115.4–117.6] |
| no qdisc, pinned | link chains | 770,507 | 0 | 0 | 0 | 1162.8 [1154.1–1168.4] | 110.5 [109.2–111.3] |
| no qdisc, pinned | adaptive | 538,460 | 0 | 0 | 0 | 775.4 [774.2–777.3] | 116.0 [115.4–117.1] |
| tbf | as-is | 1,200,000 | 79,448 | 6.62% | 2,844 | 992.7 | 201.3 |
| tbf | as-is again | 1,200,000 | 59,148 | 4.93% | 2,388 | 993.0 | 201.3 |
| tbf | queue | 1,200,000 | 62,494 | 5.21% | 336 | 992.7 | 201.3 |
| tbf | link chains | 1,200,000 | 1 | 0.00% | 2 | 992.3 | 201.3 |
| tbf | adaptive | 1,200,000 | 9,690 | 0.81% | 216 | 993.4 | 201.2 |
| tbf | std | 1,200,000 | 7 | 0.00% | 4 | 993.6 | 201.3 |
| tbf, pinned | as-is | 874,939 | 280,618 | 32.07% | 1,905 | 1084.2 [1079.4–1092.9] | 134.6 [132.0–136.6] |
| tbf, pinned | as-is again | 873,942 | 282,036 | 32.27% | 951 | 1084.4 [1077.7–1093.9] | 134.4 [131.7–136.8] |
| tbf, pinned | queue | 843,131 | 138,516 | 16.43% | 406 | 1107.5 [1102.1–1116.1] | 127.0 [124.6–128.7] |
| tbf, pinned | link chains | 882,081 | 2 | 0.00% | 3 | 1360.3 [1349.4–1368.9] | 108.2 [107.3–109.4] |
| tbf, pinned | adaptive | 871,896 | 10,789 | 1.24% | 229 | 1280.2 [1273.8–1285.8] | 113.5 [112.2–114.5] |
| tbf, pinned | std | 1,079,831 | 0 | 0 | 0 | 1222.9 [1207.8–1239.0] | 147.2 [146.1–148.2] |

7.1, experiment 01a2526d-e2aa-717a-9b6c-f0ac50ab8893:

| Case | Mode | Received | Inversions | Share | Max displacement | send ms | krate/s |
|---|---|---|---|---|---|---|---|
| no qdisc | as-is | 1,200,000 | 0 | 0 | 0 | 676.0 [672.2–679.2] | 295.8 [294.4–297.4] |
| no qdisc | as-is again | 1,200,000 | 0 | 0 | 0 | 674.8 [669.2–682.8] | 296.3 [292.8–298.8] |
| no qdisc | queue | 1,200,000 | 0 | 0 | 0 | 678.0 [669.5–685.9] | 294.9 [291.5–298.6] |
| no qdisc | link chains | 1,200,000 | 0 | 0 | 0 | 767.0 [761.4–772.4] | 260.4 [258.6–262.4] |
| no qdisc | adaptive | 1,200,000 | 0 | 0 | 0 | 681.9 [677.4–686.8] | 293.2 [291.1–295.2] |
| no qdisc, pinned | as-is | 1,200,000 | 0 | 0 | 0 | 570.4 [568.3–573.9] | 350.7 [348.5–351.9] |
| no qdisc, pinned | as-is again | 1,200,000 | 0 | 0 | 0 | 569.8 [566.9–573.9] | 351.1 [348.5–352.9] |
| no qdisc, pinned | queue | 1,200,000 | 0 | 0 | 0 | 570.8 [564.3–575.6] | 350.4 [347.5–354.5] |
| no qdisc, pinned | link chains | 1,200,000 | 0 | 0 | 0 | 1444.3 [1428.1–1469.7] | 138.3 [135.9–139.9] |
| no qdisc, pinned | adaptive | 1,200,000 | 0 | 0 | 0 | 568.4 [565.5–571.7] | 351.9 [349.9–353.7] |
| tbf | as-is | 1,200,000 | 113,652 | 9.47% | 5,309 | 992.6 | 201.3 |
| tbf | as-is again | 1,200,000 | 162,429 | 13.54% | 6,067 | 992.4 | 201.3 |
| tbf | queue | 1,200,000 | 136,577 | 11.38% | 359 | 992.8 | 201.3 |
| tbf | link chains | 1,200,000 | 0 | 0 | 0 | 992.7 | 201.2 |
| tbf | adaptive | 1,200,000 | 13,780 | 1.15% | 225 | 992.6 | 201.3 |
| tbf | std | 1,200,000 | 2 | 0.00% | 4 | 993.4 | 201.3 |
| tbf, pinned | as-is | 1,200,000 | 180,660 | 15.05% | 5,221 | 992.7 | 201.3 |
| tbf, pinned | as-is again | 1,200,000 | 183,371 | 15.28% | 5,205 | 992.8 | 201.3 |
| tbf, pinned | queue | 1,200,000 | 247,216 | 20.60% | 376 | 993.0 | 201.3 |
| tbf, pinned | link chains | 1,200,000 | 0 | 0 | 0 | 1546.4 [1542.0–1549.0] | 129.2 [129.0–129.6] |
| tbf, pinned | adaptive | 1,200,000 | 17,265 | 1.44% | 232 | 1450.8 [1446.2–1458.3] | 137.7 [137.0–138.2] |
| tbf, pinned | std | 1,200,000 | 1 | 0.00% | 2 | 1341.3 [1331.3–1357.4] | 149.1 [147.3–150.2] |

An earlier experiment with as-is, queue and link chains only
(01a25262-092f-717b-dbc6-8d4db95bce3d on 6.12,
01a25262-09be-7134-ad08-562fb9499e83 on 7.1) gave the same picture: link chains 1 inversion on 6.12 and 0 on
7.1 with tbf, queue 3.8% and 10.7% unpinned with tbf, and link-chain send
times within 1% of these.

Reading the tables:

- A-vs-A floor: no qdisc, as-is runs agree within 1% on send ms
  (543.0/547.9, 676.0/674.8). Inversion counts under tbf vary much more
  between the two as-is sets: 6.62% against 4.93% on 6.12, 9.47% against
  13.54% on 7.1. A difference in inversion share smaller than about 4
  points, unpinned, is inside the floor.
- Queue alone does not keep order. It caps the displacement near the 256
  slots (336–406 against 951–6,067), and changes the share by less than the
  floor unpinned; pinned it halves the share on 6.12 and raises it from 15%
  to 21% on 7.1. In the unpinned trace runs every remaining inversion is a
  refused datagram overtaken by a later one that went out on its first attempt.
- Link chains keep order: 3 inversions in 8.9 million datagrams received
  across both kernels and all four cases, the std sender's level (10 in
  4.7 million).
  The cost, when the send buffer never fills: sender time +39% on 6.12 and
  +13% on 7.1 unpinned, +50% on 6.12 and +153% on 7.1 pinned. With a full
  buffer and pinned, receive rate falls 20% (6.12) and 36% (7.1) against
  as-is; on 7.1 it no longer reaches the 2 Gbit/s tbf rate. The cost comes
  from one chain per socket in flight, which also wakes the sending task
  once per freed slot (the `waits` count rises from 781 to about 198,000
  per run with no qdisc). Where in the chain the time goes was not
  measured.
- Adaptive is within the 1% A-vs-A floor of as-is in all four no-qdisc
  rows. With a full buffer it cuts the share about tenfold (to 0.8–1.4%),
  and caps displacement near 230. In the trace every remaining inversion is a refused datagram overtaken by one
  sent on its first attempt; I take these to be the batch in flight at
  each switch from unlinked to linked, which was not traced directly. Pinned with a full buffer, receive
  rate falls 16% (6.12) and 32% (7.1).

One send slot, as-is driver: `udp_send_slots(1)` (`UDP_SEND_ORDER_SLOTS=1`
in the test) leaves one send in the kernel at a time, so the next is pushed
only after the previous completed. Rounds of as-is, one slot, as-is again,
6 rounds, experiments 01a2527f-fe96-71a8-7346-1902e004c99d (6.12) and
01a2527f-ff2e-7139-a891-1f19fa770eef (7.1):

| Kernel | Case | as-is send ms | as-is again send ms | one slot send ms | one slot inversions | as-is krate/s | one slot krate/s |
|---|---|---|---|---|---|---|---|
| 6.12 | no qdisc | 546.9 | 541.1 | 760.3 | 0 | 365.7 | 263.0 |
| 6.12 | no qdisc, pinned | 784.2 | 785.7 | 1196.7 | 0 | 115.2 | 111.3 |
| 6.12 | tbf | 992.7 | 992.7 | 993.8 | 3 in 1.2 M | 201.3 | 201.2 |
| 6.12 | tbf, pinned | 1086.2 | 1086.6 | 1387.5 | 0 | 133.7 | 109.6 |
| 7.1 | no qdisc | 668.0 | 673.0 | 765.8 | 0 | 299.4 | 261.2 |
| 7.1 | no qdisc, pinned | 563.2 | 562.8 | 1453.0 | 0 | 355.1 | 137.7 |
| 7.1 | tbf | 993.0 | 993.0 | 996.8 | 6 in 1.2 M | 201.3 | 200.6 |
| 7.1 | tbf, pinned | 992.4 | 992.9 | 1551.3 | 0 | 201.3 | 129.0 |

One slot kept order (the std sender showed 1 and 4 inversions in the same
tbf runs) at the same cost as link chains, within 3% on every row: 760.3
against 755.7 ms, 1196.7 against 1162.8, 1453.0 against 1444.3, 1551.3
against 1546.4, and 129.0 against 129.2 krate/s. In this one-sender test
the link-chain prototype gains nothing over a setting that already exists.
The as-is inversion shares in these runs (3.2%/2.2% on 6.12, 4.6%/5.8% on
7.1, unpinned) are lower than in 01a2526d, which again puts the unpinned
run-to-run spread at several points.

### #1063's resend

`handle_send_msg_udp` sends a datagram again, once, when its send to the
connected peer completed with an earlier datagram's `ECONNREFUSED`. As-is,
the resend is pushed when the completion is handled, behind every send made
since, so it can arrive after them. In modes 1 to 3 the resend goes back to
the queue in its `send_to` place and blocks the socket like an `-EAGAIN`,
so it is pushed before sends made after it. In mode 1 a later send of the
same batch may already have been issued, so it is still overtaken. In
mode 2 the `ECONNREFUSED` breaks the chain, the rest come back with
`-ECANCELED`, and the order is kept. No run here used an unreachable peer;
this is from reading the prototype.

### Recommendation and decision

Recommended, and accepted by the owner on 2026-12-07: keep as-is, with the
"Ordering" section RINGLINE-18 added to the `send_to` rustdoc. Do not merge
the queue (mode 1): it does not keep order and on 7.1 pinned made it worse.

Reasons. UDP promises no order, and the reordering appears only while the
socket's send buffer is full, that is, while the application sends faster
than the path drains. The option that keeps order, link chains, costs 13%
to 153% of sender time when the buffer never fills, which is the common
case, so it cannot be the default; and in this test it cost the same as
`udp_send_slots(1)`, which keeps order with no driver change. Adaptive
removes the cost when the buffer never fills but still reorders about 1% of
datagrams with displacement in the hundreds, so it cannot be documented as
ordered, and it still costs 16 to 32% under a full buffer pinned.

The proposal also had two rustdoc additions. The owner accepted the first:
the `send_to` rustdoc's "Ordering" section now says that
`udp_send_slots(1)` keeps a socket's sends in call order on io_uring, with
the one-slot cost measured above against 256 slots (the default of 64 was
not measured): 14% to 158% more sender time with no qdisc (one-slot send
ms against the mean of the two as-is sets, 7.1 unpinned to 7.1 pinned), and
18% (6.12) to 36% (7.1) lower receive rate with tbf, pinned (krate/s
against the first as-is set). The second, that pacing below the path's rate avoids the
full buffer that causes the reordering, was not part of the decision and
was not added.

If ordering in the driver is wanted later, link chains (mode 2) are
the option that delivered it, as a per-socket opt-in, off by default, with
the chain-splitting case above handled. Before choosing it over one slot,
measure a workload where several tasks send on one socket, where one slot
would make them queue for `send_ready` and a chain would not.

Not measured: a real NIC (all runs used loopback with tbf), more than one
socket per worker, GSO sends, and connected sockets (the `Send` fast path;
the test socket is unconnected and uses `SendMsg`).

## RINGLINE-28: ConnStream errors, receive error kept, with_datagram send (2026-12-07)

Owner decisions of 2026-12-07 on L1, L7 and L15, with D3.

- L1: `ConnStream::poll_read` and `poll_fill_buf` take the receive error
  (`Executor::take_recv_error`) when nothing is buffered and the receive has
  finished, so a reset reads `Err(ConnectionReset)` and a FIN reads
  `Ok(0)`. The error is delivered once; later reads give `Ok(0)`. A stream
  polled after its connection's slot was released (the generation no longer
  matches) takes the error recorded for its own generation before reporting
  EOF, as `WithDataResultFuture` does; it never reads the slot's new
  occupant. `poll_flush` waits on the `SendCompletion` of the last
  `poll_write` (sends on a connection complete in order). Tests in
  `tests/stream_echo.rs`: `stream_poll_read_returns_reset_error`,
  `stream_poll_fill_buf_returns_reset_error`,
  `stream_read_after_close_returns_reset_error` and
  `stream_fill_buf_after_close_returns_reset_error` (the stream is moved
  into a standalone task that reads once the connection's slot has been
  released, `is_recv_direct` false; a mutation that reverts only the
  stale-generation branches fails both),
  `stream_flush_waits_for_queued_sends` (3.2 MB written to a client whose
  `SO_RCVBUF` is set to 8192 before connecting, and which does not read for
  500 ms). The tests make no `wait_for_server` probe, so the test's
  connection is the only one the handler sees.
- D3: the module doc has an "Errors and flush" section.
- L7: `fail_recv` keeps the first error for a generation. The owner's
  wording was "keeps the first stored error"; a later error for a different
  generation still replaces it, because a new connection on a reused slot
  would otherwise read `Ok(0)` for its own reset. Tests:
  `fail_recv_keeps_first_error_for_a_generation` (fails with the fix
  reverted) and `fail_recv_newer_generation_replaces_older_error`. No
  integration test observes L7: no path found records two errors for one
  generation before a reader takes the first.
- L15: `udp_send_to_inside_with_datagram_echoes_intact` sends the
  callback's own slice twice from inside `with_datagram` through a split
  `UdpSendHalf` and checks the bytes are unchanged and the peer receives
  both copies intact. The slice is the popped entry's `Vec` on mio and a
  provided-ring buffer returned only after the callback (`ReleaseUdpBuf`)
  on io_uring; `udp_send` copies into a send pool slot. So the receive
  buffer is not written, and the `io.rs` recommendation stays. Whether the
  second `&mut ActiveDriver` the nested `with_state` makes is sound under
  Rust's aliasing rules is not settled (Miri cannot set up a ring).

Mutation runs, mio on macOS: reverting the read fix (all four
`take_recv_error` calls in `stream.rs`) fails the four reset tests and
nothing else among the RINGLINE-28 tests; reverting the flush fix fails
`stream_flush_waits_for_queued_sends`; reverting L7 fails
`fail_recv_keeps_first_error_for_a_generation`. Reverting only the
stale-generation change fails the two `after_close` tests.

io_uring (Linux 6.12, debian-13-6.12 VM, `experiments/conn-stream-errors-linux.toml`):
SystemsLab experiment 01a25338-4ac3-7163-331e-504da8e1c7ce, kernel
6.12.116, rustc 1.100.1, the branch diff applied to c720d331. With the fixes:
`tests/stream_echo.rs` 12 passed, `tests/udp.rs` 42 passed and 1 ignored
(`udp_gro_splits_a_coalesced_datagram`, io_uring only), the lib tests
`fail_recv*`, `conn_stream_size` and `a_stored_reset_error*` 5 passed,
`cargo clippy -p ringline --all-targets -D warnings` clean, and the two
integration files with `--features force-mio` 12 and 42 passed. Mutations,
each a test failure at its assertion: the read revert failed the four
reset tests, the flush revert failed `stream_flush_waits_for_queued_sends`,
the L7 revert failed `fail_recv_keeps_first_error_for_a_generation`.
Experiment 01a25362-61d9-7178-c70b-e7a53afdf57f ran the spec on the pushed
branch at d5652970, after the after-close tests were changed to wait for
the slot's release: every base step passed, and the read, stale, flush and
L7 mutations each failed at their assertions (the stale revert failed the
two `after_close` tests with `Ok(0)`). An earlier run, 01a25317-d019-71b5-10cb-4eb725548309, tested nothing (nextest
was not installed, and a pipe took clippy's exit status).

## RINGLINE-57: TLS receive only for a reader (owner decisions, 2026-12-08)

The design is in the RINGLINE-27 section above. These two decisions were
made on 2026-12-08 while reviewing RINGLINE-57.

> **Owner decision (2026-12-08): no close drain at worker exit.** A TLS connection still open when its worker exits is closed without the close drain. Worker exit already cancels every in-flight request on the connection, sends included, so unsent data is discarded on purpose, and a drain would add work inside the 10 s shutdown bound. A connection whose task has finished closes through the normal path, which drains.

> **Owner decision (2026-12-08): no mio abort drain for the poll selector.** Under mio's poll selector (Hermit without `ringkern-backend`), a send that reaches a reset before a read does closes the connection with unread TLS records never decrypted. Main before RINGLINE-57 lost that plaintext too. This stays a documented exception; revisit if RINGLINE-60's fix reads the socket before the send-error close on mio.

## RINGLINE-31: Unix socket paths and abstract names (owner decision, 2026-12-08)

RINGLINE-31 made Unix socket paths match `std` and added the abstract-name
APIs (`bind_unix_abstract`; #1085).

> **Owner decision (2026-12-08): `bound_addrs` stays TCP-only.** `Runtime::bound_addr`/`bound_addrs` return `std::net::SocketAddr` and do not report Unix listeners. A Unix listener's caller chose its path, and `bind_unix_abstract` takes an explicit name. Revisit only if autobind is added, with a separate `bound_unix_addrs`.

## RINGLINE-61: no Linux kernel source (owner rule 2026-12-07, decisions 2026-12-08)

> **Owner rule (2026-12-07): nobody working on ringline reads Linux kernel source.** Kernel behaviour is established by running it, or taken from what a man page or other kernel documentation states.

> **Owner decision (2026-12-08): source-derived prose goes.** Existing text that names kernel internals or states a mechanism read from kernel source is replaced with the observed or documented behaviour. In journals and design docs, a claim that cannot be replaced is kept and marked "(from reading kernel source before the owner's 2026-12-07 rule; not verified by measurement)". Code comments and rustdoc carry no marker; they state observed or documented behaviour, or point to the doc that holds the marked claim.

> **Owner decision (2026-12-08): two reference docs may carry the marker.** `docs/fixed-buffer-sends.md` and `docs/recv-kernel-errata.md` describe kernel behaviour, and their marked claims stay beside the measurements they explain.

> **Owner decision (2026-12-08): observed symbols stay.** A kernel symbol that a profiler or tracer recorded in a named run is a measurement and stays, cited with that run. A description of what the function does, taken from source, does not.
