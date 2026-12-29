# Syscalls and copies, counted

[Why consider io_uring?](io-uring-primer.md) presents an analytical model of
application syscall crossings — `2R + ceil(R/B)` for level-triggered epoll,
`3R + ceil(R/B)` for an edge-triggered drain, `ceil(R/B)` for batched io_uring
with multishot receive — and is careful to label it a model, not a performance
result. This page grounds that model in ringline specifically: it walks the two
backends' event loops and counts what actually crosses the kernel boundary per
request, counts the data copies on the same paths, and closes with a measured
data point.

Every count below is tied to the code that produces it, so it can be re-checked
when the code changes. What the counts deliberately ignore: kernel-side CPU
(io_uring moves work into task_work and ring processing rather than
eliminating it), page faults, and cache/TLB effects. Fewer syscalls is a
mechanism, not a verdict — the measured section is what connects the counts to
throughput.

## At a glance: one request-response exchange

What each backend pays in kernel crossings to serve a single request, counted
from the event loops (details and code references in the two sections that
follow):

| Step | epoll loop (mio backend on `MioBackend`) | io_uring loop |
|---|---|---|
| Learn the request arrived | share of one `epoll_wait` | share of one `io_uring_enter` — the CQE is already in the completion ring when it returns |
| Read the request bytes | 1 `recv()`, and on an idle connection 1 more that returns `EAGAIN` (see below) | **0** — the recv CQE *delivers a filled buffer*; no read call exists |
| Send the response | 1 `sendmsg()` (`writev()` off Linux and Android) | **0 dedicated** — a send SQE rides the iteration's shared enter |
| Confirm the send completed | (its return value) | **0** — send CQE, drained in the same iteration |
| Arm/fire a timeout | folded into the `epoll_wait` timeout | **0** — folded into the `io_uring_enter` timeout |
| **Total, idle connection** | **~4 syscalls, every request** | **~2 enters** |
| **Total, under load** | ~2 per request — the reads and writes never amortize, only the `epoll_wait` does | **(1–3 enters) ÷ requests in the batch** — *every* step amortizes |

That last row is the whole argument. In the epoll loop, only the wait is
shared; each request still owns its read and write, so the floor is ~2
syscalls per request no matter the load. In the io_uring loop *no step owns a
syscall* — requests ride the ring as SQEs and CQEs, and the per-iteration
enters divide across everything serviced that iteration. Load makes the
io_uring loop *cheaper* per request while the epoll loop stays flat:

| Pipeline depth (measured, sweep below) | io_uring client syscalls/req | epoll client syscalls/req |
|--:|--:|--:|
| 1 | 0.80 | 6.62 |
| 8 | 0.035 | 1.23 |
| 32 | 0.021 | 0.72 |

## Syscalls per request: io_uring backend

The worker loop is `AsyncEventLoop::run()` in
`ringline/src/backend/uring/event_loop.rs`. The ring is created with
`single_issuer` and, unless SQPOLL is enabled, `coop_taskrun` and
`defer_taskrun`, with registered file descriptors — connections are referenced
as `Fixed(conn_index)` slots, so no per-operation fd table lookups
(`engine/uring.rs`).

One loop iteration makes one to three `io_uring_enter` calls, plus at
most one between each pair of tasks it polls once 64 KiB of TLS records have
been sealed since the pass began or since the last such flush (item 4):

1. `submit_and_wait(min_complete)` — the blocking entry. `min_complete` is 0
   when tasks are already runnable (so it only submits and returns) and 1
   otherwise (block until a CQE arrives).
2. `Ring::flush()` after the task-poll pass — a single merged
   `enter(sq_len, 0, GETEVENTS)` that both submits the SQEs the tasks just
   queued and forces `DEFER_TASKRUN` task_work delivery, so send/recv CQEs are
   drained in the same iteration instead of costing a wake-up of their own.
   **Skipped entirely when no SQEs are pending** — the syscall is not made for
   an idle flush.
3. A second `flush()` only if draining those CQEs woke more tasks whose sends
   should land before the loop blocks again.
4. A `flush()` inside the task-poll pass, before the next task is polled,
   each time the tasks polled since the pass began or since the last such
   flush have sealed `SUBMIT_AFTER_SEALED` (64 KiB) of TLS records, so the
   SQEs pushed so far are submitted instead of waiting for every ready task
   to run (`ringline/ring` `op=submit_mid_pass`;
   `docs/journal/2026-12-tls-large-reply-copy-cost.md`). Replies of a few KiB
   rarely reach it.

Everything a request needs rides inside those batched enters as SQEs and CQEs:

| Operation | Syscalls per event | Mechanism |
|---|---:|---|
| Receive a message | **0** | A plaintext connection submits a one-shot `RECV` into its accumulator when a read parks (`docs/recv-direct-design.md`): 1 SQE per completion, plus one `POLL_ADD(POLLRDHUP)` per connection, armed when it opens. When the poll fires with no receive in flight, a `MSG_PEEK` recv checks for bytes queued ahead of the end. A TLS connection submits the same one-shot `RECV`, into its TLS engine's ciphertext buffer, 1 SQE per completion, submitted by the iteration's shared enter. During the handshake it is re-armed when it completes; after it, when a read parks. It arms the same `POLL_ADD(POLLRDHUP)`, and when the poll fires a receive reads the rest of the stream; there is no peek. |
| Send a response | **0 dedicated** | `send()` pushes an `opcode::Send` SQE (`MSG_DONTWAIT`, so a short send waits for `POLLOUT` and resubmits, one more ring pass each time), and a send wider than one send-pool slot goes out as `opcode::SendMsg` SQEs of up to 32 slots each (per-slot `opcode::Send`s if the send slab is full); coalesced sends are one `opcode::SendMsg` SQE gathering several queued sends; zero-copy sends are `opcode::SendMsgZc`. All are submitted by the iteration's shared enter, or by the flush inside the task pass after 64 KiB of sealed TLS records (item 4). |
| Zero-copy notification | **0** | The "DMA done, guard can drop" signal is a second CQE on the same SQE, not a syscall. |
| Timer arm/fire | **0** | A deadline in the worker's heap. The earliest deadline, or the next tick if sooner, is the timeout of the blocking `io_uring_enter` (`IORING_ENTER_EXT_ARG`); no SQE or CQE. |
| Outbound connect | **0 dedicated** | Connect SQE. A connect timeout is a deadline that bounds the worker's wait; when it passes, an `ASYNC_CANCEL` of the connect. The connection, plaintext or TLS, then arms one `POLL_ADD(POLLRDHUP)` SQE (`docs/recv-direct-design.md`). |
| Accept | 1 per connection (2 from a `bind_fd` TCP listener, whose connections each get a `setsockopt(TCP_NODELAY)`, and 3 there with `tcp_user_timeout` set, which adds a `setsockopt(TCP_USER_TIMEOUT)`; a listener the runtime creates passes both options to its connections), plus a failing `accept4()` and a `poll` each time the backlog empties | The dedicated acceptor thread runs non-blocking `accept4()` until `EAGAIN`, then one `poll` on the listener and the stop signal, and hands the fd to a worker over a channel, waking it via eventfd write. The worker's side of that wake is an eventfd-read *SQE* — no syscall on the worker. This is one-time per connection, not per request. |

So in steady state:

```
syscalls/request ≈ enters_per_iteration (1–3) / requests_serviced_per_iteration
```

which is the primer's `ceil(R/B)` with `B` = requests per loop iteration. The
worst case is an idle server receiving one request at a time: the request's
CQE ends one `submit_and_wait`, the task queues a send, `flush()` submits it,
and the loop re-enters `submit_and_wait` — about 2 enters per request. Under
load, `B` grows naturally (every CQE that arrived while tasks were running is
drained in the same iteration) and the ratio falls toward zero. The measured
sweep below shows 0.80 syscalls/request at pipeline depth 1 falling to 0.02 at
depth 32.

With SQPOLL enabled a kernel thread consumes the SQ, so even the submission
enters disappear while it is active — paid for with a polling thread that
burns CPU including when idle. Ringline supports it but the defaults do not
enable it; none of the numbers here use it.

## Syscalls per request: mio backend

The fallback loop (`ringline/src/backend/portable/event_loop.rs`) is the
epoll-shaped design the primer models, with the mitigations a careful epoll
loop can apply. The counts below are for the loop on `MioBackend`. A
`ringline_uring_backend` build runs the same loop on `UringBackend`
(`backend/portable/uring.rs`), which submits its stream receives, sends and
connects to io_uring, and submits dirty sends and flushes the ring mid task
pass once 64 KiB of TLS records have been sealed since the pass began or
since the last such flush (`ringline/ring` `op=submit_mid_pass`); that build
is not counted here.

| Step | Syscalls | Mechanism |
|---|---:|---|
| Wait | 1 per iteration | `MioBackend::wait` (`epoll_wait`/`kevent`/`poll`) with a timeout from the next tick and the nearest timer, TLS handshake, connect or close deadline, or none. Amortizes over every ready connection in the batch. |
| Receive on a plaintext connection | 1 per parked read that finds bytes; 2 when it is armed before they arrive; 0 on Hermit when a `Hangup` has already staged them | A read that parks arms a `Recv` into the accumulator's free space (`Driver::arm_recv`). The backend makes the `recv()` in its next wait, before it blocks; on an empty socket it returns `EAGAIN`, and the backend makes it again when the socket reports readable. Pipelined requests arriving together share one `recv()`. |
| Watch an idle connection | 1 per arm, 1 per readiness; a reader that parks while it is in flight adds 1 `recv()` and 1 wait | A connection with no read parked at the end of an iteration gets a `Hangup`: a one-byte `MSG_PEEK` `recv()` when it is armed and again when the socket reports readable, so that a peer FIN or reset is seen while nothing reads (on Hermit, a plain `recv()` into a staging buffer). A read that parks while the `Hangup` is in flight gets its `Recv` when the `Hangup` completes: a `recv()` more, in a wait that does not block. |
| Receive on a TLS connection | 1 per `Recv` that finds bytes; 2 when it is armed before they arrive | A `Recv` of up to `recv_direct_region` bytes of ciphertext into the TLS engine's buffer (`crate::tls::tls_recv_arm`): armed again after each completion during the handshake, then by a read that parks or a forward, at once or when a `Hangup` reports bytes, as on a plaintext connection, and after each completion once the peer's FIN or a reset has arrived (RINGLINE-57). A `ReadClosed`, submitted when the handshake completes, reports that end even behind bytes nothing has read; `MioBackend` keeps it as a flag set by mio's read-closed or error event and makes no system call for it (not under the poll selector, which does not implement it). The graceful close of an established TLS connection whose read half is open adds one `Recv` of at most 16 KiB before its `Close`, which discards what the peer left queued. An idle TLS connection is watched with a `Hangup` (the row above). |
| Send | 1 per `Send` or `SendV` the socket takes whole; when it takes only part, 1 more for the write that returns `EAGAIN`, and the same again each time the socket reports writable until the rest is taken | A connection has at most one send operation in flight (`Driver::submit_sends`): a `Send` of the one queued entry, or a `SendV` of up to 1024 queued entries, submitted before the next wait. The backend makes the `sendmsg()` (`writev()` off Linux and Android) in that wait, before it blocks; when the socket takes only part, it writes the rest when the socket reports writable. Sends queued while one is in flight go in the next operation, after its completion. |
| Accept | 1 per connection on Linux (`accept4()`; 2 from a `bind_fd` TCP listener, whose connections each get a `setsockopt(TCP_NODELAY)`, and 3 there with `tcp_user_timeout` set, which adds a `setsockopt(TCP_USER_TIMEOUT)`), 6 on macOS with `tcp_nodelay` on (`accept()`, four `fcntl()` and that `setsockopt()`), plus a failing accept and a `poll` each time the backlog empties | Same acceptor thread, which accepts until `EAGAIN`, then one `poll`, and wakes the worker through its backend's `mio::Waker`: a `write()` to an eventfd on epoll, a `kevent()` on kqueue. The worker's wait returns; it makes no read for the wake on epoll or kqueue (mio 1.2's `Waker`), and one under mio's poll selector, which resets its eventfd. One wake covers any number of pending accepts. |

A request-response exchange on an otherwise idle plaintext connection therefore
costs 4 syscalls: the `recv()` the parked read's `Recv` makes before the request
arrives, which returns `EAGAIN`, the `epoll_wait`, the `recv()` that reads the
request and the `sendmsg()` of the response (counted from the code). That is the
primer's `3R + ceil(R/B)` shape. In `benches/echo.rs` (`ringline_echo_64b`: a
new connection per 13-byte request, `force-mio`, epoll, Linux 6.12, one strace
run per build), the workers made 2.64 `recvfrom` calls per connection, counting
the read that returns 0 at the FIN; reading on readiness made 2.00. Batching helps here too (one read
can carry many pipelined requests, one write many responses), but the floor is
different: every wake is a read and every send operation is at least one syscall, whereas
the io_uring loop's floor is the one blocking enter per iteration.

## Measured: pipeline sweep, June 2026

Cross-client corroboration from a SystemsLab run (ctx `pipeline-sweep
019ead4c`, 2026-06-09): `valkey-lab` (a ringline-based load generator, io_uring
backend) vs `valkey-benchmark` (epoll, per-op recv/send) driving the same
16-shard Valkey cluster on uniform c8g.8xlarge instances — GET workload, 8
threads, 128 connections, pipeline depth P swept 1→32. Per-op metrics from
per-variant rezolus captures.

| P | ringline lab Mreq/s | lab cyc/req | lab **syscall/req** | lab IPC | valkey-benchmark Mreq/s | bench cyc/req | bench **syscall/req** | bench IPC |
|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 | 1.10 | 22977 | **0.80** | 1.59 | 0.78 | 31901 | **6.62** | 1.50 |
| 2 | 1.80 | 13905 | 0.37 | 1.63 | 1.50 | 16778 | 3.45 | 1.49 |
| 4 | 2.80 | 8879 | 0.16 | 1.69 | 2.93 | 8546 | 1.62 | 1.40 |
| 8 | 3.90 | 6203 | 0.035 | 1.87 | 4.28 | 6223 | 1.23 | 1.29 |
| 16 | 4.70 | 5137 | 0.027 | 1.91 | 5.21 | 4262 | 0.83 | 1.22 |
| 32 | 4.90 | 4804 | **0.021** | 1.96 | 5.99 | 3400 | 0.72 | 1.21 |

What the numbers say about the counting above:

- **The syscall column matches the models.** At P=1 the epoll client pays
  6.62 syscalls/request (per-op recv and send, readiness bookkeeping, no
  coalescing); the io_uring client pays 0.80 — already below 1 because 128
  connections across 8 workers give each loop iteration a natural batch even
  without pipelining. Deeper pipelines amortize both, but the io_uring curve
  drops to ~0.02 — thirty-plus requests riding each `io_uring_enter`.
- **IPC diverges in opposite directions.** The io_uring client's IPC *rises*
  with load (1.59 → 1.96) as the loop spends more time in straight-line
  userspace batch processing; the epoll client's *falls* (1.50 → 1.21) as
  syscall entry/exit and readiness churn pollute the pipeline.
- **Syscall count is not the whole story.** At P=32 the epoll client is
  leaner per request in cycles (3400 vs 4804 cyc/req) and pushes more
  requests/s at this thread count — its per-op path is simply shorter once
  syscalls amortize, and the lab client carries cluster slot-routing and
  fire/recv accounting the benchmark doesn't. Fewer syscalls buys the most at
  low pipeline depth and high connection counts, which is exactly what the
  primer's model predicts.

**Caveat:** this is two different codebases, not a controlled backend A/B — it
corroborates the counting but doesn't isolate io_uring-vs-epoll. The
controlled experiment exists in-tree: `ringline-bench` and
`ringline-benchmarks` have a `force-mio` feature so the same code can run on
either backend on one machine.

## Copies per request

The same discipline applied to data movement. Kernel-internal copies
(socket-to-buffer on receive, buffer-to-socket on plain sends) are outside the
count; zero-copy send is the exception the ZC rows note.

### Receive path

| Step | Copies | Mechanism |
|---|---:|---|
| Kernel → TLS engine buffer (TLS, io_uring) | 0 | A one-shot `RECV` of ciphertext, armed when a read parks: into the unbuffered engine's `CiphertextBuf`, or with `tls-buffered` into a worker buffer that `read_tls` reads (the TLS receive rows). |
| Kernel → TLS engine buffer (TLS, mio) | 0 | The `recv()` `MioBackend` makes for a `Recv` of ciphertext (an `IORING_OP_RECV` in a `ringline_uring_backend` build): into the unbuffered engine's `CiphertextBuf`, or with `tls-buffered` into a worker buffer that `read_tls` reads (the TLS receive rows). On Hermit, bytes a `Hangup` read take two more copies, as in the plaintext row. |
| Kernel → `RecvAccumulator` (plaintext) | 0 | A one-shot receive into the accumulator's free space, armed when a read parks: a `RECV` on io_uring, a `recv()` `MioBackend` makes for its `Recv` (an `IORING_OP_RECV` in a `ringline_uring_backend` build). Growing the accumulator for a longer message can copy the part already received (`docs/recv-direct-design.md`). On Hermit, bytes a `Hangup` read (`MioBackend`'s staging) take two more copies: into a buffer allocated for the connection, and from it into the accumulator; the `Recv` that takes them makes no system call. |
| Accumulator → `with_data(\|&[u8]\|)` | 0 borrowed | The parser sees a borrowed slice and must copy anything it keeps. When the parser stops at an incomplete message, or `with_data` parks with nothing buffered, the accumulator moves the buffered start of the message (at most a quarter of the capacity it has grown to) to the front of its allocation (`compact_at_message_start`), so that `append` does not move most of a message longer than one `append` (a TLS record's plaintext on a TLS connection) once it reaches the end of the allocation. Bytes moved per plaintext byte over TLS: about 0.01 for 64 KiB messages answered one at a time (`tls_recv_compaction_rr`, both backends), 0.25–0.5 for pipelined 64 KiB frames on io_uring (`tls_recv_compaction`). |
| Accumulator → `with_bytes(\|Bytes\|)` | 0, + conditional | `BytesMut::freeze()` and `Bytes::slice()` are O(1) refcount operations. Copies happen later, when a remainder that `put_back` holds is made mutable again. When bytes were appended behind the remainder (TLS plaintext drained into the accumulator, for example), `unfreeze` merges them, called from `data()`, `take_frozen` or `reclaim`: if the remainder is the only reference to its allocation, it copies the `buf.len()` appended bytes, and moves the remainder too when the allocation lacks room for them and the reserve target; if another `Bytes` references the allocation (a slice the parser kept, or a forward's chunk), it copies `rem.len() + buf.len()`. With nothing appended, `detach_for_recv` calls `reclaim` before a receive: if another `Bytes` references the allocation, `reclaim` copies `rem.len()` bytes into a buffer of exactly that size (`detach_for_recv` clears the reserve target first), which `detach_for_recv` then always grows, copying them again unless it grows with `reserve` and `realloc` extends the allocation in place; otherwise `reclaim` copies nothing. `prepend`, called only on io_uring's forward error path, copies the remainder (`rem.len()`, through `unfreeze`) and then the chunk and the remainder again (`chunk.len() + rem.len()`). |
| TLS receive, unbuffered engine (default) | +1 | The receive writes ciphertext into `CiphertextBuf`. rustls decrypts in place there, and `ReadTraffic::next_record` lends the record from `CiphertextBuf` (ringline-tls 0.1.1, either TLS version); ringline copies it into the accumulator. `CiphertextBuf::make_room` also moves ciphertext: it calls `compact`, which moves the unprocessed bytes to the front of the buffer, when the tail has no room for the next receive and those bytes are no longer than the bytes processed ahead of them. Otherwise it grows the buffer. Measured on io_uring with the default 32 KiB `recv_direct_region`, at 16 KiB records and 64 KiB messages. The buffer starts at 32 KiB and had grown to 64 KiB. `compact` moved 0.25× the ciphertext received when messages were answered one at a time and 0.17–0.29× when pipelined. `tls_recv_compaction*` do not cover these figures. In a `bench-server --tls` echo on io_uring, at 64 KiB messages (256 connections, 30,000 messages/s) and 1 MiB messages (64 connections, 2,000 messages/s), samples with `make_room` on the stack, mostly its memmove, were about 0.7% of the server process's on-CPU samples (user and kernel). On mio the cost is not measured. Neither backend is measured at 1 KiB records. |
| TLS receive, buffered engine (`tls-buffered`) | +3 | Ciphertext is copied into rustls' deframer buffer (`read_tls`); rustls decrypts in place and copies each record's plaintext into a new `Vec` (`take_received_plaintext`, one allocation per record); `drain_tls_plaintext` copies it into the accumulator. `DeframerVecBuffer::discard` also memmoves the ciphertext behind each processed record: measured 0.12× the payload at 16 KiB records, 2.3× at 1 KiB. |

`with_data` vs `with_bytes` is the single biggest receive-side copy decision a
client makes: `with_bytes` plus a `Bytes`-aware parser makes value extraction
zero-copy, apart from the remainder copies in its row.

### Send path

| Method | Copies | Mechanism |
|---|---:|---|
| `send()` | 1 | User data → pre-allocated `SendCopyPool` slot. The pool exists because SQE-referenced memory must outlive the operation; the runtime owns the slot until the CQE. |
| `send_parts()` with `.copy()` parts | 1 | All copy parts gathered into one pool slot. |
| `send_parts()` with `.guard()` parts | 0; 1 after a copied report | `SendMsgZc` iovecs point at the caller's memory; the `SendGuard` is held in `InFlightSendSlab` until the kernel's notification CQE confirms the DMA. A send whose guards all lie in one registered region names the region's buffer (`IORING_RECVSEND_FIXED_BUF`) when `ConfigBuilder::fixed_buffer_sends` is on and the kernel probe passed that kind of send (`docs/fixed-buffer-sends.md`): one guard goes out as `SEND_ZC`, several as `SENDMSG_ZC`. The kernel then does not look up and pin the pages on each send. Routed through the copy path below `send_zc_threshold` (default 4096 — measured crossover is 1–4 KiB). Once the notification of a zero-copy send on the connection that sent bytes reports a copy (`IORING_NOTIF_USAGE_ZC_COPIED`, requested with `IORING_SEND_ZC_REPORT_USAGE` on every zero-copy send; every loopback send reports it, a NIC send submitted before an earlier zero-copy send's notification arrived can, and so does a submission that sent nothing, which does not count), the connection's guarded sends are copied into a pool slot as below `send_zc_threshold` when one slot can take them (1 copy), and its TLS runs go out as copying `sendmsg`s (`ConnSendState::zc_copied`, `ringline/pool` `send_zc_copied`, #842), unless `ConfigBuilder::zero_copy_copied_fallback(false)` keeps them zero-copy. On a Unix-domain connection, which refuses `SENDMSG_ZC`, a plain `sendmsg` of the same iovecs: the kernel copies the guard's bytes into the socket, and the guard drops when the send completes (#829). At `zero_copy_hold_cap` the send is refused, not copied; `forward_to_conn` copies its chunk there (1 copy), into the pool on io_uring and into the queued send on the portable driver. |
| Mixed `.copy()` + `.guard()` | 1 (copy parts only) | Copy parts → pool slot; guard parts zero-copy via iovec (on a Unix-domain connection, a plain `sendmsg`, as above). |
| Any send under TLS (buffered engine, `tls-buffered`) | 2; 3 through `send_parts` | Encryption must read plaintext and write ciphertext, so guard zero-copy is impossible. rustls seals each record in a per-record `PrefixedPayload`, and `write_tls` copies it into pool slots through `PoolWriter`, an `io::Write` adapter over the slot in `tls/backend_uring/buffered_engine.rs` (no scratch `Vec`), on io_uring, or into the queued `Vec` on mio (`encrypt_for_send_mio_buffered`). `send_parts` first gathers its parts, guard parts included, into a `Vec` (`SendBuilder::submit_tls` on io_uring; `AsyncSendBuilder` on mio), one more copy. Records are serialized through the per-connection send queue for ordering. |
| Application-data send under TLS (unbuffered engine, the default; both backends) | 0 (TLS 1.3, aws-lc-rs AES-GCM outside FIPS mode: the builders' default, Hermit included), 1 (other TLS 1.3 with aws-lc-rs or ring), 2 otherwise; `send_parts` +1 | With ringline-tls and the aws-lc-rs provider on an AES-GCM suite, outside FIPS mode, `WriteTraffic::encrypt` → `write_fragments` → `MessageEncrypter::encrypt_into` seals a TLS 1.3 record from the caller's slice into the pool slot (io_uring) or the queued `Vec` (mio) (`seal_out_of_place_scatter`) and copies none of the plaintext (AWS-LC still copies its 288-byte key context per record). The builders use aws-lc-rs, and two builder peers negotiate `TLS13_AES_256_GCM_SHA384`. aws-lc-rs ChaCha20-Poly1305, aws-lc-rs in FIPS mode, and the ring provider copy the plaintext into the destination once and seal it there. A TLS 1.2 record, or one from another provider, is sealed in a per-record buffer and then copied into the destination. `send_parts` first gathers its parts, guard parts included, into a `Vec` (`SendBuilder::submit_tls` on io_uring; `AsyncSendBuilder` on mio), one more copy. See the correction below. |
| TLS handshake and alert output, io_uring only | 2 (unbuffered engine); 1 (buffered engine, receive path); 2 (buffered engine, close_notify, error alerts and the client's first flight) | On the unbuffered engine `unbuffered::drive` writes each handshake record (`EncodeTlsData::encode`, one contiguous buffer, no `io::Write`) into one output `Vec`, and `ciphertext_to_sends` reserves the slots for the `Vec`'s length and copies it into them, all of it or none. Each record would fit one slot, since `Config::validate` refuses a smaller `send_copy_slot_size`. On the buffered engine the receive path reserves slots for `IoState::tls_bytes_to_write` and `write_tls` writes into them through `PoolWriter`; a close_notify, the alert after a `process_new_packets` error and the client's first flight are not sized from an `IoState`, so `write_tls` drains them into a `Vec` (`buffered_engine::drain_tls_output` in `tls/backend_uring/buffered_engine.rs`) that `ciphertext_to_sends` copies. Handshake-only: application data does not go through a scratch `Vec`; it costs what the rows above say. On mio there is no pool-slot step, so handshake output stays 1 copy on both engines. |
| Any send on the mio backend | 1; 2 through `send_parts` (gathered into a `Vec`, then copied into the queued `Vec`) outside a `ringline_uring_backend` build; TLS sends cost what the TLS rows say | On `MioBackend` a plaintext `send` copies into a queued `Vec`, which the send pool does not bound. In a `ringline_uring_backend` build, a plaintext `send` copies into `SendCopyPool` slots and plaintext `send_parts` gathers its copy parts into one slot, as on io_uring (the `send()` and `.copy()` rows above), and a `send` the pool cannot admit is refused with the io_uring driver's error. Zero-copy degrades: guards are consumed by copying. In a `ringline_uring_backend` build, guarded sends, a `forward_recv_buf` of a reader's whole accumulator, and `forward_to_conn` chunks of at least `send_zc_threshold` bytes are zero-copy as on io_uring (the `.guard()` row above; `forward_recv_buf` sends the accumulator as one guard part, and `forward_to_conn` detaches each chunk from the source's accumulator and sends it as one guard part). A `forward_to_conn` chunk is otherwise copied once into the queued send, on `MioBackend` always. NVMe is unsupported and fs/direct I/O move to a thread pool; in a `ringline_uring_backend` build, NVMe and all fs and direct I/O operations run on the ring (capping single-call file read/write lengths at 0x7fff_f000 bytes as Linux does) and no disk-I/O pool is started. |

> **Correction (2026-09-04).** The `tls-unbuffered` feature was merged (#350)
> claiming it took application-data sends from 2 copies to 1. **With upstream
> rustls it does not** (see the 2026-10-30 note at the end of this block).
>
> Two things in rustls 0.23.41 falsify the claim, both readable in the source:
>
> - **The copy the feature was meant to remove does not happen on an
>   established connection.** `CommonState::send_plain` (`src/common_state.rs`)
>   appends to `sendable_plaintext` only while `!may_send_application_data` —
>   that is, before the handshake completes, so that plaintext written early can
>   be flushed once it may be sent. Every application-data write on an
>   established connection falls through to `send_plain_non_buffering`, which
>   fragments and encrypts immediately. There was no buffering copy to remove.
> - **The unbuffered API does not encrypt into the caller's destination
>   either.** `WriteTraffic::encrypt` → `write_plaintext` →
>   `CommonState::write_fragments` calls `record_layer.encrypt_outgoing(m)` per
>   fragment; `Tls13MessageEncrypter::encrypt` (`src/crypto/ring/tls13.rs`)
>   allocates a `PrefixedPayload`, copies the plaintext into it, seals in place,
>   and `write_fragments` then `copy_from_slice`s the finished record into
>   `outgoing_tls`. Two passes over the plaintext — the same two the buffered
>   engine pays.
>
> Measurement agrees. An allocation counter inside the measured call reports
> 263,976 bytes/op buffered against 264,000 unbuffered at a 256 KiB payload
> (io_uring, hv01, Linux 6.12, rustc 1.98.1); a path that encrypted into the
> destination would allocate ~0. In an isolated send-path microbenchmark
> (medians of 4 interleaved rounds, under 1% spread within an arm) the arms
> differ by −3.1% at 1 KiB, **+5.7% at 16 KiB**, −0.7% at 64 KiB, −2.2% at
> 256 KiB and −1.8% at 1 MiB. Making the copy 4.5× more expensive by running the
> payload cold left the delta unchanged (−2.2% hot vs −2.1% cold at 256 KiB),
> which a removed copy would not have done.
>
> **What the feature actually buys:** a small (~1–2%) send-side *bookkeeping*
> win at ≥64 KiB (not data movement), a 4–8% win on the isolated recv path (weaker
> numbers — 10–20% spread, treat as ±2%), and a systematic extra TLS record
> whenever the payload is a multiple of `send_copy_slot_size`, at a
> `send_copy_slot_size` of 16384, which the unbuffered engine now rejects; at
> any accepted slot size both engines emit `ceil(len / F)` records. At a 16 KiB
> payload the buffered path emits one 16406-byte record and lets `PoolWriter`
> straddle it across two slots; the unbuffered path must fit a whole record
> inside one slot, so `encrypt_chunk` shrinks and emits two (17 records vs 16 at
> 256 KiB, 65 vs 64 at 1 MiB). The extra record is ~245 ns, which is the whole
> +5.7%. It also remains the prerequisite for kTLS —
> `dangerous_into_kernel_connection` is public only on the unbuffered
> connection types.
>
> Reaching the originally-claimed 1 copy required rustls to encrypt in
> place into `outgoing_tls`, which upstream's `write_fragments` does not do.
> ringline-tls 0.1.1, ringline's fork of rustls, does it for TLS 1.3 with the
> ring and aws-lc-rs providers (`MessageEncrypter::encrypt_into`), so the
> application-data row above is 1 copy for TLS 1.3 (2026-10-30).
> ringline-tls 0.1.2 seals aws-lc-rs AES-GCM records from the caller's slice,
> outside FIPS mode, which makes that case 0 copies (2026-11-01). See
> [`tls-unbuffered-design.md`](tls-unbuffered-design.md),
> [`rustls-quinn-forks-design.md`](rustls-quinn-forks-design.md) and
> [`journal/2026-09-unbuffered-tls.md`](journal/2026-09-unbuffered-tls.md).

With `tls-buffered`, TLS receive costs 3 copies on either backend:
ciphertext into rustls' deframer buffer, decrypted plaintext into a per-record
`Vec` (`CommonState::take_received_plaintext` → `Payload::into_vec`, one heap
allocation per record), and that `Vec` into the accumulator. The unbuffered
engine with ringline-tls 0.1.1 makes no copy inside rustls:
`take_received_plaintext` lends the in-place plaintext instead of copying it,
on unbuffered connections only. A TLS receive then costs 1 copy on either
backend, since the receive writes the ciphertext into `CiphertextBuf` (from
the code; ringline-tls's copy-count test
measures 0.00 bytes copied per plaintext byte inside rustls on a TLS 1.3
client connection with the ring provider, and with aws-lc-rs on AES-GCM 0.00
plus 288 bytes per record in a release build and 1.00 in a debug build; the
server side and TLS 1.2 are from the code). `note_copied` counts only ringline's own copy.

### Protocol clients

The client crates (`ringline-redis`, `ringline-memcache`) compose these
primitives; their READMEs carry the full per-path tables. The shape:

- **Receive is zero-copy except around a put-back remainder.** Both use
  `with_bytes` with `Bytes`-based parsers (`resp-proto`, `memcache-proto`);
  returned values are refcounted slices into the accumulator. When
  `with_bytes` puts back a remainder (on plaintext, an incomplete reply at
  the end of a receive; on TLS, any unparsed replies), on TLS the plaintext
  appended behind it is copied when the remainder is merged, and the
  remainder too while a returned value or another `Bytes` from the same
  receive is alive. On plaintext, received bytes are not copied; a remainder
  is copied once when the accumulator grows for a longer message (the
  plaintext receive rows), and a remainder that shares its allocation with a
  live `Bytes` is copied twice before the next receive, once if `realloc`
  extends in place (the `with_bytes` row in the receive table above).
- **The command envelope always costs one copy.** Commands are encoded into a
  *reused* scratch buffer (no per-op allocation) and copied into the send
  pool — as are all fired commands coalesced into a batch
  (`max_batch_size` > 1) and all `Pipeline` batches (one buffer, one send).
- **Large values can skip the copy.** `set_with_guard()` /
  `fire_set_with_guard()` keep the value in place via `SendGuard` when it is
  at or above the client `zc_threshold` (default 4096, matching the runtime);
  smaller guarded values fold into the coalescing buffer because the copy is
  cheaper than ZC bookkeeping at that size. At ringline's
  `zero_copy_hold_cap` (`SendHalf::zero_copy_capped`) the request, value
  included, is copied into a buffer and then into the pool: 2 copies.

## Reading the two counts together

The two backends make opposite trades. The mio loop copies little but crosses
the kernel boundary per event; the io_uring loop crosses per *batch* but pays
for it in machinery — send pools, in-flight slabs, direct-receive buffers,
generation-checked completions ([PRINCIPLES.md](principles/PRINCIPLES.md)
covers why ringline accepts that complexity on Linux and not elsewhere). The
sweep is one workload on one machine class, but it shows the mechanism doing
what the counting says it should: syscalls per request driven to noise, and
IPC improving as the loop turns into straight-line batch processing.
