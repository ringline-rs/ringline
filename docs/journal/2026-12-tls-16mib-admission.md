# TLS 16 MiB replies: is send-pool admission the limit?

- **Status:** closed. Phase 1: NO-GO on changing a default; GO on the `ringline/send_admission` counters. Phase 2: GO. ringline admits a large bounded send in pieces: +60.8% req/s at 16 MiB / 2048 slots, and the default pool, which refused a 16 MiB reply, now serves it.
- **Span:** Dec 2026 · RINGLINE-72 · base aefaab26 (0.7.0-alpha.267) ·
  counters b3f822bc · split ef13a0e2..25c4838e (0.7.0-alpha.270) ·
  SystemsLab contexts `01a23e97-0c6d-7088-8562-f507969fc5ec` (rack arms),
  `01a25fe0-9572-7043-aabd-95d9d3a97468` (io_uring verify)

## Goal

BAKEOFF-22 (brayniac/bakeoff#12, `cachebench/RESULTS.md`, "EC2: TLS at 256
KiB to 16 MiB on ringline's default limit") measured ringline at aefaab26 on
EC2 c8gn.8xlarge (Linux 7.3.4, TLS, 4 workers, 128 connections, one request
in flight each, 90/10 GET/SET, 4 reps a cell):

| cell | req/s against multiring | GET p99 against multiring |
|---|---|---|
| 16 MiB, 2048 slots | -13.5% | +48% |
| 16 MiB, 8192 slots | -2.4% | -24.9%, within floor |

At 2048 slots the worker CPUs ran at 2.13 G cycles/s against 2.78 G at
saturation (3.03 busy cores of 4). `ZeroCopyHeld` refused at most 58 of
348,575 checks. 8192 slots gave +12.9% req/s at the same kcyc/req.

The question: is the worker idle because a 16 MiB reply waits for its
send-pool cost, and if so, what fixes it?

## Mechanism, from the code (not measured)

- cachebench's ringline server (bakeoff `cachebench/server-ringline/src/main.rs`,
  `send`) sends each reply with one `send_backpressured`.
- `send_backpressured` is `Admission` then `SendCompletion`
  (`ringline/src/runtime/io.rs`). At its first poll `Admission` computes the
  send's worst-case pool cost (`bounded_send_slots`: on TLS, the ciphertext
  bound) and joins the worker's admission FIFO; it is admitted when the pool's
  free slots cover the whole cost. Once admitted, every record is sealed into
  pool slots before the first goes to the kernel.
- A 16 MiB reply is 1025 records and reserves about 1026 slots of 16448 B.
  Two do not fit in 2048 slots. With TLS zero-copy runs (threshold 64 KiB) a
  slot is released after the kernel's notification, which follows the peer's
  acknowledgement, so a reply holds slots until its bytes are acknowledged.
- So a worker with 2048 slots has at most one whole reply and the tail of
  the one before it in the pool; the next reply waits until all but about
  1022 slots of the older ones are released. The worker's other 31
  connections wait in the FIFO meanwhile. If the network drains one
  connection slower than the worker seals, the worker idles.
- `SendAdmissionOrder::Budget { slots: 32 }` (the default) lets a send of
  at most 32 slots pass a head that does not fit. A 16 MiB reply is never
  such a send, so option (c), Budget against Strict, does not change which
  16 MiB reply waits; it only decides whether the SET replies (`+OK`) pass.
  It applies on both backends.

## Instrument

b3f822bc adds the `ringline/send_admission` counter group
(`ringline/src/metrics.rs`, `send_admission`):

- `admitted`, `waited`: bounded sends (`send_admitted`, `send_backpressured`)
  admitted, and those not admitted on their first poll;
- `wait_ns`, `waited_slots`: the nanoseconds from first poll to admission and
  the slots, summed over the sends that waited;
- io_uring only, once a millisecond of event-loop time per worker:
  `samples`, `used_sum` (slots in use, reservations included),
  `waiters_sum` (connections waiting in the FIFO), `samples_waiting`.

The cachebench side is on a local bakeoff branch `rl72` (54e0027, on
5027e9d): feature `send-admission` logs the group on the per-second counter
line as `adm_*`, and `--send-piece N` (arm parameter `send_piece`) sends a
reply longer than N bytes as pieces of at most N bytes through
`send_admitted`, starting each piece once the one before it is admitted and
queued, and awaiting the completions after the last. `rack/build.toml` gains
a `features` parameter.

## Prediction (written before any measurement)

Arms on the rack (server guest on hv02, client on hv01, Debian 7.1 guests),
cachebench as BAKEOFF-22 configures ringline: TLS, memory tier, 4 workers,
128 connections, pipeline 1, 90/10 GET/SET, keys = 4 GiB / value, zero-copy
TLS runs at 64 KiB from the registered pool on huge pages, `ZeroCopyHeld`.
Cells: `base` (2048 slots), `base2` (the same, for the A-vs-A floor),
`s8192` (8192 slots), `piece` (2048 slots, `--send-piece 1052672`, 1 MiB +
4 KiB, so a 1 MiB reply is one send and a 16 MiB reply 16 pieces). 16 MiB
for all four; 1 MiB and 4 MiB for `base` and `piece` as controls. 4 reps,
shuffled within each rep.

1. Admission binds at 16 MiB / 2048 (`base`): at least half the GET replies
   wait (`waited` / GETs >= 0.5), the mean wait is at least 5 ms, a
   connection is waiting in at least 80% of samples, and the pool's mean use
   is at least 1200 slots. Refuted if fewer than 20% of replies wait or the
   mean wait is under 1 ms while the workers are idle; then the idle time
   comes from somewhere else (the socket, notifications), and neither (a)
   nor (b) is the fix.
2. The rack may not reproduce the idle workers: EC2 limits one TCP flow's
   rate and the rack's LAG does not in the same way. If `base` at 16 MiB
   saturates its 4 worker CPUs, the rack cannot answer the question and
   EC2 cells are needed; record that and stop there.
3. If the rack reproduces it: `s8192` and `piece` each raise req/s at 16
   MiB by more than the `base`/`base2` floor and bring the workers to
   saturation; `piece` comes within the floor of `s8192`. kcyc/req moves
   within +3% for `piece` (16 admissions per reply in place of 1).
4. Controls: `piece` against `base` at 1 MiB is the same code path (one
   send per reply) and must be within the floor. At 4 MiB (4 pieces per
   reply, 257 slots each reply, 7 replies fit in 2048 slots) within the
   floor or better; a loss there is the cost of piecewise admission.

## What happened

### Verification

`experiments/send-admission-verify.toml` at a8e71c80 (the counters and the
`ticket_order` test), Linux 7.3.4 (`debian-13-7.3-mainline`), run
`01a25ed4-b2b6-7169-6e25-7bd2d91efd07`: fmt, clippy with `-D warnings` on
io_uring, `force-mio`, `tls-buffered` and the stub engine, rustdoc, and
`cargo test -p ringline` on io_uring all pass. `ticket_order` asserts that
five bounded sends were admitted and one waited for six slots with a
non-zero wait. With the wait timestamp removed, it fails on mio with
`(5, 0, 0)` (local run). The per-millisecond samples have no test; their
readings on the rack are checked against the pool size below.

### Rack conditions

Bins `bins-rl72b` (build `01a25eb2-8478-7109-24f6-706f3a89a9d5`, bakeoff
`rl72` b30c163, ringline b3f822bc). On the rack's Debian 7.1 guests the
fixed-send probe refuses a huge-page pool ("Overcharged"), so
`tls_send_zc_registered` is turned off at launch: zero-copy runs go out as
`SENDMSG_ZC` from plain iovecs and the pool is not registered. Every arm has
that condition, so it does not bias the comparison, but it differs from EC2's
registered pool. bakeoff's `report.py` marks such an arm `unregistered-io`
because the warning contains "not registered"; the `rl72` branch (cdc64b1)
excludes that phrase. Segments and read slots are registered in
every arm.

### Rep 0 at 16 MiB (one run per cell)

`cells.py`, `percpu.py`, `zcpool.py` and `adm.py`
(`experiments/tls-16mib-admission/`):

| cell | req/s | cores | kcyc/req | worker Mcyc/req | GET p99 ms |
|---|---|---|---|---|---|
| base (2048) | 160 | 1.91 | 65,320 | 44.5 | 1107 |
| piece (2048, 1 MiB + 4 KiB pieces) | 257 | 3.99 | 84,827 | 56.8 | 679 |
| s8192 | 266 | 3.49 | 75,327 | 48.4 | 801 |

Admission (per request over the sample window; samples per worker):

| cell | waited/req | mean wait | slots of a waiter | mean slots in use | mean connections waiting | samples with a waiter |
|---|---|---|---|---|---|---|
| base | 0.99 | 766 ms | 930 | 1310 | 30.0 | 100% |
| piece | 14.6 | 18.6 ms | 65 | 1587 | 18.6 | 100% |
| s8192 | 0.99 | 307 ms | 932 | 7357 | 20.2 | 100% |

Zero-copy runs (`zcpool.py`):

| cell | zc runs/req | refused | zc slots per check | zc slots at refusal |
|---|---|---|---|---|
| base | 25.3 | 12.0% | 571 | 1024 |
| piece | 21.2 | 27.8% | 897 | 1018 |
| s8192 | 26.1 | 9.6% | 2871 | 4096 |

- Prediction 1 holds: nearly every request waits, for 766 ms on average,
  with 30 of a worker's 32 connections waiting. By Little's law 128
  requests in flight at 160 req/s is 800 ms each, so admission wait is
  almost all of the response time.
- Prediction 2: the rack reproduces the idle workers (1.91 busy cores of 4)
  without EC2's per-flow conditions, so the rack can answer the question.
- `piece` brings the workers to saturation (3.99 cores). It costs 17% more
  worker cycles per request than `s8192` at the same instructions per
  request: more of its runs reach the `ZeroCopyHeld` bound (half of 2048
  slots) and go out as copying `sendmsg`, since more connections drain at
  once. The waits of `s8192` stay long because each 16 MiB reply still
  queues behind whole replies.

### Four reps a side

All 32 arms passed `cells.py`'s gates (no errors, 100% hits, client under
50% busy, server alive). Arm IDs: `experiments/tls-16mib-admission/submitted-rl72.txt`;
cell table: `cells-rl72.tsv` there. Medians of 4; spread is (max - min) /
median, the cell's A-vs-A floor.

| value | cell | req/s (spread) | cores | kcyc/req (spread) | kins/req | worker Mcyc/req | GET p99 ms |
|---|---|---|---|---|---|---|---|
| 16 MiB | base | 160 (2.5%) | 1.91 | 65,408 (2.1%) | 61,466 | 44.7 | 1076 |
| 16 MiB | base2 | 158 (3.2%) | 1.89 | 65,835 (1.1%) | 61,919 | 44.5 | 1111 |
| 16 MiB | piece | 255 (2.4%) | 3.99 | 85,536 (1.9%) | 65,244 | 57.0 | 744 |
| 16 MiB | s8192 | 267.5 (2.2%) | 3.51 | 74,427 (1.6%) | 63,964 | 48.3 | 778 |
| 4 MiB | base | 968.5 (0.7%) | 4.00 | 21,881 (0.8%) | 15,924 | 15.1 | 275 |
| 4 MiB | piece | 950.5 (0.6%) | 4.00 | 22,041 (1.2%) | 15,906 | 15.4 | 168 |
| 1 MiB | base | 4223 (1.7%) | 4.00 | 5184 (3.2%) | 4025 | 3.47 | 64 |
| 1 MiB | piece | 4232 (0.5%) | 4.00 | 5126 (2.3%) | 4008 | 3.45 | 52 |

Differences ("real" when beyond the larger spread of the pair):

| pair | req/s | kcyc/req | GET p99 |
|---|---|---|---|
| 16 MiB base2 vs base (A-vs-A) | -1.2%, within | +0.7%, within | +3.3%, within |
| 16 MiB piece vs base | +59.4%, real | +30.8%, real | -30.8%, real |
| 16 MiB s8192 vs base | +67.2%, real | +13.8%, real | -27.7%, real |
| 16 MiB s8192 vs piece | +4.9%, real | -13.0%, real | +4.5%, within |
| 4 MiB piece vs base | -1.9%, real | +0.7%, within | -38.9%, within |
| 1 MiB piece vs base | +0.2%, within | -1.1%, within | -18.2%, within |

kcyc/req counts the cycles of every guest CPU over the sample window,
including the NIC interrupt CPUs. The worker column (`percpu.py`) counts
only the 4 worker CPUs.

Admission (`adm.py`, medians of 4):

| value | cell | waited/req | mean wait | slots of a waiter | slots in use | connections waiting | samples with a waiter |
|---|---|---|---|---|---|---|---|
| 16 MiB | base | 0.996 | 764 ms | 930 | 1304 | 30.0 | 100% |
| 16 MiB | base2 | 0.995 | 767 ms | 931 | 1307 | 30.0 | 100% |
| 16 MiB | piece | 14.6 | 21.7 ms | 65 | 1663 | 21.3 | 100% |
| 16 MiB | s8192 | 0.992 | 303 ms | 932 | 7348 | 20.2 | 100% |
| 4 MiB | base | 0.873 | 28.7 ms | 236 | 1388 | 6.3 | 90% |
| 4 MiB | piece | 2.39 | 5.8 ms | 64 | 1347 | 2.9 | 68% |
| 1 MiB | base | 0 | — | — | 674 | 0 | 0% |
| 1 MiB | piece | 0 | — | — | 618 | 0 | 0% |

Zero-copy runs refused by `ZeroCopyHeld` (range of 4): 16 MiB base
11.8-12.1%, piece 26.2-33.5%, s8192 8.8-9.6%; 4 MiB 10-12% in both cells;
1 MiB under 3%.

## Outcome

Prediction results:

1. Holds in all 8 arms at 16 MiB / 2048: 99.5% of requests wait, for 765 ms
   on average, with 30 of a worker's 32 connections waiting in every sample
   and 1305 slots in use. Admission is the limit there.
2. The rack reproduces the idle workers (1.9 busy cores of 4) without EC2.
3. Partly refuted. `piece` and `s8192` both raise req/s far beyond the
   floor, but `piece` is 4.9% below `s8192` and costs 18% more worker
   cycles per request (57.0 M against 48.3 M; 14.9% more kcyc/req, which
   counts every guest CPU; an earlier version of this entry said 13%, which
   is `s8192`'s 13.0% fewer cycles than `piece` read the wrong way); I predicted it within the floor and within +3% kcyc/req of
   `base`. The extra cost is not instructions (+2% kins/req against
   `s8192`): with pieces more connections drain at once, the slots held by
   zero-copy runs reach `ZeroCopyHeld`'s bound of half the pool, and 26-34%
   of runs go out as copying `sendmsg` (the kernel copies them) against 9%
   at 8192 slots. Worker cycles per request rise from 48.3 M to 57.0 M and
   IRQ-CPU cycles from 25.3 M to 27.7 M.
4. Holds at 1 MiB (a reply is one send in both cells). At 4 MiB `piece`
   loses 1.9% req/s, beyond the 0.7% floor: workers are saturated in both
   cells, so the shorter waits buy nothing and the extra admissions cost a
   little.

Option (c), `Budget` against `Strict`: not run. A 16 MiB reply needs about
1026 slots and `Budget { slots: 32 }` lets only sends of at most 32 slots
pass a head, so no 16 MiB reply is admitted differently under either
order. The order applies on both backends.

Decision: NO-GO on changing a ringline default for this. GO on the
counters and on documenting the limit. Reasons:

- The fix that wins is the pool size or the shape of the application's
  sends; ringline's default pool (1024 slots) cannot hold one 16 MiB TLS
  bounded send at all (1026 slots; refused with `InvalidInput`), so no
  library default is what binds here.
- (b) 8192 slots: +67% req/s at 16 MiB, at 134,742,016 B of pool per worker
  against 33,685,504 B (+96.4 MiB a worker, +385.5 MiB for 4 workers). With
  `tls_send_zc_registered` in effect the pool is registered and charged to
  `RLIMIT_MEMLOCK` (and on huge pages, rounded up to 2 MiB). On the rack
  it was not registered (see Rack conditions).
- (a) application pieces through `send_admitted`: +59% with no memory, but
  18% more worker cycles per request than 8192 slots, because the zero-copy
  limit then binds. A ringline-internal version of (a) inside
  `send_backpressured` would admit the same pieces and hit the same bound,
  and would change what the API promises: today a bounded send's bytes go
  out contiguously, while another send made on the connection between two
  pieces (a plain `send`, or a second bounded send polled while the first
  is between pieces) would go out between them. That is a public behaviour
  change and needs the owner. I do not recommend it on this evidence: it
  adds internal state and, to be useful at other sizes, a piece-size knob.

Recommendation to the owner: merge the `ringline/send_admission` counters,
and document in `send_backpressured` that a bounded send reserves its whole
cost before any of it is sealed, with the 16 MiB figures and the two ways
out. No default changes memory use.

## Lessons / open questions

- The 4 MiB `base` cell has 87% of requests waiting 29 ms with the workers
  saturated: waits are not a cost when the worker has other work. The
  admission counters say a send waited; the idle CPU says it mattered.
- `piece` at 2048 is limited by the zero-copy pool limit next. Whether a
  pool of about 3000 slots with pieces matches 8192 without pieces was not
  measured.
- EC2 was not rerun. The rack shows a larger effect (+67% against EC2's
  +12.9% for 8192 slots), and its pool is unregistered; the direction
  agrees.

## Phase 2: ringline admits a large bounded send in pieces

Owner decision, 2026-12-10: ringline splits a large bounded send itself. A
bounded send near the pool's size is admitted one at a time while the worker
idles, and only the counters show it; the owner's rule is that a default must
not degrade silently, and that removing the bad case is preferred to
reporting it. The counters and the phase 1 measurements above stay.

### Design (written before the code)

Which sends are split:

- A bounded send through `send_backpressured` or `send_admitted` (both are
  `Admission`, so one path serves both) whose cost
  (`bounded_send_slots`: on TLS the ciphertext bound) is more than a quarter
  of the pool's slots, P / 4. Each piece costs at most P / 16 slots, and at
  least one slot's worth of bytes; the last piece takes what is left.
  `submit_batch_admitted` is not split: it keeps its `InvalidInput` for a
  batch larger than the pool.
- Why P / 4: at 2048 slots, 16 MiB (about 1026 slots, P / 2) left the
  workers half idle, and 4 MiB (257 slots, P / 8) had 87% of replies waiting
  with the workers saturated, where pieces cost 1.9% req/s. P / 4 is between
  the two measured points, so the 4 MiB control at 2048 slots is not split
  and the 16 MiB cell is. At the default pool (1024 slots) the threshold is
  256 slots, about 4 MiB of TLS plaintext.
- Why P / 16 a piece: up to 16 pieces fit the pool at once, so one worker
  can drain up to 16 connections' pieces at a time. At the default pool a
  piece is 64 slots, about 1 MiB, the piece size phase 1 measured (+59% at
  2048 slots). At 2048 slots a piece is 128 slots, about 2 MiB, which phase
  1 did not measure; the A/B below does.
- No new `ConfigBuilder` setting: both numbers derive from
  `send_pool`.
- The `ringline/send_admission` counters count pieces: `admitted` and
  `waited` rise once per piece.

Ordering (Domain Invariant 2). A split send's bytes stay contiguous on the
connection:

- Its next piece's ticket is enqueued in the same poll that admits the piece
  before it, at the front of its connection's ticket queue (behind any
  sealed TLS output there, whose records were sealed first). So between
  pieces a ticket always waits on the connection.
- A second bounded send on the connection (`send_backpressured`,
  `send_admitted`, `submit_batch_admitted`) made while a split send is
  between pieces waits behind the rest of the pieces: only a connection's
  front ticket is admitted, under both admission orders. That is today's
  behaviour for a second bounded send behind a waiting one.
- A non-waiting send (`send`, `send_parts` through `build` or
  `submit_batch`, `forward_recv_buf`, `ConnStream::poll_write`, and
  `forward_to_conn` with the connection as the sink) made while a split send
  is between pieces is refused with the refusal a pool-taking non-waiting
  send already gets while a bounded send waits on the connection: kind
  `Other`, "a send waits on this connection" (`ticket_waiting_error`). Today
  a send that takes no pool slot (a guard-only `send_parts` on io_uring, the
  zero-copy `forward_recv_buf`, a forward) is not refused behind a waiting
  bounded send, since it cannot split one; between pieces it would, so the
  split marker (`ConnSendState::split_open`) refuses it too. I chose the
  refusal over queueing it behind the pieces because the refusal already
  exists for the pool-taking sends and a caller already handles it; queueing
  a non-waiting send would need a second queue on both backends.
- A caller that does not send concurrently sees no change: its next send is
  made after the split send resolves, when the marker is clear.
- Cancellation. Dropping a split send between pieces leaves the pieces
  already queued to go out, so the peer has a prefix of the message. A later
  send on the connection would follow that prefix and corrupt the stream, so
  the drop shuts the write half as `SendHalf::shutdown_write` does: a FIN
  (on TLS, as `shutdown_write` sends one) follows the queued pieces, a
  bounded send waiting on the connection fails with `BrokenPipe`, and later
  sends fail with `EPIPE`. Dropping before the first piece is admitted, or
  after the last, changes nothing from today.

Fairness:

- Each piece waits in the worker FIFO as its own ticket. When a piece is
  admitted, the next piece's ticket takes a new place at the back of the
  worker queue, so the connections waiting ahead of it are served first: a
  large send takes one piece per pass through the queue and cannot hold the
  head for its whole length.
- A large send cannot be starved by small ones: each piece is a FIFO entry,
  admitted at the head once P / 16 slots are free under `Strict`; under
  `Budget` the existing bound on passing sends (at most `slots` held by
  sends that passed the head) applies to each piece as it does to any head.

A send larger than the whole pool: sent in pieces, and the `InvalidInput`
refusal for a bounded send larger than the pool is removed for
`send_backpressured` and `send_admitted`. Still refused with `InvalidInput`:
a TLS send whose slot cannot hold one whole record (the slot-size error), a
pool too small for one piece's first record, and a message longer than
`u32::MAX` bytes (the completion reports a `u32`).

Completion. Each piece has its own send id and completion. A connection's
sends settle in order, and a failed send ends the connection's write
(io_uring `handle_send`: "A failed send ends the connection: the queue
behind it is gone"), so the last piece's result is the message's: the future
reports the length the caller passed on success, and the first error
otherwise. `send_admitted` resolves once the last piece is admitted and
queued, with a `SendCompletion` for it that reports the whole length.

Both backends: the split lives in `Admission` (shared code) and in the
executor's ticket queue; each backend sees ordinary bounded sends through
`send_bounded`. The non-waiting refusal is added at each backend's
non-waiting entry points.

### Changes from the design during implementation

- A floor: a send that fits the pool is split only when its cost is also
  more than 32 slots (`SPLIT_MIN_SLOTS`). Without it every multi-slot
  bounded send in the existing admission-order tests (8-slot pools) was
  split, which changed what those tests exercise. It binds only for pools
  under 128 slots, where P / 4 is under 32; a send larger than the pool is
  split whatever its size.
- mio `forward_to_conn` reported its install refusals as a raw errno;
  `ForwardFuture::refused` now holds an `io::Error`, so the split refusal
  reaches the caller as kind `Other`, as on io_uring (where the forward's
  chunk sends are refused by the send entry points).

### Tests

`ringline/tests/split_send.rs` (both backends): a split send's bytes arrive
in order and complete with the length passed, counting one admission per
piece; a send larger than the pool (2 MiB on a 256 KiB pool) is sent, with
the client reading late so pieces are sent short; between pieces a plain
send, a guard-only batch and a copy batch are refused with `Other` and a
second bounded send arrives after the whole message; dropping the send
between pieces leaves the 16 queued pieces (256 KiB) to arrive, then a FIN,
returns every pool slot, and refuses a later send with `BrokenPipe`.
`tests/echo.rs` `backpressured_send_larger_than_the_pool_is_sent_in_pieces`
replaces the test of the `InvalidInput` refusal. Unit test
`the_next_piece_of_a_split_send_keeps_its_connection_s_order_and_queues_last`
(`send_completion.rs`).

Mutations, each turning tests red on mio (local): no split (all five
integration tests); next piece at the back of its connection's queue (the
no-interleave test, by its read timeout; the unit test); no truncation on
drop (the drop test); no whole-length report (the in-order, larger-than-pool
and echo tests); next piece ahead of a sealed ticket, and the connection
keeping its worker-queue place (the unit test). The split refusal of a
guard-only batch can only be seen on io_uring, where the batch takes no
pool slot: `experiments/split-send-verify.toml` runs that mutation.

Review (a fresh agent, after the tests above) found that `close()` while a
TLS split send was between pieces queued a close_notify after the prefix,
so the peer read a clean end. `ConnCtx::close` now shuts the write half
first, as the drop does. `tests/tls_split_send.rs` covers it (the client's
read ends with `UnexpectedEof`; red with the fix removed, local mio run) and
a TLS send larger than the pool, which exercises the ciphertext-bound piece
search. The same review found a head owned by the polling task was not
woken when a piece moved its connection to the back of the queue; it now
is (a delay, not a stall: the next slot release woke it).

io_uring: `experiments/split-send-verify.toml` on 25c4838e, Linux 7.3
(`debian-13-7.3-mainline`), run `01a25fe9-76bd-7169-1648-f27ca013bbfe`
(SystemsLab context `01a25fe0-9572-7043-aabd-95d9d3a97468`): fmt, clippy
with `-D warnings` on io_uring, `force-mio`, `tls-buffered` and the stub
engine, rustdoc, `cargo test -p ringline` on io_uring (both new test files
included) and the `tls-buffered` TLS lib tests pass. Three mutations turn
`split_send` red there: no split (4 of 4 tests), no split refusal at the
io_uring `SendBuilder::submit` and `batch_plain_ready` (the no-interleave
test: the guard-only batch goes out between pieces), no truncation on drop
(the drop test).

A second review (of 6c6bc9e4, after the A/B) found two more defects, both
reproduced on mio by its probe tests:

- Dropping the connection's last half between pieces closed it through
  `release_half` and `close_graceful`, which did not shut the write half,
  so a TLS peer read the prefix and then a close_notify, a clean end. The
  shut-write-first step moved from `ConnCtx::close` into every graceful
  close: the io_uring `close_connection_graceful`, the mio
  `close_connection` (mio's one close path), and both drivers'
  `DriverCtx::close`, through `ConnSendState::take_split_open`.
  `tls_split_send::dropping_the_connection_between_pieces_sends_no_close_notify`
  covers it: on mio the client read ends `Ok(0)` short of the message with
  the mio step removed, and `UnexpectedEof` with it.
- After `shutdown_write` between pieces, `forward_recv_buf` returned the
  between-pieces refusal (`Other`) where `shutdown_write` documents `EPIPE`,
  because its split check ran before the write-shutdown check.
  `shutdown_write` and `abort` now clear `split_open`; every later send is
  refused by the write shutdown or the abort. Tests:
  `split_send::sends_after_shutdown_write_between_pieces_fail_with_broken_pipe`
  (red on mio without the clear) and
  `split_send::sends_after_abort_between_pieces_fail_with_connection_aborted`.
  On mio the abort test stays green without the clear in `abort`, because
  mio's `Driver::abort` closes through `close_connection`, which clears it.

The review's rustdoc findings were fixed in the same series. A test for the
`forward_to_conn` refusal between pieces was not written: it needs a source
connection and a sink on one worker. The refusal is a `split_refusal`
check on the sink, in mio's `forward_to_conn` setup
(`backend/portable/conn_io.rs`) and on io_uring in `send_inner`
(`backend/uring/ctx.rs`), which each forwarded chunk reaches through
`send_awaited`, so it is read, not tested.

io_uring: `experiments/split-send-verify.toml` on 65c6c373 (after the merge
of upstream/main, with aws-lc-rs as the default provider), Linux 7.3.4
(`debian-13-7.3-mainline`), run `01a260ef-b9e2-71ef-1df5-d3d10f0153b9`
(same context): every gate of the earlier run passes, and so does
`tls_split_send`. Six mutations turn the tests red (exit 101): the three
above, plus no shut-write-first in `close_connection_graceful` (the drop
test in `tls_split_send`), no clear in `shutdown_write` and no clear in
`abort` (each `split_send` test of its own; without the clear in `abort`,
`forward_recv_buf` returns the between-pieces refusal on io_uring, whose
`Driver::abort` does not close through `close_connection_graceful`).

### Naming the cancellation in later sends' errors

Owner decision (2026-12-10): the shutdown on a cancellation between pieces
stays, and every later send on the connection names the cause. A
cancellation is a drop of the future, a close between pieces (`close`, or
dropping the last half), or a piece refused or failed. `split_open` now
holds the occupant's generation with the bytes queued and the message's
length (`SplitProgress`). A cancellation moves it to
`ConnSendState::split_truncated` (`truncate_split_open`) before shutting the
write half; `shutdown_write` and `abort` clear it without recording
(`take_split_open`). The write-shutdown refusal at every send entry point
(`ConnSendState::write_shutdown_refusal`, which wraps the free function and
replaces it at the `DriverCtx` send checks, the admission futures,
`writable` and both `forward_to` setups) returns `BrokenPipe` with the
message `write half shut: a split send was cancelled after N of M bytes`
while the record names the current generation, and the plain `EPIPE`
otherwise. The kind is unchanged; `raw_os_error()` is `None` for the named
form, since `io::Error` cannot carry both an errno and a message. The
io_uring `ForwardFuture::refused` became an `io::Error`, as mio's already
was, to carry the message. A bounded send waiting at the cancellation fails
with the same message. After an io_uring close's `Close` is committed, sends
are refused with `NotConnected` as on any closing connection, before the
write-shutdown check.

Tests (`split_send.rs`): after a drop between pieces, `send`,
`forward_recv_buf`, `submit_batch`, `build`, `send_backpressured`,
`send_admitted` and `forward_to_conn` (into the connection itself), and a
`ConnStream` write, each fail with `BrokenPipe` and the message for 262144
of 2097152 bytes; after `shutdown_write` between pieces, `send` and
`forward_recv_buf` give `raw_os_error() == Some(EPIPE)`. Mutations on mio
(local): the refusal ignoring the record (both drop tests red);
`shutdown_write` recording a truncation (the shutdown test red).

io_uring: `experiments/split-send-verify.toml` on 8b033177, Linux 7.3
(`debian-13-7.3-mainline`), run `01a2611d-5a4f-716c-1dc1-1eaac6061f85`
(context `01a25fe0-9572-7043-aabd-95d9d3a97468`): every gate of the earlier
runs passes, and eight mutations turn the tests red (exit 101): the six
above plus `name_ignored` and `shutdown_records`, the two mio mutations
here.

### Third review (of 3c897576)

A fresh review found two defects on mio, both reproduced by its probe
tests, and doc errors.

- A forward installed before a split send's first poll wrote its bytes
  between the pieces. `send_backpressured` does not borrow the half, so
  `rx.forward_to_conn(&mut tx, n)` can be created while the split future is
  alive. mio checked `split_refusal` only at the forward's install, and
  `Driver::forward_push`, which queues each forwarded chunk, checked
  nothing. `forward_push` now returns the refusal a send gets on the sink
  (`split_refusal`, kind `Other`) and `forward_take_accumulated` ends the
  forward with it. On io_uring each forwarded chunk goes through
  `SendBuilder::submit` (or `send_inner` at `zero_copy_hold_cap`), both of
  which check `split_refusal`; that was read, and the test below runs on
  io_uring too.
- A forward running when a split send was cancelled ended with a plain
  `EPIPE`. `forward_push` now uses `write_shutdown_refusal`, which names
  the truncation. The other `EPIPE`s on both backends' forward paths are for
  a stale source or sink slot, which no truncation record applies to.

Tests (`split_send.rs`, both backends):
`a_forward_installed_before_a_split_send_does_not_land_between_pieces`
(16 MiB message; the forward fails with `Other` and its bytes never reach
the peer) and
`a_running_forward_after_a_dropped_split_send_names_the_truncation`. Each
is red on mio with its fix removed (local). The first test sent 2 MiB at
first; on io_uring (run `01a26145-7e2f-71da-a1b3-fc698813f57b`) it stayed
green with `split_refusal` disabled. I took that to mean the message went
into loopback's socket buffers before the forward's bytes arrived, and
raised it to 16 MiB, above Linux's 4 MiB `tcp_wmem` maximum, with the test
now requiring the forward to fail. The next run
(`01a26161-edca-7143-16b4-25ffc2ccbf5c`) refuted that guess: with
`split_refusal` disabled the forward still failed with `Other` and its
bytes did not reach the peer. On io_uring the 3-byte chunk takes a pool
slot, and `SendBuilder::submit` also refuses such a send while a bounded
send waits on the connection (`ticket_waiting`), which the next piece
does. So io_uring has two refusals for a copied forward chunk, and
`split_refusal` alone covers a guard-only one (the `no_split_refusal`
mutation). The 16 MiB size stays, since it makes "between pieces" hold
on Linux whatever the buffers take.
`a_peer_reset_between_pieces_ends_the_task_and_returns_the_slots` checks
that a peer reset between pieces, which closes the connection and drops its
task (and the split future with it), returns every pool slot, so a split
send on the next connection arrives whole.

An `abort` after a dropped split send: `end_split_truncated` calls
`shutdown_write`, which pushes the Shutdown at once when nothing is queued
or in flight (io_uring) or marks it due before the next wait (mio). An
`abort` made after the drop, as `admission-server.rs` does after a timeout,
then resets the connection after the FIN may have gone out, so the peer can
read the prefix and EOF before the reset. Found by reading the code, not
tested. The rustdoc Cancellation section now says so; `abort` is unchanged,
since the FIN is the documented result of the drop.

io_uring: `experiments/split-send-verify.toml` on ad10574d, Linux 7.3.4
(`debian-13-7.3-mainline`), run `01a26191-5a0a-7184-5097-b7a59f26304a`
(context `01a25fe0-9572-7043-aabd-95d9d3a97468`): every gate passes, and
ten mutations turn the tests red (exit 101): the eight above, `fwd_split`
(both refusals a forwarded chunk meets on io_uring disabled: the forward
test) and `fwd_named` (the `SendBuilder::submit` write-shutdown check
returning the plain `EPIPE`: the running-forward test).
`fwd_split_only` (`split_refusal` alone) stays green, as explained above.

Doc fixes: the application-pieces arm used 18% more worker cycles per
request than 8192 slots (57.0 M against 48.3 M), not 13% (corrected in
place above); the CHANGELOG says a bounded send above a quarter of the
pool and 32 slots was admitted whole before and is now split;
`passed_head` and `waited_for_room` describe the last piece only; the
client crates' `send_guarded` comments no longer say a copy wider than the
pool is refused.

### Fourth review (of ba969d73)

A fresh review found no case where another send's bytes land between
pieces on either backend, and one case where the API differed between
backends:

- On io_uring a guard-only plaintext `submit_batch_admitted` takes no
  pool slot (`needed == 0`) and joined no FIFO, so between pieces
  `batch_plain_ready`'s `split_refusal` refused it with `Other`, while the
  rustdoc says a second bounded send waits behind the pieces. On mio the
  same batch is copied, costs its length in slots, and waited behind the
  pieces already. Fix (4aa822ee): such a batch, made while
  `split_open` names the connection, waits in the FIFO with no slots to
  take; `enqueue_next_send_piece` keeps the next piece ahead of it, so it
  reaches the front only after the last piece is queued. A guard-only
  batch made with no split send open still goes out at once, as before.
  Test: `a_guard_only_admitted_batch_between_pieces_waits_behind_them`
  (`split_send.rs`, both backends); its io_uring mutation is
  `guard_batch_behind`. On mio the fix is not exercised (the batch takes
  slots), so the mutation runs only on io_uring.
- Doc and wording fixes (6c43f1ec): the CHANGELOG folds the split-send
  entry into the unreleased `send_backpressured` Added entry, since no
  release contains `send_backpressured`; a piece is "at most a sixteenth of
  the pool's slots, and at least one slot", since the budget is
  `(slots / 16).max(1)`; the `BackpressuredSend` rustdoc points here for
  measurements instead of quoting figures for earlier designs and the ring
  provider; the default `Budget` allowance is now `SPLIT_MIN_SLOTS` in
  code; the `send_admission` docs say `ADMITTED` counts pieces and the
  samples are io_uring only; design docs that said an oversize bounded
  send is refused with `InvalidInput` carry a dated note.
- The truncation message is now `write half shut: a split send stopped
  after N of M bytes`: `end_split_truncated` records it for a piece that
  failed or was refused as well as for a dropped send. Earlier sections
  quote the old wording ("was cancelled after"), which was current then.
- A non-last piece's id was abandoned by dropping a `SendCompletion` while
  `poll_waiting` held `executor: &mut Executor`; `SendCompletion::drop`
  derives a second `&mut Executor` from `CURRENT_DRIVER`. The piece now
  calls `executor.cancel_send(id)` directly, which is what the drop did.
- Left as is: the `split_refusal` in mio's `send_inner` cannot be reached
  today, because `ticket_waiting` refuses first while the next piece waits;
  it stays, with a comment saying it is defensive. The truncation in mio's
  `DriverCtx::close` is reached only from a TLS encrypt failure during a
  send, which the public API cannot trigger, so no test covers it.

io_uring: `experiments/split-send-verify.toml` on 6c43f1ec, Linux 7.3.4
(`debian-13-7.3-mainline`), run `01a261c0-34bb-719a-17c6-d96cb527289b`
(context `01a25fe0-9572-7043-aabd-95d9d3a97468`): every gate passes,
including the new `gate_clippy_noaccept` (`--workspace --exclude
ringline-bench`), and the eleven mutations turn the tests red (exit 101),
`guard_batch_behind` among them. That one failed for a reason other than
its assertion: with the fix removed the batch resolved on its first poll,
and the test's later `.await` panicked with "polled after completion" in
the handler. a099b468 keeps the first poll's result, so the mutation fails
at `assert!(batch_waited)`; re-run on a099b468:
`01a26245-c14d-71e7-0f9b-7c57757ce520`, in which every gate passes, the
eleven mutations exit 101, and `guard_batch_behind` fails at
`assert!(batch_waited)`. `fwd_split_only` stays green in both runs, as in
the third review.

### A/B prediction (written before the arms run)

Arms: `experiments/tls-16mib-admission/submit-p2.py`, the phase 1 cachebench
configuration with one `send_backpressured` per reply in every arm. `base`
and `base2` are the phase 1 bins (ringline b3f822bc, sends admitted whole);
`split` is ringline 288d2592. Cells at 2048 slots: 16 MiB (`base`, `base2`,
`split`), 1 MiB and 4 MiB (`base`, `split`); at 1024 slots (the default
pool): 16 MiB `split`, and one `base` arm to record its refusal. 4 reps,
shuffled within each rep.

1. 16 MiB / 2048: `split` raises req/s by more than the `base`/`base2`
   floor, close to the phase 1 application-pieces arm (+59.4%), and the
   workers come near 4 busy cores. Pieces are 128 slots (about 2 MiB) here,
   against the 1 MiB pieces of phase 1, so 8 pieces a reply in place of 16:
   I expect fewer admissions per request (about 8 waited per request against
   14.6) and a copied-run share between `base`'s 12% and `piece`'s 26-34%.
   Refuted if `split` is within the floor of `base`, or more than 10% below
   +59%.
2. 16 MiB / 1024: `base` fails every request (refused); `split` serves
   requests, at a req/s below `split` at 2048 slots (pieces of 64 slots, and
   half the pool).
3. Controls at 2048 slots: 1 MiB (65 slots) and 4 MiB (257 slots) are under
   the threshold of 512 slots and are not split, so `split` is within the
   floor of `base` in both. A difference beyond the floor there is a cost of
   the new code on the unsplit path.

### What happened (A/B)

33 arms, all run; 32 pass `cells.py`'s gates. The one that fails is the
single `base` arm at 1024 slots, with 0% hits: every 16 MiB reply was refused
there, as predicted. Arm IDs are in
`experiments/tls-16mib-admission/submitted-rl72p2.txt`. The readers' output is
in `cells-rl72p2.txt`, `percpu-rl72p2.txt`, `zcpool-rl72p2.txt` and
`adm-rl72p2.txt` in the same directory. Medians of 4; spread is
(max - min) / median, the cell's A-vs-A floor.

| value | cell (slots) | req/s (spread) | cores | kcyc/req (spread) | kins/req | worker Mcyc/req | GET p99 ms |
|---|---|---|---|---|---|---|---|
| 16 MiB | base (2048) | 158 (2.5%) | 1.87 | 64,959 (0.9%) | 61,393 | 44.2 | 1091 |
| 16 MiB | base2 (2048) | 160 (2.5%) | 1.91 | 65,795 (2.6%) | 61,609 | 44.7 | 1065 |
| 16 MiB | split (2048) | 254 (1.2%) | 3.94 | 85,024 (2.3%) | 64,660 | 56.9 | 833 |
| 16 MiB | split (1024) | 246 (7.3%) | 3.89 | 84,802 (6.3%) | 64,145 | 58.0 | 805 |
| 4 MiB | base (2048) | 960.5 (1.9%) | 4.00 | 22,006 (2.9%) | 15,998 | 15.2 | 285 |
| 4 MiB | split (2048) | 963.5 (2.5%) | 4.00 | 21,940 (3.5%) | 15,959 | 15.2 | 279 |
| 1 MiB | base (2048) | 4212 (1.3%) | 4.00 | 5217 (6.2%) | 4043 | 3.48 | 138 |
| 1 MiB | split (2048) | 4232 (0.4%) | 4.00 | 5096 (1.1%) | 3986 | 3.46 | 46 |

Differences. A difference is real when it is beyond the larger spread of the
pair.

| pair | req/s | kcyc/req | GET p99 |
|---|---|---|---|
| 16 MiB base2 vs base (A-vs-A) | +1.3%, within | +1.3%, within | -2.3%, within |
| 16 MiB split 2048 vs base | +60.8%, real | +30.9%, real | -23.7%, real |
| 16 MiB split 1024 vs base (2048) | +55.7%, real | +30.5%, real | -26.2%, within |
| 16 MiB split 2048 vs split 1024 | +3.3%, within | +0.3%, within | +3.4%, within |
| 4 MiB split vs base | +0.3%, within | -0.3%, within | -2.2%, within |
| 1 MiB split vs base | +0.5%, within | -2.3%, within | -66.7%, within (p99 spread 128%) |

Admission (`adm.py`, medians of 4):

| value | cell (slots) | waited/req | admitted/req | mean wait | slots of a waiter | slots in use | connections waiting | samples with a waiter |
|---|---|---|---|---|---|---|---|---|
| 16 MiB | base (2048) | 0.998 | 1.005 | 771 ms | 935 | 1305 | 30.1 | 100% |
| 16 MiB | split (2048) | 8.17 | 8.22 | 42.7 ms | 114 | 1684 | 23.4 | 100% |
| 16 MiB | split (1024) | 15.4 | 15.4 | 25.9 ms | 61 | 729 | 25.5 | 100% |
| 4 MiB | base (2048) | 0.933 | 1.001 | 30.8 ms | 237 | 1414 | 7.2 | 95% |
| 4 MiB | split (2048) | 0.889 | 1.001 | 30.2 ms | 237 | 1401 | 6.7 | 92% |
| 1 MiB | both | 0 | 1 | — | — | 567-675 | 0 | 0% |

Zero-copy runs refused by `ZeroCopyHeld` and sent as copies, range of 4
(`zcpool.py`). At 16 MiB: base 11.8-12.2%, split 2048 28.8-38.2%, split
1024 40.9-45.6%. At 4 MiB: base 11.9-21.1%, split 8.5-16.3%. At 1 MiB:
under 2% in both. RINGLINE-71's change to `submit_coalesced_run` was not in
these bins.

## Outcome (phase 2)

Prediction results:

1. Holds. At 16 MiB with 2048 slots, `split` raises req/s by 60.8% against
   `base`, far beyond the 2.5% floor. The phase 1 application-pieces arm
   gained 59.4%. The workers are 3.94 of 4 cores busy. Each reply is 8.2
   admissions, as predicted (128-slot pieces), and the mean wait falls from
   771 ms to 43 ms. The copied-run share is 29-38%. I predicted it between
   `base`'s 12% and `piece`'s 26-34%; it overlaps `piece`'s range and goes
   above it. Worker cycles per request (56.9 M) match phase 1's `piece`
   (57.0 M), so the extra cost against an 8192-slot pool (48.3 M in phase 1)
   is the same as with application pieces: more connections drain at once,
   and more runs reach the zero-copy pool limit and are copied.
2. Holds. At the default 1024-slot pool, `base` serves no 16 MiB reply.
   `split` serves 246 req/s, 55.7% above `base` at twice the pool. I
   predicted it below `split` at 2048 slots; it is 3.3% below, within the
   7.3% floor of the 1024-slot cell. That cell's spread is the largest here
   (one rep at 16.8% fewer busy cores), and its copied-run share is higher
   (41-46%).
3. Holds. The 1 MiB and 4 MiB controls are not split (one admission per
   request in both arms) and are within the floor on every metric. The
   unsplit path has no measurable cost.

Decision: GO. Large bounded sends are admitted in pieces, with no new
setting, on both backends. At 16 MiB the change matches the phase 1
application workaround, and a reply size the default pool refused now
serves within 3.3% of a pool twice the size. It leaves the cost phase 1
found: about 18% more worker cycles per request than an 8192-slot pool,
because 29-46% of zero-copy runs are copied at the `ZeroCopyHeld` limit.
RINGLINE-71 closed NO-GO on the rack for a larger run cap; its run-shrink
variant is not on main (tag `ringline-71-run-shrink`,
`docs/journal/2026-12-tls-coalesced-run-cap.md`) and was not measured at
16 MiB. The copied-run cost at 16 MiB stays open; RINGLINE-74, the run-cap
sweep after this change, is the place to measure it.

Not measured here: EC2, mio, and pieces of another size at 2048 slots.
The phase 1 1 MiB pieces and these 2 MiB pieces give the same req/s
(+59.4% and +60.8% against base, both runs of 4), so the piece size
between those two does not matter at this cell.
