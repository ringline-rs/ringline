# TLS large replies: sealing one send in pieces

- **Status:** closed. NO-GO: at TLS 1 MiB the prototype is 14.4% slower in
  req/s and costs 15.8% more cycles per request than its control. In a
  profile, the largest added cost (152 µs/req of a net +213) is the prototype's
  copy of the unsealed plaintext.
- **Span:** Dec 2026 · RINGLINE-56 · prototype 96742917 on edf6de24 (RINGLINE-55);
  the measured binary was built at f8a1015e, whose library code is 96742917's ·
  SystemsLab contexts `01a24ef9-ce2f-701b-bc64-5aa913a211a9` (io_uring gate) and
  `01a23e97-0c6d-7088-8562-f507969fc5ec` (cachebench arms and the profiled arms)
- **Where the code is:** the prototype, its tests, the experiment specs and
  the arm lists under `experiments/tls-piecewise-arms/` are on
  brayniac/ringline branch `task/ringline-56` (head 4002f432), not on main. Paths
  below that are not on main refer to that branch.

## Goal

RINGLINE-55 (`2026-12-tls-large-reply-copy-cost.md`) found that at large TLS
replies the kernel's send copy costs about 3x tokio-rustls' per byte, and
inferred that the records have left the cache by the time the kernel copies
them. Its change, edf6de24, submits the ring inside a task pass once 64 KiB of records
are sealed. That caps sealing across tasks. One `send` of a 1 MiB reply still
seals all of its ~65 records (`encrypt_to_sends`) before any reaches the
kernel, and 1 MiB is twice the 512 KiB L2.

On the tokio side (bakeoff RESULTS.md, "The TLS gap: tokio's buffer limit"),
raising tokio-rustls' buffer limit from 64 KiB to 1 MiB so that tokio also
seals a whole reply before writing it raised tokio's cycles per request at
TLS 1 MiB by 7.5% (5001 to 5378 kcyc/req) and its kernel send copy, per
request in AES-seal samples, from 0.19 to 0.47. So the per-reply batch is worth about that much.

RINGLINE-55 already ruled out splitting the reply in the application
(`--send-chunk`): every awaited piece added instructions (+5.3% kins/req at
64 KiB pieces), and cycles rose. A fix must not add an await or a wake per
piece.

## Which design

Two candidates were given.

1. Seal a piece, push its SQE, `ring.flush()`, seal the next, all in the same
   call. This does not work as stated. A connection has at most one send in
   the kernel (`ConnSendState`, Domain Invariant 2), so piece 2 cannot be
   pushed until piece 1's CQE has been processed, and that happens in the
   next `drain_completions`, not inside the task's poll. Pieces 2..N would be
   sealed and queued behind piece 1 exactly as today: only the first 64 KiB
   would be copied while cached. Pushing piece 2 as its own SQE while piece 1
   is in flight breaks invariant 2 (a short send of piece 1 would put piece
   2's records ahead of piece 1's rest). Linking the SQEs does not help: a
   link chain cannot span two submits, and the flush between pieces is the
   point.
2. Seal the next piece when the previous piece's send completes. This keeps
   one send in flight, keeps record order equal to queue order, and adds no
   task wake: the completion handler seals. It needs the remaining plaintext
   held after the call returns. `send` and `send_backpressured` borrow the
   caller's bytes only for the call (and `mem::forget` of a
   `BackpressuredSend` ends the borrow without a drop), so the prototype
   copies the rest into a buffer it owns. That is one extra memcpy of the
   reply minus its first piece; whether the cache saving beats it is what
   the measurement answers.

The prototype implements 2.

## The prototype (96742917)

- A TLS send longer than two pieces (`tls_send_piece`, 64 KiB rounded down
  to whole records) seals its first piece in `DriverCtx::encrypt_tls_send`
  and keeps the rest as the connection's `UnsealedTail`
  (`ringline/src/handler.rs`): the copied plaintext, the send's slot
  reservation that no piece has used, and the awaited send's id.
- `Driver::submit_next_queued_inner` seals the next piece (`Driver::seal_tail`)
  when the queue is empty, which is when everything ahead of the tail has
  completed. The last piece takes up to two pieces' worth, carries the id
  and returns the unused slots.
- `drain_completions` submits the ring once the completions it has
  dispatched sealed `SUBMIT_AFTER_SEALED` (64 KiB) of records
  (`submit_sealed_mid_drain`), so each piece is copied by the kernel right
  after it is sealed, not after the next task pass.
- Ordering: anything else sealed on the connection is ordered against the
  tail. A later send (`DriverCtx::send_tls`) and the close_notify
  (`DriverCtx::close`, `Driver::queue_tls_close_notify`) seal the whole tail
  first. Receive-path output (a key_update, an alert) is sealed before the
  tail's next piece and queued ahead of it, which is its sealing order.
  Sealed output waiting for slots (`ConnSendState::sealed`) was sealed
  before the tail's next piece, so no piece is sealed while it waits;
  `try_finalize_close` places it and then resumes the tail.
- Slots: the whole send's ciphertext bound is reserved when it is made, as
  before, and held by the tail until its last piece, so no piece can run out
  of slots after rustls has spent sequence numbers. Pieces of whole records
  keep the record count within the bound.
- Teardown (`release_queued_sends`, all four call sites) returns the tail's
  slots and fails its send.
- Tail buffers are reused per worker thread (up to 64).
- Not covered: the `tls-buffered` engine (sealed whole, as before); the mio
  backend; a send made while sealed output waits for slots behind a tail
  (dropped with an error and the connection closed; admission is expected
  to make this unreachable).
- `RINGLINE_EXP_TLS_PIECE` (bytes; 0 seals whole) overrides the piece size.
  It is an experiment knob, not for merging.

Counters: `ringline/ring` `op=tls_piece_sealed` (pieces sealed from the
completion path) and `op=submit_mid_drain`.

## Prediction (written before any measurement)

Arms: cachebench, same method as RINGLINE-55 (4 workers, 128 connections,
90/10 GET/SET, TLS 1.3 AES-128-GCM on ring, memory tier). Control
bins built from edf6de24, treatment from the prototype, both with bakeoff
be41bca and otherwise identical binaries; 4 interleaved reps a side. Floors
from `cachebench/results/cells-seed4.tsv` (RINGLINE-55 quotes 1.1% kcyc/req
and 1.2% req/s at TLS 1 MiB).

- TLS 1 MiB: kcyc/req lower than the control by more than the floor,
  about 5-12%. Instructions per request up 1-4% (the extra memcpy, and about
  16 `sendmsg` and CQEs per reply instead of about 3). Refuted if kcyc/req is
  within the floor or higher.
- TLS 64 KiB: a 64 KiB reply is under two pieces and is sealed whole, so no
  change beyond the floor. This is the control cell for the mechanism; a
  move here means the change costs something outside piecewise sealing.
- TLS 4 KiB and 256 B: within the floor.

## What happened

### Verification

The io_uring gate (`experiments/tls-piecewise-seal-verify.toml`) passed at
b21b6a93, run `01a24f04-c567-717c-d314-a0b5498baa74`: fmt, clippy with
`-D warnings` on io_uring, `force-mio`, `tls-buffered` and the stub engine,
rustdoc, `cargo test -p ringline` on io_uring (Linux 6.12), and the lib TLS
tests with `tls-buffered`.

The unit tests are in `event_loop.rs` under "Piecewise TLS sealing". Each of
five mutations, applied in the same run, turned its test red:

| mutation | test that failed |
|---|---|
| seal the whole tail at the first completion | `piecewise_tls_send_seals_the_next_piece_on_completion` ("one completion seals one piece") |
| never seal from the completion path | same test, same assertion |
| a later send does not seal the tail first | `tls_send_behind_a_tail_follows_all_of_it` |
| the send id rides on the first piece | `piecewise_tls_send_seals_the_next_piece_on_completion` ("settles after its last piece") |
| teardown leaves the tail | `abort_releases_a_tls_tail` |

The first gate run (`01a24ef9-dfcf-71c1-a2d1-29a512464bcc`) failed one existing
integration test, `tests/tls_send_pool_held.rs`. It asserted that straight
after a 147,556-byte send the connection holds the 10 slots its ciphertext
fills. With piecewise sealing the tail keeps the rest of the 11-slot bound
reserved until its last piece, so it holds 11. That is the intended
behaviour, and the test now says so (72faa12b).

### Measurement

32 arms on context `01a23e97-0c6d-7088-8562-f507969fc5ec`, 4 reps a side, interleaved (IDs in
`experiments/tls-piecewise-arms/submitted-rl56.txt`, arm list
`arms-rl56.json`). All 32 succeeded. Cells from bakeoff be41bca's
`cachebench/rack/cells.py`; the verdict "real" means the difference of
medians exceeds the larger of the two arms' spreads ((max-min)/median).

| value | arm | req/s | kcyc/req | kins/req | GET p99 us | cores |
|---|---|---|---|---|---|---|
| 256 B | control | 394,078 | 60.15 | 35.58 | 395 | 4.00 |
| 256 B | piecewise | 393,460 | 60.52 | 35.74 | 397 | 4.00 |
| 4 KiB | control | 291,124 | 83.76 | 53.70 | 559 | 3.99 |
| 4 KiB | piecewise | 289,844 | 84.44 | 54.11 | 569 | 3.99 |
| 64 KiB | control | 50,660 | 388.9 | 264.0 | 2,973 | 4.00 |
| 64 KiB | piecewise | 50,774 | 386.8 | 264.3 | 2,702 | 4.00 |
| 1 MiB | control | 3,136 | 6,000 | 3,751 | 31,719 | 4.00 |
| 1 MiB | piecewise | 2,685 | 6,948 | 4,038 | 47,710 | 4.00 |

Piecewise against control:

| value | req/s | kcyc/req | kins/req | GET p99 |
|---|---|---|---|---|
| 256 B | -0.2% (within) | +0.6% (within) | +0.4% (real) | +0.5% (within) |
| 4 KiB | -0.4% (within) | +0.8% (within) | +0.8% (within) | +1.8% (within) |
| 64 KiB | +0.2% (within) | -0.6% (within) | +0.1% (within) | -9.1% (within) |
| 1 MiB | -14.4% (real) | +15.8% (real) | +7.7% (real) | +50.4% (real) |

The 64 KiB cell, where a reply is sealed whole, did not move, so the cost at
1 MiB comes from piecewise sealing itself. The 1 MiB result is the opposite
sign to the prediction (-5 to -12% kcyc/req), which refutes it.
Instructions per request rose 7.7%, above the predicted 1-4%.

No counter was captured. The cachebench server prints ring counters only
when built with a logging feature, and `bins-rl56a` was not, so
`op=tls_piece_sealed` and `op=submit_mid_drain` were not observed. The
measured arms were not profiled (`rack/arm.toml` defaults `profile = "0"`);
the profile below comes from four separate arms.

### Profile

Four more arms on the same context, with the same bins, profiled and left
out of the cells (bakeoff be41bca `rack/arm.toml` with `profile = "1"`),
in the order piecewise, control, control, piecewise:

- `p0-rl56pw` `01a2524c-c9d5-713b-152d-8c05aaf21f44`
- `p1-rl56ctl` `01a2524c-cadc-7143-e9bf-b383c4a798d9`
- `p2-rl56ctl` `01a2524c-cb82-7180-3b13-1bb7f8db1190`
- `p3-rl56pw` `01a2524c-ccaa-712a-e112-662039a518b2`

All four passed cachebench's gates (no errors, 100% hits, client under 10%
busy, 4.0 server cores). Piecewise ran 2,684 and 2,676 req/s, the control
3,129 and 3,120: -14.2%, against -14.4% in the unprofiled cells. kcyc/req
from the PMU counters was 7,281 and 7,382 piecewise, 6,400 and 6,396
control; profiling raises both against the unprofiled cells.

Method: `perf record -e cpu-clock` at 999 Hz with DWARF call graphs, about
7,960 samples per arm. µs/req is a bucket's share of samples times server
cores over req/s. libc's memcpy and memmove are unresolved, so each copy is
attributed to the nearest named caller. `cpu-clock` in a KVM guest counts
time, not cycles. The two reps of each side agree within 13 µs/req on
every line; the table gives their means.

| µs/req | piecewise | control | difference |
|---|---|---|---|
| total | 1,492 | 1,279 | +213 |
| AES-GCM | 254 | 250 | +4 |
| user-space copies | 622 | 441 | +182 |
| of which `tail_buffer` (the copy of the unsealed rest) | 152 | 0 | +152 |
| of which the seal copy (`tls13_record_in`) | 211 | 177 | +34 |
| of which the cache server's value copy (cachebench's store) | 203 | 206 | -4 |
| kernel copies | 79 | 184 | -105 |
| of which the copy into the socket on send (perf symbol `tcp_sendmsg_locked`) | 44 | 149 | -105 |
| page zeroing (under `io_uring_enter`) | 149 | 141 | +8 |
| other kernel network and io_uring time | 294 | 190 | +105 |
| other | 94 | 76 | +18 |

What it shows:

- The tail copy is the largest added cost: 152 µs/req, a copy the control
  does not make. The seal copy also rises by 34 µs/req. The later pieces are
  sealed from the copied buffer; that the rise comes from reading that
  buffer outside the cache is not measured.
- The kernel's copy of the same bytes into the socket falls from 149 to
  44 µs/req, which is the saving the design aimed at. RINGLINE-55
  attributed this copy's cost to cache misses; that is still inferred,
  since no cache-miss counter was captured.
- Other kernel time in the send path rises by 105 µs/req, spread with no
  leaf above +9. `io_uring_enter` is flat inclusive (about 490 µs/req) while
  its send part falls by about 40, so about 40 of the 105 is other work
  inside it and the rest is outside it. This fits about 16 sends per reply
  in place of about 3; sends per request were not counted.
- AES-GCM, the cache server's value copy, receive copies and page zeroing do not
  move beyond the reps.

## Outcome

NO-GO for sealing a large TLS send one 64 KiB piece per send completion.

Both arms ran at 4.00 cores, so the req/s loss is the rise in cycles per
request (6000/6948 predicts -13.6% against -14.4% measured), not idle time
waiting on completions. Instructions rose 7.7% (+287k per request) and
cycles per instruction rose from 1.60 to 1.72. Two causes were proposed
before the profile:

1. Per-piece overhead. The control queues a 1 MiB reply's ~65 sealed slots
   at once, and `submit_coalesced_run` sends up to `MAX_IOVECS` (32) slots,
   about 512 KiB, per `sendmsg`, so a reply leaves in about 3 sends. The
   prototype has one piece queued at a time (4 slots; the last piece up to
   two pieces' worth) and seals the next one only after that piece's CQE is
   processed, so a reply takes about 16 sends, CQEs and mid-drain submits.
2. The tail copy. The prototype copies the unsealed rest of the reply,
   about 960 KiB, into a per-worker buffer larger than the 512 KiB L2, and
   seals the later pieces from that buffer after it has left the cache.
   This can cancel the cache saving the design was meant to get.

The profile fits both and puts more on the tail copy. Against the
control, piecewise adds 152 µs/req in the tail copy, 34 in the seal copy
and about 105 of other kernel send-path time, and saves 105 in the kernel's
send copy: +213 µs/req in all. That the 105 comes from per-piece sends, and
that the seal copy rises because the tail buffer has left the cache, are
inferred.

Reopen only with a design that removes both costs: one that seals later
pieces from the caller's buffer without copying it, which needs a send API
that keeps that buffer alive across completions, and that keeps more than
one piece queued so a reply still leaves in a few sends. The profile bounds
what that could gain (inferred, not tested): with the tail copy, the seal
copy's rise and the extra send-path time all gone and the kernel saving
kept, a 1 MiB reply would cost about 80 µs/req less than the control, about
6% of its 1,279. This assumes a design that sends a reply in a few sends
and still keeps the kernel saving; queueing more sealed pieces works
against that saving, so 80 µs/req is an upper bound. Pieces larger than
64 KiB (`RINGLINE_EXP_TLS_PIECE`) were not measured; tokio's data puts most
of the cache cost already at 256 KiB, so a 256 KiB piece would recover
little of what this was after.

The prototype stays on brayniac/ringline branch `task/ringline-56`
(prototype 96742917, head 4002f432); it is not merged.
