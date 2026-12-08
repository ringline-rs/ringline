# TLS large replies: why ringline's copies cost more per byte than tokio-rustls'

- **Status:** closed. Hypothesis 1 as stated is refuted and hypothesis 2 is not
  supported. A narrower mechanism (H1') is supported. The change it led to
  (a ring submit inside the task pass after 64 KiB of sealed TLS records)
  closes part of the gap at 64 KiB and 1 MiB and costs nothing measurable at
  256 B and 4 KiB.
- **Span:** Dec 2026 · RINGLINE-55 · experiment commits on the
  brayniac/ringline branch `task/ringline-55` · SystemsLab context
  `01a23e97-0c6d-7088-8562-f507969fc5ec`

## Goal

A cache server built on one storage engine under three runtimes spent 12-18%
fewer cycles per request on tokio + tokio-rustls than on ringline at TLS reply
sizes of 64 KiB and above. At 1 MiB the figures were 4970 against 6093 kcyc/req,
with about equal instructions per request (3881k against 3782k). The setup: 4
workers, 128 connections, 90/10 GET/SET, closed loop, TLS 1.3 AES-128-GCM with
the `ring` provider, server in a 12-core guest on a Threadripper 1950X (8 MiB L3
shared by the 4 workers), SMT off. Profiles put the difference in copies. The
kernel's copy under the perf symbol `tcp_sendmsg` cost about 3x tokio's per
AES-sealed byte, with ringline copying no more bytes. Two hypotheses were given:

1. Records are sealed into send-pool slots long before the kernel copies them,
   so they have left the cache by the copy.
2. The send pool's slots are cold when first written.

The headline metric is server kcyc/req at TLS 1 MiB, with the A-vs-A floor
of that cell from the comparison study (seed 4 on the SystemsLab context
above): 1.1% kcyc/req, 1.2% req/s, over 4 reps; the predictions below use
this floor. In the result tables, "real" means the difference between the two arms' medians is larger than the
larger of the two arms' spreads (max − min over median of that arm's runs)
in that cell; "within floor" means it is not.

## What happened

### Read from the code first

- `SendCopyPool`'s free list is a `Vec` used with `push`/`pop`
  (`ringline/src/buffer/send_copy.rs`), so slots are already reused
  most-recently-freed first. The suggested "LIFO slot reuse" experiment is the
  current behaviour. With LIFO reuse the slots that are written are the ones
  most recently released, so hypothesis 2 reduces to the number of slots in
  use at once.
- `encrypt_to_sends` (`ringline/src/tls/backend_uring.rs`) seals a whole
  message into slots before any SQE is built. A coalesced run is at most
  `MAX_IOVECS` = 32 slots (about 512 KiB) per `sendmsg`. A 1 MiB reply goes out
  as three runs in sequence, the later ones pushed from the completion of the
  earlier ones.
- The task's poll only pushes SQEs. The ring is submitted once per task pass,
  after every ready task has run (`poll_ready_tasks`, then `ring.flush()` in
  `AsyncEventLoop::run`).
- The kernel copy runs inline in `io_uring_enter` on the worker thread
  (perf stacks in experiments `01a24c39-a686` and `01a24c39-a714`:
  `io_submit_sqes` → `io_issue_sqe` → `io_sendmsg` → `tcp_sendmsg` →
  `_copy_from_iter`), not on an io-wq thread. It is not a cross-core copy.

### Experiment 1: bound how far sealing runs ahead, per connection

A `--send-chunk N` option in the cache server sends a reply as consecutive
`send_backpressured` calls of at most N bytes, each awaited before the next is
sealed. At 64 KiB this bounds each connection's sealed-but-uncopied bytes to
about what tokio-rustls allows: rustls' `sendable_tls` limit defaults to 64 KiB.
All arms come from one build (SystemsLab artifact bins-rl55a, ringline a57aa470), and run 4-way
interleaved.

Prediction (written first): H1 predicts kcyc/req falls as N shrinks, by
5-12% at 64 KiB. It is refuted if 64 KiB is within the floor or higher.

| send_chunk | req/s | kcyc/req | kins/req | spread of kcyc/req |
|---|---|---|---|---|
| 0 (one send) | 3074 | 6129 | 3773 | 1.6% |
| 256 KiB | 2949 | 6343 (+3.5%) | 3827 | 0.3% |
| 64 KiB | 2814 | 6709 (+9.5%) | 3971 | 1.0% |
| 16 KiB | 2682 | 7306 (+19%) | 4691 | 0.9% |

Medians of 2 runs per cell (reps 0 and 1; reps 2 and 3 were cancelled for
rack time once the trend was many floors wide). Experiments:
`01a24c00-dde7-7163-f553-538889553cac` to
`01a24c00-e0ec-71f6-1a01-3503f708006a` on the context above.

Every chunk size cost more, and more as the chunk shrank. Instructions per
request rose with the number of chunks: each awaited chunk is one more
admission, wake, poll, SQE and `sendmsg`.

Profiles of chunk 0 and chunk 64K, 10 s of cpu-clock at 199 Hz on the server
process (experiments `01a24c39-a686-71c3-7892-097cb706e575` and
`01a24c39-a714-7135-749f-6b1f85a14680`), counted per AES-seal sample. AES
sealing is the same work per byte in both:

| per AES-seal sample | chunk 0 | chunk 64K | tokio (comparison study) |
|---|---|---|---|
| kernel copy under `tcp_sendmsg` | 0.74 | 0.64 | 0.22 |
| plaintext copy into slot | 0.76 | 0.93 | 0.51 (2 copies) |
| other kernel | 0.58 | 1.02 | |
| page zeroing in sendmsg | 0.53 | 0.49 | 0.42 |

Bounding the per-connection gap to tokio's size cut the kernel copy's cost by
14% and left it at about 3x tokio's. **Hypothesis 1 as stated is refuted** as
the main cause: the gap between sealing a connection's records and the kernel
copying them is not what makes the copy expensive. The plaintext copy into the
slot became more expensive per byte with chunking, when the slots it wrote
were the ones just released by the same connection. That is the opposite of
what hypothesis 2 predicts, and **hypothesis 2 is not supported**. It was not
tested in isolation.

### Experiment 2: submit sealed records within the task pass (H1')

The profile result left a different gap. With chunking, a task's SQE still
waits for every other ready task in the pass to run and seal before the one
`ring.flush()` submits them all. With 32 connections a worker, a pass can seal
megabytes before any kernel copy. tokio-rustls calls `writev` from inside each
task's poll. H1': the per-pass batch, not the per-connection gap, evicts the
sealed records from the 512 KiB L2 before the kernel copies them.

Experiment commit 89c000c9 (branch `task/ringline-55`) adds `RINGLINE_EXP_FLUSH_SLOTS=N`. `poll_ready_tasks`
calls `ring.flush()` before polling the next task once tasks have taken N slots
from `alloc_raw_reserved` (TLS sealing) since the last such flush. It is unset
by default and not for merging. The arms come from SystemsLab artifact bins-rl55b (ringline
89c000c9) and run 4-way interleaved.

Prediction (written first): chunk 64K with N = 4 below chunk 64K with N = 0 by
more than the floor; a smaller effect at chunk 0, where one task seals a whole
1 MiB, more than L2, before any copy.

| send_chunk | flush every | req/s | kcyc/req | kins/req | spread of kcyc/req |
|---|---|---|---|---|---|
| 0 | off | 3108 | 6078 | 3775 | 0.2% |
| 0 | 4 slots | 3136 (+0.9%) | 5961 (−1.9%) | 3742 | 0.1% |
| 64 KiB | off | 2826 | 6703 | 3976 | 0.2% |
| 64 KiB | 4 slots | 3100 (+9.7%) | 6170 (−7.9%) | 3951 | 0.5% |

Medians of 2 runs per cell (experiments `01a24c63-78cd-7163-d62f-2e43f1784a91` to
`01a24c63-7b53-71f9-efe6-9732015c7a54`).
Instructions per request moved by under 1% in both pairs, so the cycles saved
are stalls, as a cache explanation requires. The prediction held, including
the smaller effect at chunk 0. The submit inside the pass did not recover what
chunking costs (64 KiB with the flush is still 1.5% above one send without
it), because the awaited chunks' extra instructions remain.

### Experiment 3: the change itself

The change replaces the experiment knob. `SendCopyPool::set_filled`, which
both TLS engines call with each slot's length for application-data records
(the buffered engine also for handshake and alert output), adds the length
to a count. `poll_ready_tasks` takes the count at the start of each pass,
calls `ring.flush()` before polling the next task once the count reaches
`SUBMIT_AFTER_SEALED` (64 KiB), takes it again, and counts the flush in
`ringline/ring` `op=submit_mid_pass` (whether or not an SQE is queued). It
counts bytes, not slots, so small replies rarely reach it.

A first measurement of the change without the counter (dce17b90 on
`task/ringline-55`, 2 runs per cell, reps 2 and 3 cancelled) showed req/s
0.6-0.8% lower at 256 B and 4 KiB with cycles per request unchanged. The
measurement below replaces it: 4 interleaved runs per cell, seed 7. The
control is upstream a57aa470 and the treatment is a57aa470 with this change,
counter included. Both cache-server builds run the same once-a-second thread
that logs the counter (the control logs 0), so the two differ only in
ringline. Experiments `01a24d4c-4060-719f-bb5c-9b0f24ab7fbb` to
`01a24d4c-50ed-7114-967a-e2dd129a4bb3` on the context
above.

Prediction (written first, for the uncounted build): about −2% kcyc/req at
1 MiB; several percent at 64 KiB, whose ~64 KiB-per-task sealing in a pass
is the case the submit breaks up; 256 B and 4 KiB within the floor.

| value | control req/s | change req/s | req/s | control kcyc/req | change kcyc/req | kcyc/req | mid-pass submits per request |
|---|---|---|---|---|---|---|---|
| 256 B | 392384 | 393670 | +0.3% (within floor) | 60.42 | 60.33 | −0.2% (within floor) | 0 |
| 4 KiB | 290054 | 289679 | −0.1% (within floor) | 84.56 | 84.79 | +0.3% (within floor) | 0.0038 |
| 64 KiB | 48212 | 50761 | +5.3% (within floor) | 411.4 | 387.7 | −5.7% (real) | 0.866 |
| 1 MiB | 3096 | 3137 | +1.3% (real) | 6086 | 5994 | −1.5% (real) | 0.847 |

Medians of 4 runs; "real" and "within floor" as defined in the goal.
Instructions per request (control → change): 256 B 35.54 → 35.59, 4 KiB
53.99 → 54.06, 64 KiB 267.6 → 263.6 (−1.5%, real), 1 MiB 3774 → 3756
(−0.5%, within floor). The 64 KiB req/s difference is within the floor
only because one control run makes that cell's spread 5.7%; the change's
spread is 0.7%. Requests include the 10% SETs, so 0.85 submits per request
at 1 MiB is about one per GET.

The prediction held. At 256 B the submit never fired in about 30 million
requests, and at 4 KiB it fired about once in 260 requests; neither cell
moved. The 2-run drop at those sizes did not reproduce.

At 1 MiB the submit fires about once per reply. The check runs between
tasks, so one task seals its whole 1 MiB reply before the submit; the change
helps only by not making that reply wait for the next tasks' sealing.

## Outcome

- Hypothesis 1 as stated is refuted. Bounding each connection's sealed but
  uncopied bytes to tokio-rustls' 64 KiB left the kernel copy at 3x tokio's
  cost per byte, and the awaited pieces cost 3.5-19% more cycles per request.
- Hypothesis 2 is not supported. The pool is already LIFO, and the copy into
  just-released slots got more expensive per byte, not less.
- A contributing mechanism found is that a worker submits its ring once per
  task pass.
  Every ready task seals its reply before the kernel copies any of them, and
  we infer that the sealed records leave the L2 cache in between (cycles
  fell more than instructions; no cache-miss counters were available). Submitting inside the pass
  once 64 KiB of records are sealed lowered cycles per request by more than
  instructions per request (64 KiB: −5.7% against −1.5%; 1 MiB: −1.5%
  against −0.5%). The change does this by default.
- The gap to tokio at 1 MiB is mostly still there. At 64 KiB the change
  closes about two fifths of the gap to tokio (411.4 → 387.7 kcyc/req
  against tokio's 351.8 in the comparison study). At 1 MiB it closes under a
  tenth (6086 → 5994 against 4970).
- At 256 B and 4 KiB the change is within the floor in req/s and kcyc/req
  (4 runs).

## Lessons / open questions

- A per-byte cost difference with equal byte counts pointed at cache, and the
  first suggested mechanism was at the wrong scope (per connection instead of
  per pass). The profile of the experiment that bounded it showed this: the
  variable moved and the copy cost hardly did.
- Where the ring is submitted affects cache behaviour as well as syscall
  count.
  `flush()` after the pass was placed to save `io_uring_enter` calls; with
  large sends that batching costs cycles under `tcp_sendmsg` (perf symbol,
  experiments `01a24c39-a686` and `01a24c39-a714`), which we infer are cache
  misses.
- Not tested: thresholds other than 4 slots (stand-in) and 64 KiB (change);
  whether a `Config` knob is worth having; plaintext copy sends, which go
  through `copy_in`, not `set_filled`, and are not counted; the mio backend
  and the `ringline_uring_backend` build, which this change does not touch.
- What remains at 1 MiB: a whole reply is sealed in one call, 1 MiB against a
  512 KiB L2, and its second and third `sendmsg` runs are pushed from earlier
  completions, after the socket has room. Sealing later needs the plaintext
  kept until then, which `send` cannot do. `send_backpressured` could do it,
  but another send on the connection can be admitted between pieces, since
  the future does not borrow the `SendHalf` (prototype fd02e2c8 on `task/ringline-55`,
  reverted there). Sealing one send in pieces from its completions is
  RINGLINE-56.
- Reopen hypothesis 2 on a host with LLC-miss counters (vPMU or bare metal),
  measuring misses in the copy into the slot directly.
