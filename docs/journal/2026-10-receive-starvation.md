# Receive starvation at high connection counts, and what holds receive memory

- **Status:** closed. On main `ef2b03f2` (kernel 6.12, 2 workers, copy
  echo with a 32,768-slot send pool), none of the three failures remain at
  10,000 or 16,384 connections (Recheck on main, below). Why some
  forward-echo configurations here left 0 unanswered, where `ef2b03f2`
  left about 14,336 at 16,384 × 256 B, is not known.
- **Span:** 2026-10-12 to 2026-10-14 · #657, #658 (issue), #660 · the rig's
  experiment specs (`experiments/recv-inc-matrix/`) and the builds they ran
  are not in the repository · recheck 2026-12-28 to 2026-12-29 (RINGLINE-9,
  specs in `experiments/ringline-9/`)

## Goal

Landing step 6 of #622 (`docs/recv-incremental-ring-design.md`) measures
ringline with `recv_incremental` against the 256 × 16 KiB ring. Those runs
found connections that received no response for a whole run, in both
configurations, and found that the incremental configuration's resident
memory grows with connection count and message size. This entry records what
each of those turned out to be.

## Setup

Every rig number here is from the same setup unless a section says
otherwise:

- Server VM on hv02 (shape `z1.c`), load-generator VM on hv01 (`z2.c`), over
  each guest's 4 × 10 GbE bond.
- `bench-server --echo-mode forward` with 2 workers. That mode is `with_data`
  plus `forward_recv_buf`, what a protocol server's read loop does.
- `bench-client`, closed loop, one message in flight per connection, 3 s
  warmup and 12 s measured.
- Kernels: Debian 12 (6.1), Ubuntu 24.04 (6.8), Debian 13 (6.12), and
  Debian 13 backports (7.1).
- TCP receives are one-shot buffer-select receives, the default since #647:
  each connection has one receive in flight, which takes one buffer from the
  ring.

> RINGLINE-158: every req/s figure in this entry, and every throughput ratio
> built on them, is from closed-loop `bench-client` counts, which until
> 0.7.0-alpha.340 could be off by up to 255 operations per connection over
> the measured window, in either direction (warmup operations counted, and a
> connection still waiting at the end losing its last ones). With 10,000 or
> 16,384 connections and a 12 s window that is 255 × C / 12 = 212,500 or
> 348,160 ops/s, as large as or larger than every rate reported here
> (129–545% at 256 B × 10,000, 214–391% at 256 B × 16,384, and over 1,000%
> at 64 KiB), so these req/s figures do not measure throughput. The
> per-connection response counts (`per_conn`: unanswered connections,
> minimum, median) come from a separate per-connection counter and are not
> affected. Not rerun.

"Unanswered" means a connection that the load generator opened and that got
no response in the measured window. The load generator reports it per run
(`per_conn.zero`), with the minimum, p10, median and maximum responses per
connection.

## What happened

### Unanswered connections are three different failures

The server's metrics (`ringline/connections` `accepted` and
`accept_backlog_dropped`) separate them:

1. Never accepted. `accepted` is short of the connections opened by exactly
   the unanswered count. These are lost in the listen queue, which
   `Config::backlog` sets to 1024 by default.
2. Closed by the acceptor. `accept_backlog_dropped` equals the unanswered
   count. The acceptor calls `accept4` and then drops the connection when
   every worker's accept channel (`accept_queue_capacity`, 1024) is full.
   The peer sees its request answered by EOF. Locally, with one worker and
   10,000 connections at 256 B, 1,955 connections were dropped this way, and
   each one had sent 256 B and read EOF.
3. Accepted and never answered. The receive path never delivered the
   connection's bytes, or never re-armed its receive.

Classes 1 and 2 are tracked in #658. Class 3 is receive starvation.

### Receive starvation before and after #657

Before #657, `flush_replenish_and_rearm` re-armed every parked connection
whenever any buffer was free, and walked the parked list with `swap_remove`,
so the order connections were re-armed in was arbitrary. With the
256 × 16 KiB ring at 10,000 connections, 73 of 80 runs (4 kernels, 256 B and
64 KiB) left 3,000 or more connections unanswered, all of them accepted.

#657 re-arms parked connections oldest first, at most one per free buffer.
Its first commit gave each pass between two waits a full budget, so up to twice
as many re-arms as free buffers reached the kernel; a later commit shares one
budget across those passes. With the first commit, 10 runs per kernel and cell
(5 boots, two identical copies of the configuration per boot), 80 runs in all:

| Cell, 256 × 16 KiB ring | Before | After |
|---|---|---|
| 256 B × 10,000, req/s | 6.1–6.12: 39k–46k; 7.1: 42k–164k, median 136k | 6.1–6.12: 88k–124k; 7.1: 162k–165k |
| 64 KiB × 10,000, req/s | 6.5k–8.7k | 12.3k–15.3k |
| Runs with unanswered connections | 75 of 80, most in the thousands | 3 of 80 (75, 1, 340) |

Across those 80 runs and 80 more of the same configuration, 3 of 160 runs
had accepted-but-unanswered connections (1, 54 and 2). The other misses
were classes 1 and 2.

### Starvation at 16,384 connections

A sweep of ring geometry (phase r: 4, 16 and 64 MiB per worker in buffers of
4, 16 and 64 KiB, named `m<MiB>-b<KiB>k`, plus the incremental ring) ran #657's
first commit at 16 to 16,384 connections on 6.12 and 7.1. At 16,384
connections each worker has 8,192.

At 64 KiB × 16,384 on 6.12, two runs each:

| Ring | Entries per worker | req/s | Unanswered | Responses per connection, min / median / max (run with more unanswered) | Ring empty |
|---|---|---|---|---|---|
| m64-b4k | 16,384 | 7.3k, 7.4k | 0, 0 | 5 / 5 / 6 | 0.1M |
| incremental, 64 × 1 MiB | 64 | 23.3k, 23.3k | 0, 0 | 1 / 15 / 151 | 0.09M |
| m64-b16k | 4,096 | 16.1k, 16.4k | 2,258, 4,359 | 0 / 13 / 25 | 2.9M |
| m16-b4k | 4,096 | 7.0k, 6.8k | 5,694, 2,878 | 0 / 5 / 11 | 5.1M |
| m4-b64k | 64 | 15.8k, 16.2k | 0, 4,004 | 0 / 12 / 24 | 0.5M |

Every unanswered connection in these runs was accepted (`accepted` equal to
the connections opened, `accept_backlog_dropped` 0).

- The test is long enough. m64-b4k serves every connection evenly at about
  five responses each, at the lowest rate of any configuration.
- The load generator is not saturated. The incremental ring pushes three
  times m64-b4k's traffic through the same load generator and reaches every
  connection.
- The failure is unfairness. m64-b16k delivers more in total than m64-b4k
  and leaves 27% of connections with nothing, while its median connection
  gets 13 responses.

At 256 B and 4 KiB the pattern is tied to ring exhaustion more cleanly. At
256 B × 16,384, the two 4,096-entry configurations either never emptied the
ring (two runs on 7.1, about 158k req/s, p99 about 0.1 s) or emptied it
3.4M–4.8M times (108k–119k req/s, p99 0.6–1.6 s), in the same
configuration across runs.
Three runs in the second regime left 60, 89 and 1,481 connections
unanswered, all accepted. Configurations that never emptied the ring left
nobody unanswered except through classes 1 and 2.

At 64 KiB the link is weaker: m4-b64k emptied the ring 0.5M times in both
of its runs and left 0 and 4,004 connections unanswered. These runs used
#657's first commit; whether the final version still starves at 16,384
connections was to be measured by phase d (Outcome, below). This entry
records no phase d result.

### Ring geometry

From phase r, 2 workers, at a fixed memory budget per worker:

- Up to 4 KiB messages, entries per connection decide. m64-b4k (16,384
  entries per worker, two per connection at 16,384 connections) emptied the
  ring at most about 21,000 times per run. At 256 B it matched the
  incremental ring on 6.12 (127.6k against 127.8k req/s) and ran 25% slower
  on 7.1 (118k against 158k).
- At 64 KiB, buffer size decides. m64-b64k came within about 10% of the
  incremental ring at 64 KiB × 16,384, with about a fifth of its peak RSS
  (295 against 1,509 MiB; both rings are 64 MiB per worker), but left 233
  and 1,916 connections unanswered in its two runs on 6.12. m4-b64k ran 30%
  slower than the incremental ring. 4 KiB buffers cost 16 completions per
  message: m64-b4k ran 7.3k req/s at 64 KiB × 16,384 against 23.3k.
- No fixed geometry was best at every message size.
- At 1 MiB × 16,384 every configuration left 36–99% of connections
  unanswered, the incremental ring included. Throughput was 11–1,238 req/s,
  under one response per connection in 12 s even if shared evenly, so that
  cell is too short to judge.
- At 16,384 connections the same configuration varied by up to 1.8× in
  throughput between runs when it emptied the ring (256 B on 7.1: m16-b16k
  89k and 163k). Configurations that rarely emptied it varied by at most
  12%.

### Incremental ring memory

The incremental configuration's peak RSS grew with load: on 6.12 at
64 KiB, 291 MiB at 256 connections, 661 MiB at 4,096 and 1.5 GiB at 16,384;
at 1 MiB, 1.7 GiB at 1,024 and 5.6 GiB at 4,096. The fixed rings stayed at
about 170–300 MiB in every cell. The ring is not the cause: it is 64 MiB per
worker.

With `recv_incremental` a completion is lent only while at most half the
ring's buffers have a hold (`Driver::may_lend`, 32 of 64). A forward holds
its buffer until the send completes, so once more than 32 of the 64 buffers
hold a lend, every arrival is refused a lend and copied into the
connection's accumulator. An incremental completion can be a whole message,
so the copy is a whole message. `forward_recv_buf` then sends the whole
accumulator zero-copy (`take_frozen` under an `AccumulatorGuard`), and the
copy stays allocated until the zero-copy notification. Each active
connection then holds one to two messages on the heap. Nothing bounds the
total except `recv_accumulator_max` per connection (1 GiB by default).

A plain ring copies too: on the `with_data` path a completion is appended to
the accumulator whenever the accumulator already holds bytes or the task has
not yet taken the previous buffer, and a task that returns `NeedMore` or
consumes part of a buffer has the rest copied. A forward echo forwards each
buffer without parsing, so it rarely copies. In the local runs below at
1 MiB × 512, the 1024 × 64 KiB ring forwarded 99.9% of data completions
(completions other than `ENOBUFS`) from ring buffers. The incremental ring
forwarded 51–62% from ring buffers and sent the rest as zero-copy
accumulator sends, one per refused lend.

Measured locally (one worker, Linux 7.2, arm64, loopback). The build was
#657's first two commits on an experiment branch based on 5a88595, with an
experimental accumulator patch; in two of the incremental runs per cell its
shrink-on-drain switch was on, which did not change the result:

| Cell | Lends refused | Peak RSS |
|---|---|---|
| 1024 × 64 KiB ring, 64 KiB × 2,048 and 1 MiB × 512 | 0 | 147 MiB |
| incremental, 64 KiB × 2,048, three runs | 0 | 147 MiB |
| incremental, 64 KiB × 2,048, one run | 1,637 | 246 MiB |
| incremental, 1 MiB × 512, four runs | 10,591–32,055 | 841–899 MiB |

RSS rose only in runs that refused lends. On the rig, the cells where it
grew are the cells that refused lends; the 4 KiB × 16,384 cell refused
30k–76k lends with RSS at 295–326 MiB, because each copy there is 4 KiB.

The memory also stayed after the connections closed. After every connection
of a 1 MiB × 512 run closed, RSS was 868 MiB. `RecvAccumulator::reset`
clears an accumulator but keeps its allocation, and it runs only when a
new connection takes the slot (accept or connect), so every slot kept the
largest buffer it grew. An experimental patch that drops the allocation in
`reset` and calls it at close brought RSS after close to 336 MiB. The rest
is glibc's arenas: with `MALLOC_MMAP_THRESHOLD_=131072` as well, it was
177 MiB. #660 releases an accumulator's allocation when its connection
closes; with it, RSS after close was 276 and 336 MiB in two runs, against
791 and 874 MiB without.

The fixed rings have no lend cap. When they run out, the receive gets
`ENOBUFS`, the connection parks, and TCP holds the bytes in the socket.

### Test artifacts found on the way

- At 16,384 connections, some cells lost 800–1,034 connects to
  `EADDRNOTAVAIL` on the load generator. The load generator closes first, so
  it holds the TIME_WAIT sockets (checked on loopback: 2,001 TIME_WAIT
  sockets on the load generator's side, none on the server's). The phase r
  and phase d specs do not set `tcp_tw_reuse`, and the kernel's default (2)
  reuses only on loopback. Four configurations of 16,386 connections in a
  row need 65,544 ports against the 64,512 in the range the specs set
  (`ip_local_port_range` 1024–65535), 1,032 short, which matches the
  failures; they fell on every fourth configuration in a boot. Runs at
  10,000 connections are not affected.
- A connection the server never accepted, or that the acceptor closed, looks
  the same to the load generator as a starved one. Check `accepted` and
  `accept_backlog_dropped` before attributing an unanswered connection to
  the receive path.

## Outcome

- #657 is the fair re-arm. Phase d was planned to run its final version
  with a dump of every open connection's state at shutdown: 10 boots at
  10,000 connections on 6.8, 4 at 64 KiB × 16,384 and 6 at 256 B × 16,384
  on 6.12 and 7.1. This entry records no phase d result.
- #658 tracks the accept-path losses. No design is chosen.
- #660 releases accumulators when their connections close.
- The incremental ring's copy path has no memory bound. That needs fixing
  before `recv_incremental` is on by default (step 7 of #622).

## Recheck on main (2026-12, RINGLINE-9)

Since this entry, #716 removed the TCP provided ring (a plaintext
connection receives directly into its accumulator and a TLS connection into
its TLS engine's ciphertext buffer, `docs/recv-direct-design.md`), and #745
raised `Config::backlog` to 65535 and made the acceptor hold a connection
until a worker has room instead of closing it. The full write-up, with every
run, is the autobahn doc `experiments/ringline-9-receive-starvation-recheck`.

Setup: main `ef2b03f2`, the rig above (server `z1.c` on hv02, client `z2.c`
on hv01), debian-13-6.12 (Linux 6.12.116) only, `bench-server --workers 2`,
`bench-client` closed loop with a per-connection response count, 3 s warmup
and 12 s measured. Cells {1,024, 10,000, 16,384} connections × {256 B,
64 KiB}; 1,024 is the control. 8 runs per cell per arm, a fresh server per
run. SystemsLab context `01a2bb24-73ad-7039-ab94-71448bbb96c5`.

Unanswered (accepted, no response in the measured window), per run:

| Cell | Copy echo, `--send-pool-slots 32768` | Forward echo, default pool and slab |
|---|---|---|
| 1,024 × 256 B | 0 in all 8 | 0 in all 8 |
| 1,024 × 64 KiB | 0 in all 8 | 8, 1, 0, 1, 2, 8, 7, 0 |
| 10,000 × 256 B | 0 in all 8 | 7,952–7,967 |
| 10,000 × 64 KiB | 0 in all 8 | 8,839–8,967 |
| 16,384 × 256 B | 0 in all 8 | 14,336–14,343 |
| 16,384 × 64 KiB | 0 in all 8 | 14,633–15,336 |

Copy-echo experiments: `01a2bd8c-c2b6-7179-9640-66092fdcfcaa`,
`01a2bd8c-c585-71c8-2f2b-6d0ab5ee5a16`, `01a2bd8c-c607-71b4-0d49-66a3cc36e3d1`,
`01a2bd8c-c67d-71a7-6127-5535d9b1cd35`. Forward-echo experiments:
`01a2bb25-f9a6-7151-2320-415111105360`, `01a2bb25-facd-71e8-5f5d-9d002428b207`,
`01a2bb25-fbde-71b2-8f27-a27980620363`, `01a2bb25-fcec-71cd-fedc-c4dd0c4ad066`.

- Class 1 (never accepted) was 0 in all 96 runs: `accepted` matched the
  connections opened, connect failures were 0, and `ListenOverflows` and
  `ListenDrops` did not move.
- Class 2 (closed by the acceptor, or by the worker through
  `accept_table_full` or `accept_register_failed`) was 0 in all 96 runs.
  `accept_backlog_dropped` no longer exists.
- Class 3 (receive starvation) was 0 in all 48 copy-echo runs, at 256 B and
  at 64 KiB. Every copy run is valid for this: 0 `send copy pool exhausted`
  lines and `ringline/pool` `send_exhausted` 0 in each. The least-served
  connection got 12 or more responses in every run. The rule first written
  for validity counted every `send failed` line, and those were all `Broken
  pipe`; it was amended after part of the arm was visible, before any
  conclusion, and no run was repeated.
- The forward-echo counts are most likely not receive starvation
  (inferred: the logs do not tie a refusal to a connection). Every run with
  an unanswered connection logged `forward_recv_buf failed: send slab
  exhausted` (91–121,560 times; two 1,024 × 64 KiB runs logged 363 and 86
  and left none unanswered). When the forward was refused, that build's
  `bench-server` returned `NeedMore` with the request still buffered and did
  not try again until more bytes arrived. A closed-loop client at 256 B sends
  none, so it waits on that connection for the rest of the run; a 64 KiB
  message arrives in several receives, so its connection can recover. In
  the 16 forward-echo runs at 256 B with 10,000 or 16,384 connections,
  exactly 2,048 connections were answered in 13, and 2,033, 2,040 and
  2,041 in the other three: 2,048 is 2 workers × (512 pool slots + 512
  slab entries), the capacity the forward's small-gather and slab paths
  have (inferred from the code). RINGLINE-149 (#1177) has the handler
  resend a refused reply; these cells were not rerun with it.

What this does not cover: kernels other than 6.12, and forward echo with
enough send capacity. Open: some forward-mode configurations in this entry
left 0 unanswered where forward echo on `ef2b03f2` left about 14,336 at
16,384 × 256 B; the cause is not known.

The Open questions below are moot on main, not answered: no October build
was rerun, so whether #657's final version starves at 16,384 connections,
and why 64 KiB starved, remain unknown for those builds. They are moot
because main has no TCP provided ring to re-arm, no `recv_incremental` lend
cap, and no phase r ring geometry to rank, and copy echo on main starved no
connection at these counts on 6.12.

## Open questions

- Does the final version of #657 still starve connections at 16,384
  connections, and in which state are they (parked, armed with no buffer,
  or something else)?
- Why does starvation at 64 KiB not track the number of times the ring
  emptied? One hypothesis, untested: a connection that misses its first
  re-arms stays out for the rest of the run.
- Should a refused lend copy at all, or should the receive wait for a buffer
  instead, as the fixed rings do when they run out? A copy keeps the
  connection moving at the cost of unbounded memory; waiting bounds memory
  at the cost of the connection's latency.
- Phase r ran one or two runs per cell, which cannot rank the fixed rings
  against each other at 16,384 connections.
