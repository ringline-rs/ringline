# TLS large replies: a coalesced send run longer than 32 slots

- **Status:** NO-GO on the rack for raising the run cap; on EC2 at 1 MiB
  cap 128 matched multiring, in one run per arm with no floor (BAKEOFF-24).
  At 4 MiB on the rack a larger cap cut sends per request as predicted and
  raised worker cycles per request, because `ZeroCopyHeld` refuses a longer
  run whole more often and a refused run goes out copying. At 1 MiB, where
  almost nothing is refused, cap 128 against 32 was +1.7% req/s and -1.6%
  worker cycles per request on the rack, and +3.2% to +3.9% req/s and -3.0%
  to -3.7% worker cycles on EC2. Cutting a refused run to the prefix the
  limit admits (batch b) never fired at cap 128. At cap 512 it cut 20% of
  refusals and took worker cycles from +12-14% to +9.4% over cap 32;
  every cap above 32 still cost more.
- **Span:** Dec 2026 · RINGLINE-71 · branch `task/ringline-71-*` on aefaab26
  (0.7.0-alpha.267): 43bcce46 (run cap), d674a7f0 (run shrink) · SystemsLab
  context `01a23e97-0c6d-7088-8562-f507969fc5ec` (cachebench arms labelled
  `rl71` and `rl71b`; the io_uring gate `01a25e93-6779-710c-393b-330fb995ff9c`)

## Goal

BAKEOFF-22 (EC2 c8gn.8xlarge, kernel 7.3.4, TLS, 4 workers, 2048 send slots)
put ringline 5-6% behind multiring in worker-CPU cycles per request at 1 MiB
and 4 MiB, mostly as kernel time on the worker CPUs. ringline made 2.80
`tcp_sendmsg` calls per request at 1 MiB and 8.22 at 4 MiB against
multiring's 1.90 and 4.60. `submit_coalesced_run` took at most `MAX_IOVECS`
(32) queued sends per run, one TLS record per 16448-byte slot, so about
514 KiB per `SENDMSG_ZC`. The gap divided by the extra sends was 69-80 K
cycles (25-29 µs) per send; that per-send cost was inferred, not measured.

The question: does a longer run, and a run that takes the reply's last
record, lower worker cycles per request?

## The change measured (43bcce46)

- `Driver::run_cap` bounds a run in place of `MAX_IOVECS`, read from
  `RINGLINE_EXP_RUN_CAP` (2 to `MAX_RUN_SLOTS` = 1024, `UIO_MAXIOV`; default
  32). `MAX_IOVECS` still bounds `send_parts`, `build` and `submit_batch`.
- A slab entry holds its iovecs and pool slots in `Vec`s, `MAX_IOVECS` long
  at creation and grown only while the entry is free, so memory per entry is
  unchanged until it carries a longer run. `release` moves a list longer than
  `MAX_IOVECS` out instead of copying it to the stack.
- A run stops before the slot that carries its 33rd awaited send
  (`MAX_RUN_SENDS`), the size of the entry's `SendRun`, so a queue of many
  small sends cannot overflow it.
- `submit_coalesced_run` writes the iovecs straight into the entry
  (`InFlightSendSlab::allocate_run`); its only stack array is the
  `MAX_RUN_SENDS` awaited sends.
- Tests (all pass in the uring lib suite on hv03, 7.3.4; each was seen to
  fail under a mutation): a 40-record TLS send goes out as one `SENDMSG_ZC`
  and decrypts in order (mutation: `.take(cap)` to `.take(32)`); a 40-slot run
  sent short inside its 36th slot settles the first send, resends exactly
  the unsent bytes from 5 iovecs, then settles the second (mutation: the
  advance stops at the 32nd iovec); 40 one-record awaited sends go out as 32
  and 8 (mutation: the send bound removed, which panics); a run of 100 and of
  1024 slots releases every slot (mutation: the moved list dropped).

## Setup

The rack cachebench arm (`experiments/tls-run-cap-arms/arm-rl71.toml`):
server in a guest on hv02 (debian-13-7.1), cachecannon on hv01, TLS memory
tier, 4 workers, 128 connections, one request in flight each, 90/10 GET/SET,
2048 slots, TLS zero-copy threshold 65536, the default `ZeroCopyHeld`
limit. One binary (bins-rl71a: cachebench at bakeoff 10cea8c plus the rack
patch that passes `RINGLINE_EXP_RUN_CAP` to the server, in the context's
`rack-rl71.tgz` artifact (`arm-rl71.toml` here is its `arm.toml`), feature
`tls-send-zc-limit`, ringline 43bcce46). 13 cells x 4 reps, each rep
shuffled (seed 71), 52 arms, all valid.

The guest's 7.1 kernel fails the fixed-buffer probe (`Overcharged`), so
every arm sent zero-copy runs from plain iovecs; BAKEOFF-22's EC2 arms named
the registered pool. Per-request metrics are from the server guest's
rezolus recording and the server's counter line over cachecannon's window
(`analyze.py`; per-arm rows and cell medians in `cells-a.tsv`).

The predictions are in `PREDICTIONS.md`, committed (2473853c) before any
arm ran.

## Results (batch a)

Medians over 4 reps, min-max in brackets. Worker cycles are the 4 worker
CPUs' cycles per request; system and user are worker-CPU time per request.

| cell | req/s | worker Mcyc/req | IRQ Mcyc/req | worker sys µs | sends/req | runs copied/req | GET p99 ms |
|---|---|---|---|---|---|---|---|
| 256 KiB c32 | 16910 [16790-16970] | 0.866 [0.863-0.872] | 0.379 | 61.5 | 1.00 | 0 | 15.2 |
| 256 KiB c32 again | 16860 [16780-16920] | 0.868 [0.866-0.873] | 0.378 | 61.2 | 1.00 | 0 | 14.8 |
| 256 KiB c512 | 16910 [16790-16940] | 0.865 [0.864-0.871] | 0.381 | 60.6 | 1.00 | 0 | 16.5 |
| 1 MiB c32 | 4208 [4186-4235] | 3.478 [3.458-3.496] | 1.637 | 207.8 | 2.805 | 0.014 | 62.1 |
| 1 MiB c32 again | 4213 [4026-4238] | 3.474 [3.455-3.637] | 1.662 | 205.9 | 2.806 | 0.019 | 55.3 |
| 1 MiB c64 | 4249 [4224-4269] | 3.440 [3.429-3.466] | 1.611 | 198.2 | 1.901 | 0.026 | 44.6 |
| 1 MiB c128 | 4278 [4246-4304] | 3.422 [3.402-3.446] | 1.562 | 195.4 | 1.001 | 0.053 | 46.4 |
| 4 MiB c32 | 959.5 [951-978] | 15.26 [14.98-15.37] | 6.63 | 952 | 8.419 | 0.950 | 267 |
| 4 MiB c32 again | 972.5 [964-975] | 15.06 [15.00-15.18] | 6.49 | 939 | 8.384 | 0.736 | 280 |
| 4 MiB c64 | 933 [915-945] | 15.69 [15.48-15.99] | 6.20 | 1076 | 4.870 | 0.922 | 261 |
| 4 MiB c128 | 912 [905-914] | 16.04 [15.98-16.16] | 5.88 | 1194 | 3.240 | 0.637 | 247 |
| 4 MiB c256 | 881.5 [878-885] | 16.59 [16.52-16.66] | 5.61 | 1338 | 2.603 | 0.437 | 125 |
| 4 MiB c512 | 854.5 [853-859] | 17.11 [17.01-17.13] | 5.50 | 1515 | 1.618 | 0.550 | 119 |

Runs checked against the limit per request at 4 MiB: 7.20 (c32), 3.61, 1.81,
0.90, 0.90 (c512). The share of runs sent copying: 13% and 10% (c32 twice),
26%, 35%, 48%, 61%. Worker user time per request is level across every
cell (3176-3229 µs at 4 MiB); the change is all system time. The worker
CPUs ran at 3.65-3.66 GHz in every arm.

### Scored against the prediction

- **Sends per request at 1 MiB: as predicted** (2.805 / 1.901 / 1.001
  against 2.80 / 1.90 / 1.00). Cap 128 puts all 65 records of a 1 MiB
  reply, the last one included, in one run.
- **Sends per request at 4 MiB: lower, but above the prediction**
  (8.42 / 4.87 / 3.24 / 2.60 / 1.62 against 8.20 / 4.60 / 2.80 / 1.90 /
  1.00). At c512 one run carries the whole 257-record reply (0.90 runs
  checked per request, one per GET), so the trailing record is absorbed.
  The excess over the prediction is short sends of long runs resent after
  the socket polls writable: 0.22 per request at c32, 0.27, 0.44, and
  0.62-0.70 at c256-c512. (Inferred from the counts: each resend is
  one more `tcp_sendmsg`. Short-send counts were not recorded.)
- **Cost at 4 MiB: refuted.** Worker cycles per request rose with the cap,
  +12-14% at c512 against c32 (17.11 against 15.06-15.26), and req/s fell
  11-12%.
- **Cost at 1 MiB: a small gain.** c128 against c32: req/s +1.7%, worker
  cycles -1.6%, worker system time -12 µs per request for 1.8 fewer sends.
  Both differences exceed the larger of the two cells' spreads (req/s 1.4%,
  cycles 1.3%) and are about the size of that spread.
- **Control: holds.** At 256 KiB c32, c32 again and c512 agree within 0.4%
  on req/s and cycles.

### What the data shows instead

A refused run is sent with a copying `sendmsg`: the kernel copies its bytes
into the socket, where a zero-copy run pins pages. A linear fit over the six
4 MiB cells of worker cycles per request against the share of runs copied
(f) and sends per request (s):

    Mcyc/req = 14.45 + 4.29 f + 0.025 s     (residuals under 0.04)
    sys µs/req = 681 + 1316 f + 13.0 s       (residuals under 15)

Copying a whole 4 MiB reply costs about 4.3 M worker cycles (about one cycle
per byte) and 1.3 ms of worker system time. A send costs about 25 K cycles
and 13 µs of system time. f and s are correlated (-0.95) across these
cells, so the per-send term is loose. The 1 MiB cells give a separate
estimate: 1.8 fewer sends saved 0.056 M cycles while copying 0.04 more 1 MiB
runs per request (about 0.04 M at the fitted rate), so 30-55 K cycles per
send. On this rack a send costs 25-55 K worker cycles.

Why longer runs are refused more often: `ZeroCopyHeld` admits a run while
`(slots held by zero-copy runs + run) * 2 <= 2048`. It refuses the whole
run, so a 257-slot run needs at most 767 slots held while a 32-slot run
needs 992. On the rack about 10-13% of 32-slot runs were already refused.
On EC2, BAKEOFF-22's counter lines (bakeoff
`cachebench/results/ec2-sizes/zcpool.txt`) show 458-465 slots held per check
at 4 MiB and 1-4 refusals per 385,000 checks, so a 257-slot run would
mostly have been admitted there. The refusal rate differs between the
platforms because zero-copy runs hold their slots longer on the rack
(plain iovecs on 7.1 against the registered pool on 7.3.4; the
notification latency was not compared).

IRQ-CPU cycles per request fell with the cap at 4 MiB (6.63 to 5.50 M) and
1 MiB (1.64 to 1.56 M). The mechanism was not investigated.

GET p99 at 4 MiB halved at c256 and c512 (267-280 ms to 119-125 ms).

## Batch b: cut a refused run to what the limit admits

d674a7f0 adds `RINGLINE_EXP_RUN_SHRINK=1`: under `ZeroCopyHeld`, a run the
limit refuses whole is cut to `min(run, 1024 - slots held)` slots and sent
zero-copy if that prefix is at least 2 slots and reaches the threshold. The
rest stays queued for the next run. Prediction: the copied share falls to
c32's or below at every cap, so the cost of copying no longer grows with
the cap, and what remains is the per-send saving: at the fitted 25-55 K
cycles per send, c512 with shrink against c32 would save 0.15-0.4 M cycles
per request (1-2.5%), near the 1.3% floor. Cells (4 MiB, 4 reps, bins-rl71b,
rack-rl71b, the rack patch for `RINGLINE_EXP_RUN_SHRINK` in the context's
`rack-rl71b.tgz` artifact): c32 without shrink (the control against batch
a), c32s, c128s, c512s; `submitted-rl71b.txt`.
The cells were queued behind another task's 32 arms on the same hosts and ran
on 2026-12-10, all 16 valid. Results (`cells-b.tsv`, from `analyze.py` with
bakeoff main's `cachebench/rack`; medians of 4, min-max in brackets):

| cell | req/s | worker Mcyc/req | IRQ Mcyc/req | worker sys µs/req | sends/req | copied runs/req | shrunk runs/req |
|---|---|---|---|---|---|---|---|
| c32 (control) | 964.5 [954-971] | 15.18 [15.06-15.34] | 6.45 | 918 | 8.44 | 0.87 | 0 |
| c32s | 962.5 [943-969] | 15.20 [15.06-15.42] | 6.53 | 990 | 8.40 | 0.92 | 0 |
| c128s | 913 [912-914] | 16.03 [16.01-16.05] | 5.82 | 1164 | 3.21 | 0.62 | 0 |
| c512s | 879.5 [876-884] | 16.60 [16.55-16.65] | 5.72 | 1363 | 1.82 | 0.45 | 0.11 |

- The control matches batch a's c32 cells (15.06 and 15.26 M cycles per
  request; 959.5 and 972.5 req/s): no drift between batches.
- The prediction is refuted. With shrink, c128 and c512 cost 5.6% and 9.4%
  more worker cycles per request than c32, against batch a's 5.1% and
  12.1% without shrink (c128s matches c128 within the spread).
- Shrink fires rarely. The arms set the zero-copy threshold to 65536
  bytes (`exp_tls_zc`), so a prefix needs at least 4 slots. At c128 no
  refused run in 4 reps had a prefix of 4 slots (`shrunk` 0), so every
  refusal came with zero-copy runs holding more than 1020 of the 1024 slots
  the limit allows. At c512 0.11 runs per request were cut, against 0.56
  refused, which cut copied runs per request from 0.55 (batch a c512) to
  0.45 and worker cycles from 17.11 to 16.60 M, still 9.4% above c32. At
  c128 the limit's half of the pool was within 4 slots of full at every
  refusal. Zero-copy
  holdings decide when the limit refuses, and a longer run makes each
  refusal copy more bytes
  (copied bytes per request: about 0.87 x 32/257 = 11% of the reply at c32,
  about 0.45 x 1 = 45% at c512s, assuming refused runs at c512 are whole
  replies).
- IRQ-CPU cycles per request fall with longer runs here too (6.45 to 5.72 M),
  less than worker cycles rise.

## EC2: cap 32 against cap 128 and multiring at 1 MiB (BAKEOFF-24)

Run by the bakeoff session: brayniac/bakeoff PR #14 (d93738d), section
"EC2: ringline's coalesced-run cap at 1 MiB TLS (RINGLINE-71, BAKEOFF-24)"
in `cachebench/RESULTS.md`, data in `cachebench/results/ec2-runcap/`.
c8gn.8xlarge, kernel 7.3.4, TLS, 1 MiB values, 4 workers, 128
connections, build `bins-rl71-43bc` (tag `bakeoff-rl71` on 43bcce46 in
brayniac/ringline), 2048-slot pool. Each server ran three arms, one each
with `PROFILE=0`, `1` and `irq`; the arms are different profile modes, not
repeats, and no cell has a measured spread. The prediction (cap 128 cuts
worker-side `tcp_write_xmit` by at least 8 us per request and raises the
IRQ-side figure by at least 0.01 M cycles; refuted below 4 us) was
committed in `cachebench/results/ec2-runcap/PREDICTIONS.md` before
submission.

| | cap 32 | cap 128 | multiring |
|---|---|---|---|
| req/s, PROFILE=0 / 1 / irq | 8846 / 8511 / 8877 | 9189 / 8793 / 9157 | 9224 / 8963 / 9241 |
| worker M cycles/req, PROFILE=0 | 1.258 | 1.212 | 1.207 |
| IRQ M cycles/req, PROFILE=0 | 0.366 | 0.362 | 0.411 |
| send calls per request | 2.80 | 1.00 | 1.90 |
| zero-copy runs per request | 1.80 | 0.90 | - |
| worker `tcp_write_xmit` under `tcp_sendmsg`, us/req (PROFILE=1) | 84.8 | 75.3 | 74.7 |
| IRQ `tcp_write_xmit`, M cycles/req (PROFILE=irq), under `tcp_v4_rcv` + under `tcp_tsq_*` | 0.0085 + 0.0108 | 0.0257 + 0.0048 | 0.0574 + 0.0025 |
| GET p99, PROFILE=0 | 10.8 ms | 8.5 ms | 18.0 ms |

- The prediction held: worker-side `tcp_write_xmit` fell 9.5 us, 9.5 of
  the 10.1 us by which cap 32 exceeded multiring, and the IRQ-side figure
  rose 0.0112 M cycles (about 4 us), under `tcp_v4_rcv`. multiring's
  IRQ-side figure differed by 0.0098 between BAKEOFF-23 and this study, so
  the direction of the rise is resolved and its size is not.
- Most of both servers' transmission still runs inside their own
  `tcp_sendmsg` (75.3 and 74.7 us/req). The BAKEOFF-23 premise that
  multiring transmits from the ACK path does not hold at this level.
  The rule ringline gave BAKEOFF-24 (its `PREDICTIONS.md`: drop the
  redesign if worker-side `tcp_write_xmit` stayed near 85 us) did not call
  for dropping it. Before the runs the ringline lead had also set, and
  recorded first here, that the redesign (a per-connection send area of
  large registered append segments in place of fixed 16448-byte slots, so
  one send could carry more than a run of slots) was worth designing only
  if transmission moved to the ACK path. It did not, and cap 128 alone
  left 0.6 us/req of `tcp_write_xmit` difference to multiring.
- The profiles do not count calls, so how much of the 9.5 us moved to the
  IRQ CPUs and how much went with the 1.8 fewer sends per request is
  unknown.
- Cap 128 against cap 32: +3.9%, +3.3% and +3.2% req/s and -3.7%, -3.1%
  and -3.0% worker cycles in the three arm pairs. In the unprofiled arm cap
  128 is within 0.5% of multiring in req/s and worker cycles; in the
  PROFILE=1 and irq arms it is 1.9% and 0.9% below multiring in req/s.
  With one run per arm and no A-vs-A floor on EC2, these are not resolved.
- The pool limit refused 4 and 5 of about 157,000 runs in the cap 128
  PROFILE=0 and irq sample windows and none in the other ringline arms,
  unlike the rack at 4 MiB, where refusals were what made a longer cap
  cost more.
- The 9.0 us/req total gap that remains to multiring (PROFILE=1) is in
  AES-GCM (+3.1), "network and io_uring, other" (+5.1) and other (+3.3),
  less the copy categories (-2.6); 0.6 us of it is in `tcp_write_xmit`.

## Outcome

- NO-GO for making a larger cap the default on the rack's evidence. At
  4 MiB it costs 2.8-14% worker cycles per request (c64 to c512) because of
  copied runs. At 1 MiB it gains 1.6%, about the size of the floor.
- The per-send cost on this rack is 25-55 K worker cycles. Removing sends
  alone cannot close BAKEOFF-22's 0.29 M cycle gap to multiring at 4 MiB
  unless it removes 5-12 sends per request, and with the whole-run
  refusal it cannot remove them without copying more.
- On EC2 at 1 MiB, cap 128 brought ringline level with multiring (one run
  per arm, no floor). A larger default cap is undecided until it is
  measured with repeats and a floor at 1 MiB and 4 MiB on EC2, and on the
  rack at 4 MiB after the send-pool admission work in RINGLINE-72, which
  changes how often a long run is refused (RINGLINE-74).
  RINGLINE-74 ([2026-12-tls-run-cap-default.md](2026-12-tls-run-cap-default.md))
  ran it with aws-lc-rs and kept the default at 32: on the rack cap 128
  still costs 4.2-5.7% worker cycles at 4 MiB at both pool sizes; on EC2
  it saves 10% worker cycles at 4 MiB with 2048 slots, moved onto the dedicated IRQ
  CPUs with busy time level, and at the default 1024 slots saves none and
  costs 2.0% more busy time.
- The append-segment send-pool redesign is dropped: most transmission runs
  inside `tcp_sendmsg` for both servers (BAKEOFF-24). RINGLINE-72 admits
  large sends in pieces within the existing pool; RINGLINE-74 is the cap
  sweep that decides the default.
- The experiment code is not on main: 43bcce46 (run cap) is tagged
  `bakeoff-rl71` and d674a7f0 (run shrink) `ringline-71-run-shrink` in
  brayniac/ringline. It is experiment-only: both knobs are environment
  variables read by the library, which a PR would replace with a
  `ConfigBuilder` setting or a new default. `MAX_IOVECS` stays the public
  part limit.

## Lessons / open questions

- `ZeroCopyHeld` refuses a run whole, so a longer run is refused with fewer
  slots held: 767 for a 257-slot run against 992 for 32.
- Short sends of long runs add `tcp_sendmsg` calls that a count of runs does
  not show; sends per request had to be read from rezolus.
- Open: why IRQ-CPU cycles fall with longer runs on the rack; on EC2 they
  fell 1% (0.366 against 0.362 M), less than one run per arm can
  resolve.
- On the rack at 4 MiB with 2048 slots, zero-copy runs held the limit's
  half of the pool, within 4 slots, at every refusal at c128 (batch b).
  Slots stay held until the peer acknowledges the bytes, so pool size and acknowledgement time
  decide when the limit refuses, and the run cap decides how many bytes
  each refusal sends copying: about 11% of a 4 MiB reply at cap 32 and 45%
  at cap 512.
