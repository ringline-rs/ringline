# TLS large replies: moving send work off the workers with IOSQE_ASYNC or SQPOLL

- **Status:** Closed. NO-GO as a default for all three offload arms, on the
  rack and on EC2: each arm that raised req/s raised total busy CPU time per
  request more. With io-wq affinity on idle CPUs (asyncaff), `IOSQE_ASYNC`
  on large sends raised req/s 5.3% on the rack and 19.4% on EC2, for 13.9%
  and 16.1% more total busy µs/req. SQPOLL raised req/s 9.8% and 19.5%, for
  55% and 61% more. Without affinity, `IOSQE_ASYNC` ran the punted sends on
  the workers' own CPUs and lost req/s at both sizes. Every req/s gain here
  depends on idle CPUs being available for the moved work. SQPOLL is
  already an opt-in (`ConfigBuilder::sqpoll`, `sqpoll_cpus`); asyncaff is
  the cheaper opt-in candidate for nodes with spare cores (below).
- **Span:** Dec 2026 · RINGLINE-76 · experiment build `ringline-76-send-offload`
  (b6e9a418 on main 746a155e, tag and branch on brayniac/ringline, not
  merged) · SystemsLab context `01a2629d-6122-7084-b9ce-8384bb9b25a4`
  (rack arms; io_uring gate `01a262a3-f20c-711e-b6ff-999659c35d73`) ·
  EC2: BAKEOFF-31, brayniac/bakeoff PR #22 (13c40d8),
  `cachebench/results/ec2-offload/`

## Goal

BAKEOFF-26 (EC2, 1 MiB TLS replies, 4 workers, 128 connections) raised
req/s 12-13% by lowering the host-wide `net.ipv4.tcp_limit_output_bytes`
from 4194304 to 131072. The share of payload transmitted from the send
call fell from 89% to 12-27%; the rest went out from the TSQ handler and
TCP input on the IRQ CPUs, which had spare time while the workers were
saturated. The sysctl applies to the whole network namespace, so it is not
something ringline can set. The question: can ringline get a similar gain
itself by moving `tcp_sendmsg` work off its worker threads with io_uring
features an epoll server does not have?

BAKEOFF-29 (EC2, NIC queue IRQs on the worker CPUs) then showed the
sysctl's gain was work moved onto idle CPUs, not less work: with no idle
IRQ CPUs it gave -1.9 to -2.2%. The lead added a reading rule after the
prediction was committed and before any result: report req/s gains as
conditional on idle CPUs, and decide GO on total busy µs/req across all
CPUs (workers, iou-wrk and iou-sqp threads, IRQ and softirq time, an SQ
thread's polling included). An arm that raises req/s with total busy
µs/req unchanged or higher is NO-GO as a default.

## The change measured (b6e9a418)

All switches are environment variables read at launch; with none set the
build runs as main 746a155e apart from one `exp_config` line on stderr.

- `RINGLINE_EXP_SEND_ASYNC=1`: `Sqe::encode` (`engine/uring.rs`) sets
  `IOSQE_ASYNC` on a stream send SQE (`SEND`, `SENDMSG`, `SENDMSG_ZC`,
  fixed `SEND_ZC` / `SENDMSG_ZC`) carrying at least
  `RINGLINE_EXP_SEND_ASYNC_MIN` bytes (65536 by default). At 1 MiB that is
  every coalesced run of 32 records (about 514 KiB) and large resends, not
  the reply's trailing record. Counts are printed once a second
  (`exp_send_async`).
- `RINGLINE_EXP_IOWQ_CPUS=a,b,..`: `IORING_REGISTER_IOWQ_AFF` on every
  worker's ring.
- `RINGLINE_EXP_SQPOLL=1` with `RINGLINE_EXP_SQPOLL_CPUS`: turns on the
  existing `ConfigBuilder::sqpoll` / `sqpoll_cpus`. `UringEngine::setup`
  already leaves out `COOP_TASKRUN`, `DEFER_TASKRUN` and `TASKRUN_FLAG`
  under SQPOLL, because the kernel refuses them with `EINVAL`. The arms
  ran with `SINGLE_ISSUER`, `IORING_ENTER_EXT_ARG` waits and registered
  files and buffers unchanged, and the kernel refused nothing else: every
  sqpoll arm's `server.log` reports `exp_ring sqpoll=true ...
  defer_taskrun=false single_issuer=true` and served the whole run.

The io_uring gate (`01a262a3-f20c-711e-b6ff-999659c35d73`, debian-13-7.1
guest on hv03, kernel 7.1.13) passed with no variable set: fmt, clippy on
io_uring, force-mio and the stub engine, and `cargo test -p ringline` (116
binaries, 1920 passed). Informational runs in the same job: with
`RINGLINE_EXP_SQPOLL=1` 1920 passed (whether the tests took the SQPOLL path
was not checked); with `RINGLINE_EXP_SEND_ASYNC=1` and a 1-byte minimum,
`shutdown_releases_a_udp_resend_waiting_for_a_push` failed ("no send CQE").
That test reaps CQEs without an enter; the inferred cause is that under
`DEFER_TASKRUN` a send punted to io-wq posts its completion only at the
next enter. A production `IOSQE_ASYNC` would have to account for that.

## Setup

Rack (`experiments/tls-send-offload/`): the cachebench arm used for
RINGLINE-71, patched as `arm-rl76.toml` (bakeoff branch `rl76`, e22d68a
and 1c0d005 on bakeoff 1d67d3e). Server in a debian-13-7.1 guest (kernel
7.1.13, SMT off, 12 online CPUs) on hv02, cachecannon in a guest on hv01,
X710 4x10G LAG. TLS memory tier, 4 workers on CPUs 0,2,4,6, 128
connections, one request in flight each, 90/10 GET/SET, 2048 send slots,
TLS zero-copy from 65536 bytes with `ZeroCopyHeld`, registered pool
requested on huge pages (the 7.1 probe refuses fixed-buffer sends, so runs
go out from plain iovecs), aws-lc-rs, run cap 32. Housekeeping CPUs
8,10,12,14 were idle in base (0.08 CPUs); NIC queue IRQs on 16-22. The SQ
threads and asyncaff's io-wq affinity went on the housekeeping CPUs, one
per worker, because the IRQ CPUs were already about half busy in base and
an SQ thread polls a whole CPU.

Cells, each 4 reps, interleaved, each rep shuffled (seed 76), 36 arms plus
4 `PROFILE=xmit` arms (`submitted.txt`):

- 1 MiB: `base`, `baseb` (A-vs-A floor), `async`
  (`RINGLINE_EXP_SEND_ASYNC=1`), `asyncaff` (async plus io-wq affinity),
  `sqpoll`, `tlo131072` (base with the sysctl).
- 64 KiB control: `base`, `async`, `sqpoll`.

asyncaff is a fourth arm, added before any run (`PREDICTIONS.md`): io-wq
workers inherit the creating thread's CPU mask, each ringline worker is
pinned to one CPU, so plain async might run the punted sends on the
worker's CPU and then would not test the hypothesis.

The `tlo131072` reference cell did not run on the rack: all four arms (and
its xmit arm) failed at setup because the guest has no `sysctl` binary
(`rack/server.sh` line 138: "sysctl: command not found"; the read-back then
refused the arm). It was not resubmitted. EC2 measured that cell.

EC2 (BAKEOFF-31): c8gn.8xlarge, kernel 7.3.4-truesize, the same build,
aws-lc-rs, 4 workers on CPUs 8-11, IRQs on 0-7, SQ threads and io-wq
affinity on spare CPUs 12-15; the same nine cells, 4 reps each, plus 4
xmit arms; all 40 passed.

Metrics (`analyze.py`, `cells.tsv`): req/s and GET p50/p99 from
cachecannon over its sample window; from the server guest's rezolus
recording, cycles and user/system `cpu_usage` per request on the worker,
housekeeping, IRQ and all CPUs, context switches (`scheduler_context_switch`),
`io_uring_enter` calls (`syscall{op=event}`); from `threads.tsv`, CPU time
and switches per thread class and the CPU each was last seen on; from
`server.log`, the flagged share and zero-copy pool counters. Total busy
µs/req is user plus system time over all CPUs.

## Prediction (committed fc6345e3 before the first arm)

- async and sqpoll lower worker system µs/req and raise req/s at 1 MiB, if
  the moved work lands on CPUs with spare time.
- async adds about one context switch per flagged send, about 1.8 per
  request at 1 MiB.
- sqpoll costs one busy CPU per worker while it polls, so total cycles per
  request rise even if req/s rises; worker `io_uring_enter` calls fall.
- If io-wq threads created by a pinned worker run only on its CPU, async
  moves nothing off the worker CPUs and asyncaff is the arm that tests the
  hypothesis.
- tlo131072 reproduces part of the EC2 gain only if transmission from the
  send call dominates on the rack.
- 64 KiB control: req/s within the floor for every arm.
- GO rule: median req/s above base by more than the A-vs-A floor and at
  least 3%, with GET p99 no more than 20% worse. Refutation: req/s within
  the floor or lower with worker µs/req unchanged or higher.

## Results: measured

Rack, medians of 4 arms per cell (`cells.tsv`, context
`01a2629d-6122-7084-b9ce-8384bb9b25a4`, ids in `submitted.txt`), change
against base at the same size:

| cell | req/s | GET p50 ms | GET p99 ms | worker user µs | worker sys µs | worker Mcyc | total busy µs | total Mcyc | ctx sw/req |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 MiB base | 4473 (4448-4484) | 15.8 | 57.0 | 675 | 220 | 3.27 | 1396 | 5.02 | 0.24 |
| 1 MiB baseb | 4475 (4433-4503), +0.0% | 15.6 | 58.2 | 674 | 218 | 3.26 | 1392 (-0.3%) | 5.01 | 0.23 |
| 1 MiB async | 4380 (4370-4410), -2.1% | 16.2 | 54.5 | 670 | 243 | 3.30 | 1414 (+1.4%) | 5.05 | 2.31 |
| 1 MiB asyncaff | 4708 (4695-4712), +5.3% | 16.1 | 67.4 (+18%) | 736 | 137 | 3.08 (-6.0%) | 1590 (+13.9%) | 5.55 (+10.6%) | 1.63 |
| 1 MiB sqpoll | 4912 (4906-4920), +9.8% | 21.6 | 82.1 (+44%) | 741 | 10 | 2.80 (-14.4%) | 2164 (+55.1%) | 7.68 (+53.1%) | 1.04 |
| 64 KiB base | 60,040 (59,740-60,340) | 1.95 | 2.33 | 39.0 | 27.7 | 0.244 | 91.5 | 0.335 | 0.011 |
| 64 KiB async | 54,820 (54,530-54,900), -8.7% | 2.15 | 3.95 | 38.1 | 34.7 | 0.265 | 98.3 (+7.4%) | 0.361 | 1.29 |
| 64 KiB sqpoll | 78,170 (77,740-78,760), +30.2% | 1.27 | 3.99 | 43.1 | 1.9 | 0.174 (-28.6%) | 128.9 (+40.9%) | 0.466 (+39.2%) | 0.21 |

Floor: base and baseb medians differ by 0.04% in req/s, 0.5% in worker
Mcyc and 0.3% in total busy µs; the larger min-max spread is baseb's 1.6%
in req/s, so the GO threshold is 3%. Context switches are guest-wide.

EC2 (BAKEOFF-31, `cachebench/results/ec2-offload/cells.txt`, cell means of
4 arms; a difference counts when it exceeds 3% and the base/baseb
difference, which is at most 1.8%, with no overlap of arm ranges; all
below pass):

| cell | req/s | p99 ms | worker µs | total busy µs | total Mcyc | ctx sw/req |
| --- | --- | --- | --- | --- | --- | --- |
| 1 MiB base | 11,040 | 8.6 | 362.3 | 455.9 | 1.398 | 0.21 |
| 1 MiB async | -4.6% | 15.4 | +4.8% | +5.7% | +9.4% | 1.47 |
| 1 MiB asyncaff | +19.4% | 29.9 | -24.5% | +16.1% | +18.9% | 4.00 |
| 1 MiB sqpoll | +19.5% | 31.3 | -33.0% | +61.2% | +58.3% | 3.97 |
| 1 MiB tlo131072 | +16.6% | 11.3 | -14.2% | +4.5% | +4.9% | 0.29 |
| 64 KiB async | -17.6% | 1.8 | +21.3% | +16.9% | +12.7% | 1.07 |
| 64 KiB sqpoll | +42.6% | 1.1 | -35.9% | +25.7% | +21.2% | 0.27 |

Where the moved work ran (rack, `threads.tsv`; share of each thread
class's CPU time by the CPU group it was last seen on):

- async: the iou-wrk threads ran 100% on the worker CPUs, 0.52 CPUs at
  1 MiB and 1.01 at 64 KiB; worker system time rose from 220 to 243 µs/req.
  EC2 BAKEOFF-31 found the same: iou-wrk on CPUs 8-11, the workers' CPUs.
- asyncaff: the iou-wrk threads ran 100% on the housekeeping CPUs, 157
  µs/req of thread time (0.74 CPUs), 17-23 threads per arm; housekeeping
  system time rose from 7.7 to 168 µs/req and IRQ CPU system time from 477
  to 518 µs/req.
- sqpoll: the iou-sqp threads ran 100% on the housekeeping CPUs; housekeeping
  system time was 808 µs/req at 1 MiB, 3.97 CPUs at 4912 req/s, and 3.8 CPUs
  at 64 KiB: the four SQ threads were always busy. Worker system time fell
  from 220 to 10 µs/req; IRQ CPU system time rose from 477 to 580.

Flagged sends (async and asyncaff, `exp_send_async`): at 1 MiB 2.81 send
SQEs per request, 64.2% flagged, carrying 99.95-99.98% of send bytes, so
1.80 flagged sends per request; at 64 KiB 1.00 send SQE per request, 90%
flagged (the GET replies), 100% of bytes.

Context switches added per flagged send: 1.15 (async, 1 MiB), 0.77
(asyncaff, 1 MiB), 1.42 (async, 64 KiB). In async the worker threads take
0.93 switches per request at 1 MiB against 0.006 in base; in asyncaff
0.006. In sqpoll the worker threads take 0.70 per request: they sleep
waiting for completions.

`io_uring_enter` calls per request (guest-wide): 1.43 base, 1.28 sqpoll at
1 MiB; 0.97 and 0.45 at 64 KiB.

Zero-copy pool: refusals per request 0.061 base, 0.030 async, 0.256
asyncaff, 0.651 sqpoll at 1 MiB; zero-copy runs per request 1.74, 1.77,
1.55, 1.15. EC2 measured the same direction (refused/checked 0 base, 0.39
asyncaff, 0.40 sqpoll).

TCP payload transmitted (rezolus `tcp_bytes`, p90 of 1 s samples): 1 MiB
base 33.7-34.0 Gbps, asyncaff 35.5-35.8, sqpoll 37.9-38.2; 64 KiB base
28.3-28.5, sqpoll 36.7-37.2 (max 37.3).

Who transmits (rack xmit arms, one each, `xmit.txt`; bakeoff
`rack/xmit.py` run with its arm64 frame-offset check downgraded to a
warning, since on x86 `tcp_sendmsg_locked` shows a different offset; the
caller split looks for function names in 10-frame stacks and does not use
that check). Share of payload bytes by caller, send call / TCP input /
TSQ:

| arm | req/s | send call | TCP input | TSQ |
| --- | --- | --- | --- | --- |
| base | 4385 | 0.16 | 0.81 | 0.04 |
| asyncaff | 4671 | 0.13 | 0.85 | 0.02 |
| sqpoll | 4916 | 0.09 | 0.88 | 0.03 |

The sqpoll xmit arm printed one failed map update (`File exists`) on
`@skb_bytes`, so its byte counts can be short. EC2's base sent 0.96 of the
payload from the send call, asyncaff 0.48, sqpoll 0.42, tlo131072 0.27.

## Results: inferred

- The rack and EC2 differ in where transmission happens in base. On the
  rack 81% of payload goes out from TCP input already, against 2% on EC2;
  that is from one xmit arm each. The rack's worker time is mostly user
  time (675 of 896 µs/req at 1 MiB), crypto included, so there is less
  kernel send work to move than on EC2. This rests on the rack xmit arm
  and the rezolus user/system split.
- On the rack, worker user time rose 9-10% in asyncaff and sqpoll at
  1 MiB (675 to 736 and 741 µs/req) and 10% in sqpoll at 64 KiB. This
  offsets most of asyncaff's system-time saving: worker user plus system
  falls only 2.5%. The cause is not measured. One candidate is that the
  kernel reads the send slots on CPUs in another L3 group, so the worker's
  next write to those slots misses; another is the higher zero-copy
  refusal rate. Neither was tested.
- asyncaff's worker `cpu_usage` reads 4.11 cores on 4 CPUs, so it is
  over-counted for that cell; worker Mcyc (-6.0%) matches its +5.3% req/s
  better than worker µs (-2.5%).
- sqpoll on the rack ran at 37-38 Gbps of TCP payload at both sizes, with
  workers at 3.7 (1 MiB) and 3.5 (64 KiB) busy cores, so the workers were
  not the bound. With headers that is close to the 40 Gbps of the 4x10G
  LAG, so sqpoll's rack gain is probably capped by the link, as EC2's
  asyncaff and sqpoll gains are capped by its 100 Gbps line rate
  (BAKEOFF-31 counted 29-36 million `bw_out_allowance_exceeded` events per
  arm). Wire bytes and per-link LAG load were not measured.
- p99 rises with the line-rate cells on both platforms (rack sqpoll +44%,
  EC2 asyncaff and sqpoll 3.5-3.7x); that this is queueing at the link is
  inferred, not measured.
- That the zero-copy refusals rise because buffers stay out of the pool
  longer when the send completes on another thread is inferred.

## Outcome

Prediction, scored as written:

1. Holds for asyncaff and sqpoll: worker system time fell 38% and 95% on
   the rack and req/s rose 5.3% and 9.8%; on EC2 worker system time fell
   from 125 to 41 and 8 µs/req and req/s rose 19.4% and 19.5%. async without
   affinity put the work on the worker CPUs, which had no spare time, and
   lost 2.1% (rack) and 4.6% (EC2).
2. Holds roughly: async added 2.07 switches per request at 1 MiB on the
   rack, 1.15 per flagged send.
3. Holds: the four SQ threads used 3.8-4.0 CPUs; total cycles rose 53%
   (rack) and 58% (EC2); `io_uring_enter` calls per request fell 10% at
   1 MiB and 53% at 64 KiB.
4. The "if" branch holds: io-wq threads ran on the worker's CPU without
   affinity, on both platforms, so asyncaff is the arm that tests the
   hypothesis.
5. Not run on the rack (no `sysctl` in the guest). On EC2 tlo131072 gave
   +16.6%.
6. Refuted on both platforms: 64 KiB async -8.7% (rack) and -17.6% (EC2),
   sqpoll +30.2% and +42.6%. Base at 64 KiB is worker-bound (4.0 busy
   cores) and the send work is a large enough share of it to move req/s,
   so 64 KiB was not a no-effect control.

GO rule as committed (req/s above the floor and 3%, p99 no more than 20%
worse): on the rack asyncaff passes (+5.3%, p99 +18%), sqpoll fails on p99
(+44%), async fails on req/s. On EC2 every arm fails on p99 (asyncaff and
sqpoll +250-266%, and tlo131072 +32%), at line rate.

Lead's reading rule (total busy µs/req across all CPUs):

| arm | rack 1 MiB | EC2 1 MiB | verdict |
| --- | --- | --- | --- |
| async | req/s -2.1%, busy +1.4% | req/s -4.6%, busy +5.7% | NO-GO; no opt-in |
| asyncaff | req/s +5.3%, busy +13.9% | req/s +19.4%, busy +16.1% | NO-GO as a default; opt-in candidate for nodes with idle cores |
| sqpoll | req/s +9.8%, busy +55.1% | req/s +19.5%, busy +61.2% | NO-GO as a default; already an opt-in (`ConfigBuilder::sqpoll`) |

The req/s gains of asyncaff and sqpoll exist only because the moved work
ran on CPUs that were otherwise idle: the housekeeping CPUs on the rack,
CPUs 12-15 on EC2. On a node whose cores are all serving, they would buy
nothing and cost the extra busy time; BAKEOFF-29 showed the same for the
sysctl.

No follow-up design task for a default. For an opt-in:

- sqpoll exists. Its cost is one CPU per worker at 100% under load, and
  it loses `DEFER_TASKRUN`. Per extra busy µs it buys less req/s than
  asyncaff on both platforms.
- asyncaff would be a new setting: `IOSQE_ASYNC` on stream sends of at
  least some size, with an io-wq CPU set that the setting requires, since
  without affinity the punted sends run on the worker's CPU and lose.
  Before designing it, three things are open: why worker user time rises
  under offload; why zero-copy refusals rise from 0.06 to 0.26 per request;
  and the completion delay under `DEFER_TASKRUN` that the
  `shutdown_releases_a_udp_resend_waiting_for_a_push` failure showed.

## Lessons / open questions

- An io-wq worker created by a ringline worker pinned to one CPU runs on
  that CPU. `IOSQE_ASYNC` without `IORING_REGISTER_IOWQ_AFF` moves the send
  work onto the same core and adds about one context switch per punted
  send (1.15 on the rack at 1 MiB, 0.70 on EC2).
- SQPOLL on 7.1 and 7.3 accepts `SINGLE_ISSUER`, `EXT_ARG` waits and
  registered files and buffers; only the task-run flags main already drops
  are refused.
- Check where the platform transmits before assuming a mechanism carries
  over: the rack sends most payload from TCP input already, EC2 from the
  send call.
- A no-effect control has to be checked against the bound: 64 KiB was
  worker-bound with send work a large share of worker time.
- Open: BAKEOFF-32 (EC2, 4 workers against 2 workers plus 2 SQ CPUs below
  line rate, at 1 MiB and 64 KiB, `cachebench/results/ec2-equalcpu/`) had
  committed predictions (79e25fe on `task/bakeoff-32`) and no results when
  this entry was written. It answers whether SQPOLL beats giving the same
  CPUs to workers.
- Open: the rack reference cell with `tcp_limit_output_bytes=131072` needs
  a guest with `sysctl` (or a write to `/proc/sys`).
