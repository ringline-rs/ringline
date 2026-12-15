# RINGLINE-76 predictions, written before any arm

## Question

Can ringline raise req/s at 1 MiB TLS replies, with its workers saturated,
by moving `tcp_sendmsg` work off the worker threads with io_uring features:
`IOSQE_ASYNC` on large stream sends (the kernel runs them on io-wq threads),
or an SQPOLL ring per worker (the SQ thread issues the sends)?

## Setup

The rack cachebench arm as in RINGLINE-71 (`experiments/tls-run-cap-arms/`):
server in a debian-13-7.1 guest on hv02, cachecannon in a guest on hv01, TLS
memory tier, 4 workers, 128 connections, one request in flight each, 90/10
GET/SET, 2048 send slots, TLS zero-copy threshold 65536 with the default
`ZeroCopyHeld` limit, registered pool requested on huge pages (the 7.1 guest
fails the fixed-buffer probe, so runs go out from plain iovecs), the
aws-lc-rs provider (ringline main's default since RINGLINE-73), run cap 32
(main). One binary for every arm: ringline main 746a155e plus the experiment
switches, read at launch:

- `RINGLINE_EXP_SEND_ASYNC=1`: a stream send SQE (`SEND`, `SENDMSG`,
  `SENDMSG_ZC`, `SEND_ZC` fixed, `SENDMSG_ZC` fixed) carrying at least
  `RINGLINE_EXP_SEND_ASYNC_MIN` bytes (default 65536) gets `IOSQE_ASYNC`.
  At 1 MiB that is every coalesced run of 32 records (about 514 KiB) and
  any resend of 64 KiB or more, and not the reply's trailing record. The
  flagged share of send SQEs and bytes is counted and printed.
- `RINGLINE_EXP_IOWQ_CPUS=a,b,..`: register that io-wq affinity on every
  worker's ring (`IORING_REGISTER_IOWQ_AFF`). Used only by the async-aff arm.
- `RINGLINE_EXP_SQPOLL=1`: `ConfigBuilder::sqpoll(true)`; with
  `RINGLINE_EXP_SQPOLL_CPUS=a,b,c,d`, `sqpoll_cpus` (one SQ thread per
  worker). ringline already drops `DEFER_TASKRUN`, `COOP_TASKRUN` and
  `TASKRUN_FLAG` under SQPOLL because the kernel refuses them; whether
  anything else is refused is found by running.

CPU placement in the guest (SMT off, so no sibling exists): workers on the
first L3 group, housekeeping on the second, NIC queue IRQs on the third.
The SQ threads, and the io-wq affinity of async-aff, go on the housekeeping
group, one CPU per worker. Reason: the housekeeping CPUs are idle apart from
rezolus, while the IRQ CPUs ran at about half load in RINGLINE-71 at 1 MiB
and an SQ thread busy-polls a whole CPU.

## Cells (4 reps each, interleaved, each rep shuffled)

1 MiB: base, base again (A-vs-A floor), async, async-aff, sqpoll,
tlo131072 (base with `net.ipv4.tcp_limit_output_bytes=131072` set in the
server guest; skipped and reported if the guest refuses it).
64 KiB (control): base, async, sqpoll.

## Prediction

- async and sqpoll lower worker system µs/req and raise req/s at 1 MiB, if
  the moved work lands on CPUs with spare time.
- async adds about one context switch per flagged send (an io-wq worker
  wakes): at 1 MiB about 1.8 per request (0.9 GETs x 2 runs).
- sqpoll costs one busy CPU per worker while it polls (4 CPUs at 100% on
  the housekeeping group), so total cycles per request rise even if req/s
  rises. Worker `io_uring_enter` calls per request fall.
- I do not know whether io-wq threads created by a worker pinned to one CPU
  run only on that CPU. If they do, async moves no work off the worker CPUs
  and its req/s is at best level with base; async-aff is then the arm that
  tests the hypothesis.
- tlo131072 reproduces part of BAKEOFF-26's EC2 gain (+12-13% req/s) only
  if transmission from the send call dominates on the rack too; if it does
  not move req/s, the rack does not show the mechanism and a null for
  async and sqpoll says less.
- 64 KiB control: the send work per request is small (one run of 5 records,
  about 66 KiB, flagged by async), so req/s stays within the floor for every
  arm; per-request CPU can move.

## GO / NO-GO rule

GO for an arm when, at 1 MiB, its median req/s exceeds base's by more than
the A-vs-A floor (the larger of the two base cells' min-max spreads and the
difference between their medians) and by at least 3%, with GET p99 no more
than 20% worse. Total cycles per request across all CPUs is reported beside
it, so a gain bought with more total CPU is visible; it does not decide GO.

## Refutation

req/s within the floor, or lower, with worker µs/req unchanged or higher.
A lower worker µs/req with req/s unchanged says the workers were not the
bound.
