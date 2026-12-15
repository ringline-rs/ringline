# RINGLINE-77: aws-lc-rs against ring with ZeroCopyHeld refusals removed by a 4096-slot pool

Committed before any arm (gate or sweep) is submitted.

## Question

With a send pool large enough that `ZeroCopyHeld` refuses almost no runs,
how much worker system time per request does aws-lc-rs cost over ring at
1 MiB and 4 MiB TLS replies, and where in the kernel does it go?

RINGLINE-75 (`docs/journal/2026-12-aws-lc-rs-system-time.md`) measured
+13.0 µs/req (rezolus) at 1 MiB, 2048 slots, and attributed about 3-6 µs/req
of it to refused runs sent copying. Copied runs and the provider moved
together in every arm, so the rest (7-14 µs/req) was not attributed.

## What runs

- Server in a hv02 guest, cachecannon in a hv01 guest, as RINGLINE-78:
  server image `debian-13-7.3-mainline` (kernel.org 7.3.4), base-page
  registered pool, 2 L3 groups (workers 0,2,4,6; housekeeping 8; NIC-queue
  IRQ CPUs 10,12,14). The client stays on debian-13-7.1. RINGLINE-78's gate
  (01a26686-387a) and every arm of its sweep (context
  `01a2695a-ce65-7088-d55b-15d4569fc88c`) passed the fixed-buffer probe with
  the registered pool used on that image.
- Binary and certificates: RINGLINE-74's, unchanged: `bins-rl74.tgz`
  (sha256 1ec4b77d2a61d8a4e79d27cb9da54cd5f5d69c63e08d7fe612ea8e1e842e4384;
  ringline 12c2e211, cachebench-ringline with `tls-send-zc-limit`),
  `certs.tgz` (0f0fca0821520fd9c945611509dabfeb975959711b20ea6df90f95ca4e916b68),
  re-staged from RINGLINE-78's context. cachebench selects the provider with
  `--tls-provider` (`tls_provider` parameter; the rack script passes it when
  not `ring`), pinned to TLS13_AES_128_GCM_SHA256 and X25519 on both, as in
  RINGLINE-73 and RINGLINE-75. RINGLINE-78 ran aws-lc-rs only.
- Rack scripts: `rack-rl77.tgz` (sha256
  cce3edd46f2f9e17d0b2af5b001ab4d8e65ecd1c25e774f1f6b12a170e59894a) =
  `rack-rl78-2l3.tgz` (bakeoff `rl78` 6ad346a, sha256
  b17cad40fd212e2418ffe7ecc97e6b66861b4b2d47fe6e30b3ba00378c23e858) plus
  `server-rl77.patch` here. The patch is RINGLINE-75's `server-rl75.patch`
  (counters.txt snapshots at the client's measuring signal and 10 s later;
  `profile=1` runs `perf record -e cpu-clock -F 997 -g -C <worker CPUs>`
  for those 10 s) applied to rl78's server.sh, plus one addition: in every
  arm, `ss -tinmH state established '( sport = :6379 )'` once a second over
  the same 10 s, run on the housekeeping CPUs (`ss.txt`). Nothing in bakeoff
  is changed or pushed.
- Every arm: TLS 1.3, memory tier, 4 workers, 128 connections, one request
  in flight each, 90/10 GET/SET, TLS zero-copy threshold 65536 from the
  registered pool, default `ZeroCopyHeld` limit, run cap 32 (the default;
  `exp_run_cap` empty).
- Spec `arm.toml` (RINGLINE-78's plus the five artifacts), generator
  `arms.py`, validity `check.py`.

Cells, 8 reps, each rep's cells shuffled on their own (seed 77):

| value | slots | cells |
|---|---|---|
| 1 MiB | 2048 | ring, ringb, awslc |
| 1 MiB | 4096 | ring, ringb, awslc |
| 4 MiB | 2048 | ring, ringb, awslc |
| 4 MiB | 4096 | ring, ringb, awslc |

`ringb` is ring again: the A-vs-A floor at each value and pool size. 96
measured arms. Profiled arms (`profile=1`, not measured, not pooled): ringP
and awslcP at 4096 slots, 1 MiB in rep 0 and 4 MiB in rep 1, shuffled in
with that rep. One gate arm first (ring, 4 MiB, 4096 slots, profile=1),
outside the sweep.

## Gate

The gate arm must pass `check.py`: state success; registered pool in use
(`tls_send_zc_registered=true`, `tls_send_zc_fixed` equal to `tls_send_zc`
and above 0) at 4096 slots; `tls_provider=ring` in server.log; empty
`exp_run_cap`; the `L3_GROUPS=2` placement line; two counter snapshots;
`ss.txt` with samples and connection lines; and a non-empty `perf.txt`.
If it fails, no sweep is submitted. The same check, without perf.txt,
applies to every sweep arm; an INVALID arm's cell is rerun once.

## Metrics

Per arm, over cachecannon's window, with RINGLINE-74's
`experiments/tls-run-cap-rl74/analyze.py` (as RINGLINE-78): req/s, worker
user and system µs/req (rezolus `cpu_usage` on the worker CPUs), worker
Mcycles/req, IRQ-CPU figures, busy µs/req, and from the server's counter
line, zero-copy runs, `ZeroCopyHeld` checks and copied runs per request.
Per cell: median, min-max over 8 reps. Also, from counters.txt, the server
threads' `/proc` stime per request over the 10 s (RINGLINE-75's second
instrument). From ss.txt, per arm: median over connections and samples of
`rtt`, `cwnd`, `unacked`, `bytes_in_flight` (if this ss prints it; else
`unacked` × `mss`), `notsent` and skmem `w` (wmem_queued).

Resolution: a difference counts as resolved when it exceeds the A-vs-A
floor (ringb against ring at the same value and pool size) and the two
cells' min-max ranges do not overlap, as in RINGLINE-75 and RINGLINE-78.
With 8 reps a side I also report the difference of medians with a
standard error from the per-rep spread; RINGLINE-75 estimated about 2.8
µs/req for such a difference at 8 runs a side.

## Prediction (as filed in RINGLINE-75's "Proposed follow-up", restated)

1. At 4096 slots copied runs per request fall below 0.01 for both
   providers.
2. aws-lc-rs's worker system time at 1 MiB falls by about 3-6 µs/req from
   2048 to 4096 slots; ring's by under 1.
3. aws-lc-rs then stays 7-14 µs/req above ring at 1 MiB, 4096 slots.
4. A fall of 12 µs/req or more (to within the floor of ring) supports the
   regression's 190 µs per copied run over the profile's 95. A fall
   between 6 and 12 decides nothing. A fall under 1 µs/req with copied
   runs below 0.01 argues against the refusal account.
5. At 4 MiB the copied runs did not differ by provider in RINGLINE-73
   (0.91 against 0.93), so the pool size should not change the provider
   difference there.

## Additions made here before any run

These are mine, written before the gate, and are scored separately from
the filed prediction.

- The guest differs from RINGLINE-75's (7.3.4 with the registered pool,
  not 7.1 with plain iovecs; 3 IRQ CPUs sharing an L3 group). The absolute
  copied runs at 2048 slots may not match RINGLINE-75's. So clause 2 is
  also scored per copied run: the fall in aws-lc-rs worker system µs/req
  from 2048 to 4096, divided by its fall in copied runs per request, is
  predicted at 49-95 µs per copied run (RINGLINE-75's pair-1 direct net and
  profile-derived figure). 190 or more supports the regression; under 30
  argues against the refusal account. This ratio is used only when the
  fall in copied runs is at least 0.03 per request; below that it is
  noise over noise and I report it as undetermined.
- Clause 1 at 4 MiB: I expect it to fail. RINGLINE-78 measured 2.53 copied
  runs/req at 1024 slots and 0.96 at 2048 (aws-lc-rs, cap 32, this guest);
  another halving of the shortfall predicts about 0.3-0.5 at 4096, not
  below 0.01. If 4 MiB copied runs stay above 0.1 at 4096, the 4 MiB arms
  do not measure the provider with refusals removed, and I say so rather
  than attribute the 4 MiB difference.
- Throughput: aws-lc-rs ran 5-6% more req/s than ring at 1 MiB in
  RINGLINE-75 with 4 saturated workers. Per-request figures are therefore
  compared; req/s is reported beside them.
- ss: RINGLINE-75 found aws-lc-rs zero-copy slots held 25-40% longer before
  their notification. If that is a longer wait for the peer's
  acknowledgement, aws-lc-rs arms show larger median `unacked` (or bytes
  in flight) or `rtt` than ring at the same pool size, by more than the
  ring/ringb difference. If `rtt` and `unacked` are level within the floor,
  the longer hold is on the server side (its notification path), not the
  wire. I do not predict which; the larger req/s of aws-lc-rs alone would
  raise bytes in flight by about its req/s ratio, so a rise in `unacked`
  no larger than the req/s ratio is not counted as a longer wait.

## Attribution step

The 4096-slot profiled pair at 1 MiB (and at 4 MiB when its copied runs
are below 0.1) is compared kernel symbol by symbol with RINGLINE-75's
`prof.py`/`cmp.py` method (`experiments/tls-provider-profile/`): samples
per request on the worker CPUs, grouped by the subtree they fall under.
One profiled run a side is one run: a symbol difference is reported with
that caveat and is not counted as resolved.

## Budget

101-103 SystemsLab experiments (1 gate, 96 measured, 4 profiled, reruns) on hv01 + hv02 (z2.baremetal client,
z1.baremetal server), priority -1 (as RINGLINE-78), about 3.3 min per measured arm and
about 13 min per profiled arm: about 6.5 host-pair hours. No reruns beyond
one per INVALID cell.
