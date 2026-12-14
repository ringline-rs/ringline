# TLS coalesced-run cap: the default, 32 against 128, after RINGLINE-72

- **Status:** closed. Keep the default cap at 32. Cap 128 cut 4 MiB
  req/s by 4.1-5.4% on the rack (zero-copy from plain iovecs, 37-45% of
  c128's runs copied) and raised it by 11% on EC2 at 2048 slots
  (registered pool; the saved worker time moved to the dedicated IRQ
  CPUs, about 20% busy). The prediction's EC2 clause fired at
  2048 slots and says the cap depends on the platform; at the default
  1024-slot pool EC2 shows no worker-cycle saving and 2.0% more busy time
  per request. With the rack result and busy time per request (a basis
  adopted after the prediction), the default stays 32. Busy time per request
  is level at 4 MiB / 2048 slots on both platforms; its median is about
  2% lower at 1 MiB, resolved on neither platform. RINGLINE-78 (addendum
  below): on a rack guest where the fixed-buffer probe passes, c128 still
  costs 4.5-8.1% worker cycles at 4 MiB, with or without registration;
  the default stays 32 for every registration.
- **Span:** Dec 2026 · RINGLINE-74 · experiment build 12c2e211 (main
  15737623, 0.7.0-alpha.273, plus RINGLINE-71's run cap 43bcce46) ·
  SystemsLab contexts `01a23e97-0c6d-7088-8562-f507969fc5ec` (cachebench
  arms labelled `rl74`), `01a262f1-18d0-7049-a2a9-f76becce1c81` (io_uring
  gate) · EC2: BAKEOFF-30, brayniac/bakeoff PR #21 (2622dd0),
  `cachebench/results/ec2-runcap2/` · RINGLINE-78: SystemsLab context
  `01a2695a-ce65-7088-d55b-15d4569fc88c`, specs in
  `experiments/tls-run-cap-rl78/`

## Goal

ringline merges at most 32 send-pool slots into one send, the coalesced-run
cap. RINGLINE-71 ([2026-12-tls-coalesced-run-cap.md](2026-12-tls-coalesced-run-cap.md))
measured longer caps against 32 on large TLS replies: at cap 128, +1.7%
req/s at 1 MiB on the rack and +5.1% worker cycles per request at 4 MiB,
rising to 12-14% at cap 512 (`ZeroCopyHeld` refuses a long run whole and a
refused run goes out copying); and at cap 128, +3.2 to +3.9% req/s at
1 MiB on EC2 in one run per arm. Since
then RINGLINE-72 (#1109) admits a large bounded send in pieces, and
RINGLINE-73 made aws-lc-rs the default provider, with which `ZeroCopyHeld`
refuses about 10x more runs at 1 MiB (RINGLINE-75). The question: with
both, which default cap should ringline ship, measured with repeats and an
A-vs-A floor for ringline and for multiring?

## Build

- ringline 12c2e211 (local branch `exp/ringline-74-run-cap`, tag
  `ringline-74-run-cap`): main 15737623 with 43bcce46 cherry-picked. The
  cherry-pick applied without conflicts. main's changes since 43bcce46's
  base aefaab26 (RINGLINE-70, -72, -73) do not touch `buffer/` and change
  `backend/uring/driver.rs` only in the sockopt-install rename and a
  split-send truncate on close, away from the run building.
  `RINGLINE_EXP_RUN_CAP` unset gives cap 32, main's bound.
- io_uring gate (`experiments/tls-run-cap-rl74/run-cap-verify.toml`,
  RINGLINE-71's spec, debian-13-7.3-mainline, experiment
  `01a262f1-2769-7107-0e2e-7bd604c32b1a`): the ringline lib and integration
  tests pass with the variable unset (`gate_test_uring=0`, also
  `tls-buffered`), and each of RINGLINE-71's four mutations fails its test
  (cap ignored, awaited-send bound dropped, a long run's slot list dropped
  at release, a short send's advance stopped at the 32nd iovec). Clippy on
  io_uring failed on two same-type casts (`msg_iovlen as usize`) in the
  experiment's tests under rustc 1.100; 725578f7 removes them, test code
  only, so the measured binary is unchanged.
- cachebench: bakeoff branch `rl74` (786bdf3, on bakeoff main 1d67d3e;
  diff in `experiments/tls-run-cap-rl74/bakeoff-rl74.patch`): the rack
  `arm.toml` and `server.sh` pass `EXP_RUN_CAP` to the server as
  `RINGLINE_EXP_RUN_CAP` (bakeoff's EC2 scripts already did), `rack/pins`
  names 12c2e211, the lockfile takes ringline 0.7.0-alpha.273, `build.toml`
  gains a `features` parameter, and its clippy step is not fatal (bakeoff
  main fails `manual_is_multiple_of` on the build image's toolchain).
  Build `01a262f3-92c4-71e2-c0bd-d883c81b258d`, staged as `bins-rl74.tgz`;
  cachebench-ringline with `tls-send-zc-limit`. multiring is built from the
  same bundle (tokio-multiring baa18dc3).

## Setup

The prediction, cells and decision rule are in
`experiments/tls-run-cap-rl74/PREDICTIONS.md`, committed in 802f30a8 before
any arm was submitted.

- Server in a hv02 guest (debian-13-7.1), cachecannon in a hv01 guest. TLS
  1.3, memory tier, 4 workers, 128 connections, one request in flight each,
  90/10 GET/SET, keys = 4 GiB / value, TLS zero-copy threshold 65536, the
  registered pool on huge pages requested, the default `ZeroCopyHeld`
  limit. The 7.1 guest fails the fixed-buffer probe, so zero-copy runs go
  out from plain iovecs (as in RINGLINE-71 and RINGLINE-75).
- ringline arms run aws-lc-rs (`--tls-provider aws-lc-rs`). multiring has
  no provider choice and runs *ring*, so ringline against multiring differs
  in provider as well as runtime.
- RINGLINE-72 splits a bounded send costing more than P / 4 slots into
  pieces of P / 16. A 4 MiB reply costs about 257 slots, so at 2048 slots
  it is not split and the 2048-slot cells run RINGLINE-71's send path; at
  ringline's default 1024 slots it is split into 64-slot pieces. The
  4 MiB / 1024-slot cells are the only ones where RINGLINE-72 can change
  the result.
- Cells, 4 reps, each rep shuffled (seed 74), 52 arms
  (`submitted-rl74.txt`): 1 MiB at 2048 slots and 4 MiB at 2048 slots,
  each c32, c32b, c128, mr, mrb; 4 MiB at 1024 slots c32, c32b, c128. `cN`
  is ringline at cap N, `c32b` cap 32 again (ringline's floor), `mr`/`mrb`
  multiring twice (its floor).
- Per-arm metrics from `analyze.py` (RINGLINE-71's, with this task's cell
  names): req/s and GET p99 from cachecannon; worker and IRQ-CPU cycles
  per request, worker system time and sends per request
  (`tcp_packets{direction=transmit}`) from the server guest's rezolus
  recording over cachecannon's window; runs copied per request (runs
  `ZeroCopyHeld` refused) from ringline's counter line.

## Results: rack

All 52 arms ended `success`, and every ringline arm's log shows the
`exp_run_cap` its label names (36 of 36). Per-arm and per-cell figures are
in `experiments/tls-run-cap-rl74/cells-rl74.tsv`, from

    python3 experiments/tls-run-cap-rl74/analyze.py <bakeoff rl74>/cachebench/rack \
        experiments/tls-run-cap-rl74/submitted-rl74.txt

Medians over 4 reps, min-max in brackets. Worker and IRQ cycles are per
request on the 4 worker CPUs and on the NIC queue CPUs outside the worker
mask. Busy is user plus system time per request on those CPUs (bakeoff
`percpu.py`'s definition, the figure BAKEOFF-30 calls busy). Sends are
`tcp_packets{direction=transmit}` per request. Copied runs are runs
`ZeroCopyHeld` refused, sent with a copying `sendmsg`, per request, and
their share of the runs checked.

| cell | req/s | worker Mcyc | IRQ Mcyc | busy µs | sends | copied runs (share) | GET p99 ms |
|---|---|---|---|---|---|---|---|
| 1 MiB c32 | 4450 [4429-4469] | 3.288 [3.275-3.302] | 1.709 [1.681-1.751] | 1385 [1370-1398] | 2.806 | 0.081 [0.043-0.115] (4.5%) | 68.7 [50.9-83.4] |
| 1 MiB c32b | 4480 [4402-4505] | 3.260 [3.250-3.324] | 1.677 [1.645-1.728] | 1384 [1352-1414] | 2.802 | 0.053 [0.036-0.152] (3.0%) | 53.7 [49.5-57.9] |
| 1 MiB c128 | 4502 [4471-4521] | 3.249 [3.229-3.270] | 1.657 [1.646-1.662] | 1358 [1356-1361] | 1.001 | 0.113 [0.095-0.131] (12.5%) | 57.5 [48.5-60.0] |
| 1 MiB mr | 4670 [4655-4689] | 3.133 [3.122-3.147] | 1.729 [1.682-1.795] | 1352 [1338-1405] | 1.901 | - | 72.6 [62.7-81.8] |
| 1 MiB mrb | 4670 [4622-4691] | 3.130 [3.123-3.170] | 1.668 [1.645-1.703] | 1345 [1329-1374] | 1.902 | - | 62.1 [54.0-85.5] |
| 4 MiB 2048 c32 | 997.5 [994-999] | 14.65 [14.57-14.66] | 6.528 [6.411-6.529] | 5801 [5794-6220] | 8.475 | 1.125 [1.036-1.213] (15.6%) | 271 [188-287] |
| 4 MiB 2048 c32b | 993.5 [987-1006] | 14.73 [14.56-14.81] | 6.526 [6.452-6.675] | 5815 [5740-5892] | 8.484 | 1.154 [0.868-1.287] (16.0%) | 277 [252-308] |
| 4 MiB 2048 c128 | 944 [943-949] | 15.49 [15.37-15.51] | 5.854 [5.761-5.877] | 5796 [5788-5818] | 3.237 | 0.668 [0.634-0.674] (37.1%) | 161 [141-240] |
| 4 MiB mr | 1080 [1072-1084] | 13.56 [13.52-13.66] | 6.524 [6.365-6.884] | 5527 [5459-5637] | 5.191 | - | 223 [168-259] |
| 4 MiB mrb | 1076 [1074-1078] | 13.62 [13.60-13.65] | 6.554 [6.508-6.634] | 5534 [5525-5566] | 5.129 | - | 266 [237-283] |
| 4 MiB 1024 c32 | 940 [930-948] | 15.55 [15.42-15.70] | 6.420 [6.208-6.835] | 5999 [5898-6205] | 8.337 | 2.645 [2.389-2.780] (33.5%) | 278 [259-287] |
| 4 MiB 1024 c32b | 943 [939-950] | 15.50 [15.38-15.57] | 6.317 [6.176-6.422] | 5961 [5882-5995] | 8.325 | 2.552 [2.350-2.672] (32.5%) | 225 [137-277] |
| 4 MiB 1024 c128 | 901 [898-903] | 16.21 [16.10-16.27] | 5.807 [5.761-5.960] | 6002 [5984-6302] | 4.432 | 1.860 [1.814-1.981] (44.8%) | 130 [113-256] |

Floors, as the difference of the A-vs-A pair's medians:

| pair | req/s | worker Mcyc | busy µs |
|---|---|---|---|
| ringline 1 MiB c32b / c32 | +0.7% | -0.9% | -0.1% |
| ringline 4 MiB 2048 c32b / c32 | -0.4% | +0.5% | +0.2% |
| ringline 4 MiB 1024 c32b / c32 | +0.3% | -0.3% | -0.6% |
| multiring 1 MiB mrb / mr | 0.0% | -0.1% | -0.5% |
| multiring 4 MiB mrb / mr | -0.4% | +0.4% | +0.1% |

The spread within a cell is larger than the difference between pair
medians: req/s ranges are 0.5-2.3% of the median for ringline and 0.4-1.5%
for multiring; the widest is ringline c32b at 1 MiB (4402-4505). GET p99's
max/min ratio within a cell is 1.1-2.3x for ringline and at most 1.6x for
multiring.

Resolution test, used for every comparison in this entry: a difference is
resolved when it exceeds the A-vs-A floor for that metric and the per-arm
ranges of the two cells do not overlap. With two cap-32 cells (c32 and
c32b), a c128 difference that passes against one and fails against the
other is not resolved.

Worker time and req/s: in 47 of 52 arms, worker user plus system µs/req
times req/s is 3.99-4.00 s/s, so the 4 worker CPUs were fully busy and
req/s follows worker time. Five arms read 4.06-4.44 s/s, above what 4 CPUs
can supply, which I take as a metering artifact: r1 c32 4 MiB/2048 (4.44),
r1 c128 4 MiB/1024 (4.31), r0 mrb 1 MiB (4.22), r3 c32b 1 MiB (4.19) and
r3 c128 4 MiB/2048 (4.06). Each sets the top of its cell's busy range in
the table (6220, 6302, 1374, 1414, 5818); medians are not affected.

c128 against c32 (and against c32b):

- 1 MiB: req/s +1.2% (+0.5%), worker cycles -1.2% (-0.3%), busy -1.9%
  (-1.9%). Worker cycles are resolved against c32 (floor 0.9%, c128
  3.229-3.270 against 3.275-3.302) and not against c32b. Busy is outside
  both floors; its c128 range (1356-1361) is below c32's (1370-1398) and
  inside c32b's (1352-1414). Neither is resolved by the test above. Sends
  2.81 to 1.00. Copied runs per request rise from 0.053-0.081 to 0.113,
  and each is about twice as long. GET p99 not resolved.
- 4 MiB, 2048 slots: req/s -5.4% (-5.0%), worker cycles +5.7% (+5.2%),
  resolved against both; busy -0.1% (-0.3%). Worker user plus system time
  rises from 4007 to 4239 µs per request (+5.8%) and IRQ-CPU time falls
  from 1789 to 1553 µs, so the total is level. The share of runs copied
  rises from 16% to 37%. GET p99 median 271-277 to 161 ms; the c128 range
  (141-240) overlaps c32's (188-287) and not c32b's (252-308), so it is
  not resolved.
- 4 MiB, 1024 slots: req/s -4.1% (-4.5%), worker cycles +4.2% (+4.6%),
  resolved against both; busy +0.0% (+0.7%). Copied share 33% to 45%.
  GET p99 median 225-278 to 130 ms; the c128 range (113-256) is below
  c32's (259-287) and overlaps c32b's (137-277), so it is not resolved.

At c32, the default 1024-slot pool costs 5.8% req/s at 4 MiB against 2048
slots (940 against 997.5), with twice the copied runs per request (2.65
against 1.13). That is outside this task's question.

ringline against multiring on the rack: multiring is ahead by 3.7-4.9%
req/s at 1 MiB (against c128 and c32) and 8.3% at 4 MiB (c32), with
0.4-2.3% less busy time at 1 MiB (mr against c128 and c32) and 4.7% at
4 MiB (mr against c32).
This reverses EC2 (below). It compares aws-lc-rs and zero-copy from plain
iovecs against ring and copying sends, so it says nothing about the
runtimes.

### Scored against the prediction (`PREDICTIONS.md`, 802f30a8)

- Sends per request: as tabulated. 1 MiB 2.806 / 1.001 (predicted 2.80 /
  1.00); 4 MiB 2048 slots 8.475 / 3.237 (8.4 / 3.2); 4 MiB 1024 slots
  8.337 / 4.432 (at least 8.2 / 3.2-4.6).
- 1 (1 MiB): holds. c128's worker cycles are -1.2% against c32 and -0.3%
  against c32b, inside the predicted -3% to +1%; resolved against c32
  only. The c128 median of copied runs per request (0.113) is above both
  cap-32 medians (0.081, 0.053); the ranges overlap, so this is not
  resolved.
- 2 (4 MiB, 2048 slots): holds. Worker cycles +5.7%, req/s -5.4%.
  RINGLINE-71 measured +5.1% with ring.
- 3 (4 MiB, 1024 slots): the direction holds (c128 costs +4.2% worker
  cycles, resolved); the predicted magnitude is not supported. The median
  is below the +5.7% at 2048 slots, but per-rep c128/c32b ratios overlap
  (4.0-5.5% at 1024 slots against 3.8-6.5% at 2048); against c32 they do
  not (3.6-4.4% against 4.8-6.5%). Inferred, not measured: RINGLINE-72's
  64-slot pieces bound c128's runs at about 64 slots (4.16 runs checked
  per request against 1.80 at 2048 slots), so each refusal copies fewer
  bytes.
- 4 (GET p99 falls at 4 MiB with c128): the medians fall at both pool
  sizes (271-277 to 161 ms; 225-278 to 130 ms); not resolved at either,
  since at each the c128 range overlaps one of the two cap-32 cells.
- 5 (IRQ cycles fall with c128): holds at 4 MiB (-10% at 2048 slots, -8
  to -10% at 1024, resolved). At 1 MiB -3.0% against c32 (ranges
  1.646-1.662 against 1.681-1.751, resolved) and -1.2% against c32b,
  inside the 1.8% IRQ floor; not resolved overall.
- Floors: ringline within 1.5% as predicted (at most 0.9%). multiring's
  floor is at most 0.5%.

Decision rule: c128 lowers worker cycles at 1 MiB against c32 but not
against c32b, and costs 4.2-5.7% at 4 MiB at both pool sizes, beyond the
floor. The second condition fails on its own, so the rule gives 32.

Against RINGLINE-71 (ring): c32 is faster with aws-lc-rs (4 MiB 997.5
against 959.5 req/s; 1 MiB 4450 against 4208), and copies more runs at
1 MiB (0.053-0.081 against RINGLINE-71's 0.014-0.019 per request). The
cap's effect is about the same: +5.7% worker cycles at 4 MiB (ring +5.1%),
-1.2% at 1 MiB (ring -1.6%).

## Results: EC2 (BAKEOFF-30)

BAKEOFF ran the 13 cells on c8gn.8xlarge, kernel 7.3.4, 4 workers, 128
connections, aws-lc-rs for ringline, registered huge-page pool (the
fixed-buffer probe passes), dedicated IRQ CPUs (0-7), the kernel's
`tcp_limit_output_bytes`, 4 interleaved reps, 52 arms, all passed.
brayniac/bakeoff PR #21, merge 2622dd0; data and `cells.py` in
`cachebench/results/ec2-runcap2/`, prediction `PREDICTIONS.md` committed
there before any arm (f40f8f1). Means over 4 reps, req/s range in
brackets; refused is `zcpool_refused` per request and per check.

| cell | req/s | worker Mcyc | IRQ Mcyc | busy µs | sends | refused/req (/check) | GET p99 ms |
|---|---|---|---|---|---|---|---|
| 1 MiB c32 | 10964 [10923-11007] | 1.015 | 0.367 | 458.3 | 2.80 | 0 (0) | 8.6 |
| 1 MiB c32b | 10886 [10491-11062] | 1.023 | 0.373 | 461.1 | 2.80 | 0 (0) | 8.7 |
| 1 MiB c128 | 11638 [11254-12035] | 0.957 | 0.394 | 448.4 | 1.00 | 0-0.065 (0-0.07) | 8.8 |
| 1 MiB mr | 9190 [9146-9244] | 1.211 | 0.414 | 542.5 | 1.90 | - | 15.1 |
| 1 MiB mrb | 9171 [9142-9191] | 1.214 | 0.414 | 544.0 | 1.90 | - | 15.4 |
| 4 MiB 2048 c32 | 2724 [2701-2750] | 4.086 | 1.478 | 1861.2 | 8.21 | 0 (0) | 33.0 |
| 4 MiB 2048 c32b | 2710 [2686-2719] | 4.107 | 1.459 | 1861.2 | 8.20 | 0 (0) | 33.1 |
| 4 MiB 2048 c128 | 3022 [3008-3035] | 3.679 | 1.928 | 1852.1 | 2.82 | 0.10-0.12 (0.056-0.066) | 21.6 |
| 4 MiB mr | 2297 [2281-2304] | 4.846 | 1.585 | 2166.2 | 4.60 | - | 50.7 |
| 4 MiB mrb | 2290 [2286-2293] | 4.866 | 1.586 | 2171.3 | 4.60 | - | 53.2 |
| 4 MiB 1024 c32 | 2649 [2636-2666] | 4.201 | 1.476 | 1891.0 | 8.20 | 0.88-0.96 (0.12) | 35.9 |
| 4 MiB 1024 c32b | 2662 [2645-2678] | 4.183 | 1.480 | 1885.3 | 8.20 | 0.87-0.94 (0.12) | 35.7 |
| 4 MiB 1024 c128 | 2673 [2651-2685] | 4.163 | 1.633 | 1928.5 | 3.94 | 0.97-1.02 (0.26) | 30.9 |

- 1 MiB: c128 against c32 is +6.1% req/s and -5.7% worker cycles, both
  resolved; busy -2.2%, not resolved: the c128 range (440.1-456.1 µs) is
  below c32's (456.5-460.5) and overlaps c32b's (453.9-476.0).
- 4 MiB, 2048 slots: +11.0% req/s and -10.0% worker cycles, resolved;
  IRQ cycles +30%; busy -0.5%. The worker time saved (145 µs/req)
  reappears on the IRQ CPUs (136 µs/req). GET p99 33.0 to 21.6 ms,
  resolved (c128 21.5-21.8 ms against c32 32.9-33.3 and c32b 32.8-33.8).
- 4 MiB, 1024 slots: req/s +0.9% and worker cycles -0.9%, not resolved.
  Busy +2.0%, resolved (c128 1919.6-1939.7 µs against c32 1875.4-1906.0
  and c32b 1874.5-1899.5; floor 0.3%); total cycles +2.0%. GET p99 35.9 to
  30.9 ms, resolved (c128 30.7-31.3 ms against c32 34.6-37.0 and c32b
  35.1-36.2).
- Floors: ringline c32b/c32 within 0.8% on req/s, worker cycles and busy
  (1.8% on total cycles at 1 MiB); multiring mrb/mr within 0.4%.
- ringline against multiring: +19 to +32% req/s and -14 to -17% busy.
  This confounds the provider (aws-lc-rs against ring) with the ringline
  version; BAKEOFF-33 is attributing it. No runtime conclusion is drawn
  here.

BAKEOFF-29 (bakeoff PR #20) found that req/s gained by moving work onto
dedicated, idle IRQ CPUs disappears when the interrupts share the worker
cores, and that busy µs/req is the figure that carries across placements.
The run cap was not run with shared IRQ placement. That the EC2 req/s
gains above would not survive it is inferred from BAKEOFF-29, not
measured.

### Scored against the EC2 prediction

- c128 lowers worker cycles by about 3% at 1 MiB: holds in direction,
  larger in size (-5.7%).
- At least as much at 4 MiB, 2048 slots: holds (-10.0%). The refutation
  clause is not met.
- The stated mechanism is refuted: refusals were predicted under 0.1% of
  runs, and c128 at 4 MiB had 5.6-6.6% of checks refused at 2048 slots and
  26% at 1024 slots (c32 12%). Worker cycles fell anyway at 2048 slots.
- The clause on the platforms differing fired at 2048 slots: EC2 shows
  c128 cheaper in worker cycles at both sizes (-5.7%, -10.0%, resolved)
  while the rack shows it dearer at 4 MiB (+5.7%), and runs are refused
  far more often on the rack (37% of c128's runs at 4 MiB against 6%).
  By the clause, the recommendation becomes "depends on the platform".
  At 1024 slots, ringline's default pool, EC2 shows no worker-cycle
  saving at 4 MiB, so the clause's condition does not hold there.

## Where the two platforms differ

On both platforms c128 cuts sends per request to about a third and moves
work between the worker CPUs and the IRQ CPUs with the total nearly level,
but in opposite directions at 4 MiB:

- EC2, 2048 slots: 145 µs/req leaves the workers and 136 µs/req appears on
  the IRQ CPUs.
- Rack, 2048 slots: 232 µs/req appears on the workers and 236 µs/req
  leaves the IRQ CPUs.

The rack copies 37% of c128's runs at 4 MiB against 6% on EC2. A copied
run's bytes are copied by the worker in `sendmsg`. The rack's worker
increase is consistent with that (RINGLINE-71's fit: about 4.3 M cycles to
copy a whole 4 MiB reply): worker system time rises from 1064 to 1293
µs/req at 2048 slots while user time is flat (2957 against 2948). It was
not profiled here. Why the IRQ CPUs' time falls on the rack and rises on
EC2 was not measured. The platforms differ in pool
registration (plain iovecs on 7.1, where the fixed-buffer probe fails,
against the registered pool on 7.3.4), kernel, hardware and NIC, and this
data does not separate them.

## Recommendation

Keep the default coalesced-run cap at 32.

- The rack part of the rule committed before the runs gives 32: on the
  rack c128 costs 4.2-5.7% worker cycles per request at 4 MiB at both pool
  sizes, beyond a floor of at most 0.9%.
- The rule's EC2 clause fired at 2048 slots (EC2 cheaper at both sizes,
  rack dearer at 4 MiB) and, as written, changes the recommendation to
  "depends on the platform". I keep 32 anyway, for two reasons. At the
  default 1024-slot pool, EC2 shows no worker-cycle saving at 4 MiB and
  2.0% more busy time per request (resolved). And busy µs/req is level or
  worse with c128 at 4 MiB on both platforms (rack -0.1% at 2048 slots and
  +0.0% at 1024; EC2 -0.5% and +2.0%). Busy µs/req as the basis was
  adopted after the prediction was committed, from BAKEOFF-29; the
  prediction's rule is written in worker cycles. The clause names no pool
  size; giving the default pool's result precedence is also a choice made
  after the data.
- c128 lowers the median busy µs/req at 1 MiB by about 2% on both
  platforms (rack -1.9%, EC2 -2.2%); on both it passes the resolution
  test against c32 and not against c32b. It lowers 4 MiB GET p99 on both
  (rack medians 271-277 to 161 ms and 225-278 to 130 ms, not resolved; EC2
  means 33.0 to 21.6 ms and 35.9 to 30.9 ms, resolved at both pool
  sizes). These favour 128; the rack p99 medians only weakly.
- Against that, on a host whose pool refuses long runs (the rack, 37-45%
  of c128's runs copied at 4 MiB), c128 loses 4.1-5.4% req/s at 4 MiB,
  more than the unresolved 2% busy saving at 1 MiB. That loss would
  arrive with no configuration change on such a host. I weighed it above
  the 1 MiB saving and the p99 medians. That weighting is my judgement.

The platform-dependent option the EC2 clause points to is a cap chosen with
the pool's registration. RINGLINE-78 tests it: c32 against c128 at 4 MiB on
a rack guest where the fixed-buffer probe passes, which separates pool
registration from the hardware. If c128 is level or cheaper in worker time
and busy time there, the cap could be 128 when fixed-buffer sends are
active. It was not (see the RINGLINE-78 addendum below): with the
registered pool on a 7.3.4 guest, c128 still cost 4.5-8.1% worker cycles
at 4 MiB, so the cap does not depend on registration. Making a refused
long run cost no more than a refused short one (RINGLINE-71's batch-b
shrink never fired at c128) would remove the rack's loss at any
registration.

A change of default, or a `ConfigBuilder` setting replacing
`RINGLINE_EXP_RUN_CAP`, goes in a later PR. The experiment build stays on
brayniac/ringline as `exp/ringline-74-run-cap`, tag `ringline-74-run-cap`
(12c2e211).

## Addendum: RINGLINE-78, a rack server guest where the fixed-buffer probe passes

Question: on the rack, with a server guest whose fixed-buffer probe passes,
does cap 128 still cost worker time against cap 32 at 4 MiB? This tests the
cap tied to pool registration that the Recommendation above leaves open.

### Method

The plan, prediction and decision rule are in
`experiments/tls-run-cap-rl78/PREDICTIONS.md`, committed in 0834a01c before
the pilot and in 9ab3cc98 (the 2-L3-group addendum) before any arm of the
run reported here. SystemsLab context `01a2695a-ce65-7088-d55b-15d4569fc88c`
(`ringline-78-run-cap-2l3`), whose description carries the same prediction.

- Binary, rack scripts' run-cap passthrough and certificates: RINGLINE-74's,
  unchanged (`bins-rl74.tgz`, ringline 12c2e211; sha256s in
  PREDICTIONS.md). Rack scripts: bakeoff `rl78` 6ad346a, which is `rl74`
  786bdf3 plus only bakeoff's `L3_GROUPS` placement in server.sh.
- Server guest image: `debian-13-7.3-mainline` (kernel.org 7.3.4) with a
  base-page pool. A gate chose it: on `debian-13-7.4-rc` with huge pages the
  probe failed (`Overcharged`, 01a26649-66b4), and on 7.3.4 with base pages
  it passed (01a26686-387a). The client guest stays on debian-13-7.1.
- Placement differs from the 7.1 run above: hv02's server guests now have
  two L3 groups. The 4 workers sit on CPUs 0, 2, 4, 6 as before;
  housekeeping (8) and 3 NIC-queue IRQ CPUs (10, 12, 14) share the second
  L3 group, where the 7.1 run had 4 IRQ CPUs on their own group. IRQ-CPU
  and busy figures do not compare with the tables above. Worker figures
  compare only with the caveat under "Scored against the prediction": the
  committed sends clause fired.
- Cells, all 4 MiB, 4 reps, each rep shuffled: c32, c32b and c128 at 2048
  and 1024 slots with the registered pool; u32 and u128 at 2048 slots with
  registration off (`exp_tls_zc_registered=0`), so their zero-copy runs go
  out from plain iovecs on the same kernel. 32 arms, plus one gate arm.
- Validity (`experiments/tls-run-cap-rl78/check.py ... --l3-groups 2`):
  every c arm's server.log has `tls_send_zc_registered=true` and
  `tls_send_zc_fixed` equal to `tls_send_zc` (above 0); every u arm has
  `tls_send_zc_fixed=0`; every arm's `exp_run_cap` matches its label and
  its setup.log has the `L3_GROUPS=2` placement line. All 33 arms ended
  `success` and all 33 passed. The script does not test two further
  conditions; its printed output shows both held in every arm: every u arm
  printed `registered=false`, and every arm printed the placement line
  above.

A first sweep on context `01a26649-1445-7070-b8f4-43c3ec8eb3d2` is
superseded and not reported: during it hv02's server guests changed from
three L3 groups to two, the rl74 scripts refused the new layout, and only 7
of 32 arms completed.

### Results (measured)

From

    python3 experiments/tls-run-cap-rl74/analyze.py <bakeoff rl78>/cachebench/rack \
        experiments/tls-run-cap-rl78/submitted-rl78-2l3.txt

saved in `experiments/tls-run-cap-rl78/cells-rl78-2l3.tsv`. Medians over 4
reps, min-max in brackets, columns as in the rack table above. The copied
share is copied runs over runs checked.

| cell | req/s | worker Mcyc | IRQ Mcyc | busy µs | sends | copied runs (share) | GET p99 ms |
|---|---|---|---|---|---|---|---|
| 2048 c32 | 1004 [994-1012] | 14.59 [14.47-14.71] | 6.301 [6.206-6.373] | 5793 [5779-5815] | 9.30 | 0.961 [0.757-1.236] (13.3%) | 279 [215-289] |
| 2048 c32b | 1008 [993-1011] | 14.53 [14.48-14.74] | 6.335 [6.146-6.490] | 5809 [5715-5902] | 9.21 | 0.950 [0.708-1.108] (13.2%) | 281 [277-308] |
| 2048 c128 | 931 [923-933] | 15.71 [15.66-15.83] | 5.808 [5.772-5.965] | 5943 [5900-6040] | 4.45 | 0.677 [0.658-0.749] (37.5%) | 255 [244-285] |
| 1024 c32 | 938.5 [921-943] | 15.56 [15.50-15.78] | 6.089 [5.976-6.394] | 6012 [5934-6139] | 8.76 | 2.532 [2.358-2.904] (32.0%) | 156 [129-294] |
| 1024 c32b | 932 [923-938] | 15.69 [15.59-15.83] | 6.326 [6.139-6.467] | 6107 [5993-6220] | 8.80 | 2.617 [2.590-2.941] (32.9%) | 289 [279-304] |
| 1024 c128 | 891 [887-892] | 16.40 [16.38-16.47] | 5.895 [5.769-6.176] | 6188 [6148-6281] | 5.05 | 2.048 [1.915-2.142] (47.9%) | 157 [142-300] |
| 2048 u32 (unregistered) | 997 [988-1004] | 14.68 [14.58-14.81] | 6.305 [6.140-6.464] | 5818 [5749-5922] | 9.16 | 0.757 [0.717-1.073] (10.5%) | 237 [158-304] |
| 2048 u128 (unregistered) | 924 [919-929] | 15.82 [15.74-15.91] | 5.911 [5.779-5.995] | 6001 [5941-6055] | 4.45 | 0.688 [0.667-0.723] (38.2%) | 276 [250-283] |

Floors, c32b against c32: 2048 slots req/s +0.4%, worker -0.4%, IRQ
+0.5%, busy +0.3%; 1024 slots req/s -0.7%, worker +0.8%, IRQ +3.9%, busy
+1.6%. In all 32 sweep arms worker user plus system µs/req times req/s is
3.97-4.00 s/s. That the workers were saturated, so req/s follows worker
time, is an inference from this figure.

c128 against c32 (and against c32b), resolution test as above:

- 2048 slots: req/s -7.3% (-7.6%), worker cycles +7.7% (+8.1%), both
  resolved against both cap-32 cells. IRQ cycles -7.8% (-8.3%), resolved.
  Busy +2.6% (+2.3%), beyond the floor; c128's range (5900-6040) is above
  c32's (5779-5815) and touches c32b's (5715-5902), so it is not resolved.
  Worker user plus system time rises from 3985 to 4290 µs/req, IRQ-CPU
  time falls from 1814 to 1647. Copied share 13% to 38%. GET p99 not
  resolved.
- 1024 slots: req/s -5.1% (-4.4%), worker cycles +5.4% (+4.5%), both
  resolved against both. IRQ cycles -3.2% (-6.8%), not resolved (ranges
  overlap). Busy +2.9% (+1.3%), not resolved (c32b's range overlaps, and
  +1.3% is inside the 1.6% floor). Copied share 32-33% to 48%. GET p99 not
  resolved.
- Registration off, 2048 slots: u128 against u32 req/s -7.3%, worker cycles
  +7.8%, IRQ -6.2%, busy +3.1%, with no range overlap on any of the four
  (u has no A-vs-A pair; the c32/c32b floor is used). Copied share 10.5% to
  38.2%.
- Registration at the same cap, 2048 slots: c32 against u32 and c128
  against u128 differ by under 1% in req/s, worker cycles and busy, with
  overlapping ranges. Worker system time is 9.2% lower with registration at
  cap 32 (891 against 981 µs/req, ranges overlap) and 3.2% lower at cap 128.
- Runs checked per request match the 7.1 run: 7.20 (c32) and 1.80 (c128) at
  2048 slots against 7.21 and 1.80 there; 7.91 and 4.28 at 1024 slots
  against 7.90 and 4.15. Sends per request do not: 9.30 and 4.45 at 2048
  slots against 8.48 and 3.24 on 7.1; 8.76 and 5.05 at 1024 against 8.34
  and 4.43.
- Against the 7.1 run (not interleaved, days apart, a different kernel and
  IRQ placement): c32 is within 0.7% on req/s and worker cycles at both
  pool sizes; c128 is 1.1-1.4% slower and 1.2-1.4% dearer in worker cycles
  than it was on 7.1.
- Gate arm (01a2695b-3aff, c32 2048 slots, outside the interleaving, not
  pooled): 1004 req/s, 14.50 worker Mcyc, 13% of runs copied; its worker
  time reads 4.45 s/s, the metering artifact seen in five 7.1 arms, so its
  busy figure (6183) is not used.

### Scored against the prediction

- Registration hypothesis (c128 level or cheaper when runs go out from the
  registered pool): refuted. At 2048 slots c128's worker cycles are above
  both cap-32 cells by a resolved margin, and its copied share is 37.5%,
  not near EC2's 6%.
- Registration separated from the kernel: u128/u32 (+7.8%) and c128/c32
  (+7.7%) differ by 0.1 point in worker cycles, so by the committed rule
  registration does not explain the cost. Copied shares are within 3
  points of each other (13.3/10.5% and 37.5/38.2%).
- 2048 slots: copied shares above 25% (c128) and 10% (c32), held. Worker
  cycles +2% to +6% predicted, +7.7% and +8.1% measured: direction held,
  size above the range. req/s fell by about as much, held. Busy level
  within the floor: missed; busy rose 2.3-2.6%, beyond the 0.3% floor,
  though not resolved against c32b.
- 1024 slots: worker cycles +2% to +5% predicted, +5.4% and +4.5%
  measured (against c32, just above the range); copied shares higher than
  at 2048 for both caps, held.
- IRQ cycles -8% to -10% predicted: 2048 slots -7.8% and -8.3%, close;
  1024 slots -3.2% and -6.8%, not resolved.
- Sends per request as tabulated (8.5/3.2 at 2048, 8.3/4.4 at 1024):
  missed (9.3/4.45 and 8.8/5.05). The committed clause therefore fired: it
  says that the cells are then not comparable to RINGLINE-74's. The
  comparisons with the 7.1 run above (runs checked, sends, "Against the 7.1
  run") are reported under that caveat. Runs checked per request match the
  7.1 run to within 3%, which suggests the cap splits replies into the same
  runs and the extra sends come from somewhere else (below); that is a basis
  chosen after the prediction, not a committed criterion. The decision does
  not depend on it: it rests on comparisons within this sweep.
- c32b against c32 within 1% on req/s, worker cycles and busy: held at
  2048 slots; at 1024 slots busy +1.6% missed.
- GET p99: c128's median below c32's at 2048 slots (255 against 279-281);
  at 1024 slots level with c32 (157 against 156) and below c32b (289); not
  resolved, as predicted.

### Inferred

- The cost of cap 128 at 4 MiB on the rack does not come from runs going
  out from unregistered iovecs: on one kernel, turning registration on or
  off moves neither the cost nor the copied share. This rests on the u
  pair (4 runs a side) against the c pair, one kernel, one host pair.
- The copied share depends on something other than registration that
  differs between the rack and EC2: the kernel's truesize patch on EC2,
  the NIC and its completion timing, or the hardware. This run does not
  separate them.
- Sends per request rose on 7.3.4 for both caps while runs per request did
  not. I read the extra `tcp_packets{direction=transmit}` as more short
  sends (resubmitted remainders) or a counting difference in the newer
  kernel; neither was measured.

### Decision

The committed rule recommends a cap that depends on fixed-buffer sends only
if c128 shows no resolved rise in worker cycles or busy time and no
resolved fall in req/s at both pool sizes. Worker cycles and req/s are
resolved against c128 at both. The default stays 32 for every
registration; no follow-up task for a registration-dependent default is
filed. The remaining route to cap 128 on the rack is the one named above:
a refused long run that costs no more than a refused short one.

## Lessons / open questions

- With dedicated IRQ CPUs, the run cap moves work between the workers and
  the IRQ CPUs, and req/s follows whichever side is saturated. Report busy
  µs/req next to req/s for any send-path change.
- Open: why IRQ-CPU time falls with longer runs on the rack and rises on
  EC2.
- Open: why the rack copies about six times more of c128's runs than EC2
  does (38% against 6% at 2048 slots), now that registration is ruled out
  (RINGLINE-78, above).
- Open: why sends per request at 4 MiB are 5-37% higher on the rack's
  7.3.4 guest than on 7.1, with the same runs per request.
- Open: the default 1024-slot pool costs 5.8% req/s at 4 MiB against 2048
  slots on the rack (c32), 2.8% on EC2.
