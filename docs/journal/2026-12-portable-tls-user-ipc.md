# Where the portable driver's extra user cycles go in tls:512:16384

- **Status:** closed — prediction refuted; no new fix task (RINGLINE-201 and RINGLINE-202 cover the code)
- **Span:** Dec 2026 · RINGLINE-204 · specs, analysis and re-report scripts in
  `experiments/ringline-204-ipc.toml`, `experiments/ringline-204-miss.toml`,
  `experiments/ringline-204-analyze.py`, `experiments/ringline-204-rereport.py`;
  outputs in `experiments/ringline-204-exp1-analysis.md` and
  `experiments/ringline-204-exp2-analysis.md` · SystemsLab context
  `01a2cc3e-aa95-701e-0ead-778437d2ed78`, experiments
  `01a2cc3e-e2ed-71ce-002f-09dddaf0c2c3` and `01a2ccbb-e764-71fc-57b8-f800a88a8caf`
- **Doc:** autobahn `experiments/ringline-204-portable-tls-user-ipc` (this entry carries its full text)
- **Follows:** RINGLINE-168 (autobahn `experiments/ringline-168-gate-cells-profile` v5)


## Question

In tls:512:16384, user IPC on the busy workers' vCPUs is about 4.5% lower under the portable driver on `UringBackend` (P, `--cfg ringline_uring_backend`) than under the io_uring driver (D) (RINGLINE-168, doc `experiments/ringline-168-gate-cells-profile` v5). Which code carries P's extra user cycles per op? And is the IPC loss there a cache, TLB or other stall that P's buffers or bookkeeping cause?

## Prediction (as filed by the lead, 2026-12-31, before any run)

The extra user cycles sit in code that reads or writes the payload and the send slots (record decrypt and encrypt, the copy into the accumulator), because P touches more or colder memory per op. L1d or LLC load misses per op are then higher in P, outside the uring2 − uring floor.

**Refuted if:** the IPC gap reproduces and every counted miss type is inside the floor; or more than half of the extra user cycles is attributed, with sampling that agrees with perf stat, to the driver's own functions (completion, send, loop) and not to code that touches the payload.

Experiment 2's prediction was written into the SystemsLab context description (context 01a2cc3e-aa95-701e-0ead-778437d2ed78) before it was submitted: more than half of the extra sampled L2 misses fall in the driver groups.

**When the analysis rules were set.** The rules this entry applies are stated where they are used. Those on dropping rounds, the 10% check, libc symbols and event names were set at 2026-12-31 13:37Z, after experiment 1 had started and before any of its results were read. Those on late delivery, group floors, per-round shares and the comparison cell were set at 16:03Z, after experiment 1's results had been read, while experiment 2 was running and before any of its results were read. The cut-off for late-delivery rounds was written down at about 16:22Z, before any of experiment 2's miss attribution was read. The 10% check was relaxed at 16:03Z, after experiment 1's results were known (see section 3).

**Corrections after review.** A review of the first version, made after all results were read, found that the late-delivery cut-off had been applied to the wrong quantity and that several statements about misses, the stall and the saving were too strong. This text carries the corrections. No measured figure changed.

## Method

- **Rig.** SystemsLab https://systemslab.wuff.haus. The server guest is on hv02 with a vPMU and the client guest on hv01. Image debian-13-7.3-zcfix, 8 server workers, 16 client threads, 20 s runs with a 5 s warmup. The CPU is AMD, family 17h; event encodings are from AMD PPR 56255 Rev 3.03 (family 17h models 00h–2Fh). Errata were not checked. Beyond the setup check that each event counts with no multiplexing, the encodings were not verified on this host.
- **Arms.** uring (D), uring2 (D again, the A-vs-A control) and portable (P), all from one build artifact (01a2c929-0112-7394-5ecd-df0b9ba6aac9, ringline main 5471c569, as in `experiments/portable-cpu-split-build.toml`). The arms are interleaved by slot, in rotating order.
- **Cells.** tls:512:16384 is the cell under test. fwd:2048:1024 is run in every experiment as a **comparison cell**. RINGLINE-168 measured user IPC equal there, but no result was predicted for its misses.
- **Experiment 1**, 01a2cc3e-e2ed-71ce-002f-09dddaf0c2c3, spec `experiments/ringline-204-ipc.toml`: 222 runs, all succeeded, none dropped. Modes:
  - `hwc`: 8 slots of perf stat of cycles and instructions, user and kernel.
  - `miss1` and `miss2`: 8 slots each of perf stat with miss events.
  - `rs`: 8 slots of perf record of separate `cycles:u`, `cycles:k` and `instructions:u` events.
  - `r1`: 3 slots, `cycles:u` alone at period 1000003.
  - `rc`: 3 slots, RINGLINE-168's setup (`-g -e cycles,instructions -c 4000037`).
- **Experiment 2**, 01a2ccbb-e764-71fc-57b8-f800a88a8caf, spec `experiments/ringline-204-miss.toml`: 96 runs, all succeeded, none dropped. Each cell has 16 interleaved slots per arm:
  - `rm1`, 8 slots: perf record of `cycles:u` at 4000037, `l2d_miss/u` at 20011 and `dram_refill/u` at 8009, with a perf stat of the same three events.
  - `rm2`, 8 slots: record of `cycles:u` and `l1d_miss/u` at 100003, with a stat of `cycles:u`, `instructions:u` and `l1d_miss`.
- **Event names.**
  - `l1d_miss`: L2 requests from data-cache misses. It leaves out one request class and includes requests for write ownership.
  - `l2d_miss`: L2 misses from data-cache requests.
  - `dram_refill`: demand fills from DRAM or IO. It does not count LLC misses.
  - `itlb_l1_miss`: L1 ITLB misses that hit the L2 ITLB. Nothing here is claimed about full ITLB misses.
- **Analysis.** `experiments/ringline-204-analyze.py`. The re-report, `experiments/ringline-204-rereport.py`, uses every sample with no percent limit and resolves libc symbols from Debian's debug file for the guest libc's build-id, e907bd20…. It uses `experiments/portable-cpu-split-profile.py`'s function groups. The outputs are `experiments/ringline-204-exp1-analysis.md` and `experiments/ringline-204-exp2-analysis.md`.
  - The re-report's event count equals the guest's in every run of both experiments: 240 of 240 events in experiment 2 (`experiments/ringline-204-exp2-rereport-check.txt`), and every event in experiment 1 (`experiments/ringline-204-exp1-rereport-check.txt`).
  - "Lost samples 0" is the guest's own `perf report` header, `# Total Lost Samples`.
- **Statistics.** All figures are per op, on the busy workers' vCPUs (`act:`) unless marked all-vCPU, and are medians. "P − D" is paired by slot. The **floor** is the range of uring2 − uring over the same slots, paired by slot. For groups of functions, the floor is max |uring2 − uring| of the group's per-round sum. A function that exists in only one arm has a floor of 0 by construction, so only group floors are evidence.
- **Round dropping.** A round is dropped, with all three of its arms, when any arm has more than 1% of the guest's user instructions off the busy vCPUs. Modes with no `instructions:u` use `cycles:u`.
  - No hwc, miss1, miss2 or rm2 round exceeds 0.25%, so results with and without dropped rounds are identical.
  - Dropped: experiment 1 rs slot 32 in tls (portable 9.22%) and experiment 2 rm1 slot 3 in fwd (uring 15.61%).
- **Groups.** These are the `DRIVER_ROLES` of `experiments/portable-cpu-split-profile.py`.
  - The driver's groups: completion, send, loop and clock.
  - `driver: other ringline`: ringline functions outside those roles, such as `ArrivalLog`, `arrival_feed_start` and `AccumulatorTable::append`. They are counted in the driver's share.
  - The payload's groups: cipher (aes, ghash, gcm), copy (libc `__memmove_avx_unaligned_erms` and the like, resolved) and tls record (rustls and ringline_tls record code).

## Results: measured

Every number below is a median per op over 8 runs per arm in tls:512:16384, unless another cell or run count is named.

How the numbers were produced:

- Experiment 1 (01a2cc3e-e2ed-71ce-002f-09dddaf0c2c3): `R204_EARLY_SLOTS=4,8,13 python3 -I experiments/ringline-204-analyze.py runs.jsonl sl --rereport rr --top 60`.
- Experiment 2 (01a2ccbb-e764-71fc-57b8-f800a88a8caf): `python3 -I experiments/ringline-204-analyze.py runs.jsonl sl --rereport rr2 --top 60`.

### 1. The gap reproduces (experiment 1 hwc; experiment 2 rm2 as a replication)

| metric (busy vCPUs) | D (uring) | P (portable) | P − D [min, max] | floor (uring2 − uring) |
|---|---|---|---|---|
| user IPC, exp1 hwc | 1.499 | 1.433 | −0.066 [−0.079, −0.048] (−4.39%) | [−0.015, +0.029] |
| user cycles, exp1 hwc | 63,140 | 66,930 | +3,817 [2,034, 4,396] | [−2,210, +619] |
| user instructions, exp1 hwc | 94,650 | 95,930 | +1,279 [−183, 1,376] | [−1,428, +150] |
| kernel cycles, exp1 hwc | 125,300 | 125,200 | −882 [−3,224, 1,159] | [−3,787, +104] |
| kernel instructions, exp1 hwc | 41,700 | 42,110 | +246 [−1,729, 894] | [−2,419, +1,344] |
| user IPC, exp1 miss1 | 1.486 | 1.421 | −0.060 | [−0.017, +0.020] |
| user IPC, exp1 miss2 | 1.487 | 1.412 | −0.073 | [−0.007, +0.012] |
| user IPC, exp2 rm2 (under perf record) | 1.471 | 1.403 | −0.070 [−0.081, −0.046] (−4.62%) | [−0.015, +0.011] |
| user cycles, exp2 rm1 | 64,140 | 67,630 | +3,494 | [−598, +460] |
| user cycles, exp2 rm2 | 64,130 | 68,130 | +4,052 | [−530, +636] |
| user instructions, exp2 rm2 | 94,330 | 95,570 | +1,227 | [−124, +36] |

### 2. Miss counters, perf stat, user mode (experiment 1 miss1/miss2, 8 runs per arm each; experiment 2 rm1/rm2, 8 runs per arm each)

| counter | exp1 P − D [min, max] | exp1 floor | change | exp2 P − D | exp2 floor |
|---|---|---|---|---|---|
| l1d_miss | +71.3 [65.0, 74.9] | [−1.3, 9.4] | +4.4% (pki +2.95%) | +71.0 | [−9.3, 7.3] |
| l2d_miss | +60.9 [59.6, 63.5] | [−3.1, 3.2] | +21.7% (pki +20.1%) | +60.1 | [−4.8, 3.4] |
| dram_refill | +10.3 [8.0, 12.5] | [−1.1, 1.5] | +8.6% | +9.3 | [−1.6, 0.8] |
| dtlb_l1_miss | +25.4 [15.4, 65.3] | [−11.9, 42.2] | inside floor | — | — |
| dtlb_l2_miss | +1.6 [−0.5, 3.0] | [−1.4, 0.8] | outside, barely | — | — |
| ic_l2_req | +81 [26, 137] | [−27, 50] | +8.5% | — | — |
| itlb_l1_miss (L1 miss, L2 ITLB hit) | −1.1 | [−4.5, 7.5] | inside floor | — | — |
| br_misp | +2.3 | [−3.9, 2.6] | inside floor | — | — |

**fwd:2048:1024 (comparison cell)**, experiment 1 hwc and miss modes, and experiment 2 rm1 (7 kept rounds) and rm2 (8):

- User IPC is equal between the drivers:
  - experiment 1: P − D −0.010, floor [−0.044, +0.007];
  - experiment 2 rm2: 1.004 against 1.016, P − D −0.011, floor [−0.044, +0.016].
- Experiment 1, with every figure outside its floor:
  - user cycles +1,226 and user instructions +1,212;
  - l1d_miss +84, l2d_miss +41, dram_refill +3.6 and dtlb_l1_miss +18.
- Experiment 2: l1d_miss +80.5 (+55%), l2d_miss +38.6 (+52%) and dram_refill +4.25 (+37%), each outside its floor.

### 3. Sampled against counted, per run (all vCPUs)

**The acceptance's first form is not met.** It asked for user and kernel cycle totals both within 10% of perf stat. The kernel half fails in 17 of 24 tls rs runs and in every rc run. At 16:03Z, after experiment 1's results were known, the lead relaxed the criterion to a user total within 10%, reported together with the sampling regimes below. That supports a group-level user attribution and no claim about kernel functions.

Experiment 1, tls:512:16384:
- "user cycles ratio" is the `cycles:u` samples (or rc's `cycles` [.] rows) against perf stat's cycles:u.
- "kernel" is the `cycles:k` samples (rc: the [k] rows) against cycles:k.
- The last column is the share of `cycles:k` samples whose IP is in user mode.
| run | arm | mode | slot | user cycles ratio | kernel cycles ratio | cycles:k samples at user IPs % |
|---|---|---|---|---|---|---|
| 10 | portable | rs | 4 | 0.979 | 0.505 | 48.76 |
| 11 | uring2 | rs | 4 | 0.989 | 0.492 | 50.14 |
| 12 | uring | rs | 4 | 0.994 | 0.496 | 49.71 |
| 22 | uring2 | rs | 8 | 0.980 | 0.503 | 48.91 |
| 23 | portable | rs | 8 | 0.977 | 0.504 | 48.66 |
| 24 | uring | rs | 8 | 0.976 | 0.504 | 48.87 |
| 25 | portable | r1 | 9 | 0.958 |  |  |
| 26 | uring | r1 | 9 | 0.926 |  |  |
| 27 | uring2 | r1 | 9 | 0.925 |  |  |
| 37 | uring | rs | 13 | 0.960 | 0.499 | 48.88 |
| 38 | uring2 | rs | 13 | 0.994 | 0.492 | 50.10 |
| 39 | portable | rs | 13 | 0.989 | 0.497 | 49.50 |
| 40 | uring2 | rc | 14 | 0.958 | 0.784 |  |
| 41 | portable | rc | 14 | 0.966 | 0.875 |  |
| 42 | uring | rc | 14 | 0.987 | 0.883 |  |
| 52 | uring2 | rs | 18 | 0.993 | 0.849 | 2.11 |
| 53 | uring | rs | 18 | 0.992 | 0.855 | 2.37 |
| 54 | portable | rs | 18 | 0.992 | 0.914 | 2.25 |
| 55 | uring | r1 | 19 | 0.565 |  |  |
| 56 | uring2 | r1 | 19 | 0.562 |  |  |
| 57 | portable | r1 | 19 | 0.547 |  |  |
| 67 | uring | rs | 23 | 0.991 | 0.911 | 2.09 |
| 68 | portable | rs | 23 | 0.993 | 0.922 | 2.18 |
| 69 | uring2 | rs | 23 | 0.992 | 0.886 | 2.15 |
| 79 | portable | rs | 27 | 0.992 | 0.854 | 1.97 |
| 80 | uring | rs | 27 | 0.993 | 0.844 | 2.17 |
| 81 | uring2 | rs | 27 | 0.992 | 0.858 | 1.93 |
| 82 | portable | r1 | 28 | 0.546 |  |  |
| 83 | uring2 | r1 | 28 | 0.559 |  |  |
| 84 | uring | r1 | 28 | 0.559 |  |  |
| 94 | uring2 | rs | 32 | 0.991 | 0.850 | 2.12 |
| 95 | portable | rs | 32 | 0.984 | 0.921 | 2.59 |
| 96 | uring | rs | 32 | 0.993 | 0.916 | 2.45 |
| 97 | portable | rc | 33 | 0.970 | 0.846 |  |
| 98 | uring | rc | 33 | 0.979 | 0.834 |  |
| 99 | uring2 | rc | 33 | 0.987 | 0.874 |  |
| 109 | uring | rs | 37 | 0.993 | 0.900 | 2.00 |
| 110 | uring2 | rs | 37 | 0.993 | 0.891 | 2.08 |
| 111 | portable | rs | 37 | 0.992 | 0.921 | 2.26 |

- **rs** (separate `cycles:u`): every user ratio is 0.960–0.994 (24 runs), so it passes. In every run, 0.3–3.5% of samples are in the other mode.
- **rs `cycles:k`** fails the check, in two regimes:
  - Slots 4, 8 and 13 (runs 10–39): the ratio is 0.49–0.51, and 48.7–50.1% of `cycles:k` samples fall at user IPs, mostly in `_aesni_ctr32_ghash_6x`.
  - From slot 18 (run 52) on: the ratio is 0.84–0.92, with about 2% in the other mode.
  - The change falls between runs 39 and 40: run 40 is the first rc run, and every rs run after it is in the second regime.
  - The cause is unknown. `perf script --show-throttle-events` found no throttle records.
- **r1** (`cycles:u` at 1000003): 0.93–0.96 at slot 9, and 0.55–0.56 at slots 19 and 28. Lost samples are 0 in the guest's own reports.
- **rc** (RINGLINE-168's setup): user cycles 0.96–0.99, kernel 0.78–0.88; instructions 1.00 user and 0.95–0.97 kernel.
- **The guest's `sym.txt`** (percent limit 0.01%) left out rows, per run: 1.4–7.4% of cycles:u, 1.7–5.2% of instructions:u, 7–11.5% of cycles:k and 7–10% of rc's events. The figures per run are in `experiments/ringline-204-exp1-rereport-check.txt`. The re-reported figures above use every sample.

Experiment 2, tls:512:16384: each event's [.] samples against the same run's perf stat count. Every event here is user-only, so there is no kernel half.

| run | arm | mode | slot | cycles:u ratio | l2d_miss ratio | dram_refill ratio | l1d_miss ratio |
|---|---|---|---|---|---|---|---|
| 1 | uring | rm1 | 1 | 0.987 | 0.992 | 0.993 |  |
| 2 | uring2 | rm1 | 1 | 0.960 | 0.990 | 0.954 |  |
| 3 | portable | rm1 | 1 | 0.969 | 0.959 | 0.948 |  |
| 4 | uring2 | rm2 | 2 | 0.992 |  |  | 0.995 |
| 5 | portable | rm2 | 2 | 0.985 |  |  | 0.997 |
| 6 | uring | rm2 | 2 | 0.993 |  |  | 0.995 |
| 7 | portable | rm1 | 3 | 0.986 | 0.967 | 0.996 |  |
| 8 | uring | rm1 | 3 | 0.981 | 0.994 | 0.992 |  |
| 9 | uring2 | rm1 | 3 | 0.991 | 0.989 | 0.988 |  |
| 10 | portable | rm2 | 4 | 0.991 |  |  | 0.997 |
| 11 | uring2 | rm2 | 4 | 0.995 |  |  | 0.997 |
| 12 | uring | rm2 | 4 | 0.992 |  |  | 0.995 |
| 13 | uring | rm1 | 5 | 0.957 | 0.983 | 1.000 |  |
| 14 | portable | rm1 | 5 | 0.989 | 0.978 | 0.996 |  |
| 15 | uring2 | rm1 | 5 | 0.976 | 0.992 | 0.998 |  |
| 16 | uring2 | rm2 | 6 | 0.992 |  |  | 0.992 |
| 17 | uring | rm2 | 6 | 0.988 |  |  | 0.994 |
| 18 | portable | rm2 | 6 | 0.994 |  |  | 0.997 |
| 19 | uring | rm1 | 7 | 0.986 | 0.990 | 1.000 |  |
| 20 | uring2 | rm1 | 7 | 0.980 | 0.990 | 0.992 |  |
| 21 | portable | rm1 | 7 | 0.978 | 0.962 | 0.980 |  |
| 22 | uring2 | rm2 | 8 | 0.994 |  |  | 0.996 |
| 23 | portable | rm2 | 8 | 0.987 |  |  | 0.997 |
| 24 | uring | rm2 | 8 | 0.995 |  |  | 0.996 |
| 25 | portable | rm1 | 9 | 0.985 | 0.978 | 0.997 |  |
| 26 | uring | rm1 | 9 | 0.947 | 0.987 | 0.964 |  |
| 27 | uring2 | rm1 | 9 | 0.975 | 0.989 | 0.997 |  |
| 28 | portable | rm2 | 10 | 0.984 |  |  | 0.997 |
| 29 | uring2 | rm2 | 10 | 0.992 |  |  | 0.996 |
| 30 | uring | rm2 | 10 | 0.994 |  |  | 0.996 |
| 31 | uring | rm1 | 11 | 0.967 | 0.980 | 0.987 |  |
| 32 | portable | rm1 | 11 | 0.878 | 0.889 | 0.863 |  |
| 33 | uring2 | rm1 | 11 | 0.978 | 0.987 | 0.999 |  |
| 34 | uring2 | rm2 | 12 | 0.989 |  |  | 0.995 |
| 35 | uring | rm2 | 12 | 0.988 |  |  | 0.996 |
| 36 | portable | rm2 | 12 | 0.990 |  |  | 0.998 |
| 37 | uring | rm1 | 13 | 0.988 | 0.992 | 0.997 |  |
| 38 | uring2 | rm1 | 13 | 0.988 | 0.992 | 0.994 |  |
| 39 | portable | rm1 | 13 | 0.993 | 0.975 | 0.988 |  |
| 40 | uring2 | rm2 | 14 | 0.990 |  |  | 0.996 |
| 41 | portable | rm2 | 14 | 0.990 |  |  | 0.997 |
| 42 | uring | rm2 | 14 | 0.987 |  |  | 0.996 |
| 43 | portable | rm1 | 15 | 0.953 | 0.930 | 0.988 |  |
| 44 | uring | rm1 | 15 | 0.991 | 0.991 | 0.996 |  |
| 45 | uring2 | rm1 | 15 | 0.987 | 0.992 | 0.993 |  |
| 46 | portable | rm2 | 16 | 0.991 |  |  | 0.996 |
| 47 | uring2 | rm2 | 16 | 0.990 |  |  | 0.981 |
| 48 | uring | rm2 | 16 | 0.988 |  |  | 0.996 |

- **rm2** passes: 48 of 48 ratios are within 10%, at 0.981–0.998.
- **rm1** fails in one run: portable run 32 (slot 11) has cycles:u 0.878, l2d_miss 0.889 and dram_refill 0.863. Its other 69 ratios are 0.930–1.000. The rm1 results are given with and without slot 11 below.
- **fwd** (comparison cell): rm1's l2d_miss fails in 6 runs (0.79–0.90); rm2 passes in all 48.
- Experiment 2's guest reports were already written at percent limit 0. The unprinted share is −2.0 to +2.7% per event, from rounding.

### 4. User cycles by group (experiment 1 rs, 7 kept rounds: slots 4, 8, 13, 18, 23, 27, 37)

Counted gap (perf stat cycles:u, all vCPUs, P − D) per round: 3,767, 4,664, 3,273, 3,576, 4,236, 2,996, 3,203 (median 3,576). The uring2 − uring gap per round is −10 to −1,203.

| group | P − D median | per round | floor | outside floor |
|---|---|---|---|---|
| driver: completion | +1,728 | 1,125–1,904 | 96 | yes |
| driver: send | +912 | 777–1,288 | 265 | yes |
| driver: loop | +186 | | 222 | no |
| payload: cipher | +308 | 142, 3,838, 4,060, 74, 651, −37, 308 | 1,557 | no |
| payload: copy (libc memmove, resolved) | +143 | | 1,103 | no |
| payload: tls record | −52 | | 866 | no |
| driver: other ringline | −125 | | 494 | no |

- **Completion + send** as a share of each round's counted gap, in slot order: 55, 45, 60, 75, 71, 94 and 94% (median 71%). The remainders (gap − completion − send) are about 1,700, 2,560, 1,310, 890, 1,230, 180 and 190.
  - These figures come from the [.] rows of `cycles:u`.
  - Claimed rows (functions with the same sign in every round and a median above their floor) sum to a median of 2,906. The remainder after them is, per round, 1,408, 2,696, 1,269, 669, 861, −100 and −80.
- **Late rounds only (secondary, post hoc):** slots 18, 23, 27 and 37, in the second `cycles:k` regime. The split was chosen after seeing the data. Claimed rows sum to 3,105 of a 3,390 gap, with a median remainder of 419.
  - The evidence for two regimes is D's own cipher group: 45,000–46,400 cycles per op in slots 4, 8 and 13, and 38,700–39,600 in the later slots.
- **Largest rows in P**, cycles per op:

  | function | group | cycles/op |
  |---|---|---|
  | `DriverCtx::send_inner` (portable) | send | 761 |
  | portable `AsyncEventLoop::handle_completion` | completion | 665 |
  | `UringBackend::new_op` | completion | 591 |
  | `Driver::submit_sends` | send | 525 |
  | `Driver::arm_recv` | loop | 496 |
  | `UringBackend::on_op_cqe` | completion | 466 |
  | `arrival_feed_start` | other ringline | 328 |
  | `UringBackend::push_op` | completion | 316 |
  | `settle_entries` | send | 309 |
  | `complete_send` | send | 257 |

  D's counterparts are uring `AsyncEventLoop::dispatch…` at 639, uring `send_inner` at 585, `arm_direct_recv_or_close` at 471 and `feed_tls_received` at 397.
- **User instructions by group** (rs `instructions:u`, same rounds), P − D with the floor:

  | group | P − D | floor |
  |---|---|---|
  | completion | +869 | 87 |
  | send | +671 | 204 |
  | copy (memmove row, claimed) | +391 | 210 |
  | cipher | +76 | 260 |
  | loop | −22 | |
  | other ringline | −243 | |

- **Group IPC** (rs sampled instructions ÷ sampled cycles):

  | group | tls D | tls P | fwd D | fwd P |
  |---|---|---|---|---|
  | completion | 0.68 | 0.55 | 0.85 | 0.99 |
  | send | 0.53 | 0.55 | | |
  | cipher `_aesni_ctr32_ghash_6x` | about 2.33 | | | |

### 5. User cycles by group, a second independent run (experiment 2)

| group | rm2 P − D (floor), 8 rounds | rm1 P − D (floor), 8 rounds |
|---|---|---|
| driver: completion | +1,700 (316) | +2,362 (251) |
| driver: send | +1,467 (263) | +1,755 (968) |
| driver: loop | +281 (127) | +411 (385) |
| payload: copy | +538 (959) | −263 (2,941) |
| payload: cipher | −234 (2,150) | −2,398 (5,280) |
| payload: tls record | −60 (253) | +791 (1,194) |
| driver: other ringline | +27 (523) | +188 (1,038) |

- **rm2**, completion + send share of each round's counted gap, in slot order: 65, 86, 58, 84, 104, 85, 85 and 62% (median 85%).
  - The remainder per round is 1,611, 567, 1,687, 650, −128, 621, 566 and 1,519.
  - The driver groups together are the majority (more than half the gap) in 7 of 8 rounds. Slot 6 is the exception: driver 47%, payload 67%. In slot 16 both are above half: driver 52%, payload 54%.
- **The two experiments differ on the size of send's excess**: +912 in experiment 1 and +1,467 in rm2, a difference of about twice either floor. Experiment 2 confirms the direction, not the size.
  - In experiment 1 the three early rounds read 777–854, and the four later ones have a median of 1,082.
  - Over half of the difference is `SendCompletions::cancel`: +139 in experiment 1 and +452 in rm2. `send_inner` is the same in both (761 and 767).
- **rm1**, completion + send share: 106, 102, 124, 58, 135, 142, 129 and 67% (median 115%; 106% without slot 11).
  - Shares above 100% come from the payload rows (D's TLS record group also rises here, to 6,481 from 5,326 in experiment 1 rs): cipher and copy swing by thousands of cycles between rounds, against floors of 5,280 and 2,941.
  - Driver majority in 7 of 8 rounds; slot 7 has a payload majority.

### 6. Where the extra misses fall (experiment 2)

Each figure is the group's P − D of sampled misses per op, with its floor.

| group | l1d_miss (rm2) | l2d_miss (rm1) | dram_refill (rm1) |
|---|---|---|---|
| counted gap per op, median | 71 | 60 | 9 |
| driver: send | +45 (3) | +13 (9) | +3 (2) |
| driver: completion | +31 (6) | +17 (3) | +4 (1) |
| driver: loop | +6 (3) | +4 (4) | +1 (1) |
| driver: other ringline | −7 (16) | +1 (10) | +1 (2) |
| payload: cipher | +2 (32) | +2 (16) | +2 (17) |
| payload: copy | +1 (22) | +9 (42) | −7 (25) |
| payload: tls record | +1 (7) | +7 (11) | +2 (2) |

Driver share and payload share of each round's counted miss gap. A round is "driver" or "payload" when that group has more than half of the gap, "both" when each has, and "Indeterminate" when neither has.

- **l1d_miss (rm2):**
  - driver share per round, in slot order: 112, 110, 71, 95, 102, 112, 104 and 96%;
  - payload share: −7 to +40%;
  - driver in 8 of 8 rounds;
  - completion + send: 105, 110, 97, 104, 110, 111, 106 and 98% (median 106%).
- **l2d_miss (rm1):**
  - driver share: 47, 53, 62, 36, 66, 90, 65 and 54%;
  - payload share: 32, 28, 29, 49, 24, −54, 17 and 9%;
  - driver in 6 of 8 rounds, Indeterminate in slots 1 and 7;
  - without slot 11, the run that failed the 10% check: driver in 5 of 7, Indeterminate in 2;
  - completion + send has a median of 50% (48% without slot 11).
  - The sampled gap per round (24–61) is below the counted one (56–63). The median remainder after claimed rows is 26.
- **dram_refill (rm1):**
  - driver share: 95, 71, 108, 88, 58, 124, 101 and 101%;
  - payload share: −61, 36, −20, −22, 92, −213, −22 and −15%;
  - driver above half in 8 of 8 rounds (7 of 7 without slot 11), with payload also above half in slot 9;
  - completion + send has a median of 77%.
  - The payload groups' floors (copy 25, cipher 17) exceed the whole gap (9), so their being inside those floors says little for this event.
- **Experiment 2's own prediction**, that more than half of the extra sampled L2 misses fall in the driver groups, held in 6 of 8 rounds and is Indeterminate in 2, subject to the missing late-delivery check below.

**Late sample delivery.** In experiment 1's early rounds D's cipher group reads higher, probably because samples were delivered late (not tested). The cut-off for calling a round of experiment 2 late (42,000 cycles per op) was fixed before any miss attribution was read, and was applied to D's `_aesni_ctr32_ghash_6x` row. It had been derived from experiment 1's cipher *group*. On the row, experiment 1's early rounds read 40,300–41,900 and its later rounds 33,100–33,900, so the cut-off could not have flagged a late round. This was found after the results were read. Comparing like with like, in D:

| rounds | `_aesni_ctr32_ghash_6x` row | cipher group |
|---|---|---|
| exp1 rs, slots 4, 8, 13 | 40,345–41,860 | 44,600–46,300 |
| exp1 rs, slots 18–37 | 33,050–33,915 | 38,600–39,460 |
| exp2 rm2 | 31,629–32,905 | 35,878–37,906 |
| exp2 rm1 | 18,257–28,298 | 24,130–34,238 |

The experiment 1 figures are from the guest's reports, which leave out rows below 0.01%, so its group figures are slightly low.

- rm2 is near the later regime in all 8 rounds, so the l1d_miss attribution shows no sign of late delivery.
- rm1 matches neither regime and varies by half between rounds. So **the l2d_miss and dram_refill attribution has no check for late sample delivery**.
- No round was excluded.

**fwd:2048:1024 (comparison cell)**, experiment 2:

| group | l1d_miss (rm2), floor | l2d_miss (rm1, 7 rounds), floor |
|---|---|---|
| driver: send | +36 (3) | +16 (2) |
| driver: completion | +19 (2) | +8 (1) |
| payload: copy | +14 (3) | +5 (1) |

- The driver groups are the majority of the l1d_miss gap in 8 of 8 rounds (68–74%), and of the dram_refill gap in 7 of 7.
- For l2d_miss, the driver is the majority in 6 of 7 rounds.
- User cycles: rm2 completion +527 (45), send +494 (91), loop +96 (45).

## Results: inferred (not measured)

Each claim below is labelled with what it rests on.

- **Attribution.** P's extra user cycles in tls:512:16384 are in the driver's own completion and send functions, not in code that touches the payload.
  - *Rests on:*
    - experiment 1 rs, 7 rounds: completion + send carry 45–94% of each round's counted gap (median 71%);
    - experiment 2 rm2, 8 rounds: 58–104% (median 85%);
    - experiment 2 rm1, 8 rounds, the same in direction;
    - every payload group lies inside its floor in all three;
    - user sampling agrees with perf stat to within 4% (rs, rm2), or 7% (rm1, except run 32).
  - The early rs rounds (slots 4, 8 and 13) have the smallest driver shares (55, 45 and 60%) and the largest cipher swings (+3.8k and +4.1k in slots 8 and 13). The likely cause is the vPMU's placement of `cycles:k` overflows at later user IPs. That is not tested.
- **The prediction is refuted** by its second clause: more than half of the extra user cycles lies in the driver's completion and send groups, with sampling that agrees with perf stat.
  - Its first clause, that misses would be higher, holds: l1d, L2 and DRAM-refill misses are higher in P, outside the floor.
  - But the misses are not where the prediction put them. In every experiment 2 round, the driver groups carry most of the extra L1d misses (71–112% of the gap), mostly send and completion. They are also above half of the extra DRAM refills in 8 of 8 rounds (the payload is too in slot 9), and of the extra L2 misses in 6 of 8 (2 Indeterminate). The L2 and DRAM split has no check for late sample delivery (section 6).
  - These events have skid, and the guest has no precise miss event. So this is a claim about groups, not functions.
- **The stall is not identified.** Where the misses fall does not show that they cause the lost cycles.
  - No branch-mispredict or L1 TLB difference is shown (*rests on:* experiment 1 miss1/miss2, 8 runs per arm). dtlb_l2_miss is +1.6 per op, barely outside its floor, and full ITLB misses were not counted.
  - ic_l2_req (L2 requests from instruction-cache misses) is +81 per op, outside its floor in tls and inside it in fwd. So an instruction-fetch stall is not excluded.
  - Data-cache misses are higher in P's driver code. In fwd:2048:1024, P's driver groups also take extra misses (l1d +56, l2d +25, dram_refill +4 per op, against +75, +36 and +9 in tls), and user IPC does not change. More misses alone therefore need not lower IPC. The cell has less than half of tls's extra DRAM refills, so it does not exclude misses as the cause in tls.
- **Why IPC falls** (arithmetic on measured figures; the mechanism is untested).
  - Add the measured completion + send excess (rs: +2,640 cycles and +1,540 instructions per op) to D's hwc totals (63,140 cycles, 94,650 instructions). D's user IPC goes from 1.499 to 1.462. That is a little over half (56%) of the measured drop to 1.433. It rests on experiment 1's excess: with rm2's cycles (+3,167) and the same instructions it would be about 73%.
  - That extra code runs at an IPC of about 0.5–0.7, in a cell whose average of 1.5 is set by the cipher at about 2.3. In fwd, the cell average is about 1.0, and so is the extra code's IPC.
  - The rest of the drop is not attributed. The tls completion code runs at a lower IPC than in fwd in both drivers (0.68 and 0.55, against 0.85 and 0.99). That fits driver state being colder while 16 KiB records stream through the caches, but this is not tested.
- **The task body's "about 2,990 cycles above D's CPI"** uses D's average CPI, which the cipher dominates. It overstates how much of the excess is stall: the driver's instructions run at a much lower IPC in D too.
- **Expected saving of a fix** (inferred): removing the whole completion + send excess would save about 2,640 (experiment 1) to 3,170 (experiment 2 rm2) user cycles per op, about 1.4 to 1.7% of CPU per op: cycles ÷ 3.47 cycles per run-ns ÷ 52,598 ns, from RINGLINE-168's figures for the cell. This is an estimate, not a bound.

## Conclusion

The conclusion rests on experiments 01a2cc3e-e2ed-71ce-002f-09dddaf0c2c3 (exp1) and 01a2ccbb-e764-71fc-57b8-f800a88a8caf (exp2), tls:512:16384, 8 runs per arm, busy vCPUs. Each claim gives the median per op, P − D.

The extra user cycles are in the portable driver's completion and send bookkeeping, not in the cipher, the copy or the TLS record code. Those functions also take most of P's extra L1d misses (median 106% of the gap) and DRAM refills (77%), and about half of the extra L2 misses (50%). All driver groups together have more than half of the L2 gap in 6 of 8 rounds; the other two are Indeterminate. The L2 and DRAM split has no check for late sample delivery. The measured excess of that code explains a little over half the IPC drop, on experiment 1's figures. No branch-mispredict or L1 TLB difference is shown, an instruction-fetch stall is not excluded, and the experiments do not establish that the misses cause the lost cycles. The lead's prediction is refuted.

- Significant: user IPC differs by −0.066 (1.433 against 1.499, −4.4%, p50); the noise floor is [−0.015, +0.029] (exp1 hwc). Replicated, Significant: −0.070, floor [−0.015, +0.011] (exp2 rm2).
- Significant: user cycles per op differ by +3,817 (p50); the noise floor is [−2,210, +619] (exp1 hwc).
- Significant: user instructions per op differ by +1,279 (p50); the noise floor is [−1,428, +150] (exp1 hwc).
- Indeterminate: kernel cycles per op differ by −882 (p50), within the noise floor of [−3,787, +104] (exp1 hwc).
- Indeterminate: kernel instructions per op differ by +246 (p50), within the noise floor of [−2,419, +1,344] (exp1 hwc).
- Significant: l1d_miss (user) per op differs by +71.3 (p50, +4.4%); the noise floor is [−1.3, +9.4] (exp1 miss1). Replicated, +71.0, floor [−9.3, +7.3] (exp2 rm2).
- Significant: l2d_miss (user) per op differs by +60.9 (p50, +21.7%); the noise floor is [−3.1, +3.2] (exp1 miss1). Replicated, +60.1, floor [−4.8, +3.4] (exp2 rm1).
- Significant: dram_refill (user) per op differs by +10.3 (p50, +8.6%); the noise floor is [−1.1, +1.5] (exp1 miss1). Replicated, +9.3, floor [−1.6, +0.8] (exp2 rm1).
- Indeterminate: dtlb_l1_miss per op differs by +25.4 (p50), within the noise floor of [−11.9, +42.2] (exp1 miss1).
- Significant: dtlb_l2_miss per op differs by +1.6 (p50); the noise floor is [−1.4, +0.8] (exp1 miss2). It is barely outside the floor, and its P − D range is [−0.5, +3.0].
- Significant: ic_l2_req per op differs by +81 (p50); the noise floor is [−27, +50] (exp1 miss2).
- Indeterminate: itlb_l1_miss (L1 ITLB misses that hit the L2 ITLB) per op differs by −1.1 (p50), within the noise floor of [−4.5, +7.5] (exp1 miss2).
- Indeterminate: br_misp per op differs by +2.3 (p50), within the noise floor of [−3.9, +2.6] (exp1 miss2).
- Valid for user-cycle group comparison: each kept rs run's `cycles:u` samples are within 4% of the same run's perf stat cycles:u (0.960–0.994, 21 runs), with the two sampling regimes reported. The pairing claims for the same metric follow.
  - Significant: completion user cycles per op differ by +1,728 (median of 7 rounds); the noise floor is 96 (max |uring2 − uring|, exp1 rs). Replicated, +1,700, floor 316 (exp2 rm2).
  - Significant: send user cycles per op differ by +912; the noise floor is 265 (exp1 rs). Replicated, +1,467, floor 263 (exp2 rm2).
  - Indeterminate: loop user cycles per op differ by +186, within the noise floor of 222 (exp1 rs). In exp2 rm2 it is +281 against a floor of 127, so the two runs disagree.
  - Indeterminate: cipher user cycles per op differ by +308, within the noise floor of 1,557 (exp1 rs).
  - Indeterminate: copy (libc memmove) user cycles per op differ by +143, within the noise floor of 1,103 (exp1 rs).
  - Indeterminate: TLS record user cycles per op differ by −52, within the noise floor of 866 (exp1 rs).
- Valid for miss group comparison: the rm2 l1d_miss samples are within 10% of the counts in all 24 tls runs. The rm1 l2d_miss and dram_refill samples are within 10% in 23 of 24, run 32 failing. The pairing claims for the same metric follow.
  - Significant: send l1d_miss per op differs by +45; the noise floor is 3. Completion: +31, floor 6 (exp2 rm2).
  - Significant: completion l2d_miss per op differs by +17; the noise floor is 3. Send: +13, floor 9 (exp2 rm1).
  - Significant: completion dram_refill per op differs by +4; the noise floor is 1. Send: +3, floor 2 (exp2 rm1).
  - Indeterminate: each payload group's miss difference is within its floor (exp2; table in section 6).
- Comparison cell, fwd:2048:1024. Indeterminate: user IPC differs by −0.010, within the noise floor of [−0.044, +0.007] (exp1 hwc). Significant: l1d_miss per op differs by +80.5 (+55%); the noise floor is [−4.0, +6.3] (exp2 rm2).
- Not met: no setup tried here samples kernel cycles to within 10% of perf stat. No claim about kernel functions is made.

## Differences from earlier measurements

- **RINGLINE-168 (doc v5) against this doc, tls completion and send.** RINGLINE-168 put the tls completion and send roles at +690 and +673 user cycles per op, scaled to the hwc totals. Here, unscaled separate `cycles:u` gives +1,728 and +912.
  - RINGLINE-168 sampled combined `cycles` and `instructions` events. Its user samples summed to 1.32–1.40 times the separate hwc runs' counter medians, and the scaling to those medians is applied to every row.
  - That RINGLINE-168's figures are lower because of the scaling and of cycles misplaced into the cipher row is an inference and is not tested. The difference is listed as **open**.
- **Correction.** An earlier handoff said the analysis script "reproduces RINGLINE-168's ratios (user 1.26–1.35, kernel 0.49–0.53)". That comparison:
  - was against counter medians from RINGLINE-168's *separate* hwc runs (`portable-cpu-split-profile.py` does that, because RINGLINE-168's recorded runs have no perf stat file of their own);
  - used the guest's truncated `sym.txt` rows.

  Truncated rows cannot explain a ratio above 1. In this experiment, the rc runs (RINGLINE-168's setup), re-reported with every sample against the same run's counters, give user 0.96–0.99. Perf record's overhead does not explain the 1.3: exp2 rm2's cycles per op under record are 64,130, against 63,140 in hwc. Why RINGLINE-168's ratio was about 1.3 is **open**.
- **Doc v2's AES-GCM claim** (withdrawn in v5): consistent with this doc. The cipher group is inside its floor in rs, rm1 and rm2. In r1, which recorded only about 55% of the counted cycles in two of its three rounds, it is −301 against a floor of 23, so it shows no excess in P either.

## Open questions

- Why `cycles:k` sample IPs landed in user code for about 50% of samples in exp1 runs 10–39, and for about 2% after that.
- Why r1 (`cycles:u` at period 1000003) recorded only 55% of the counted cycles from slot 19 on, with 0 lost samples reported.
- Why the D cipher row's level depends on the events recorded beside it: 33–34k in rs's later rounds, 32k in rm2, 18–28k in rm1 (the `_aesni_ctr32_ghash_6x` row), with the copy row and, in rm1, the TLS record group rising.
- Why send's excess is +912 in experiment 1 and +1,467 in rm2, mostly in `SendCompletions::cancel`. In rm2 slots 6 and 16 that row reads only about +134 while the cipher group reads +2,970 and +2,732, which suggests samples moving between rows (inferred).
- Whether the remaining half of the IPC drop comes from colder driver state while records stream through the caches. Testing it needs a precise miss event or a microbenchmark, and the guest has neither.

## Follow-up

- **No new fix task.** The code that carries the extra cycles and misses is the code RINGLINE-201 (completion: `handle_completion`, `UringBackend::{new_op, on_op_cqe, push_op}`) and RINGLINE-202 (send: `send_inner`, `submit_sends`, `settle_entries`, `complete_send`) already cover. RINGLINE-203 (loop): the two experiments disagree on an excess in this cell: +186 user cycles per op, inside its floor of 222, in experiment 1, and +281, outside its floor of 127, in experiment 2 rm2.
- What this doc adds for those tasks:
  - In tls:512:16384, the completion and send excess is larger than RINGLINE-168 put it: about 2,640 user cycles per op (exp1) to 3,170 (exp2 rm2), against 1,363.
  - The same functions take P's extra L1d misses (send +45, completion +31 per op).
  - Removing it all would save about 1.4 to 1.7% of CPU per op in this cell (inferred, above).
  - A measurement of a fix should count `l1d_miss` for those groups, beside instructions.
