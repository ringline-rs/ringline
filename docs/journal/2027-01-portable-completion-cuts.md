# What RINGLINE-201's cuts save per op in the portable driver on UringBackend

- **Status:** closed. Prediction 1 refuted; prediction 2 held in fwd:2048:1024 and not resolved in fwd:64:16384. RINGLINE-201 is worth merging.
- **Span:** Dec 2026 – Jan 2027 · RINGLINE-206 · specs `experiments/portable-cpu-split-build.toml` (with `base_ref` and the `portable-base` arm) and `experiments/ringline-206-cuts.toml`; analysis `experiments/ringline-206-analyze.py`, output `experiments/ringline-206-analysis.md`; ledger `experiments/ringline-206-ledger.md` · SystemsLab context `01a2cdcb-c5c5-701a-ad29-097c2682d788`, experiments `01a2cdcb-e18c-7122-79f4-3fe1be403649` (build) and `01a2ce4a-15a9-71eb-1b6f-d349a8acb401` (rig)
- **Doc:** autobahn `experiments/ringline-206-portable-completion-cuts` (a summary; this entry is the full text)
- **Follows:** RINGLINE-204 ([2026-12-portable-tls-user-ipc.md](2026-12-portable-tls-user-ipc.md))


## Question

Does RINGLINE-201's change (fix `18f370893d735d300554f4b13f5df7d56da98c48`, parent `220b7ce69c73bba84fdb9ccb124643712a8b62ae`) lower the user instructions and user cycles per op of the portable driver on `UringBackend` (`--cfg ringline_uring_backend`)? By how much? What does it do to CPU per op against the io_uring driver?

## Prediction (as filed, before any run)

- **Prediction 1**, from RINGLINE-201's body: about half of the completion role's excess goes. That is about 350 of +701 user instructions per op in fwd:2048:1024, and about 550 of +1,113 in fwd:64:16384.
- **Prediction 2**, revised by the lead on 2026-12-31 after a local instruction count and before any rig run: a smaller fall, roughly 70 to 250 user instructions per op, in the completion and loop roles together.
- **Refutation.** The change is refuted as a saving if, in fwd:2048:1024 and in fwd:64:16384, the fall in total user instructions per op, or in the completion + loop sum, is inside the uring2 − uring floor. It is also refuted if the send role rises by as much as completion + loop falls.

Both predictions and the refutation were in the description of SystemsLab context `01a2cdcb-c5c5-701a-ad29-097c2682d788` before the first submission. Before the rig submission, the only change to that description was the modes sentence (now 8 hwc, 8 rs, 4 miss1 and 4 none per arm and cell), made as the method review asked. That change carries a dated note.

## Method

- **Rig.** SystemsLab https://systemslab.wuff.haus. The server guest ran on hv02 (tag `z1.baremetal`) with a vPMU, and the client guest on hv01. Image debian-13-7.3-zcfix, 8 server workers, 16 client threads, 20 s runs with a 5 s warmup, and perf windows of 16 s. The client is `out/uring/bench-client` for every arm.
- **Build.** Experiment `01a2cdcb-e18c-7122-79f4-3fe1be403649` (`experiments/portable-cpu-split-build.toml` with the new `base_ref` parameter) built all four arms in one job, so the toolchain and image are the same. Its build.log (artifact `01a2ce45-e1a5-7399-6ffa-e60dfc30b1ef`) shows:
  - `== uring: 18f37089`;
  - `== portable: 18f37089 … --cfg ringline_uring_backend`;
  - `== portable-base: 220b7ce6 … --cfg ringline_uring_backend`;
  - `backend ok` for all four arms: uring and uring2 are io_uring, and portable and portable-base are portable-io_uring;
  - COMMITS lists all four, and uring2's binaries have the same sha256 as uring's.
  - bins.tgz is artifact `01a2ce45-dc08-73ec-306e-e07a8d8e27ff`.
- **Arms.**
  - `uring`: the io_uring driver at the fix.
  - `uring2`: a byte-identical copy of uring, the A-vs-A arm.
  - `portable`: the portable driver on UringBackend at the fix.
  - `portable-base`: the same at the parent.
- **Rig run.** Experiment `01a2ce4a-15a9-71eb-1b6f-d349a8acb401`, spec `experiments/ringline-206-cuts.toml` at cffa3385. State success, 288 runs, none failed. Modes `hwc rs hwc rs miss1 none`, repeated four times, with arms interleaved by slot in rotating order. That gives 8 hwc (perf stat of cycles and instructions, user and kernel), 8 rs (perf record, used for the role split), 4 miss1 (perf stat of miss events) and 4 none (no perf, for CPU per op) runs per arm and cell.
- **Cells.** fwd:2048:1024, fwd:64:16384 and tls:512:16384.
- **Analysis.** `python3 -I experiments/ringline-206-analyze.py runs.jsonl <server-logs root> --json out.json`. The output is committed as `experiments/ringline-206-analysis.md`. Every difference is paired by round. The floor is uring2 − uring in the same rounds, and a difference is outside the floor when its median is larger than the floor's **largest |uring2 − uring|**. More rounds therefore do not shrink the floor. The script's own "(in/out floor)" mark in the counter tables compares against the floor's [min, max]. Where the two tests disagree, this doc uses max |floor|.
- **Roles** come from the sampled user rows of the rs runs. Completion also takes the patterns the task adds. Over all cells and all and kept rounds, those patterns matched only `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>`, `UringBackend>::maybe_free` and `UringBackend>::try_close`, and in the portable arms only (0 in uring and uring2). Nothing unrelated was taken in.
- **Round drop rule.** A whole round is dropped if any arm has more than 1% of the guest's user instructions outside the busy vCPUs. Results are reported with and without the dropped rounds.
  - fwd:2048:1024: rs round 14 dropped (uring 28.5%).
  - fwd:64:16384: **all 8 rs rounds** dropped. Both uring arms had 1.10–1.41% in every rs round, and the portable arms 0.68–1.09%. Its role split is therefore given from all rounds only, with that caveat.
  - tls:512:16384: none dropped.
  - No hwc or miss1 round was dropped in any cell.
  - **The rule cannot drop `none` runs**, since they run no perf. The CPU-per-op figures from none mode include every round.

### Symbols (inferred from `nm`, not measured)

From `nm -C -S` on the rig-built bench-server binaries:
- Both portable arms have `UringBackend::on_op_cqe` and `UringBackend::reap`. From parent to fix, on_op_cqe goes from 4798 to 3941 bytes and reap from 1999 to 2469, consistent with the fast path moving into `reap`.
- `<UringBackend as CompletionBackend>::wait` (loop role) goes from 1010 to 793 bytes.
- No symbol exists for on_cqe, finish_direct, post, collect, on_main, complete_recv or complete_tls_recv.

The sampled rows agree (measured, rs runs):
- fwd:2048:1024: on_op_cqe −302 and reap +218 instructions per op.
- tls:512:16384: on_op_cqe −229, reap +138, `handle_completion` −181.

Three rows in "other ringline" also move between parent and fix:
- `ConnectionTable::get_mut` +99 in fwd:2048:1024;
- `Executor::wake_recv` +190 in tls:512:16384;
- `Driver::abort_drain_pending` −62 to −83: no longer sampled. Its symbol is still in the fix's binary, with one call site in place of two.

Changed inlining may be the cause, which was not measured. `handle_completion` has the same number of out-of-line `wake_recv` calls in both binaries (10 in each copy), so the binaries do not show it for `wake_recv`. The role figures show where the samples landed, and **the total is the figure to judge the change on**.

## Results

### Measured

All numbers are from experiment `01a2ce4a-15a9-71eb-1b6f-d349a8acb401` and the analysis command above. P = portable, B = portable-base, U = uring. Figures are per op, as the median of the per-round paired differences, with [min, max] over rounds. The floor is max |uring2 − uring| over the same rounds.

**Total user instructions per op** (perf stat, `act:instructions:u`, busy vCPUs):

| cell | mode, n per arm | P − B | floor | P − U | B − U |
|---|---|---|---|---|---|
| fwd:2048:1024 | hwc, 8 | **−100** [−146, −82] | 42 | +1,086 | +1,201 |
| fwd:2048:1024 | rs, 7 kept | −99 [−195, −45] | 61 | +1,083 | +1,157 |
| fwd:2048:1024 | miss1, 4 | −133 [−146, −129] | 43 | +1,075 | +1,216 |
| fwd:64:16384 | hwc, 8 | −182 [−398, +441] | 829 | +3,269 | +3,418 |
| fwd:64:16384 | rs, 8 (all dropped by the rule) | +90 [−253, +438] | 497 | +3,566 | +3,553 |
| tls:512:16384 | hwc, 8 | **−176** [−233, −155] | 97 | +1,089 | +1,274 |
| tls:512:16384 | rs, 8 | −161 [−238, −79] | 72 | +1,082 | +1,239 |
| tls:512:16384 | miss1, 4 | −131 [−184, −127] | 136 | +1,092 | +1,238 |

In fwd:2048:1024 and tls:512:16384, P − B is negative in every hwc round.

**Total user cycles per op** (perf stat, `act:cycles:u`):

| cell | mode, n | P − B | floor | P − U | B − U |
|---|---|---|---|---|---|
| fwd:2048:1024 | hwc, 8 | −92 [−176, −5] | 104 | +1,136 | +1,236 |
| fwd:2048:1024 | rs, 7 kept | −80 [−280, +16] | 96 | +1,067 | +1,141 |
| fwd:2048:1024 | miss1, 4 | −177 [−282, +23] | 155 | +1,155 | +1,338 |
| fwd:64:16384 | hwc, 8 | −279 [−865, +308] | 990 | +2,899 | +3,265 |
| tls:512:16384 | hwc, 8 | −347 [−985, +145] | 15,484 (floor range −15,484 to +1,077, the low end from one round) | +3,334 | +3,778 |
| tls:512:16384 | rs, 8 | −301 [−1,095, +741] | 1,003 | +3,677 | +3,896 |

**By role, user instructions per op** (sampled, rs runs; median per round):

| cell (rounds) | role | P − B | floor |
|---|---|---|---|
| fwd:2048:1024 (7 kept) | completion | −78 | 61 |
| | loop | −80 | 60 |
| | **completion + loop** | **−155** (6 of 7 rounds negative; slot 20 +166) | 106 |
| | send | +18 | 173 |
| | other ringline | −19 | 36 |
| | app | +42 | 177 |
| | total sampled | −109 | 80 |
| fwd:64:16384 (8, all dropped by the rule) | completion | −5 | 146 |
| | loop | +84 | 179 |
| | **completion + loop** | **+37** | 224 |
| | send | −37 | 230 |
| | other ringline | +17 | 197 |
| | total sampled | +91 | 248 |
| tls:512:16384 (8) | completion | −270 (every round) | 141 |
| | loop | −62 | 132 |
| | **completion + loop** | **−336** (every round) | 143 |
| | send | −105 | 142 |
| | other ringline | +169 (every round) | 124 |
| | total sampled | −263 | 384 |

With all 8 fwd:2048:1024 rounds, completion + loop is in the analysis file's "rounds all" table.

**By role, user cycles per op** (sampled, rs runs). The profile check compares each run's sampled `cycles:u` with its counted total and flags a difference of more than 10%:

| cell | sampled ÷ counted `cycles:u` | rs runs flagged |
|---|---|---|
| fwd:2048:1024 | 0.432–0.839 | 32 of 32 |
| fwd:64:16384 | 0.423–0.911 | 31 of 32 |
| tls:512:16384 | 0.914–0.994 | 0 of 32 |

So the cycle split is usable in tls:512:16384 and not in the two fwd cells, where the role claims rest on instructions. The fwd rows are given for completeness:

| cell (rounds) | role | P − B | floor |
|---|---|---|---|
| fwd:2048:1024 (7 kept; fails the check) | completion | −66 (4 of 7 negative) | 137 |
|  | loop | +16 (2 of 7 negative) | 113 |
|  | completion + loop | −51 (4 of 7 negative) | 217 |
|  | send | +35 (3 of 7 negative) | 387 |
|  | other ringline | −20 (4 of 7 negative) | 336 |
|  | total sampled | −37 (4 of 7 negative) | 1,372 |
| fwd:64:16384 (8, all dropped; fails the check) | completion | +291 (2 of 8 negative) | 284 |
|  | loop | +655 (1 of 8 negative) | 1,018 |
|  | completion + loop | +1,001 (2 of 8 negative) | 1,280 |
|  | send | +716 (2 of 8 negative) | 898 |
|  | other ringline | +382 (1 of 8 negative) | 692 |
|  | total sampled | +2,848 (2 of 8 negative) | 3,920 |
| tls:512:16384 (8; passes the check) | completion | −290 (6 of 8 negative) | 143 |
|  | loop | −47 (5 of 8 negative) | 159 |
|  | completion + loop | −377 (5 of 8 negative) | 209 |
|  | send | +28 (4 of 8 negative) | 224 |
|  | other ringline | +88 (4 of 8 negative) | 458 |
|  | total sampled | −442 (5 of 8 negative) | 1,394 |

In tls:512:16384, completion and completion + loop fall by more than their floors, though not in every round. In fwd:64:16384, completion is nominally outside its floor; those samples fail the check, so no claim rests on it.

Sampled `instructions:u` matched the counted total within 10% in every run of fwd:2048:1024 except run 77 (portable-base, slot 20, ratio 0.839). That is the round in which completion + loop shows +166. In fwd:64:16384, sampled instructions cover 0.86–0.90 of the counted in every run of every arm, so role instruction figures there undercount by 10–14% in all arms alike. In tls:512:16384 no instruction WARNING fired.

**CPU per op** (`cpu_ns_per_op`, none mode, 4 runs per arm, no perf running):

| cell | U | P | B | P − B | P − U | B − U | floor |
|---|---|---|---|---|---|---|---|
| fwd:2048:1024 | 10,135 ns | 10,562 | 10,626 | −49 [−592, −6] | +386 [97, 479] | +488 [378, 689] | 222 |
| fwd:64:16384 | 39,680 | 39,644 | 40,712 | −1,076 [−2,041, +2,083] | −71 | +1,399 | 4,046 |
| tls:512:16384 | 52,591 | 53,867 | 53,960 | +26 [−426, +689] | +1,276 [847, 1,845] | +1,420 [373, 1,716] | 586 |

**Misses (miss1, 4 per arm).**
- tls:512:16384, `l1d_miss`: P − B is +4.0 per op [−0.1, +11.5], floor 6.6. P − U is +78.8, and B − U +73.8.
- fwd:64:16384, `l1d_miss`: P − B is +0.2, floor 26.8.
- fwd:2048:1024, `l1d_miss`: P − B is +0.4, floor 5.8.
- `dram_refill` P − B: −0.80 per op in fwd:2048:1024 (floor 1.87) and −0.42 in tls:512:16384 (floor 1.15), both within their floors. `dtlb_l1_miss` P − B: −2.6 in fwd:2048:1024 (floor 6.1), −8.2 in fwd:64:16384 (floor 6.3, all 4 rounds negative) and −6.3 in tls:512:16384 (floor 1.73, all 4 rounds negative).
- `l2d_miss` P − B: −4.2 in tls:512:16384 (floor 1.9, all 4 rounds negative) and −5.2 in fwd:64:16384 (floor 22.4).

### Inferred

- **The instruction saving is real, but it is about 8% of the portable driver's user-instruction excess in fwd:2048:1024 and about 14% in tls:512:16384.** The fix takes 100 of 1,201 and 176 of 1,274 (hwc medians). This rests on the hwc rows above.
- **Completion + loop overstates the saving in tls:512:16384.** Of the −336 there, about +169 reappears in "other ringline", mostly `Executor::wake_recv` (+190), while `handle_completion` falls by 181. The cause is not known; a change in inlining is one possibility, and the binaries do not show it. The counted total, −161 to −176, is the net. This rests on the per-symbol rows.
- **No saving shows in fwd:64:16384 at this floor.** That cell's uring2 − uring floor (829 instructions per op in hwc) is about four times the saving measured elsewhere. So a fall of 100–180 could be there and not be seen. The per-symbol shift does appear there: on_op_cqe −88, reap +68, the `CompletionBackend` wait −48, and `abort_drain_pending` −42. This rests on sampled rows from rounds the drop rule rejects.
- **The saving in total user cycles is too small for the hwc floors to resolve.** The fall is about 90 user cycles per op in fwd:2048:1024 (floor 104) and about 350 in tls:512:16384 (floor 15,484 from one outlier round; even the floor's other bound, +1,077, is larger). In both cells the instruction fall is outside its floor and negative in every hwc round.
- **The fix's effect on CPU per op is not resolved.** P − B is within the floor in all three cells. The portable driver's excess over the io_uring driver is about +3.8% in fwd:2048:1024 and +2.4% in tls:512:16384 at the fix, and +4.8% and +2.7% at the parent. The gap between those pairs is within the floor, so it is not a measured change.

## Conclusion

- Significant: total user instructions per op (hwc, median of 8 paired rounds) differ by −100 in fwd:2048:1024; the noise floor is 42 (max |uring2 − uring|). [01a2ce4a-15a9-71eb-1b6f-d349a8acb401]
- Significant: total user instructions per op differ by −176 in tls:512:16384 (hwc, 8 rounds); the noise floor is 97. [01a2ce4a]
- Indeterminate: total user instructions per op differ by −182 in fwd:64:16384 (hwc, 8 rounds), within the noise floor of 829. [01a2ce4a]
- Significant: completion + loop user instructions per op (sampled, rs, median of 7 kept rounds) differ by −155 in fwd:2048:1024; the noise floor is 106. 6 of 7 rounds are negative, and the seventh has a sampled/counted mismatch. [01a2ce4a]
- Indeterminate: completion + loop user instructions per op differ by +37 in fwd:64:16384 (rs, 8 rounds, all of them rejected by the drop rule), within the noise floor of 224. [01a2ce4a]
- Significant: completion + loop user instructions per op differ by −336 in tls:512:16384 (rs, 8 rounds); the noise floor is 143. Of that, +169 reappears in "other ringline" (see Inferred). [01a2ce4a]
- Significant: completion-role user instructions per op differ by −78 in fwd:2048:1024 (floor 61) and by −270 in tls:512:16384 (floor 141). Indeterminate: −5 in fwd:64:16384, within 146. [01a2ce4a]
- Significant: loop-role user instructions per op differ by −80 in fwd:2048:1024; the noise floor is 60. This is weak: slot 20 is +117, and the median passes the test by 20. Indeterminate: +84 in fwd:64:16384, within 179, and −62 in tls:512:16384, within 132. [01a2ce4a]
- Indeterminate (control): send-role user instructions per op differ by +18 in fwd:2048:1024 (floor 173), by −37 in fwd:64:16384 (floor 230) and by −105 in tls:512:16384 (floor 142). The send role did not rise. [01a2ce4a]
- Control (A-vs-A): uring2 − uring total user instructions per op (hwc, median of 8 rounds) are −1 in fwd:2048:1024, −6 in fwd:64:16384 and −6 in tls:512:16384. Their max |per-round| values are the floors quoted above. The two io_uring arms, byte-identical, show no difference in median. [01a2ce4a]
- Indeterminate: total user cycles per op (hwc, 8 rounds) differ by −92 in fwd:2048:1024, within the noise floor of 104. They differ by −279 in fwd:64:16384, within 990, and by −347 in tls:512:16384, within 15,484 (set by one round; the floor range's other bound, +1,077, is also larger than the difference). [01a2ce4a]
- Valid for role cycle comparison (sampled within 10% of counted cycles:u): met in tls:512:16384 (0 of 32 rs runs flagged); not met in fwd:2048:1024 (32 of 32) and fwd:64:16384 (31 of 32), where role claims rest on instructions. [01a2ce4a]
- Significant: completion-role user cycles per op differ by −290 in tls:512:16384 (rs, 8 rounds, 6 negative); the noise floor is 143. Completion + loop differs by −377 (5 of 8 negative); the noise floor is 209. [01a2ce4a]
- Significant: total user cycles per op in the miss1 runs differ by −177 in fwd:2048:1024 (4 rounds, 3 negative); the noise floor is 155. This is weak: the hwc runs (8 rounds) and the rs runs (7) are within their floors. [01a2ce4a]
- Indeterminate: CPU per op (none mode, median of 4 paired rounds) differs between portable and portable-base by −49 ns in fwd:2048:1024 (floor 222 ns), by −1,076 ns in fwd:64:16384 (floor 4,046 ns) and by +26 ns in tls:512:16384 (floor 586 ns). [01a2ce4a]
- Significant: CPU per op of portable over uring is +386 ns (3.8%) in fwd:2048:1024 and +1,276 ns (2.4%) in tls:512:16384; the noise floors are 222 ns and 586 ns. For portable-base they are +488 ns and +1,420 ns. Indeterminate in fwd:64:16384: −71 ns (portable) and +1,399 ns (portable-base), within 4,046 ns. [01a2ce4a]
- Indeterminate: L1d misses per op in tls:512:16384 differ by +4.0, within the noise floor of 6.6 (miss1, 4 rounds). [01a2ce4a]
- Significant: L1 dTLB misses per op differ by −6.3 in tls:512:16384 (noise floor 1.7) and by −8.2 in fwd:64:16384 (noise floor 6.3); miss1, 4 rounds, every round negative. Indeterminate: −2.6 in fwd:2048:1024, within 6.1. Not predicted. [01a2ce4a]
- Significant: L2 data misses per op in tls:512:16384 differ by −4.2; the noise floor is 1.9 (miss1, 4 rounds, every round negative). Not predicted. [01a2ce4a]

**Prediction 1: refuted.**
- In fwd:2048:1024 the fall is 100 total, or 155 in completion + loop. That is not about 350.
- In fwd:64:16384 no fall is measured at all, where about 550 was predicted.

**Prediction 2: held in fwd:2048:1024, and not measured in fwd:64:16384.**
- In fwd:2048:1024 the falls are 100 total and 155 in completion + loop, both inside the 70–250 range.
- tls:512:16384 was not in the prediction. Its total fall, 176, is inside the range. Its completion + loop fall, 336, is above the range, but about 169 of it reappears in another role.
- In fwd:64:16384 the floor (829 total, 224 in completion + loop) is wider than the predicted fall. So that cell can neither confirm nor refute it.

**Refutation test.** Read literally, the refutation needs the fall to be inside the floor in both fwd cells. It is not: in fwd:2048:1024 both the total and completion + loop fall by more than their floors. So the change is **not refuted as a saving**. In fwd:64:16384 the fall is inside the floor in both measures. The send role did not rise by what completion + loop fell. The case acceptance item 5 anticipates, completion + loop inside its floor while the hwc total is outside, does not occur: in fwd:2048:1024 both are outside, and in fwd:64:16384 both are inside. A stricter test, which asked for a fall outside the floor in both fwd cells, would not be met.

**Worth merging: yes.** The change removes a measured 100–176 user instructions per op (8–14% of the portable driver's user-instruction excess over the io_uring driver) in two of three cells. No cost was measured: no total rises outside its floor. The one role that does, "other ringline" in tls:512:16384 (+169, mostly `wake_recv`), is inside the counted total, which falls. CPU per op is not resolved in any cell, so a cost smaller than its floor is not excluded: about 2.2% of the io_uring driver's CPU per op in fwd:2048:1024, 10% in fwd:64:16384 and 1.1% in tls:512:16384. For the same reason the merge should not be justified as a CPU-per-op win.

## Differences from earlier measurements

- RINGLINE-204 (doc `experiments/ringline-204-portable-tls-user-ipc`) measured the completion role's excess over the io_uring driver in tls:512:16384 as +1,728 user cycles per op (floor 96). Here, rs cycles in completion give B − U +1,188 and P − U +863. The instructions excess is +843 for B and +532 for P. The B − U cycle figure is lower than 204's. This run's samples pass the profile check in that cell, so the check does not explain the difference. **Open.**
- RINGLINE-201's body gave the completion excess as +701 (fwd:2048:1024) and +1,113 (fwd:64:16384) user instructions per op. Here B − U in completion is +584 and +836. The role patterns differ slightly (this task adds patterns), and the runs are on a different day. **Not explained further.**
- The lead's local microbenchmark predicted a fall of 114 (1 KiB) and 68 (16 KiB) instructions per iteration. The rig measured 100 in fwd:2048:1024 (consistent) and could not resolve fwd:64:16384.

## Follow-up tasks

None filed. One thing a later task might want: fwd:64:16384's floor is wide because the uring arms show 1.1–1.4% off-busy user share and about 800 instructions per op of run-to-run spread. That cell needs more rounds, or a quieter client, to resolve changes of this size.
