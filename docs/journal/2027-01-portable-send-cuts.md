# What RINGLINE-202's send-path cuts save per op in the portable driver on UringBackend

- **Status:** closed. The TLS prediction held; part 1 (region, fwd) not resolved at these floors; CPU per op: no change resolved, as predicted. RINGLINE-202 is worth merging.
- **Span:** Jan 2027 · RINGLINE-222 · specs `experiments/portable-cpu-split-build.toml` and `experiments/ringline-206-cuts.toml` (run with parameters); analysis `experiments/ringline-222-analyze.py`, output `experiments/ringline-222-analysis.md`; ledger `experiments/ringline-222-ledger.md` · SystemsLab context `01a2d189-cf4a-7095-95c5-e8ef77dfb01a`, experiments `01a2d189-e9a4-71bf-10fc-a5cca03e8821` (build) and `01a2d18d-0152-7189-b593-103fecdccea0` (rig)
- **Doc:** autobahn `experiments/ringline-222-portable-send-cuts` (condensed)
- **Follows:** RINGLINE-206 ([2027-01-portable-completion-cuts.md](2027-01-portable-completion-cuts.md))

## Question

Does RINGLINE-202's change (fix `e665eecf02d94a2c6d3de2af32ca2b62ad32f3c1`, parent `2c83a6db877f443da21e79fcadb50e1b047cfd77`, PR #1226) lower the portable driver's user instructions and cycles per op on `UringBackend` (`--cfg ringline_uring_backend`), by how much, and what does that do to its CPU per op against the io_uring driver?

The change, in the `ringline_uring_backend` build only:
1. A zero-copy entry one operation carries whole is sent from the iovecs its slab entry holds, instead of from two spare vectors (guarded sends, registered-region sends, forwards at or above `send_zc_threshold`).
2. A TLS application-data send seals its chunks into a vector the driver keeps, instead of allocating and freeing two per send.

## Prediction (as filed, before any run)

From the lead, in the description of context `01a2d189-cf4a-7095-95c5-e8ef77dfb01a` before the first submission:
- tls:512:16384: total user instructions per op fall by 100 to 450.
- region:64:57344 and fwd:64:16384: a fall of 50 to 300. fwd:64:16384's floor in RINGLINE-206 was 829, so a fall there is not expected to resolve; report it as not resolved, not refuted.
- CPU per op: no change resolved in any cell.
- **Refuted as a saving if** the fall in tls:512:16384's total user instructions per op is inside the uring2 − uring floor. Part 1 is refuted if region:64:57344 resolves (floor below 300) and shows no fall outside it; if the region floor is above 300, part 1 is not resolved.

## Method

RINGLINE-206's method, unchanged except for the cells and the commits.

- **Rig.** SystemsLab https://systemslab.wuff.haus; server guest on hv02 (`z1.baremetal`) with a vPMU, client guest on hv01; image debian-13-7.3-zcfix; 8 server workers, 16 client threads, 20 s runs, 5 s warmup, 16 s perf windows. Client `out/uring/bench-client` for every arm.
- **Build** `01a2d189-e9a4-71bf-10fc-a5cca03e8821`, state success. build.log (artifact `01a2d18b-d5c7-73e7-3340-e8c08dcd5148`): `== uring: e665eecf`, `== portable: e665eecf … --cfg ringline_uring_backend`, `== portable-base: 2c83a6db … --cfg ringline_uring_backend`; `backend ok` for all four arms (uring, uring2 io_uring; portable, portable-base portable-io_uring); uring2's bench-server has uring's sha256. bins.tgz `01a2d18b-d01f-73ae-5347-ddbeb2d76131`.
- **Arms.** `uring` (io_uring driver at the fix), `uring2` (byte-identical copy, A-vs-A), `portable` (fix), `portable-base` (parent).
- **Rig run** `01a2d18d-0152-7189-b593-103fecdccea0`, `experiments/ringline-206-cuts.toml` with `bins_artifact=01a2d18b-d01f-73ae-5347-ddbeb2d76131 label=ringline-222 cells="tls:512:16384 region:64:57344 fwd:64:16384"`. State success; 288 of 288 runs, none failed or stopped. Modes `hwc rs hwc rs miss1 none` ×4, arms interleaved: 8 hwc, 8 rs, 4 miss1, 4 none per arm and cell. fwd:2048:1024 was not added: the three cells took about 8,010 s, and a fourth would have brought the run to about 10,700 s of its 11,000 s budget.
- **Analysis.** `python3 -I experiments/ringline-222-analyze.py runs.jsonl <server-logs root> --json out.json`, output committed as `experiments/ringline-222-analysis.md`. Differences are paired by round; the floor is **max |uring2 − uring|** over the same rounds. The script's "(in/out floor)" label was changed for this task to use that test (it had compared with the signed range), and the tables now print the "floor max abs" column. The floor is a maximum, so it tends to grow with the number of rounds: 4-round floors (miss1, none) are not comparable with 8-round ones (hwc, rs).
- **Totals** are perf stat `act:instructions:u` / `act:cycles:u` (busy vCPUs), as in RINGLINE-206.
- **Roles** from the rs runs' sampled user rows, by `DRIVER_ROLES` of `experiments/portable-cpu-split-profile.py` with RINGLINE-206's `EXTRA_COMPLETION` patterns (both `drop_in_place` and `drop_glue` spellings). Added rows: "allocator" (the loose RINGLINE-204 group: any symbol with "alloc"/"free", including `RawVecInner::finish_grow`), "allocator (strict)" (libc malloc family and Rust's `__rustc::__rdl_*`/`__rust_*` shims; leaves out `finish_grow`), send + each, "changed TLS-send functions" (`DriverCtx::encrypt_tls_send`, `DriverCtx::release_tls_send_chunks`, `encrypt_to_chunks`, `release_all`, `PoolChunk`), and send + those + allocator (strict). In the uring arms the TLS-functions row holds the io_uring driver's own `encrypt_tls_send`, so it is not like for like there.
- **Round drop rule** (more than 1% of the guest's user instructions outside the busy vCPUs in any arm): tls rs round 14 dropped (uring 8.09%). **All 8 rs rounds dropped in region (1.43–2.64%) and fwd (1.24–1.44%; the highest arm of each round)**, so their role split is from all rounds only. No hwc or miss1 round dropped; the rule cannot drop `none` runs.
- **Sampled vs counted** (the profile script's 10% test, per rs run): tls 1 of 32 runs flagged (run 6, portable, slot 2: cycles 0.871, instructions 0.891). region: all 32 flagged in cycles (0.57–0.85) and instructions (0.78–0.90). fwd: 32 of 32 in cycles (0.39–0.87), 30 of 32 in instructions (0.85–0.90). So **in region and fwd, role claims rest on instructions, and even those undercount by 10–22%**; tls's role cycles are usable.
- **Controls.** uring2 − uring: no difference expected. The completion role P − B: a control in tls and fwd only. In region it is not a control: the fix also edits `UringBackend`'s `CompletionBackend::submit` (an `is_occupied` check and a per-slice `iov_len == 0` test), which the roles file under completion.

### Symbols (inferred from `nm -C -S` on the rig-built binaries, not measured)

| symbol | portable-base bytes | portable bytes | role |
|---|---|---|---|
| `DriverCtx as DriverOps>::send_inner` | 1,793 | 1,825 | send |
| `Driver::submit_sends` | 8,292 | 8,248 | send |
| `UringBackend as CompletionBackend>::submit` | 4,997 | 4,956 | completion |
| `DriverCtx::encrypt_tls_send` | 1,277 | 1,209 | other ringline |
| `tls::backend_portable_uring::encrypt_to_chunks` | 1,353 | 1,088 | payload: tls record |
| `DriverCtx::release_tls_send_chunks` | – | 163 | other ringline |
| `Executor::wake_recv` | 498 | 498 | other ringline |
| `SendCompletions::cancel` | 744 | 744 | send |

Part 1 is in `Driver::submit_sends`, which the send role matches. Part 2 edits `DriverCtx::send_inner` (send role) as well as the two TLS functions outside it. (The parked handoff said part 2 would not show in the send role and that part 1 had no symbol of its own; both were wrong.) `wake_recv` and `SendCompletions::cancel` have the same size and, with link addresses normalised, the same disassembly in both binaries. Their sampled instructions moving (below) therefore means a different number of calls or path per op, or samples credited to a neighbouring function; which was not measured. An unresolved libc address, `0x162965`, also goes from 76 to 0 per op and may belong to the removed work.

The table lists the functions discussed here. Others changed size too, some of them not edited by the fix; `CompletionBackend::submit`'s iovec `all` closure grew from 210 to 252 bytes. `keep_send_vecs`, `settle_entry` and `PendingSend::push_mut` are still in the portable binary at the same size; they are only no longer sampled.

## Results

### Measured

All from experiment `01a2d18d-0152-7189-b593-103fecdccea0` and the analysis command above. P = portable, B = portable-base, U = uring. Per op; median of per-round paired differences, [min, max] over rounds; floor = max |uring2 − uring| in the same rounds.

**Total user instructions per op** (`act:instructions:u`):

| cell | mode, rounds | P − B | floor | P − U | B − U |
|---|---|---|---|---|---|
| tls:512:16384 | hwc, 8 | **−371** [−601, −343] | 192 | +699 | +1,070 |
| tls:512:16384 | miss1, 4 | −366 [−408, −303] | 62 | +671 | +1,056 |
| tls:512:16384 | rs, 8 | −328 [−396, +483] | 216 | +719 | +1,029 |
| tls:512:16384 | rs, 7 kept | −315 [−352, +483] | 216 | +720 | +1,032 |
| region:64:57344 | hwc, 8 | −164 [−1,016, +343] | 444 | +3,850 | +3,913 |
| region:64:57344 | miss1, 4 | −532 [−882, +104] | 549 | +3,756 | +4,156 |
| region:64:57344 | rs, 8 (all dropped by the rule) | −264 [−896, +384] | 501 | +3,734 | +3,959 |
| fwd:64:16384 | hwc, 8 | −462 [−732, −223] | 578 | +2,901 | +3,373 |
| fwd:64:16384 | miss1, 4 | −499 [−1,057, −284] | 150 | +2,856 | +3,397 |
| fwd:64:16384 | rs, 8 (all dropped) | −494 [−1,203, +238] | 425 | +3,061 | +3,452 |

tls hwc: P − B negative in all 8 rounds. fwd hwc: negative in all 8 rounds, but the median is inside the floor. region's total rose in 3 of 8 hwc rounds and 1 of 4 miss1 rounds.

uring2 − uring medians (hwc): tls +16, region −119, fwd +23.

**Total user cycles per op** (`act:cycles:u`):

| cell | mode, rounds | P − B | floor | P − U | B − U |
|---|---|---|---|---|---|
| tls:512:16384 | hwc, 8 | −198 [−719, +2,201] | 4,717 | +3,464 | +3,723 |
| tls:512:16384 | miss1, 4 | −365 [−873, +292] | 471 | +3,857 | +4,236 |
| tls:512:16384 | rs, 7 kept | +101 [−968, +726] | 1,833 | +3,877 | +4,230 |
| region:64:57344 | hwc, 8 | −82 [−1,048, +355] | 637 | +3,933 | +3,925 |
| region:64:57344 | miss1, 4 | −503 [−2,268, −88] | 952 | +3,263 | +4,116 |
| fwd:64:16384 | hwc, 8 | −591 [−810, −163] | 1,262 | +2,557 | +3,173 |
| fwd:64:16384 | miss1, 4 | −576 [−1,284, +363] | 824 | +2,584 | +2,944 |
| fwd:64:16384 | rs, 8 (all dropped) | −581 [−741, +248] | 656 | +2,901 | +3,461 |

**By role, user instructions per op** (sampled, rs runs). tls: 7 kept rounds (all 8 in parentheses where different); region and fwd: all 8 rounds, every one rejected by the drop rule and flagged by the profile check. `*` = same sign in every round and |median| > floor.

| role | tls P − B (floor) | region P − B (floor) | fwd P − B (floor) |
|---|---|---|---|
| **driver: send** | +174 [−320, +267] (104); all 8: +141 | **−505** [−622, −195] (421) * | **−402** [−722, −84] (243) * |
| allocator (loose) | **−399** (120) * | −21 (237) | +15 (123) |
| allocator (strict) | **−370** (92) * | −3 (174) | +15 (142) |
| send + allocator | **−244** (202) *; all 8: −272 | −515 (491) | −381 (147) * |
| send + allocator (strict) | **−196** (174) *; all 8: −234 | −508 (377) * | −387 (115) * |
| changed TLS-send functions | +56 [−56, +123] (38) | 0 | 0 |
| send + TLS fns + allocator (strict) | −150 [−821, +38] (155) | −508 (377) * | −387 (115) * |
| driver: completion | +61 [−184, +165] (94) | +70 (292) | −44 (151) |
| driver: loop | −2 (64) | −138 (372) | −79 (160) |
| completion + loop | +41 (151) | −171 (644) | −210 (232) |
| driver: other ringline | −60 (131) | −54 (713) | +22 (147) |
| driver: clock | 0 (0) | −23 (55) | −22 (72) |
| app: bench-server | −1 (123) | +118 (208) | +28 (60) |
| payload: cipher | −92 (217) | – | – |
| payload: tls record | +78 (226) | – | – |
| other | −107 (310) | +200 (475) | −51 (222) |
| total sampled user | −337 (273) * | −414 (416) | −513 (284) * |

Allocator rows per arm, tls kept rounds (instructions per op, U / B / P): `malloc` 225 / 190 / 0; `cfree` 178 / 104 / 0; `__rust_dealloc` 28 / 9 / 0; `__rdl_alloc` 9 / 19 / 0; `__rust_no_alloc_shim_is_unstable_v2` 19 / 19 / 0; `RawVec::grow_one` 19 / 28 / 0; `RawVecInner::finish_grow` (loose only) 19 / 9 / 0. Allocator totals (loose, strict): uring 479, 450; portable-base 399, 370; portable 0, 0.

Largest per-symbol moves (instructions per op, median P − B, every round the same sign unless noted):
- tls: `malloc` −190, `Executor::wake_recv` −114, `SendCompletions::cancel` +112 (6 of 7), `cfree` −104, an unresolved libc address `0x162965` (in "other") −76, `handle_completion` +65, `encrypt_to_chunks` +38 (6 of 7).
- region: `Driver::submit_sends` −224, `Driver::keep_send_vecs` −75 (not sampled in P), `Vec<PendingSend>::push_mut` −65 (not sampled in P), `Driver::settle_entry` −63 (not sampled in P), `AsyncEventLoop::run` −110 (mixed), `CompletionBackend::submit`'s iovec `all` closure +55.
- fwd: `Driver::submit_sends` −178, `keep_send_vecs` −61 (not sampled in P), `PendingSend::push_mut` −41 (not sampled in P), `settle_entry` −35 (not sampled in P), `SendBuilder::submit` −36 (7 of 8).

EXTRA_COMPLETION matched only `core::ptr::drop_glue::<ringline::backend::portable::uring::Kind>`, at 0 per op in every arm in tls.

**By role, user cycles per op** (sampled, rs). tls, 7 kept rounds (passes the profile check): send −237 (floor 459); allocator −345 (97) *; allocator (strict) −307 (78) *; send + allocator −532 (468) *; send + allocator (strict) −511 (462) *; changed TLS-send functions +15 (57); send + TLS fns + allocator (strict) −473 (506); completion −42 (261); loop −112 (180); completion + loop −146 (441); other ringline −333 (805); app −32 (158); cipher +775 (4,697); tls record −303 (1,111); other −523 (2,365); total sampled −1,046 (2,617). region and fwd fail the check in every run, so their cycle rows support no claim:

| role, user cycles per op | region P − B (floor) | fwd P − B (floor) |
|---|---|---|
| driver: send | −740 (915) | −219 (1,136) |
| allocator (loose) | −52 (264) | +55 (232) |
| allocator (strict) | +24 (209) | +69 (158) |
| send + allocator | −752 (1,179) | −179 (1,321) |
| send + allocator (strict) | −665 (1,113) | −168 (1,276) |
| driver: completion | −386 (649) | +38 (454) |
| driver: loop | −993 (1,125) | +36 (1,379) |
| completion + loop | −1,349 (1,774) | +178 (1,832) |
| driver: other ringline | −218 (920) | +71 (1,007) |
| total sampled user | −2,488 (4,853) | +261 (5,814) |

**CPU per op** (`cpu_ns_per_op`, none mode, 4 rounds, no perf):

| cell | U | P | B | P − B | P − U | B − U | floor |
|---|---|---|---|---|---|---|---|
| tls:512:16384 | 52,846 ns | 54,058 | 53,742 | +251 [+144, +615] | +1,345 [519, 1,654] | +896 [299, 1,510] | 568 |
| region:64:57344 | 84,808 | 84,684 | 82,787 | +1,222 [−473, +4,913] | −798 | −2,021 | 4,870 |
| fwd:64:16384 | 38,995 | 39,021 | 38,542 | +552 [−1,132, +2,412] | +6 | −499 | 2,169 |

In tls P − B is positive in all four `none` rounds. In the 20 tls rounds with perf running it is positive in 10, with medians of −74 (hwc), −52 (rs) and −34 ns (miss1). In fwd's `none` rounds P's throughput is lower by a median 5,156 ops/s (3.4%; floor 3,865; 3 of 4 rounds); the other modes do not repeat it (+842 hwc, +1,929 rs, +2,296 miss1).

**Misses** (miss1, 4 rounds, all vCPUs): L1d misses per op P − B −43.1 [−61.7, −31.3] in region (floor 20.6) and −37.1 [−41.6, −21.2] in fwd (floor 5.4); +2.0 in tls (floor 5.0). L1 dTLB misses: −5.3 [−7.7, −3.8] in fwd (floor 4.1), −5.7 in region (6.7), −10.4 [−56.3, +4.1] in tls (floor 1.5; one round +4.1). DRAM refills: −0.5 [−0.8, −0.2] in fwd (floor 0.3), within floors elsewhere. L2d: −10.3 in fwd (20.7), −22.7 in region (40.4), −2.1 in tls (3.5).

### Inferred

- **Part 2 removes the TLS send's allocations, and that is most of the TLS saving.** The sampled allocator rows go from 370 (strict) to 0 instructions per op, and the counted total falls 371. The send role itself rises +174 (mostly `SendCompletions::cancel`, whose code is the same) and the two TLS functions +56; `wake_recv` falls 114 (same code). Their cause was not measured ("Symbols" above). The counted total is the figure to judge on. Rests on the role and symbol rows, nm and the disassembly.
- **The TLS saving is about a third of the portable driver's user-instruction excess in that cell**: 371 of portable-base's 1,070 over uring (hwc medians).
- **Part 1 probably saves about 150–500 instructions per op in region and fwd, but the totals do not resolve it.** The symbol rows are consistent with the change: `submit_sends` falls in every round (median 224 in region, 178 in fwd), and `keep_send_vecs`, `PendingSend::push_mut` and `settle_entry` stop being sampled. The send role falls by 505 (region) and 402 (fwd) in every round, outside floors of 421 and 243. But those rs rounds all fail the drop rule and the profile check, and the hwc totals (−164 region, −462 fwd) are inside their floors (444, 578). fwd's miss1 total, −499 outside a floor of 150, is four rounds. fwd's total fell in every hwc and miss1 round; region's rose in 3 of 8 hwc rounds and 1 of 4 miss1 rounds.
- **Part 1 probably lowers L1d misses** (−43 region, −37 fwd per op, every round, outside floor): fewer vectors written per send. Not predicted; rests on 4 miss1 rounds per cell.
- **In region, `CompletionBackend::submit`'s iovec `all` closure rises +55**, in every round, which fits the edit to that function. The completion role as a whole (+70) is inside its floor of 292.

## Conclusion

- Significant: total user instructions per op (hwc, median of 8 paired rounds) differ by −371 in tls:512:16384; the noise floor is 192 (max |uring2 − uring|). Every round negative. [01a2d18d-0152-7189-b593-103fecdccea0]
- Significant: total user instructions per op (miss1, 4 rounds) differ by −366 in tls:512:16384 (floor 62; also outside the 8-round hwc floor of 192). [01a2d18d]
- Not resolved across modes: in fwd:64:16384 the miss1 runs (4 rounds) differ by −499, outside their own floor of 150, but that floor is the largest of four differences and is not comparable with the 8-round hwc floor of 578, which −499 is inside. Over the 12 hwc and miss1 rounds together the median is −468, every round negative, within the floor of 578. The direction is consistent; the size is not resolved. [01a2d18d]
- Indeterminate: total user instructions per op (hwc, 8 rounds) differ by −164 in region:64:57344, within the noise floor of 444. [01a2d18d]
- Indeterminate: total user instructions per op (hwc, 8 rounds) differ by −462 in fwd:64:16384, within the noise floor of 578 (every round negative). [01a2d18d]
- Indeterminate: total user cycles per op (hwc, 8 rounds) differ by −198 in tls:512:16384 (floor 4,717), −82 in region:64:57344 (floor 637) and −591 in fwd:64:16384 (floor 1,262). [01a2d18d]
- Valid for role comparison by sampled cycles (sampled within 10% of counted): met in tls:512:16384 (1 of 32 rs runs flagged); not met in region:64:57344 (32 of 32) or fwd:64:16384 (32 of 32), where role claims rest on instructions, themselves 10–22% undercounted. [01a2d18d]
- Significant: allocator (strict) user instructions per op (rs, median of 7 kept rounds) differ by −370 in tls:512:16384; the noise floor is 92. The loose allocator row differs by −399 (floor 120). Both negative in every round; portable samples none. [01a2d18d]
- Significant: allocator (strict) user cycles per op differ by −307 in tls:512:16384 (floor 78); send + allocator (strict) by −511 (floor 462). [01a2d18d]
- Significant: send + allocator (strict) user instructions per op differ by −196 in tls:512:16384 (floor 174; 7 kept rounds); −234 over all 8. [01a2d18d]
- Significant (weak): send-role user instructions per op differ by +174 in tls:512:16384; the noise floor is 104; 5 of 7 rounds positive. See Inferred. [01a2d18d]
- Significant (weak: all rounds rejected by the drop rule and every run flagged by the profile check): send-role user instructions per op differ by −505 in region:64:57344 (floor 421) and −402 in fwd:64:16384 (floor 243), every round negative. [01a2d18d]
- Indeterminate: allocator (strict) user instructions per op differ by −3 in region:64:57344 (floor 174) and +15 in fwd:64:16384 (floor 142). Part 1 does not touch the allocator. [01a2d18d]
- Indeterminate (control): completion-role user instructions per op differ by +61 in tls:512:16384 (floor 94) and −44 in fwd:64:16384 (floor 151). Region (+70, floor 292) is not a control. [01a2d18d]
- Indeterminate: every other single role is within its floor. Outside it: changed TLS-send functions in tls (+56, floor 38, 6 of 7 rounds positive); send + allocator, loose, in tls (−244, 202), region (−515, 491) and fwd (−381, 147); send + allocator, strict, in region (−508, 377) and fwd (−387, 115); total sampled user in tls (−337, 273) and fwd (−513, 284). The region and fwd figures come from rounds the drop rule rejects. [01a2d18d]
- Control (A-vs-A): uring2 − uring total user instructions per op (hwc median) are +16, −119 and +23 in tls, region and fwd. No difference in median. [01a2d18d]
- Indeterminate: CPU per op (none, 4 rounds) differs between portable and portable-base by +251 ns in tls:512:16384 (floor 568 ns; positive in all four rounds, [+144, +615]), +1,222 ns in region:64:57344 (floor 4,870 ns) and +552 ns in fwd:64:16384 (floor 2,169 ns). [01a2d18d]
- Significant: CPU per op over uring in tls:512:16384 is +1,345 ns (2.5%) for portable and +896 ns (1.7%) for portable-base; the noise floor is 568 ns. Indeterminate in region (−798, −2,021 ns; floor 4,870 ns) and fwd (+6, −499 ns; floor 2,169 ns). [01a2d18d]
- Significant: L1d misses per op differ by −43.1 in region:64:57344 (floor 20.6) and −37.1 in fwd:64:16384 (floor 5.4); miss1, 4 rounds, every round negative. Indeterminate: +2.0 in tls, within 5.0. Not predicted. [01a2d18d]
- Significant: L1 dTLB misses per op differ by −5.3 in fwd:64:16384 (floor 4.1, every round negative). tls's −10.4 against a floor of 1.5 has one positive round; region's −5.7 is within 6.7. [01a2d18d]

**Predictions.**
- tls:512:16384, fall of 100–450: **held** (−371, outside the floor of 192). **The change is not refuted as a saving.**
- region:64:57344, fall of 50–300: **not resolved**. The region floor is 444, above 300, so by the registered rule part 1 is not resolved (not refuted). A fall smaller than the floor is not excluded; the sampled send role points to one (Inferred).
- fwd:64:16384, fall of 50–300: **not resolved** (−462 inside a floor of 578). The direction is the same in every hwc and miss1 round; the size is not resolved.
- CPU per op, no change resolved: **held** in all three cells.

**Worth merging: yes, for the TLS saving.** It removes a measured 371 user instructions per op in TLS sends (about a third of the portable driver's excess over io_uring there), and no allocator instructions are sampled in the fixed arm. Part 1's effect on total instructions is not resolved. No CPU-per-op change is resolved, in either direction. In tls:512:16384 portable used more CPU per op than portable-base in all four `none` rounds (+144 to +615 ns, median +251, 0.5%), inside the floor of 568 ns, so a cost of up to about 1.1% is not excluded; in the 20 rounds with perf running the difference was positive in 10. The floors in region and fwd are 5.7% and 5.6%. In fwd:64:16384's four `none` rounds throughput was lower by a median 3.4%, which the other modes do not repeat. This is not a CPU-per-op win.

## Differences from earlier measurements

- The lead's local count gave tls 16 KiB −395 [−656, −44] of about 35,400 instructions per op; the rig gives −371 of about 95,660. The falls agree; the totals count different things (the rig's per-op total covers every user instruction on the server guest's busy vCPUs, cipher included). Not explained further.
- RINGLINE-168's region:64:57344 hwc floor was 207; here it is 444 (different day and commits). **Open.**
- RINGLINE-206's fwd:64:16384 hwc floor was 829; here 578. Still too wide for changes of this size.
- Region and fwd rs rounds all fail the drop rule here (region 1.4–2.6% off-busy), as fwd did in RINGLINE-206; this run adds region to that list.

## Follow-up tasks

None filed. The off-busy share in rs runs and the sampled/counted shortfall in the low-rate cells (region, fwd) keep their role splits weak; a task that needs part 1 resolved would need a quieter or longer measurement there.
