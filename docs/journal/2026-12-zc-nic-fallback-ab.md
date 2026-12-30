# Is zero-copy worth anything on a pipelining NIC connection?

- **Status:** closed — measured; default kept at 16 KiB, 64 KiB CPU lean sent to the owner
- **Span:** Dec 2026 · RINGLINE-163 · probe change, spec and report script in
  `experiments/zc-capture-probe.rs` / `experiments/zc-nic-fallback-ab.toml` /
  `experiments/zc-nic-fallback-report.py`, ringline at e9c98c60 ·
  SystemsLab context `01a2c275-db6c-70ea-e3cf-bb555508bc22`, experiment
  `01a2c276-5577-71cd-0f4c-15da30f0e912`
- **Doc:** autobahn `experiments/ringline-163-zc-nic-fallback-ab`

## Question

RINGLINE-156 (`2026-12-zc-nic-copied-cause.md`) found that on the two-guest
NIC rig at 16 KiB, about 70% of zero-copy notifications report
`IORING_NOTIF_USAGE_ZC_COPIED` when sends are pipelined as ringline does, and
the #842 fallback flagged every connection measured after 8–43 zero-copy
sends (257 on one). So with the default `zero_copy_copied_fallback(true)`,
every such connection soon sends copies. Does guarded-send throughput or CPU
per byte differ between the default (`on`) and `false` (`off`, zero-copy
kept), at 16384 and 65536 B?

## Prediction

Filed in the task and in the SystemsLab context description before the first
run: turning the fallback off is not better at 16 KiB — `off` throughput is
not higher and CPU per byte (probe-process CPU ns/GB, and whole-guest busy
CPU ns/GB from `/proc/stat`) is not lower than `on` by more than the noise
floor, because the kernel already reports about 70% of those sends copied
and each still costs a notification. The same at 64 KiB, with less
confidence. Refuted, per size, if `off` beats `on` on throughput or either
CPU metric by more than the floor.

## Method

`experiments/zc-capture-probe.rs` `send` mode (1 worker, 8 connections,
guard sends, up to 4 in flight per connection), extended with three optional
arguments: the fallback knob, a warmup, and the send-pool slot size. Over
the measured window (15 s runs, first 2 s left out) the probe prints one
WINDOW line: bytes sent, process CPU (`CLOCK_PROCESS_CPUTIME_ID`) and the
whole guest's `/proc/stat` cpu deltas. The slot is 66560 B (1024 slots) in
every arm, so one slot holds a whole message at both sizes — the flagged
fallback gathers a guard send only when one slot can take it.

Sink guest on hv02 (z1.c), sender on hv01 (z2.c), image debian-13-6.12, data
network over `bond0`, as RINGLINE-156; no capture runs. Loopback control in
the sending guest first (4 rounds at 16384: `on`, which copies from the
first notification on loopback, must beat `off` by more than the floor —
 #842 measured 2.7x+ for a send-only loopback bench), then 6 NIC rounds per
size, 4 runs per round alternating `on_a off off on_b` / `off on_a on_b off`.
Compared statistic: per-round mean(on_a,on_b) − mean(off,off), median and
range; floor = the largest per-round |on_a − on_b|. Per-run arm checks in
the spec's check step (`on`: `send_zc_copied=8`, gathers, no zero-copy send
after t=5; `off`: no gathers; both: `send_zc_enomem=0`, window within 500 ms
of 13 s with bytes sent). The analysis also requires each `on` connection's
`last_zc_ms` to be below 2000, the start of the window.

The copied-notification share in `off` is not recorded: ringline counts
`send_zc_copied` once per connection (with the fallback off too) and keeps
no per-notification counter, so the probe cannot read it without changing
ringline, which is out of scope here.

Both arms use ringline's default send slab (512 entries) and
`zero_copy_hold_cap` (16). In `off`, a send refused at the cap is retried by
the probe after a completion or a 50 µs sleep, and that CPU is counted in
`off`; the per-connection `refused` counts are reported with the result.

## Result

Experiment `01a2c276-5577-71cd-0f4c-15da30f0e912` (state `success`): 64
runs, every one passing the arm checks and the report's checks
(`python3 experiments/zc-nic-fallback-report.py sender/run.log`, exit 0).
The worst `on` connection's last zero-copy send came at 9 ms (loopback),
231 ms (NIC, 16 KiB) and 19 ms (NIC, 64 KiB), all before the window opened.
`send_zc_enomem` was 0 in every run.

**Control: passed.** Loopback at 16 KiB, 4 rounds: `on` was faster by
+0.678 GB/s median per-round difference (range +0.510 to +0.844), with a
floor of 0.166 GB/s; the arm medians were 1.783 GB/s (`on`) and 1.075 GB/s
(`off`), a ratio of 1.66. Process CPU per GB was 39% lower with `on` than
with `off` (−360 ms/GB, floor 48). The worker ran at 1.00 core in every
control run.

**NIC: mostly link-held.** 40 of the 48 NIC runs ran between 2.32 and
2.354 GB/s, the ceiling that ten earlier fallback-on runs reached
(2.32–2.35 GB/s, experiments 01a2bb24 and 01a2c002). Eight runs went above
it (2.44–3.96 GB/s): seven at 16 KiB (four `on`, three `off`, in 4 of the 6
rounds) and one at 64 KiB (`on`). At the ceiling the worker was not
CPU-bound: 0.72–0.90 core at 16 KiB, 0.60–0.73 (`on`) and 0.47–0.56 (`off`)
at 64 KiB; above it the worker reached up to 1.00 core. So throughput does
not separate the arms, and CPU per byte is what decides. Every `off` run on
the NIC hit the hold cap: 1.4–2.6 million refused sends per run.

Pre-stated statistic: 6 rounds per size, median of per-round mean(on) − mean(off),
floor = max per-round |on_a − on_b|:

| size | metric | median on − off | range | floor | claim |
|---|---|---|---|---|---|
| 16 KiB | GB/s | +0.004 | −0.388 to +0.374 | 0.796 | Indeterminate |
| 16 KiB | process ns/GB | +0.8 ms/GB (+0.3%) | −12.5 to +34.5 ms/GB | 68.3 ms/GB | Indeterminate |
| 16 KiB | guest busy ns/GB | +22.3 ms/GB (+5.4%) | −12.8 to +75.2 ms/GB | 172.9 ms/GB | Indeterminate |
| 64 KiB | GB/s | +0.003 | +0.002 to +0.808 | 1.606 | Indeterminate |
| 64 KiB | process ns/GB | +55.6 ms/GB (+21%) | +43.0 to +64.4 ms/GB | 61.1 ms/GB | Indeterminate |
| 64 KiB | guest busy ns/GB | +104.8 ms/GB (+27%) | +35.1 to +179.0 ms/GB | 140.7 ms/GB | Indeterminate |

(ms/GB means milliseconds of CPU per GB sent. A positive CPU difference
means `on` costs more; percentages are of `on`.)

At 16 KiB, |off1 − off2| exceeded the floor in round 4 for throughput
(1.375 GB/s) and in round 1 for process CPU (68.6 ms/GB). The rounds that
set the floors at both sizes each contain a run above the ceiling; at
64 KiB it is round 6, with `on_b` at 3.96 GB/s. In a post-hoc reading, not
pre-stated (`--max-thr 2.36`, which drops any round with a run above the
ceiling), 5 rounds remain at 64 KiB. There, `off` used 54.2 ms/GB less
process CPU than `on` (20% less; range 43.0 to 64.4; floor 16.9) and
110 ms/GB less guest CPU (28% less; floor 74.5). `off`'s own spread for
process CPU, |off1 − off2|, was up to 32.1 ms/GB, above that floor in 4 of
the 5 rounds but below the smallest per-round difference. Across all 24
runs at 64 KiB, every `off` run's process CPU per GB was below every `on`
run's (1.995–2.399 against 2.483–3.093 × 10⁸ ns/GB). That held even though
`off` was paying for its refusals. At 16 KiB only 2 rounds remain after the
filter, and process CPU stays within the floor.

**Conclusion.** The prediction is not refuted at 16 KiB: no difference
above the floor was measured, but the process-CPU floor there is 68 ms/GB
(22% of `on`), so a smaller gain or loss is not excluded. At 64 KiB the
pre-stated statistic is Indeterminate. The post-hoc reading points the
other way from the prediction: keeping zero-copy cost about 20% less
process CPU and 28% less guest CPU per byte at the same link-held rate.
**Recommendation to the owner:** keep the default (one
copied report flags the connection) at 16 KiB. At 64 KiB the measured lean
favours keeping zero-copy. This is the case the owner asked to see before
the one-report rule is revisited. Confirm it with a run that holds every
run under the ceiling, with a larger `send_slab_slots` in both arms, before
changing the default. Every result applies only to the default send slab and
hold cap, and to the 66560-byte slot used here. At the default 16448-byte
slot a 64 KiB guard send does not fit one slot and stays zero-copy with the
fallback on, so the 64 KiB result concerns only configurations with larger
slots.

That run is RINGLINE-169
([2026-12-zc-nic-64k-confirm.md](2026-12-zc-nic-64k-confirm.md)): paced
below the ceiling, with a 16384-entry send slab.

Not established: why the ceiling sits at 2.354 GB/s and why some runs pass
it. Bond member hashing of the 8 flows is a candidate that no run tested.

## Reopen if

The rig, kernel (guests run 6.12), NIC or driver changes in a way that
changes the copied-report rate RINGLINE-156 measured (~70% at 16 KiB), or
ringline's send path changes what a flagged connection does with guard
sends.
