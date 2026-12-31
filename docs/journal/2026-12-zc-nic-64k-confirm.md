# Does keeping zero-copy cost less CPU at 64 KiB on a NIC, below the link's limit?

- **Status:** closed — measured at 64 KiB; 32 KiB not measured (preflight
  failed); default kept, size-dependent rule goes to the owner as a proposal
- **Span:** Dec 2026 · RINGLINE-169 · probe change, spec and report script in
  `experiments/zc-capture-probe.rs` / `experiments/zc-nic-64k-confirm.toml` /
  `experiments/zc-nic-64k-confirm-report.py` · SystemsLab context
  `01a2c43d-e83d-706f-e62e-eceb3992f6fe`, experiments
  `01a2c43e-0141-715e-663d-e57ebab598d8` (preflight failed, no A/B result) and
  `01a2c4e5-ea52-7119-b269-b11b38c35952` (the result)
- **Doc:** autobahn `experiments/ringline-169-zc-nic-64k-confirm`
- **Follows:** [2026-12-zc-nic-fallback-ab.md](2026-12-zc-nic-fallback-ab.md)
  (RINGLINE-163)
- **Followed by:** [2026-12-zc-nic-size-sweep.md](2026-12-zc-nic-size-sweep.md)
  (RINGLINE-192: 16 to 64 KiB with the hold cap off)

## Question

RINGLINE-163 found, post hoc, that at 64 KiB
`zero_copy_copied_fallback(false)` (`off`, zero-copy kept) used about 20% less
process CPU per GB than the default `true` (`on`), with 23 of the 24 runs at
64 KiB held by the link at about 2.35 GB/s, one run above that ceiling
inflating the floor, and `off` refused about 2 million sends per run at the
hold cap. With the send rate held below the link's limit and a send slab large
enough that no zero-copy send is refused, does `off` use less CPU per byte
than `on` at 64 KiB, and at 32 KiB?

All of this concerns a 66560-byte send-pool slot. The fallback acts on a
plaintext guard send only when one slot can take it, so at the default
16448-byte `send_copy_slot_size` 32 KiB and 64 KiB guard sends stay
zero-copy with the fallback on, and neither arm here describes the default
configuration at those sizes.

## Prediction

Written in the SystemsLab context's description before the first run: at
64 KiB `off` uses at least 10% less process CPU per GB than `on`, by more
than the noise floor; at 32 KiB the difference has the same sign and is
smaller, with less confidence. Refuted at 64 KiB if the difference is within
the floor or `on` uses less. A run off the target rate (outside 0.99–1.005 of
1.8 GB/s over the window) is rejected by the report and its round is not
used; at least 6 usable rounds per size are needed. Before the second
submission the description added the per-size preflight gate (a size whose
preflight fails is skipped and reported Indeterminate, not measured).

## Method

`experiments/zc-capture-probe.rs` `send` mode, as RINGLINE-163 (1 worker,
8 connections, guard sends, up to 4 in flight per connection, one binary for
every arm), with three new trailing arguments: RATE (a shared token budget
over all connections, from 1 s into the run), SLAB (`send_slab_slots`) and
STATADDR (reads the receiving guest's `/proc/stat` from the sink over the
data link, just after the sending guest's own reading, at both ends of the
window). Settings: rate 1.8 GB/s, slot 66560 B, slab 65535 entries (the
largest `send_slab_slots` accepts), hold cap 16 (default). Runs of 15 s, the
first 2 s not counted.

Sink guest on hv02, sending guest on hv01, image `debian-13-6.12`, data over
`bond0`, no packet capture.

- Loopback control in the sending guest: 16 KiB, unpaced, 4 rounds.
- Preflight: one 6 s paced NIC run per arm and size; a size passes if both
  arms hold the rate and `off` has no refusals and its peak held guards are at
  most a quarter of the slab.
- NIC: 8 rounds per passed size, positions alternating `on_a off off on_b`
  and `off on_a on_b off`.
- Statistic: per-round mean(on_a, on_b) − mean(off1, off2), median and range.
  Floor: the largest per-round |on_a − on_b|.

The first experiment used a 16384-entry slab; its 32 KiB `off` preflight was
refused 21,864 sends with a peak of 8,247 held guards, and the gate at that
time stopped the whole experiment. The second (the spare) raised the slab to
65535 and applied the gate per size.

## Result

Experiment `01a2c4e5-ea52-7119-b269-b11b38c35952`, state `failure` (the sender
job reports failure because one size was skipped). Every remaining run is
present: `ALLDONE`, `PREFLIGHT PASSED sizes= 65536`, the 4 preflight runs, the
control's 16 runs and the 32 runs at 64 KiB, 52 runs in all. `python3 -I
experiments/zc-nic-64k-confirm-report.py run.log` exits 1, only for
`INCOMPLETE: nic size=32768: no runs`.

**32 KiB: not measured.** Its preflight failed:

```
PREFLIGHT size=32768 label=on rc=0 ratio=1.00011 refused=0 peak_held_guards=109 wpace_lost_ms=0 send_zc_copied=8 gathered=387069
PREFLIGHT size=32768 label=off rc=0 ratio=0.99786 refused=2261 peak_held_guards=32846 wpace_lost_ms=9 send_zc_copied=8 gathered=0
```

That `off` run (rate 0.99786 of target, inside the band) was rejected for its
2,261 refusals; its peak of 32,846 held guards passed half the 65535-entry
slab. At 32 KiB and 1.8 GB/s, `off` filled more than half of this slab with
zero-copy entries awaiting notification, which is where `zero_copy_hold_cap`
(16) starts to refuse sends.

**Control: passed.** `on` was faster over loopback by +0.733 GB/s median
(+37% of `on`; range +0.649 to +0.849), floor 0.296 GB/s, 4 rounds.

**64 KiB, 8 rounds (16 runs per arm), no run rejected:**

| metric | median on − off | range | floor | claim |
|---|---|---|---|---|
| throughput | −0.00002 GB/s | −0.00045 to +0.00006 | 0.0010 GB/s | Indeterminate |
| process CPU | +71.7 ms/GB (+17.6% of `on`) | +52.2 to +111.4 | 31.4 ms/GB | Significant, `off` lower |
| sending guest busy CPU | +92.2 ms/GB (+21.4%) | +63.7 to +111.1 | 89.75 ms/GB | Significant, `off` lower (marginal: 4 of 8 rounds below the floor) |
| receiving guest busy CPU | +59.0 ms/GB (+6.5%) | −9.0 to +79.9 | 319.2 ms/GB | Indeterminate |

Per arm: `on` 0.99961–1.00017 of target, `wpace_lost_ms` 0–6, peak held
guards 59–108, 0 refusals, 0.70–0.78 core, process CPU median 405 ms/GB;
`off` 1.00008–1.00017 of target, `wpace_lost_ms` 0, peak held guards
708–2,991, 0 refusals, 0.52–0.67 core, process CPU median 335 ms/GB. Every
`off` run used less process CPU per GB (at most 371 ms/GB) than every `on`
run (at least 391). The prediction at 64 KiB held.

Inferred: the pacer sleeps when the shared budget is spent, and its
wake-ups cost CPU. Their number can differ by arm and was not recorded. A
model, not a measurement, puts the extra wake-ups on `off`; if it is right,
the measured saving is net of that cost.

Compared with RINGLINE-163 (512-entry slab, unpaced at about 2.35 GB/s,
2 million refusals per `off` run): same direction, similar size (about 20%
there, 17.6% here). The absolute CPU per GB is higher here in both arms, at
the lower rate; the settings differ, so only direction and rough size
compare.

**Recommendation to the owner:** keep the default. With a send-pool slot large
enough to hold a 64 KiB guard send (66560 B here), a size-dependent rule (keep
zero-copy for guard sends of 64 KiB and up) would save about 18% of process
CPU per byte on this NIC rig at 1.8 GB/s, at the cost of holding up to about
3,000 slab entries (this probe's 8 connections on one worker) against at most
108 with the fallback on. The default `send_slab_slots` is 512. To keep a peak
of 2,991 entries within half the slab, so that `zero_copy_hold_cap` refuses
nothing, takes about 6,000 entries; with 512, RINGLINE-163's `off` runs at 64
KiB were refused about 1.9 million sends each. Only 64 KiB was measured: "and
up" is an extrapolation, and where between 16 and 64 KiB the saving starts is
not known. A runtime that serves only NIC connections with such slots can
already set `zero_copy_copied_fallback(false)`. At the default 16448-byte slot
nothing changes: 64 KiB guard sends already stay zero-copy. The rule must not
apply over loopback, where `on` ran at 1.63 times `off` in this control (arm
medians, 16 KiB) and #842 measured 1.7–1.8 times at 64 KiB: ringline would
need to tell a NIC connection from a loopback one, which it does not do today
(inferred: the peer address at connect or accept time is one source; not
tried). 32 KiB is open.

Scope: 66560-byte slot, 65535-entry slab, hold cap 16, 1.8 GB/s, 1 worker,
8 connections, guests on hv01/hv02 with kernel 6.12.

## Reopen if

The owner wants a size-dependent rule: 32 KiB needs a run with a smaller
in-flight depth, a lower rate or a larger `zero_copy_hold_cap`, since a
65535-entry slab is the most `send_slab_slots` allows. Also if the rig, kernel
or NIC changes the copied-report rate RINGLINE-156 measured.