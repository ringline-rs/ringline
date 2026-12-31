# From which send size does keeping zero-copy cost less CPU on a NIC?

- **Status:** closed — prediction refuted; default kept
- **Span:** Dec 2026 · RINGLINE-192 · probe change, spec and report script in
  `experiments/zc-capture-probe.rs` / `experiments/zc-nic-size-sweep.toml` /
  `experiments/zc-nic-64k-confirm-report.py` · SystemsLab context
  `01a2c7ef-7a5d-7052-8e67-ef053493d43d`, experiment
  `01a2c820-e922-71fa-c852-13aaa80d70e2` (the first submission,
  `01a2c7ef-9e3b-710c-f3d8-1f49d2919254`, was cancelled while queued and ran
  on no host)
- **Doc:** autobahn `experiments/ringline-192-zc-nic-size-sweep`
- **Follows:** [2026-12-zc-nic-64k-confirm.md](2026-12-zc-nic-64k-confirm.md)
  (RINGLINE-169)

## Question

RINGLINE-169 measured, at 64 KiB only, that `zero_copy_copied_fallback(false)`
(`off`, zero-copy kept) used 17.6% less process CPU per GB than the default
`true` (`on`) on the two-guest NIC rig, paced at 1.8 GB/s. 32 KiB was not
measured: its `off` preflight held 32,846 guards awaiting notification, just
over half the 65535-entry slab, where `zero_copy_hold_cap` begins to refuse.
The owner asked for one more experiment before deciding on a size rule:
held below the link's limit and with no send refused, at which of 16, 32, 48
and 64 KiB does `off` use less process CPU per byte than `on`?

All of this concerns a 66560-byte send-pool slot. The fallback acts on a
plaintext guard send only when one slot can take it. At the default
16448-byte `send_copy_slot_size`, 32 to 64 KiB guard sends stay zero-copy with
the fallback on, so the result does not change anything there for them. A
16 KiB guard send (16384 bytes) fits the default slot, so the fallback acts on
it at the default slot too, but the 16 KiB row was measured at the 66560-byte
slot with this experiment's slab and hold cap, not at the defaults.

## Prediction

Written in the SystemsLab context's description before the submission (the
lead's): `off` saves at 64 KiB (as before) and at 48 KiB, each by more than the
noise floor, and the saving in percent falls with size. At 16 KiB there is no
saving beyond the floor, or `on` uses less. 32 KiB: a smaller saving than at
48 KiB, with low confidence. Refuted if 64 KiB no longer shows a saving beyond
its floor, or if the saving does not fall with size ("falls with size": the
median saving in percent of `on` is lower at each smaller measured size than
at the next larger one).

## Method

`experiments/zc-capture-probe.rs` `send` mode as RINGLINE-169 (1 worker,
8 connections, guard sends, up to 4 in flight per connection, one binary for
every arm), with one new argument, HOLDCAP (`zero_copy_hold_cap`), and new
window counts: the pacer's sleeps, idle sleeps, the process's context
switches, and the peak held guards and refusals from t=2 s on
(`peak_held_win`, `refused_win`). The pacer now starts 500 ms into each run
(was 1 s; `on` flagged its connections by 39 ms in RINGLINE-169), so the
unpaced start is shorter, and it lies before the window.

- Slot 66560 B, slab 65535 entries (the largest `send_slab_slots` accepts),
  hold cap off (`usize::MAX`). The cap refuses a guard send only once the slab
  is over half used and the connection holds `cap` entries; with 8
  connections any cap up to about 4,096 refuses from just over half the slab.
  With the cap off a send is refused only when the slab is full, at 65,535
  held entries, the most any cap allows.
- Rate: one rate for every size and arm, from the ladder 1.8, 1.2, 0.8 GB/s.
  At each rung, highest first, one 15 s preflight run per arm and size (as
  long as the full runs); a size passes when both runs hold the rung's rate
  within 0.99–1.005, have no refusals from t=2 s on, and peak at most half of
  65,535 held guards from t=2 s on. The first rung where every size passes is
  used. If there is none: drop 16 KiB and use the highest rung where 32, 48
  and 64 KiB passed; else drop 32 KiB too and use the highest rung where 48
  and 64 KiB passed; else the preflight failed and nothing more runs.
- Loopback control in the sending guest: 16 KiB, unpaced, default slab and
  hold cap, 4 rounds.
- NIC: 8 rounds, the sizes interleaved in each round with their order rotated
  by one per round, positions alternating `on_a off off on_b` and `off on_a
  on_b off`. Runs of 15 s, the first 2 s not counted. A run off the rate or
  with a refusal in `off` after t=2 s is rejected and its round not used for
  that size; at least 6 usable rounds per size.
- Statistic: per-round mean(on_a, on_b) − mean(off1, off2), median and range.
  Floor: the largest per-round |on_a − on_b| for that size.

Sink guest on hv02, sending guest on hv01, image `debian-13-6.12`, data over
`bond0`, no packet capture.

The first version of this method was sent back by the method review before
any run, and its submission (`01a2c7ef-9e3b-710c-f3d8-1f49d2919254`) was
cancelled while queued. Its gate counted held guards and refusals over the
whole run, including the unpaced first second, so a size that passed the
limit there would have failed every rung alike; its preflight runs were 6 s,
shorter than the full runs, and RINGLINE-169's 64 KiB `off` peaks were
higher in its full runs than in its preflight (1,027 in the preflight, up to
2,991 in the full runs; only peaks were measured); and it could drop only
16 KiB. The corrected rules were written into the context description before
the second submission.

Expected time: about 15.4 s per run, 152 to 168 runs (39 to 43 min), about
41 to 46 min per host, 1.4 to 1.55 host-hours over both.

## Result

Experiment `01a2c820-e922-71fa-c852-13aaa80d70e2`: `success`, 160 runs (16
preflight, 16 control, 128 NIC), none rejected. The log spans 21:55–22:37 UTC
on both hosts, about 1.4 host-hours. The report
(`python3 experiments/zc-nic-64k-confirm-report.py --spec
experiments/zc-nic-size-sweep.toml run.log`) exited 0. The full numbers are in
the autobahn doc `experiments/ringline-192-zc-nic-size-sweep`.

Every NIC result below holds for slot 66560 B, slab 65535, hold cap off,
1.2 GB/s, 1 worker, 8 connections, and 8 rounds × 4 runs per size:

- **Ladder:** 1.8 GB/s failed at 16 KiB, where `off` held up to 51,566 guards
  in the window, more than half the slab. 1.2 GB/s passed for every size, so
  no size was dropped.
- **Control** (loopback, 16 KiB, unpaced, slot 66560 B, default slab 512 and
  hold cap 16, 4 rounds): passed. `off` used 400.5 ms/GB (70.8%) more process
  CPU than `on`, floor 27.6, and `on` ran at 1.71 times `off`.
- **Process CPU per GB, NIC** (median of the per-round on − off; positive means
  `off` used less):

  | size | diff | % of on | floor | claim |
  |---|---|---|---|---|
  | 64 KiB | +30.3 ms/GB | 7.2% | 38.4 | Indeterminate |
  | 48 KiB | +48.2 | 10.2% | 19.7 | Significant |
  | 32 KiB | +59.1 | 9.7% | 11.8 | Significant |
  | 16 KiB | +28.6 | 3.8% | 12.4 | Significant |

  At 64 KiB all 8 per-round diffs were positive, but the median is within the
  floor.
- **Sending-guest CPU:** Significant in `off`'s favour at every size.
  Receiving-guest CPU and throughput: Indeterminate at every size.
- **Pacer wake-ups per GB:** Indeterminate at every size. Voluntary context
  switches per GB are higher in `off` at 64, 48 and 16 KiB. The pacer's share
  of the CPU difference is not known.
- **Refusals:** no `off` run was refused in the window, and no window peak
  passed 32,767. The peaks were up to 954, 6,224, 25,605 and 3,325 held guards
  for 64, 48, 32 and 16 KiB. Before the window
  (t=2 s), most likely in the unpaced first 500 ms, 14 of 16 16 KiB `off` runs
  filled the slab (65,536), with up to 491 refusals. In most `off` runs the
  held level stays flat (at most 24 at any 1 s tick in the window). Two 48 KiB
  `off` runs (rounds 4 and 5) held hundreds to 2,271 guards at every tick,
  took about 20% fewer pacer sleeps and used the least process CPU at that
  size; one of them was still at its highest tick at t=14.
- **Prediction: refuted.** P1 failed (64 KiB is Indeterminate), and so did P3:
  the 64→48 KiB step reverses by 3.0 points, which is within the two floors
  (13.3 points), so it is noise. Only the 32→16 KiB step exceeds its floors,
  where the saving falls.
- **Differs from RINGLINE-169:** that experiment measured a 64 KiB saving of
  71.7 ms/GB (17.6%) at 1.8 GB/s with a hold cap of 16. Here it is
  30.3 ms/GB (7.2%) at 1.2 GB/s with the cap off. The cause is open: rate,
  cap and pacer start all differ.

**Recommendation: keep the default.** The 4–10% process CPU saving at 16 to
48 KiB needs a slab of thousands to tens of thousands of entries. The default
is 512 with a cap of 16, and an unpaced start fills even 65,535 at 16 KiB.
ringline cannot tell a NIC connection from loopback, and over loopback `off`
costs 71% more CPU. At the default 16448-byte slot, 32 to 64 KiB guard sends
stay zero-copy anyway. A 16 KiB guard send fits that slot, so the fallback
does act on it there, but the 16 KiB row was measured with a 65535 slab and
the cap off, not the defaults.
