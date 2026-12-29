# Why do NIC zero-copy sends report copied with no capture running?

- **Status:** closed. The prediction was refuted. The hardening choice it informs is the owner's, on RINGLINE-144, and is not made yet.
- **Span:** Dec 2026 · RINGLINE-156 · probe and spec in `experiments/zc-nic-copied-probe.rs` / `experiments/zc-nic-copied-cause.toml`, ringline at ea855d0f (the probe file was reformatted after the run: rustfmt, and one doc-comment paragraph rewrapped; its code is what ran, sha256 aa4cc499 before the reformat) ·
  SystemsLab context `01a2bfee-d9ac-7007-7da1-2f8262a32498`, experiment `01a2c002-f5ef-71ef-a0c7-d775e089e2f9` (a first experiment, `01a2bfee-fc1e-71fa-3871-571d097bf344`, was cancelled before it ran)
- **Doc:** autobahn `experiments/ringline-156-zc-nic-copied-cause` (per-run counts, method, result claims)

## Question

RINGLINE-146 (`2026-12-zc-capture-flagging.md`) found that the #842 fallback
flagged all 8 of ringline's NIC connections within about 10 ms with no capture
running, while a raw probe with one blocking send in flight reported no copied
notifications. This probe asked which submission is the first on a connection
to report `IORING_NOTIF_USAGE_ZC_COPIED`: (a) one whose main CQE was short, or a
resubmit after `-EAGAIN`; or (b) a full-result submission on a connection that
had neither, which would point at coalescing.

Prediction as filed: mostly (a). Refuted if, in the ringline-shaped arm R, more
than 1% of full-result submissions made before any short or `-EAGAIN` result on
their connection (`full_none`) report copied, with at least 1,000 of them.

## Method

Two Debian 13 guests (Linux 6.12) on hv01 and hv02, data network over `bond0`,
as RINGLINE-146. No capture in any arm. One ring set up as a ringline worker's
(`SINGLE_ISSUER`, `COOP_TASKRUN`, `DEFER_TASKRUN`, CQ 65536 on every run), 8
connections at a time in the fixed file table, 16 KiB sends, `MSG_DONTWAIT`,
`TCP_NODELAY`, report-usage on, one main send in flight per connection and the
next submitted on the main CQE, as ringline does. Arms: R (`SENDMSG_ZC`,
outstanding notifications not limited), R1 (the next send waits for the
previous notification), Z (`SEND_ZC`), B (`SO_SNDBUF=20000`), L (R on loopback).
Four short runs per arm (64 connections × 300 sends), interleaved in rotated
order, then one 10 s long run per arm, and a ringline `send` reference run
before and after.

## Result

All figures are from experiment `01a2c002-f5ef-71ef-a0c7-d775e089e2f9`,
`sender/run.log`. "First copied report" means the copied report with the lowest
submission sequence on the connection; the order in which notifications arrived
was not recorded.

- **R, short runs:** `full_none` 622 of 1,303 copied, 47.7% (per run 44.2%,
  51.8%, 47.8%, 47.7%). In the short runs, on all 256 connections the first
  copied report was a `full_none` submission, at sequence 1 (the second send)
  on 219 of them. In the long run it was `full_none` on 6 of 8 connections and
  `full_after_eagain` on 2, at sequences 14 to 35. Both tests of the prediction
  fail: the 1% rule and the first-category rule.
- **On the NIC, no submission that sent bytes with no notification outstanding
  reported copied:** 0 of 1,003,228 over R, R1, Z and B, short and long runs. R1, where
  none is ever outstanding at submit, shows this is not just the first send: 0
  copied of 76,800 in the short runs and 0 of 627,884 in its long run. An
  outstanding notification is necessary but not sufficient: in R's short runs,
  622 of 1,046 `full_none` submissions with one or more outstanding were copied
  (51–75% by outstanding count), and in B none of the 17,836
  `full_after_eagain` submissions with exactly one outstanding were (short
  runs). "Outstanding" counts notifications the probe had not yet received, not
  unacknowledged data.
- About 70% of all notifications in R report copied: 70.0–70.4% in each short
  run and 70.9% in the 10 s long run (1,031,379 of 1,454,127).
- Short-result submissions reported copied every time (R short runs: 2,870 of
  2,870; B short runs: 771 of 771). Resubmits after `-EAGAIN` almost never did
  (R short runs: 3 of 536; B short runs: 0 of 27,811). So candidate (a) holds
  for short results. But no connection in any arm or run had a short result
  before its first copied report, so short results do not explain the flagging.
  An `-EAGAIN` came before the first copied report on 11 connections (1 in Z's
  short runs, 7 in B's, 2 in R's long run, 1 in B's long run), whose first copy
  was `full_after_eagain`.
- Z (`SEND_ZC`) matches R. B had 496,770 short or `-EAGAIN` results over all 5
  runs (771 short and 27,811 `-EAGAIN` in the short runs), and `full_none` there
  was 53.9% copied (short runs, 522 of 969).
- Mean short-run throughput differs by 0.07 GB/s between R (1.05 GB/s) and R1
  (0.98 GB/s), within the noise floor of 1.71 GB/s (range over R's 4 runs,
  0.14–1.85). In the single long run per arm R1
  moved 1.03 GB/s and R 2.17 GB/s; with one run each there is no noise floor
  for that difference.
- Validity: L had every notification copied (all 5 runs). `enomem` was 0
  everywhere, every run exited 0, and both ringline reference runs had
  `send_zc_copied=8`. Over those 16 reference connections, ringline flagged
  each after 8–43 zero-copy sends (257 on one).

A likely mechanism is that a send appended while earlier data is still queued
gets merged into it, and the kernel reports that as a copy. This is inferred
from the outstanding-notification split; it does not explain why `-EAGAIN`
resubmits, and B's full sends with one outstanding, were not copied. Kernel
source was not read, and the fraction of bytes copied was not measured.

## Bearing on RINGLINE-144

The copied reports seen without a capture are not transient on this rig: with
ringline's send shape at 16 KiB about 70% of notifications report copied in
every short run and over the 10 s long run.

- **N-consecutive:** in the recorded first 64 submissions, all 32 sampled R
  short-run connections had 3 copied reports in a row (median by the 6th send,
  latest by the 52nd), 22 had 4, 9 had 5, 2 had 8 and none had 10. So N of 2 or
  3 would probably still flag early. N of 5 or more was mostly not reached in
  this window; later sends were not recorded individually.
- **Periodic retry** was not tested. A single retry on a flagged connection
  follows plain copied sends, so it would normally have no zero-copy
  notification outstanding. On the NIC, sends in that state never
  reported copied (on loopback, arm L, they always did), but no arm sent zero-copy behind copied sends. If the retry
  reported not copied, the connection would return to zero-copy and, by
  inference from arm R, be flagged again once it pipelines.
- **Accept-as-is** remains the worker's recommendation: N of 2 or 3 would
  probably still flag, N of 4 was reached on 22 of 32 sampled connections and N of 5 or more
  was mostly not reached within 64 sends, and
  periodic retry is untested. The choice is the owner's and is not made yet.

Whether zero-copy is worth anything on a NIC connection that pipelines sends is
a separate question, filed as its own experiment, RINGLINE-163.

## Reopen if

On a kernel other than 6.12, another NIC or driver, or another guest setup, the
ringline-shaped arm reports no copied notifications, or a copied fraction far
below 70%.
