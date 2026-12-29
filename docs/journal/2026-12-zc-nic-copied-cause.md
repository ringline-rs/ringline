# Why do NIC zero-copy sends report copied with no capture running?

- **Status:** closed. The prediction was refuted. The hardening choice it informs is recorded on RINGLINE-144.
- **Span:** Dec 2026 · RINGLINE-156 · probe and spec in `experiments/zc-nic-copied-probe.rs` / `experiments/zc-nic-copied-cause.toml`, ringline at ea855d0f ·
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

- **R:** `full_none` 622 of 1,303 copied, 47.7% (per run 44.2%, 51.8%, 47.8%,
  47.7%). On all 256 connections the first copied report was a `full_none`
  submission, at sequence 1 (the second send) on 219 of them. Both tests of
  the prediction fail: the 1% rule and the first-category rule.
- **What predicts a copy is an earlier notification outstanding at submit.**
  In R, `full_none` submissions made with none outstanding: 0 of 257 copied;
  with one or more outstanding: 622 of 1,046. R1, where none is ever
  outstanding at submit, had 0 copied of 76,800 in the short runs and 0 of
  627,884 in its long run.
- About 70% of all notifications in R report copied, in every short run and in
  the 10 s long run (1,031,379 of 1,454,127). The condition persists for the
  life of the connection. It is not a burst at the start.
- Short-result submissions report copied every time (2,870 of 2,870 in R, 771
  of 771 in B). Resubmits after `-EAGAIN` almost never do (3 of 536 in R, 0 of
  27,811 in B). So candidate (a) holds for short results. But short results
  come after the first copy on every connection, so they do not explain the
  flagging.
- Z (`SEND_ZC`) matches R. B had 496,770 short or `-EAGAIN` results, and
  `full_none` there was 54% copied.
- Validity: L had every notification copied (all 5 runs). `enomem` was 0
  everywhere, every run exited 0, and both ringline reference runs had
  `send_zc_copied=8`.

The likely mechanism is that a send appended while the previous send's data is
still queued gets merged into the skb that holds it, and the kernel reports that
as a copy. This is inferred from the outstanding-notification split. Kernel
source was not read, and the fraction of bytes copied was not measured.

## Bearing on RINGLINE-144

The copied reports seen without a capture are not transient. With ringline's
send shape on this NIC they recur at about 70% for as long as the connection
pipelines sends. N-consecutive and periodic-retry hardening would both flag
again within a few sends. This is inferred: neither rule was run. Neither
preserves zero-copy here, so the recommendation is to accept the one-report rule
and document it. Whether zero-copy is worth anything on a NIC connection that
pipelines sends is a separate question, filed as its own experiment, RINGLINE-163.

## Reopen if

A kernel other than 6.12, another NIC or driver, or another guest setup shows
`full_none` with notifications outstanding at submit reporting not copied.
