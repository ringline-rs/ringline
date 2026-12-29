# Registered-region (fixed-buffer) sends under the copied-report fallback

- **Status:** closed. Keep the fallback's scope: fixed-buffer sends are not
  exempted.
- **Span:** Dec 2026 · RINGLINE-148 · spec 8874e462, analysis 44aedb9b, on
  c31a0cdb · SystemsLab context `01a2bd62-e1f6-7051-912b-55f7af7565cf`,
  experiment `01a2bd63-0da9-713a-6258-7aac54d2710e` · autobahn doc
  `experiments/ringline-148-registered-region-fallback-ab`

## Goal

The #842 fallback (ef2b03f2) moves a connection to copy sends after its first
`IORING_NOTIF_USAGE_ZC_COPIED` report. Its loopback A/B measured only plain
`SENDMSG_ZC` guard sends. This entry asks whether the fallback also pays for
registered-region sends (`IORING_RECVSEND_FIXED_BUF`). Those sends skip the
per-send page pin, so they might do better staying zero-copy.

Prediction, filed in the context before the run: the fallback wins. It is
refuted if fallback-off throughput is equal or better.

## What happened

The test is a bench-server echo on loopback in a `debian-13-6.12` guest
(Linux 6.12.116, 16 vCPUs).

- **Server:** 1 worker on CPU 0, `--echo-mode copy --registered-region
  --region-pages base`. The fixed-buffer probe reported `Enabled`.
- **Client:** bench-client on CPUs 2-15, 16 connections, depth 4, 8 s
  measured.
- **Knob:** `zero_copy_copied_fallback` on against off. bench-server
  hard-codes it off in region mode (`server.rs:1104`), so the payload patched
  that one line to read an environment variable.
- **Runs:** sizes 16 KiB, 64 KiB and a 2 KiB control, which is below
  `send_zc_threshold`. The arms are interleaved over 6 rounds, giving 12 runs
  per arm per size, with an A-vs-A pair of the on arm in each round.
- **Arm check:** the server counters match in all 72 runs. Off sends every
  reply fixed-buffer. On sends about 2 fixed-buffer sends per connection, then
  copies. The 2 KiB control makes no zero-copy sends in either arm.

## Outcome

The table gives medians and the per-round paired difference, with the noise
floor as the maximum per-round A-vs-A difference. The server worker was
saturated in every run.

| size | ops/s on vs off | server CPU ns/reply on vs off | A-vs-A floor (ops; CPU) |
|---|---|---|---|
| 16 KiB | +28.9% (144,928 vs 112,317) | -22.4% (6,905 vs 8,907) | 1.35%; 1.32% |
| 64 KiB | +7.6% (48,204 vs 45,073) | -7.1% (20,803 vs 22,292) | 4.95%; 5.12% |
| 2 KiB control | -0.02% | +0.06% | 1.36%; 1.27% |

> RINGLINE-158: the ops/s and CPU per reply are closed-loop `bench-client`
> counts, which until 0.7.0-alpha.340 could be off by up to 255 operations
> per connection over the measured window, in either direction (warmup
> operations counted, and a connection still waiting at the end losing its
> last ones). At 16 connections and 8 s
> (`experiments/ringline-148-region-fallback-ab.toml`) the bound is 255 × 16
> / (R × 8): 0.35–0.45% at 16 KiB, 1.06–1.13% at 64 KiB (48,204 and 45,073
> ops/s), under the 64 KiB floor of 4.95%. The 2 KiB rate is not recorded
> here. Not rerun.

The fallback wins at both subject sizes, beyond the floor. The control shows no
knob effect. A fixed-buffer zero-copy send that the kernel copies still costs a
notification completion per send. The copy path does not, and at 16 KiB it also
sends about one submission per two replies.

## Lessons / open questions

- The gain is much smaller than in the #842 microbench, which measured
  2.7-5.2x at 16 KiB and 1.7-1.8x at 64 KiB. That run was send-only, used plain
  `SENDMSG_ZC` and 64 KiB pool slots. Echo dilutes the send-path saving, and
  fixed-buffer sends already skip the pin. Neither cause is isolated.
- bench-server's region-mode default turns the fallback off, so loopback
  region benchmarks measure the slower path. RINGLINE-150 adds a flag for it.
