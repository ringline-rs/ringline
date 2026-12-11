# TLS coalesced-run cap: the default, 32 against 128, after RINGLINE-72

- **Status:** open. Rack arms submitted; EC2 arms wait for the owner's
  approval of the cost.
- **Span:** Dec 2026 · RINGLINE-74 · experiment build 12c2e211 (main
  15737623, 0.7.0-alpha.273, plus RINGLINE-71's run cap 43bcce46) ·
  SystemsLab contexts `01a23e97-0c6d-7088-8562-f507969fc5ec` (cachebench
  arms labelled `rl74`), `01a262f1-18d0-7049-a2a9-f76becce1c81` (io_uring
  gate)

## Goal

ringline merges at most 32 send-pool slots into one send, the coalesced-run
cap. RINGLINE-71 ([2026-12-tls-coalesced-run-cap.md](2026-12-tls-coalesced-run-cap.md))
measured cap 128 against 32 on large TLS replies: +1.7% req/s at 1 MiB on
the rack, up to 12% more worker cycles per request at 4 MiB on the rack
(`ZeroCopyHeld` refuses a long run whole and a refused run goes out
copying), and +3.2 to +3.9% req/s at 1 MiB on EC2 in one run per arm. Since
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
  split-send truncate on close, away from the run building. `RINGLINE_EXP_RUN_CAP` unset gives cap 32, main's bound.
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

## Results

Pending.

## EC2 (not run; waits for the owner's approval)

The same 13 cells on BAKEOFF-24's setup: c8gn.8xlarge, kernel 7.3.4, 4
workers, 128 connections, TLS, memory tier, threshold 65536, registered
pool (the probe passes on 7.3.4), aws-lc-rs for ringline, 4 interleaved
reps, `PROFILE=0`, 52 arms. bakeoff's `rack/ec2-arm.jsonnet` already takes
`exp_run_cap`; the build is `bins-rl74` from 12c2e211 for aarch64.
Prediction (in `PREDICTIONS.md`): refusals stay under 0.1% of runs on the
registered pool, so c128 lowers worker cycles against c32 by about 3% at
1 MiB and by at least as much at 4 MiB; refuted if c128 does not lower them
beyond the EC2 floor at 4 MiB, 2048 slots.
