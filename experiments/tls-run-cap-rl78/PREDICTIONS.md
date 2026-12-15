# RINGLINE-78 predictions, written before any arm

## Question

On the rack, with a server guest kernel where the fixed-buffer probe passes,
does coalesced-run cap 128 still cost worker time against cap 32 at 4 MiB
TLS replies?

RINGLINE-74 (`docs/journal/2026-12-tls-run-cap-default.md`) measured, cap
128 against 32 at 4 MiB:

- Rack, debian-13-7.1 server guest, where the probe fails (`Overcharged`)
  and zero-copy runs go out from plain iovecs: req/s -5.4% and worker
  Mcyc/req +5.7% at 2048 slots, -4.1% and +4.2% at 1024 slots; 37% and 45%
  of c128's runs copied after `ZeroCopyHeld` refusals; busy µs/req level.
- EC2 c8gn.8xlarge, 7.3.4 with the truesize patch, registered huge-page
  pool: +11.0% req/s and -10.0% worker Mcyc/req at 2048 slots, about 6% of
  checks refused; level at 1024 slots; busy level at 2048, +2.0% at 1024.

This run keeps the rack hardware, NIC, binary, scripts and client and
changes the server guest's kernel to one whose probe passes.

## What runs

- Binary and scripts: RINGLINE-74's, re-staged unchanged on this task's
  context from context `01a23e97-0c6d-7088-8562-f507969fc5ec`:
  `bins-rl74.tgz` (sha256 1ec4b77d2a61d8a4e79d27cb9da54cd5f5d69c63e08d7fe612ea8e1e842e4384;
  ringline 12c2e211, tag `ringline-74-run-cap`, cachebench-ringline with
  `tls-send-zc-limit`), `rack-rl74.tgz` (4bd1690c4a5d14d03403cc768cfa2a17a135ebb2edeffd8b2161e04d78019aaa;
  bakeoff `rl74` 786bdf3), `certs.tgz`
  (0f0fca0821520fd9c945611509dabfeb975959711b20ea6df90f95ca4e916b68).
- Spec: `arm.toml` here is RINGLINE-74's with one change: the server
  guest's image is the parameter `server_image`. The client guest stays on
  debian-13-7.1 in hv01.
- Server in a hv02 guest, TLS 1.3, memory tier, 4 workers, 128
  connections, one request in flight each, 90/10 GET/SET, keys = 4 GiB /
  value, aws-lc-rs, TLS zero-copy threshold 65536, registered pool
  requested, default `ZeroCopyHeld` limit.

### Gate (pilot), before the sweep

Two arms, c32 4 MiB 2048 slots (`arms.py --pilot`):

1. `debian-13-7.4-rc` (7.4.0-rc2) with a huge-page pool.
2. `debian-13-7.3-mainline` (kernel.org 7.3.4) with a base-page pool.
   RINGLINE-64's gate on this image passed base pages and refused huge
   pages (`01a25999-1186`).

An arm passes the gate when it ends `success`, its server.log has
`tls_send_zc_registered=true` and no `tls_send_zc_registered turned off`
line, and in its last counter line `tls_send_zc_fixed` equals
`tls_send_zc` and is above 0.

Image rule, fixed now: if arm 1 passes, the sweep runs on
`debian-13-7.4-rc` with huge pages (EC2 used a huge-page pool, and
RINGLINE-74 requested one). Otherwise, if arm 2 passes, it runs on
`debian-13-7.3-mainline` with base pages (the same kernel version as EC2,
without the truesize patch). If neither passes, no sweep runs and the
handoff says so. The pilot arms are not part of the results.

### Sweep

`arms.py --sweep IMAGE PAGES`: 8 cells, 4 reps, each rep shuffled on its
own (seed 78), 32 arms:

| value | slots | registered pool | cells |
|---|---|---|---|
| 4 MiB | 2048 | yes | c32, c32b, c128 |
| 4 MiB | 1024 | yes | c32, c32b, c128 |
| 4 MiB | 2048 | no (`exp_tls_zc_registered=0`) | u32, u128 |

`cN` is `RINGLINE_EXP_RUN_CAP=N`; `c32b` repeats c32 under another label,
the A-vs-A floor. `uN` is cap N on the same image with registration off,
so its zero-copy runs go out from plain iovecs as on 7.1: the u pair keeps
the kernel and changes only registration, and so separates registration
from the kernel inside this run. No 1 MiB control and no multiring cell:
the question is about 4 MiB, and RINGLINE-74 measured both on 7.1.

Every c arm is checked with the gate's test; every u arm must show
`tls_send_zc_registered=false` (or the turned-off line) and
`tls_send_zc_fixed=0` with `tls_send_zc` above 0. An arm that fails it is
invalid and is replaced by a rerun of the same cell; the result is not
reported until each cell has 4 valid arms.

Metrics, from RINGLINE-74's `analyze.py`: req/s and GET p99
(cachecannon), worker and IRQ-CPU Mcyc/req, busy µs/req (user plus system
on the worker and IRQ CPUs), sends/req (`tcp_packets{direction=transmit}`),
copied runs/req and their share of runs checked (`zcpool_refused`,
`zcpool_checked`). Medians over 4 reps with min-max.

Resolution test (RINGLINE-74's): a difference is resolved when it exceeds
the c32b/c32 floor for that metric and the c128 range overlaps neither the
c32 nor the c32b range.

## Prediction

The hypothesis from RINGLINE-74 is that the rack's loss at cap 128 comes
from zero-copy slots held longer when runs go out from unregistered
iovecs. If so, on a probe-passing guest c128's copied-run share falls
toward EC2's (about 6% at 2048 slots) and c128's worker Mcyc/req is level
with or below c32.

I expect that hypothesis to be refuted. On 7.1, c32 already copied 16% of
its runs at 4 MiB / 2048 slots against 0% on EC2, a difference that does
not depend on the cap, so I attribute most of the hold time to the
platform (when the NIC and the peer release the pages), not to how the
pages were pinned. Predicted, 4 MiB:

- 2048 slots: c128's copied share stays above 25% (7.1: 37%), c32's above
  10%. c128 costs more worker Mcyc/req than c32, by +2% to +6%, resolved
  against both cap-32 cells; req/s lower by about as much. Busy µs/req
  level (within the floor), as on 7.1.
- 1024 slots: the same direction, c128 +2% to +5% worker Mcyc/req,
  resolved; copied shares higher than at 2048 for both caps.
- IRQ-CPU Mcyc/req falls with c128 at both pool sizes, as on 7.1 (-8 to
  -10%).
- Sends/req as on 7.1: 2048 slots c32 about 8.5, c128 about 3.2; 1024
  slots c32 about 8.3, c128 about 4.4.
- GET p99: c128 median below c32's; I do not predict that it resolves.
- Registration off (u pair, 2048 slots): u128 against u32 within 2
  points of c128 against c32 in worker Mcyc/req, and copied shares within
  5 points of the registered cells'.
- Floor: c32b against c32 within 1% on req/s, worker Mcyc/req and busy
  µs/req (RINGLINE-74: at most 0.9%).

## What refutes it

- My prediction is refuted, and the registration hypothesis supported, if
  at 4 MiB / 2048 slots c128's worker Mcyc/req is not above c32's by a
  resolved margin (within the floor or below), or its copied share is at
  or below 15%.
- The registration hypothesis is refuted if c128's worker Mcyc/req is
  above both cap-32 cells by a resolved margin at 2048 slots.
- Registration, separated from the kernel: if c128 against c32 is level
  or cheaper while u128 against u32 costs worker Mcyc/req beyond the
  c32/c32b floor, registration explains the difference on this kernel. If
  both pairs cost about the same (within 2 points), registration does not.
  If neither pair costs (both level), the change from RINGLINE-74 comes
  from the kernel, not registration.
- Sends/req not as tabulated: something other than the cap splits runs,
  and the cells are not comparable to RINGLINE-74's.

## Decision rule, fixed now

A default cap that depends on fixed-buffer sends (128 when the registered
pool is in use, 32 otherwise) is recommended, as a follow-up task, only if
at both pool sizes c128 shows no resolved increase in worker Mcyc/req or
busy µs/req against c32 and c32b, and no resolved fall in req/s. The
1024-slot cells (ringline's default pool) decide on their own: if 2048
slots passes and 1024 fails, the default stays 32 for every registration.
Otherwise the default stays 32 for every registration.

## Second difference: the kernel

The sweep's kernel (7.4-rc2 or 7.3.4) differs from RINGLINE-74's 7.1. The
u pair keeps the kernel and turns registration off, so a difference
between the c and u pairs is registration, and a difference between the u
pair and RINGLINE-74's 7.1 cells (not interleaved, days apart) points to
the kernel. No 7.1 arm runs in this submission.

## Addendum, 2026-12-12: rerun on a 2-L3-group server guest

Written before any arm of the rerun.

The first sweep (context `01a26649-1445-7070-b8f4-43c3ec8eb3d2`,
`submitted-rl78.txt`) is superseded and not reported. Seven of its arms
ended `success`; from 2026-12-12 its server guests on hv02 had two L3
groups, `[[0, 2, 4, 6], [8, 10, 12, 14]]`, because hv02's resident guest
holds a third, and rack-rl74's server.sh refused the 3-group placement
(`need 3 L3 groups`; 01a26699-2551, 01a26699-247a). The rest were
cancelled, and so were two resubmits (01a268d5-94d6, 01a268d5-9818). Seven
arms out of 32, spread over cells, do not give 4 per cell.

What changes for the rerun, on the new context `ringline-78-run-cap-2l3`:

- Placement. `l3_groups=2`: the 4 workers on the first L3 group as before
  (expected `server 0,2,4,6`), housekeeping and the 3 NIC-queue IRQ CPUs
  sharing the second (expected `housekeeping 8, nic queues 10,12,14`).
  RINGLINE-74 and the first sweep had housekeeping and the NIC queues on
  separate L3 groups, with 4 IRQ CPUs.
- Rack scripts: `rack-rl78-2l3.tgz` (sha256
  b17cad40fd212e2418ffe7ecc97e6b66861b4b2d47fe6e30b3ba00378c23e858), which
  is bakeoff `rl78` 6ad346a: rl74 786bdf3 plus only the `L3_GROUPS`
  placement of bakeoff 6610251 (server.sh). Bakeoff main's `rack-45.tgz`
  (6610251) is not used: it no longer passes `RINGLINE_EXP_RUN_CAP` to the
  server, so every c128 arm would run at cap 32.
- `bins-rl74.tgz` and `certs.tgz` re-staged unchanged (same sha256 as
  above). Image `debian-13-7.3-mainline`, base pages, as the pilot chose.
- check.py also requires every `exp_run_cap=` in setup.log to equal the
  label's cap and, with `--l3-groups 2`, the `placement: L3_GROUPS=2` line.
  An arm that fails is INVALID and its cell is rerun.
- One gate arm before the sweep: c32, 4 MiB, 2048 slots. It must show the
  placement above, the `L3_GROUPS=2` line, `exp_run_cap=32`, and pass
  check.py; otherwise no sweep is submitted.

Comparability. Worker Mcyc/req and the worker CPUs' placement are as in
RINGLINE-74, so worker figures compare with its 7.1 cells (with the kernel
as a second difference, above). IRQ-CPU Mcyc/req and busy µs/req do not
compare directly: the rerun has 3 IRQ CPUs, not 4, sharing an L3 group
with housekeeping. Within the rerun all arms share the placement, so the
c/u comparisons are unaffected.

The prediction, the refutations and the decision rule above are
unchanged.
