# RINGLINE-74 predictions, written before any arm

## What runs

Rack cachebench arms (`arm.toml` here is bakeoff `rl74`'s `rack/arm.toml`,
staged as `rack-rl74.tgz`): server in a hv02 guest (debian-13-7.1),
cachecannon in a hv01 guest. TLS 1.3, memory tier, 4 workers, 128
connections, one request in flight each, 90/10 GET/SET, keys = 4 GiB /
value, TLS zero-copy threshold 65536, the registered pool on huge pages
requested (the 7.1 guest fails the fixed-buffer probe, so zero-copy runs go
out from plain iovecs, as in RINGLINE-71 and RINGLINE-75), the default
`ZeroCopyHeld` limit.

One build for every arm, `bins-rl74.tgz`, from bakeoff `rl74` (786bdf3, on
bakeoff main 1d67d3e) with ringline 12c2e211: main 15737623 (RINGLINE-72
merged, 0.7.0-alpha.273) plus RINGLINE-71's run cap (43bcce46,
cherry-picked without conflicts). cachebench-ringline is built with
`tls-send-zc-limit`. ringline arms run aws-lc-rs (`--tls-provider
aws-lc-rs`, main's default provider since RINGLINE-73). multiring has no
provider choice and uses *ring* (`rustls-ring`), so ringline against
multiring differs in provider as well as runtime.

Cells, 4 reps, each rep shuffled on its own (seed 74), 52 arms:

| value | slots | cells |
|---|---|---|
| 1 MiB | 2048 | c32, c32b, c128, mr, mrb |
| 4 MiB | 2048 | c32, c32b, c128, mr, mrb |
| 4 MiB | 1024 | c32, c32b, c128 |

`cN` is ringline at `RINGLINE_EXP_RUN_CAP=N`; `c32b` is cap 32 again (the
ringline A-vs-A floor); `mr` and `mrb` are multiring twice (its floor).
`send_slots` does not apply to multiring.

## What RINGLINE-72 changes, from the code

RINGLINE-72 splits a bounded send whose cost exceeds P / 4 slots into
pieces of at most P / 16 slots. cachebench sends each reply with one
`send_backpressured`. A 4 MiB TLS reply costs about 257 slots:

- At 2048 slots (P / 4 = 512) it is not split, and neither is a 1 MiB
  reply. The 2048-slot cells run the same send path as RINGLINE-71 apart
  from the provider.
- At 1024 slots (P / 4 = 256) a 4 MiB reply is split into pieces of 64
  slots. That is ringline's default pool, and it is the only cell where
  RINGLINE-72 can change the 4 MiB result. A 64-slot piece is itself
  longer than 32 slots, so cap 32 still splits each piece into two runs;
  cap 128 can take a whole piece, or more than one if the next piece is
  queued when the run is built.

## Predictions

Sends per request (rezolus `tcp_packets{direction=transmit}` per request):

- 1 MiB: c32 2.80, c128 1.00, each plus resends after short sends (RINGLINE-71
  measured 2.805 and 1.001).
- 4 MiB, 2048 slots: c32 about 8.4, c128 about 3.2 (RINGLINE-71: 8.42 and
  3.24).
- 4 MiB, 1024 slots: c32 at least 8.2 (each 64-slot piece is two runs);
  c128 between 3.2 and 4.6 (one run per piece is 4.6 per GET reply, 0.9 x
  5 + 0.1; runs that span pieces lower it).

Worker cycles per request and req/s:

1. 1 MiB, 2048 slots: RINGLINE-71 measured c128 at -1.6% worker cycles and
   +1.7% req/s against c32 with *ring*. With aws-lc-rs, c32 already sends
   0.069 runs per request copying (RINGLINE-75) against 0.007 with ring, and
   a refused 65-slot run copies twice the bytes of a refused 32-slot run.
   Predicted: c128 between -3% and +1% worker cycles against c32, a smaller
   gain than with ring, and more copied bytes per request at c128 (copied
   runs per request times slots per run). Copied runs per request at c128
   at least c32's.
2. 4 MiB, 2048 slots: RINGLINE-71 replicates. c128 costs more worker
   cycles than c32, by at least 3% (RINGLINE-71: +5.1% with ring), with
   more runs sent copying in share, and req/s lower by about as much.
3. 4 MiB, 1024 slots: the limit admits a run while
   `(held + run) * 2 <= 1024`, so a 128-slot run needs at most 384 slots
   held and a 32-slot run 480. Refusals are more frequent than at 2048 for
   both caps. Predicted: c128 costs more worker cycles than c32 here too,
   by at least as much as at 2048 slots.
4. GET p99 at 4 MiB falls with cap 128 (RINGLINE-71: 267-280 ms to 247 ms at
   c128, halved only at c256 and above). Not predicted at 1 MiB.
5. IRQ-CPU cycles per request fall with cap 128 at both sizes (RINGLINE-71:
   1.64 to 1.56 M at 1 MiB, 6.63 to 5.88 M at 4 MiB).

Floors:

- ringline c32 against c32b: within 1.5% on req/s and worker cycles per
  request (RINGLINE-71's spreads: 1.4% and 1.3%).
- multiring mr against mrb: not predicted; measuring it is one of the
  goals. ringline's floor and multiring's are reported side by side.

multiring: no prediction for the rack. RINGLINE-71 had no rack multiring
cell at these sizes; on EC2 at 1 MiB (BAKEOFF-24, one run per arm) cap 128
was within 0.5% of multiring in req/s and worker cycles.

## What refutes each

- 1: c128 lowers worker cycles by more than 3% against c32 (the copy cost
  from aws-lc-rs's refusal rate is smaller than predicted), or raises them
  beyond the floor.
- 2: c128 within the floor of c32 at 4 MiB, 2048 slots, or below it.
- 3: c128 within the floor of c32 at 1024 slots, or below it: the split
  pieces stop whole-run refusals from costing more at a longer cap.
- Sends per request not as tabulated: something else splits runs.

## Decision rule for the default cap

Recommend raising the default to 128 only if c128 lowers worker cycles per
request beyond the ringline floor at 1 MiB and costs no more than the floor
at 4 MiB at both pool sizes. Otherwise keep 32. On the predictions above
the recommendation is to keep 32.

## EC2 (waits for the owner's approval of the cost; not submitted)

The same cells on BAKEOFF-24's setup: c8gn.8xlarge, kernel 7.3.4, 4
workers, 128 connections, TLS, memory tier, threshold 65536, registered
pool (the fixed-buffer probe passes on 7.3.4), aws-lc-rs for ringline, 4
interleaved reps, `PROFILE=0`. bakeoff's `rack/ec2-arm.jsonnet` already
carries `exp_run_cap`. 13 cells x 4 = 52 arms.

EC2 prediction: BAKEOFF-22 and BAKEOFF-24 saw 0-5 refusals per 157,000 to
385,000 checks with ring on the registered pool. If aws-lc-rs raises that
by about 10x as on the rack, refusals stay under 0.1% of runs, so copying
does not offset the per-send saving: c128 lowers worker cycles against c32
at 1 MiB by about 3% (BAKEOFF-24: -3.0 to -3.7%) and at 4 MiB by at least
as much (more sends removed per request). Refuted if c128 does not lower
worker cycles beyond the EC2 floor at 4 MiB, 2048 slots.

If EC2 shows c128 cheaper at both sizes while the rack shows it dearer at
4 MiB, the difference is whether runs are refused, which depends on how long
zero-copy slots stay held (registered pool and 7.3.4 against plain iovecs
on 7.1). That would argue for a cap chosen with the pool's registration, or
for the run-shrink approach, and would change the recommendation from "keep
32" to "depends on the platform".
