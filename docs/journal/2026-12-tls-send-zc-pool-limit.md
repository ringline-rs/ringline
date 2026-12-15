# TLS zero-copy at 4 MiB replies: what holds the send pool

- **Status:** closed, GO. `ZeroCopyHeld` is the default (RINGLINE-68); RINGLINE-69 removed the `PoolUsed` arm and the setting with it (2026-12-11), leaving the rule below unconditional.
- **Span:** Dec 2026 · RINGLINE-65, closed in RINGLINE-68 · branch `task/ringline-65-*`, based on
  c061e18f (RINGLINE-64 merged, 0.7.0-alpha.262) · SystemsLab contexts
  `01a25b5e-d7d4-7048-dffa-420f6d237421` (io_uring gate) and
  `01a23e97-0c6d-7088-8562-f507969fc5ec` (cachebench arms, shared with
  RINGLINE-62 and RINGLINE-64; RINGLINE-65 arms are labelled `rl65`)

## Goal

RINGLINE-62's half-pool rule sends a TLS run copying while
`SendCopyPool::over_half_used()`: fewer than half the pool's slots free,
whatever holds them. At 4 MiB replies with the default pool (2048 slots of
16448 B a worker) it sends most runs copying: 0.48-0.95 zero-copy runs per
request on the rack and on EC2, against 7.1-7.3 before the rule. On EC2,
8192 slots a worker took that back to 7.2 runs/req and cut kcyc/req 11.7%
against 2048 (RINGLINE-64 journal, `2026-12-tls-send-zc-registered.md`).

The question is whether to change what the rule counts, size the pool, or
both. That depends on what fills the pool when the rule refuses.

## Design of the probe and the alternative rule (fba24893)

- `InFlightSendSlab` counts the pool slots held by runs it holds:
  `zc_slots` for runs pushed as `SENDMSG_ZC`, from the push to the release
  after the last notification; `zc_notif_slots`, the part of those whose
  operation has completed; `copy_slots` for copying runs in the kernel.
  `note_run_pushed` counts a run at its first push and `release` uncounts it.
  O(1).
- The pool-limit check moved from `tls_zc_min` into `submit_coalesced_run`
  (`zc_pool_allows`), where the run's slot count is known. It runs only for
  a run that would otherwise go zero-copy.
- `ringline/tls_zc_pool` (new counter group) sums, at every check and at
  every refusal, the slots in use, held by zero-copy runs, held by those
  waiting only for notifications, and held by copying runs, plus the
  reservations at refusals. It also sums the time from a zero-copy run's
  push to its operation completion and from that completion to its release.
  Slots in use held by neither a slab run nor a reservation are ciphertext
  queued on a connection behind its send in the kernel, a single copying
  send's slot, and slots being filled.
- `ConfigBuilder::tls_send_zc_pool_limit(TlsSendZcPoolLimit)`: `PoolUsed`
  (default, today's rule) or `ZeroCopyHeld` (option 1 of the brief: copy
  when zero-copy runs, with this run's slots, would hold more than half the
  pool). bench-server: `--tls-send-zc-pool-limit pool-used|zero-copy-held`
  and `--send-pool-slots N`. cachebench (bakeoff patch in
  `experiments/tls-zc-pool-limit-arms/`): feature `tls-send-zc-limit`,
  `RINGLINE_EXP_TLS_ZC_POOL_LIMIT`, arm parameter `exp_tls_zc_pool_limit`,
  and the counters on the per-second counter line.

## Prediction (written before any measurement)

Arms: cachebench on the rack (4 workers, 128 connections, 90/10 GET/SET,
TLS 1.3 AES-128-GCM on ring, memory tier, Debian 7.1 guests), registered
fixed sends on from a base-page pool, 1 MiB and 4 MiB, 4 shuffled reps.
Cells: `used` (PoolUsed, 2048 slots), `used2` (the same, for the floor),
`held` (ZeroCopyHeld, 2048), `used8k` (PoolUsed, 8192), `off` (zc off).

1. Pool fill at refusal, `used` at 4 MiB: slots not held by slab runs
   (queued ciphertext) are most of the used slots at refusal; zero-copy-held
   slots are under a quarter of them. Under the rule only 0.5-0.9 runs per
   request go zero-copy, so few can be held. Refuted if `zc_at_refusal` is
   half of `used_at_refusal` or more; then option 1 cannot help and the
   answer is sizing.
2. `used8k` at 4 MiB, where the rule should not bind: the mean slots held by
   zero-copy runs at a check (`zc_at_check / checked`) is above 1024, half
   the default pool. EC2 at 4096 slots still bound (5.3-5.9 runs/req). If
   this holds, `held` at 2048 binds too, on zero-copy-held slots, and falls
   short of 7.2 runs/req.
3. `held` against `used` at 4 MiB: zero-copy runs per request rise from
   about 0.6 to between 3 and 7, and kcyc/req falls by more than the floor.
   At 1 MiB: within the floor, since the rule rarely binds there (1.67-1.80
   runs/req in every build).
4. Most of a zero-copy run's hold is after its operation completes: the
   notification wait (`zc_notif_ns / zc_released`) is several times the
   operation time (`zc_op_ns / zc_op_done`), since the operation completes
   when the bytes enter the socket and the notification after the peer
   acknowledges them.

## What happened

### Verification

`experiments/tls-zc-pool-limit-verify.toml` on kernel.org 7.3.4
(`debian-13-7.3-mainline`), context `01a25b5e-d7d4-7048-dffa-420f6d237421`:

| commit | experiment | result |
|---|---|---|
| 650c76ac | `01a25b5e-e8e9` | all gates pass; 4 of 4 mutations caught |
| 7fc2bb94 | `01a25c45-8227` | all gates pass; 5 of 5 mutations caught |

The mutations: `ZeroCopyHeld` always allows (caught by the non-reading-peer
test), `PoolUsed` always allows, a pushed run is never counted, a run
waiting for notifications is not counted as such, and the `bind_tls` fix
below reverted. Each failed a test on an assertion.

### A bug found on the way: `bind_tls` servers never registered the pool

The first round of arms (`bins-rl65a`, ringline 650c76ac) logged
`tls_send_zc_registered=true` and `tls_send_zc_fixed=0` while
`tls_send_zc` counted 14,114 runs (`01a25b65-08ec`). The worker logged no
pool line at all. `Config::registers_send_pool` required `tls` or
`tls_client`, and cachebench configures TLS with
`RinglineBuilder::bind_tls`, which fills `listener_tls` instead. So on
merged main (c061e18f) a server whose TLS is per-listener never registers
the pool, and `tls_send_zc_registered` has no effect. The TLS check came in
a6dca1c1 (RINGLINE-64's second review round), after the builds RINGLINE-64
measured (db27d695, 372a59e2), so its numbers stand. bench-server sets
`tls` and was not affected. 7fc2bb94 counts `listener_tls`; launch fills it
before the memlock count and the probe (`worker.rs`). Only three arms of
round a ran; the rest were cancelled and rerun as round b.

### Pool fill at refusal (acceptance criterion 1)

Rack, cachebench as in the prediction, 4 MiB, 2048 slots, `PoolUsed`,
registered fixed sends on (round b, ringline 7fc2bb94, rep 0; every
zero-copy arm had `tls_send_zc_fixed == tls_send_zc` and
`send_zc_enomem` 0). Means over the client's sample window, from the
counter line (`pool.py`):

| arm | runs refused | used at refusal | queued | copying runs | zero-copy runs (notification only) |
|---|---|---|---|---|---|
| used, `01a25c4a-f5e9` | 87% | 1450 | 1150 | 264 | 39 (21) |
| used2, `01a25c4a-fdd3` | 89% | 1460 | 1160 | 270 | 36 (20) |
| round a used (unregistered), `01a25b65-08ec` | 90% | 1467 | 1162 | 271 | 34 (19) |

Reservations were 0 at every refusal. Queued ciphertext, sealed and waiting
behind the connection's send in the kernel, is about 79% of the used slots
when the rule refuses; zero-copy runs hold under 3%. Prediction 1 holds in
all three arms. With 32 connections a worker and 256 slots a reply, four
sealed replies fill half the pool.

### What zero-copy runs hold when nothing limits them

`used8k` (8192 slots, `01a25c4a-ff5a`): the rule refused 0.4% of runs, and
zero-copy runs held 1390 slots on average at a check (1070 of them waiting
only for notifications), of 2590 in use. 1390 slots is 22 MiB a worker,
about 700 KiB a connection. Prediction 2 holds: above half of a 2048-slot
pool, so `ZeroCopyHeld` at 2048 binds on zero-copy slots.

`held` (`ZeroCopyHeld`, 2048, `01a25c4a-fea4`): 9.8% of runs refused; at a
refusal zero-copy runs held 1020 slots, at the bound, and queued ciphertext
778.

### Rack A/B at 4 MiB, rep 0 (one run per cell)

Round b, context `01a23e97-0c6d-7088-8562-f507969fc5ec`, bins `bins-rl65b`
(ringline 7fc2bb94), `cells.py` and `pool.py`:

| cell | zc runs/req | req/s | kcyc/req | GET p99 |
|---|---|---|---|---|
| used (`PoolUsed`, 2048) | 0.91 | 764 | 24943 | 130 ms |
| used2 (the same) | 0.80 | 763 | 24894 | 264 ms |
| held (`ZeroCopyHeld`, 2048) | 6.47 | 988 | 21414 | 160 ms |
| used8k (`PoolUsed`, 8192) | 7.15 | 1025 | 21100 | 255 ms |
| off (zc off, 2048), `01a25c4a-f552` | 0 | 739 | 25894 | 296 ms |

- used against used2 (A-vs-A, one run each): -0.1% req/s, -0.2% kcyc/req.
- held against used: +29.3% req/s, -14.1% kcyc/req. Prediction 3 holds
  (6.47 runs/req, within 3-7).
- held against used8k: -3.6% req/s, +1.5% kcyc/req. At 2048 slots
  `ZeroCopyHeld` comes within 4% of the 8192-slot pool, without the
  extra 96 MiB a worker of registered memory.
- used8k against used: +34.2% req/s, -15.4% kcyc/req, the rack's
  counterpart of EC2's -11.7%.
- RINGLINE-64 measured tokio at 997 req/s and 20352 kcyc/req on the same
  rack at 4 MiB; held is within 1% of its req/s.
- GET p99 varies 2x between used and used2, so it says nothing from one rep.
- This is one rep. The A-vs-A pair agreeing to 0.2% does not replace the
  four-rep floor; reps 1-3 and the 1 MiB cells are queued
  (`submitted-rl65b.txt`).

### How long zero-copy runs hold slots

Mean time from a run's push to its operation completion, and from that
completion to its release after the last notification:

| arm | push to completion | completion to release |
|---|---|---|
| used | 8.0 ms | 4.5 ms |
| held | 4.5 ms | 9.6 ms |
| used8k | 5.7 ms | 17 ms |

Prediction 4 (the notification wait is several times the operation time)
holds for used8k and held, not for used, where the few zero-copy runs wait
behind copied bytes. A run's operation completes when the kernel has taken
its bytes into the socket, and its notification follows the peer's
acknowledgement of them, so the release time grows with the bytes queued in
the socket ahead of it. I have not measured the send-buffer occupancy that
would confirm this, and have not read kernel source for it.

### Memlock per worker

The limit changes no allocation. Registered pool per worker:
2048 slots × 16448 B = 33,685,504 B (32.1 MiB); 8192 slots = 134,742,016 B
(128.5 MiB). The library default (1024 slots) is 16,842,752 B.

### EC2, 4 repetitions a cell (BAKEOFF-21)

Source: bakeoff b4582a4, `cachebench/RESULTS.md`, section "EC2:
ringline's zero-copy pool limit (RINGLINE-65, BAKEOFF-21)"; data
`results/ec2-rl65/cells.tsv` and `zcpool.txt`; reader `rack/zcpool.py`
(9351e34). c8gn.8xlarge, Linux 7.3.4-truesize, ringline 7fc2bb94 (fork tag
`bakeoff-rl65`), registered huge-page pool, 4 reps a cell. Spread is
(max-min)/median over a cell's reps, and is the floor.

Validity, from the write-up: in all 32 arms `tls_send_zc_fixed` equals
`tls_send_zc`, and `send_zc_enomem` is 0.

| value | slots | limit | kcyc/req (spread) | req/s | GET p99 us | zc runs/req |
|---|---|---|---|---|---|---|
| 4 MiB | 2048 | pool-used | 7744 (7.9%) | 1874 | 48365 | 0.75-0.86 |
| 4 MiB | 2048 | zero-copy-held | 6743 (3.9%) | 2152 | 41156 | 7.19-7.22 |
| 4 MiB | 8192 | pool-used | 6777 (4.0%) | 2142 | 38535 | 7.19-7.20 |
| 4 MiB | 8192 | zero-copy-held | 6771 (3.9%) | 2142 | 38273 | 7.21-7.22 |
| 1 MiB | 2048 | pool-used | 1665 (4.9%) | 8716 | 10846 | 1.80 |
| 1 MiB | 2048 | zero-copy-held | 1711 (5.0%) | 8556 | 11108 | 1.80 |
| 1 MiB | 8192 | pool-used | 1654 (8.4%) | 8771 | 10846 | 1.80 |
| 1 MiB | 8192 | zero-copy-held | 1686 (16.5%) | 8762 | 10846 | 1.80 |

- 4 MiB, 2048 slots, held against used: -12.9% kcyc/req, +14.8% req/s,
  -14.9% GET p99. All three exceed both cells' spreads (the BAKEOFF-21
  write-up; the table gives only the kcyc/req spread).
- Held at 2048 slots against used at 8192 slots: -0.5% kcyc/req, within the
  floor; req/s +0.5%. GET p99 was 6.8% higher (41156 against 38535 us);
  the table records no p99 spread, so whether that is beyond run-to-run
  variation is not known.
- 1 MiB: every pair is within the floor. The 16.5% spread of 1 MiB held at
  8192 slots comes from one rep (r1, `01a25cc9-a768`).
- Refusals under `ZeroCopyHeld`: under 0.001 of checks in each sample
  window. Over a whole run, warm-up included, 0-2 per arm at 4 MiB with
  2048 slots, 10-28 at 8192 slots, and at most 107 of 375,792 at 1 MiB with
  2048 slots. So it refuses under 0.1% of checks; "never refuses" is wrong.
- Occupancy at a `PoolUsed` refusal (4 MiB, 2048 slots, mean slots, reservations
  0): 1465-1475 used, of which 27-30 held by zero-copy runs, 269-273 by
  copying runs and 1166-1175 by neither (queued ciphertext). Under
  `ZeroCopyHeld`, per check: 1541-1556 used, 452-456 of them held by
  zero-copy runs. This is the EC2 counterpart of the rack's 79% queued
  ciphertext at refusal: prediction 1 holds on both.

### Rack, round b, 4 repetitions a cell

All 40 experiments of round b finished (`submitted-rl65b.txt`; `cells.py`
and `pool.py`, 7fc2bb94, ringline registered fixed sends from a base-page
pool, 4 workers, 128 connections, TLS 1.3, Debian 7.1, 2048 slots unless
stated). Median of 4 reps; spread in parentheses. Every arm passed the
`cells.py` gates. `send_zc_enomem` was 0 in every arm, and
`tls_send_zc_fixed` equals `tls_send_zc` in the final counter line of every
zero-copy arm (`pool.py` prints `fixed_eq` False for 1 MiB used8k, where the
two differ by a sample-window boundary: 194041/194041, 193766/193766,
195438/195438 and 193648/193648 at the end of the four runs).

| value | cell | zc runs/req | req/s | kcyc/req | GET p99 us |
|---|---|---|---|---|---|
| 4 MiB | used | 0.76-0.91 | 760.5 (0.7%) | 25008 (0.4%) | 201326 (66.7%) |
| 4 MiB | used2 | 0.66-0.87 | 763 (0.9%) | 24915 (1.2%) | 263716 (48.9%) |
| 4 MiB | held | 5.80-6.47 | 971.5 (3.3%) | 21820 (3.5%) | 283115 (44.8%) |
| 4 MiB | used8k | 7.15-7.21 | 1030 (0.6%) | 21160 (1.3%) | 272104 (32.4%) |
| 4 MiB | off | 0 | 739.5 (0.7%) | 25554 (2.1%) | 275775 (15.6%) |
| 1 MiB | used | 1.63-1.74 | 4254 (2.4%) | 5107 (4.0%) | 53608 (313%) |
| 1 MiB | used2 | 1.66-1.73 | 4236 (2.1%) | 5163 (2.4%) | 63963 (264%) |
| 1 MiB | held | 1.77-1.78 | 4326 (0.9%) | 5099 (0.6%) | 54918 (11.5%) |
| 1 MiB | used8k | 1.80 | 4345 (1.0%) | 5092 (2.2%) | 61734 (60.3%) |
| 1 MiB | off | 0 | 3126 (1.0%) | 6007 (0.5%) | 35848 (21.2%) |

- 4 MiB, held against used: +27.7% req/s, -12.7% kcyc/req, beyond the
  floor (used against used2: +0.3% req/s, -0.4% kcyc/req). It confirms
  rep 0 (+29.3%, -14.1%) with three more reps.
- 4 MiB, held against used8k: req/s 971.5 against 1030 (-5.7%), a real
  difference; kcyc/req +3.1%, within the floor. On the rack, held at 2048
  slots is within 6% of the 8192-slot pool on throughput.
- 4 MiB GET p99 spreads 16-67% in every cell, including the A-vs-A pair, so
  the rack says nothing about p99 at 4 MiB. EC2's p99 spreads were smaller.
- 1 MiB, held against used: +1.7% req/s, -0.2% kcyc/req, both within the
  floor. No regression at 1 MiB.
- The rack's refusals under held at 4 MiB were 15.3% of checks (EC2: under
  0.1% of checks in a sample window). Both run 32 connections a worker (the
  rack's 128 over 4 workers), so connection count does not explain it. The
  setups differ in pool pages (base against huge), kernel (Debian 7.1
  against 7.3.4 with the truesize patch) and hardware; which of these
  matters is not tested. Under held at 2048 slots, zero-copy runs held
  452-456 slots a check on EC2, below the 1024 bound; on the rack they
  reached the bound (1020 slots at a refusal) on 15.3% of checks. The
  rack's 1440 under `used8k` is a different pool and limit and is not
  comparable.
- Memory held by zero-copy runs, `used8k`, 4 MiB: 1440 slots a worker at a
  check (median of 4).

## Decision

GO: `ZeroCopyHeld` is the default (RINGLINE-68, owner decision 2026-12-09).
`PoolUsed` stays public for now; RINGLINE-69 tracks whether to remove it
before 0.7.0.

Evidence:

- What fills the pool at a `PoolUsed` refusal is sealed ciphertext queued
  behind each connection's send (79% of used slots on the rack, about 79%
  on EC2: 1166-1175 of 1465-1475), not zero-copy runs (under 3%). So the
  rule, and not only the pool size, is what costs zero-copy at 4 MiB.
- EC2, 4 reps a cell, 4 MiB, 2048 slots: held against used is -12.9%
  kcyc/req, +14.8% req/s, -14.9% GET p99, each beyond both cells' spreads
  (BAKEOFF-21), and 7.2 against 0.75-0.86 zero-copy runs per request. Held
  at 2048 slots matches used at 8192 slots on kcyc/req (-0.5%, within the
  floor) and req/s; GET p99 was 6.8% higher, with no p99 spread recorded.
- Rack, 4 reps a cell: +27.7% req/s, -12.7% kcyc/req at 4 MiB.
- 1 MiB, both: within the floor, no regression.
- The bound holds: zero-copy runs hold at most half the pool (the
  non-reading-peer test, and the verify gate's mutations).
- Refusals under `ZeroCopyHeld` are under 0.1% of checks on EC2 and 15% on
  the rack at 4 MiB with 2048 slots. Twice the mean holdings is a lower
  bound for a pool `ZeroCopyHeld` never refuses: 2880 slots a worker on the
  rack (twice 1440 under `used8k`). On EC2 twice the mean is about 900,
  and 2048 slots refused under 0.1% of checks. The figure depends on the
  platform; `ringline/tls_zc_pool` measures it.

Not measured: other reply sizes between 1 and 4 MiB, other connection
counts, and the 8192-slot cells' refusals beyond the figures above.

Prediction results: 1 holds (rack, three arms, and EC2 occupancy);
2 holds (`used8k` held 1390 slots on rep 0, 1440 over 4 reps); 3 holds
(4 MiB: 5.80-6.47 against 0.76-0.91 runs/req; 1 MiB within the floor); 4
holds for used8k and held, not for used.

## RINGLINE-69: the setting goes, the rule stays

Owner decision 2026-12-11, before 0.7.0: `TlsSendZcPoolLimit`,
`Config::tls_send_zc_pool_limit`, `ConfigBuilder::tls_send_zc_pool_limit` and
the bench server's `--tls-send-zc-pool-limit` are removed (commit e55471b9 on
branch `task/ringline-69-6b1c459a-27137-0-6fa52eff`, 0.7.0-alpha.276). The
`ZeroCopyHeld` count — the worker's slots held by zero-copy runs plus the run
in hand, against half the pool — is now the only behaviour and is unconditional
(`zc_pool_allows` in `ringline/src/backend/uring/driver.rs`). No new
measurement: the removal rests on the numbers above.

- The enum was never released, so the CHANGELOG's Added entry was rewritten
  to describe the rule, with no Removed entry.
- Kept: `zc_slots`, `zc_notif_slots` and `copy_slots` on the send slab, and the
  `ringline/tls_zc_pool` metric group. The check still runs on every run, and
  those are the counters RINGLINE-74 and RINGLINE-76 use to attribute refusals
  (see `2026-12-tls-coalesced-run-cap.md` and
  `2026-12-tls-send-offload.md`); this entry's own figures were taken with
  them.
- `SendCopyPool::over_half_used()` went with the setting: nothing counted the
  whole pool any more. `SendSlab`'s `over_half_used()` stays, for the hold cap.
- The bakeoff harness is a separate repository (`brayniac/bakeoff`).
  cachebench-ringline's `tls-send-zc-limit` feature calls
  `ConfigBuilder::tls_send_zc_pool_limit` and `Config::tls_send_zc_pool_limit`,
  so a cachebench build with that feature no longer compiles until those calls
  are removed. ringline-bench rejects `--tls-send-zc-pool-limit` at startup.
  Nothing in this repository reads `RINGLINE_EXP_TLS_ZC_POOL_LIMIT`.
- io_uring was type-checked only, by cross-compiling `x86_64-unknown-linux-gnu`
  on macOS (a Linux C toolchain is not installed here): the workspace builds and
  clippy passes with `-D warnings` for that target. The runtime figures remain
  the rack and EC2 ones above.
