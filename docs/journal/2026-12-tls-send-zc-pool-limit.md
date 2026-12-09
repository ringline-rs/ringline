# TLS zero-copy at 4 MiB replies: what holds the send pool

- **Status:** open. Provisional GO for `ZeroCopyHeld` at 4 MiB on one rack rep; reps 1-3, 1 MiB and EC2 pending.
- **Span:** Dec 2026 · RINGLINE-65 · branch `task/ringline-65-*`, based on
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

## Decision (provisional)

- What fills the pool: queued ciphertext (about 79% of used slots at a
  refusal, three arms), not notification-held slots (under 3%). So the
  rule, not only the pool size, is what costs zero-copy at 4 MiB.
- Change the rule, and document sizing: `ZeroCopyHeld` keeps the bound
  (zero-copy runs hold at most half the pool; the non-reading-peer test
  shows it) and stops queued ciphertext counting. On rack rep 0 it gives
  6.5 zc runs/req and -14.1% kcyc/req at 2048 slots, within 4% of an
  8192-slot pool. Pool size still matters under it: unconstrained
  zero-copy runs held 1390 slots a worker at 4 MiB with 32 connections a
  worker, so a pool under about twice that binds.
- Not yet done: the default stays `PoolUsed`. Flip it to `ZeroCopyHeld`
  when reps 1-3 at 4 MiB confirm rep 0 beyond the floor and the 1 MiB cells
  show no regression; then ask BAKEOFF for EC2 cells (2048 and 8192 slots,
  both limits, 1 MiB and 4 MiB).
