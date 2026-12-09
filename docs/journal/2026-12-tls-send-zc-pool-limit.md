# TLS zero-copy at 4 MiB replies: what holds the send pool

- **Status:** open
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

(pending)
