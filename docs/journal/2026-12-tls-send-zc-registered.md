# TLS zero-copy runs from a registered send pool

- **Status:** open. Proposal 1 built and gated on kernel.org 7.3.4; rack
  arms submitted.
- **Span:** Dec 2026 · RINGLINE-64 · branch `task/ringline-64`, based on
  45687c75 (RINGLINE-62 merged) · SystemsLab contexts
  `01a2596f-1ba3-70e7-e9ff-98e6925f8bbf` (io_uring gate) and
  `01a23e97-0c6d-7088-8562-f507969fc5ec` (cachebench arms, shared with
  RINGLINE-62; RINGLINE-64 arms are labelled `rl64`)

## Goal

RINGLINE-62 sends a coalesced run of TLS ciphertext slots as an
unregistered `SENDMSG_ZC`. Profiles put the kernel's per-send page lookup
and pinning at 56 µs/req on the rack (`gup_fast_fallback`,
`zerocopy_fill_skb_from_iter`; `2026-12-tls-send-zc.md`) and about
25 µs/req on EC2 c8gn.8xlarge (`io_sg_from_iter_iovec` →
`zerocopy_fill_skb_from_iter` → `iov_iter_get_pages2`; BAKEOFF-17). A send
that names a registered buffer takes its pages from the registration
(`docs/fixed-buffer-sends.md`). This effort registers the send pool and
names it.

## Prediction (written before any measurement)

Arms: cachebench, the method of RINGLINE-62 (4 workers, 128 connections,
90/10 GET/SET, TLS 1.3 AES-128-GCM on ring, memory tier, 2048 send slots
per worker, server guest on Debian 7.1), 1 MiB and 4 MiB, 4 shuffled reps.
Cells: merged main with zc off and zc at 65536, tokio, this branch with
zc unregistered (twice, for the A-vs-A floor) and zc fixed.

- Baseline (merged main, which has the half-pool rule): zc against zc off
  keeps a gain at 1 MiB, smaller than RINGLINE-62's +35% req/s if the rule
  binds. A 1 MiB reply takes 64 of a worker's 2048 slots and 32
  connections share a worker, so the rule can bind when more than 16
  replies per worker wait for notifications. At 4 MiB (256 slots a reply)
  it binds after 4, so I expect most of the 4 MiB gain (+33%) to be gone.
  I do not know the size of either effect.
- zc fixed against zc unregistered at 1 MiB: kcyc/req falls by 2-6%
  (most of the 56 µs/req of 947 the pinning cost on the rack). Refuted if
  the difference is inside the unreg/unreg2 floor or kcyc/req rises.
- At 4 MiB: the same direction, diluted by however often the half-pool
  rule sends runs copying (copying runs pin nothing either way).
- The 1 MiB cycles profile of the fixed arm has no
  `zerocopy_fill_skb_from_iter` or `gup_fast_fallback` under the send.
