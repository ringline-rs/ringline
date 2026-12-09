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

## What happened

### Verification

`experiments/tls-send-zc-fixed-verify.toml`, context
`01a2596f-1ba3-70e7-e9ff-98e6925f8bbf`:

| commit | image | experiment | result |
|---|---|---|---|
| db27d695 | kernel.org 7.3.4 (`debian-13-7.3-mainline`) | `01a2596f-2d6f` | all gates pass; 5 of 5 mutations caught; probe passes a fixed `SENDMSG_ZC` from base pages, and the loopback test's runs go out fixed and decrypt in order |
| db27d695 | Debian 6.12 | `01a2596f-2dd3` | all gates pass; the probe does not pass a fixed `SENDMSG_ZC` (6.12 is before 6.15), so runs use plain iovecs |
| 372a59e2 | kernel.org 7.3.4 | `01a25999-1186` | all gates pass; 7 of 7 mutations caught; base pages pass, huge pages are refused (this image has no charge fix); the huge-page pool was 6144 of 6144 kB `AnonHugePages` under THP `always` |

Each mutation failed a test on an assertion, not a compile error. The
`no_advice` mutation is caught because `base_pages_in` requires `nh`
whenever THP is configured, which it is on both images.

### Review fixes (lead review of 45687c75..ab7ef1c3)

The first build registered and charged the pool on kernels where the probe
refused it, so a launch under a low hard limit could fail for a pool no
send would name. 372a59e2 runs the probe before the memlock count and turns
the option off unless it passed for the pool's kind of memory
(`decide_send_pool_registration`). It also adds the huge-page mode the lead
asked for, a per-worker log line, and memlock rounding for huge pages.

### EC2 (BAKEOFF-20, from the lead)

c8gn.8xlarge, kernel 7.3.4 (tag `ec2-c8gn-8xlarge-k734`), TLS 1 MiB,
base-page pool, ringline db27d695 and merged main 45687c75, 4 reps a cell,
all 24 arms passed the gates. In every fixed arm `tls_send_zc_fixed`
equalled `tls_send_zc` and `send_zc_enomem` stayed 0. Source: bakeoff
`task/bakeoff-19`, `results/ec2-rl64/cells-1m.tsv`; RINGLINE doc
`notes/ringline-64-ec2-kernels` v4.

| cell | kcyc/req (spread) | req/s | GET p99 |
|---|---|---|---|
| zc fixed | 1734 (2.7%) | 8300 | 11.6 ms |
| zc unregistered | 1861 (3.7%) | 7830 | 12.3 ms |
| main zc | 1840 (2.7%) | 7911 | 12.1 ms |
| zc off | 1958 (0.3%) | 7346 | 13.3 ms |
| main off | 1957 (1.3%) | 7365 | 13.3 ms |
| multiring | 1688 (7.1%) | 9069 | 13.8 ms |

- Fixed against unregistered: -6.8% kcyc/req, +6.0% req/s, both outside
  the spreads. The prediction (-2 to -6%) is met at its upper end.
- Fixed against multiring: +2.8% kcyc/req, inside multiring's spread. The
  11% gap of RINGLINE-62's EC2 runs is closed to within the floor.
- Merged main against this branch's unregistered path: within the floor;
  the half-pool rule does not show at 1 MiB on EC2.
- Profiles, fixed against unregistered: `iov_iter_get_pages2` 0.00% against
  4.86% of samples, `io_sg_from_iter_iovec` 0.00% against 5.15%. The
  acceptance criterion (the pinning frames absent at 1 MiB on 7.3.4) holds.

### Shorter wire segments

- zc ringline's wire segments are about 10% shorter than multiring's on
  6.12, 7.3.4 and 7.3.4 with the truesize patch (7177-7255 B against
  7981-8040 B; BAKEOFF-19), so the kernel version is not the cause.
- The fixed arm's frags probe showed 14.8 frags/skb and 7256 B segments,
  the same as unregistered, so pinning is not the cause either.
- Not tested: whether segment length follows the bytes each zero-copy
  `sendmsg` call carries. A ringline run is at most 32 slots (about
  525 KB) and is cut short when the socket buffer fills; multiring sends a
  1 MiB buffer per call. A test would record each `SendMsgZc` completion's
  result next to the frags probe's segment lengths, and repeat with a
  larger `MAX_IOVECS` or slot size. I have not run it.
