# TLS zero-copy runs from a registered send pool

- **Status:** closed. Registration: GO, opt-in. Huge-page pool: GO,
  opt-in, where the probe passes huge pages. Proposal 2: NO-GO for now.
  The half-pool rule at 4 MiB moves to RINGLINE-65.
- **Span:** Dec 2026 · RINGLINE-64 · branch `task/ringline-64`, based on
  45687c75 (RINGLINE-62 merged) · SystemsLab contexts
  `01a2596f-1ba3-70e7-e9ff-98e6925f8bbf` and
  `01a25a7f-fb79-705e-3477-574b446ead71` (io_uring gate) and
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

`experiments/tls-send-zc-fixed-verify.toml`, contexts
`01a2596f-1ba3-70e7-e9ff-98e6925f8bbf` and (56c7c66d)
`01a25a7f-fb79-705e-3477-574b446ead71`, in commit order:

| commit | image | experiment | result |
|---|---|---|---|
| db27d695 | kernel.org 7.3.4 (`debian-13-7.3-mainline`) | `01a2596f-2d6f` | all gates pass; 5 of 5 mutations caught; probe passes a fixed `SENDMSG_ZC` from base pages, and the loopback test's runs go out fixed and decrypt in order |
| db27d695 | Debian 6.12 | `01a2596f-2dd3` | all gates pass; the probe does not pass a fixed `SENDMSG_ZC` (6.12 is before 6.15), so runs use plain iovecs |
| 372a59e2 | kernel.org 7.3.4 | `01a25999-1186` | all gates pass; 7 of 7 mutations caught; base pages pass, huge pages are refused (this image has no charge fix); the huge-page pool was 6144 of 6144 kB `AnonHugePages` under THP `always` |
| 372a59e2 | Debian 6.12 | `01a25999-11e6` | all gates pass; the probe does not pass a fixed `SENDMSG_ZC`, so runs use plain iovecs |
| 29283685 | kernel.org 7.3.4 | `01a259bf-150c` | all gates pass; 8 of 8 mutations caught |
| 56c7c66d | kernel.org 7.3.4 | `01a25a92-f060` | all gates pass; 10 of 10 mutations caught, including `no_tls_check` and `refused_runs_probe` (review round 2) |
| 56c7c66d | Debian 6.12 | `01a25a92-f0d8` | all gates pass; runs use plain iovecs |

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
- Fixed against multiring: +2.7% kcyc/req, inside multiring's spread. The
  11% gap of RINGLINE-62's EC2 runs is closed to within the floor.
- Merged main against this branch's unregistered path: within the floor;
  the half-pool rule does not show at 1 MiB on EC2.
- Profiles, fixed against unregistered: `iov_iter_get_pages2` 0.00% against
  4.86% of samples, `io_sg_from_iter_iovec` 0.00% against 5.15%. The
  acceptance criterion (the pinning frames absent at 1 MiB on 7.3.4) holds.

### EC2 huge pages and 4 MiB (BAKEOFF-20, from the lead)

Source: bakeoff 71e584a, `cachebench/results/ec2-rl64/`; RINGLINE doc
`notes/ringline-64-ec2-kernels` v5. 4 reps a cell.

1 MiB on `k734ts` (7.3.4 with the truesize patch), ringline 372a59e2:

| cell | kcyc/req (spread) |
|---|---|
| zc fixed, huge-page pool | 1688 (2.9%) |
| zc fixed, base-page pool | 1766 (2.8%) |
| zc unregistered | 1833 (25.8%; one rep at 2304, the other three 1830-1833) |
| zc off | 1972 |

- Every huge-page arm logged a 35,651,584-byte pool with
  `AnonHugePages=34816 kB`, `base_pages=false`, runs naming the pool, and
  `tls_send_zc_fixed` equal to `tls_send_zc`. The probe passed huge-page
  fixed sends on `k734ts`; it refused them on plain 7.3.4 in our gate
  (`01a25999-1186`).
- Huge against base pages: -4.4% kcyc/req, +6.2% req/s.

4 MiB on 7.3.4, ringline db27d695: zc fixed 7947, zc unregistered 8138,
zc off 8295 kcyc/req. Fixed against unregistered is -2.3%; unregistered
against off is within the floor. Zero-copy runs per request are 0.76-0.95
at 4 MiB, against 7.1-7.3 in 64ce4238 (RINGLINE-62, before the half-pool
rule); at 1 MiB they are 1.80 in every build. At 4 MiB the half-pool rule
sends most runs copying. The rack's 4 MiB cells agree (next section).

### Rack profiles at 1 MiB

Two profiled arms a side (`submitted-rl64-prof.txt`, `perf.folded`), db27d695.
Microseconds per request are the sample share times 4 cores over the arm's
req/s. Profiled arms: fixed 4204 req/s and 5392 kcyc/req, unreg 4186 and
5425 (2 reps each).

| frames (inclusive share of samples) | unreg | fixed |
|---|---|---|
| `gup_fast_fallback` | 4.86-5.07% | 0.00% |
| `zerocopy_fill_skb_from_iter` | 5.66-5.85% | 0.03-0.04% |
| `io_sendmsg_zc` | 12.13% | 6.78% |
| `io_import_reg_vec` | 0 | 0.64% |
| `sk_page_frag_refill` | 0.20% | 1.12% |
| `__skb_zcopy_downgrade_managed` | 0 | 0.14% |

| bucket, µs/req | unreg | fixed |
|---|---|---|
| total | 956 | 951 |
| `io_sendmsg_zc` | 116 | 65 |
| copying `tcp_sendmsg` | 11 | 36 |
| libc | 414 | 425 |
| ringline and server code | 72 | 81 |
| AES-GCM | 257 | 256 |
| receive | 69 | 69 |

- The pinning frames are absent from the fixed profile on the rack too.
- The zero-copy send costs 51 µs/req less, and the copying `sendmsg`
  25 µs/req more. Zero-copy runs per request were 1.66 in both fixed
  arms against 1.77 in both unreg arms, so more of the fixed arms' runs
  went out copying. `sk_page_frag_refill` (page allocation for copied
  bytes, most of it in `kernel_init_pages`) is part of that.
- I do not know why the fixed arms send fewer runs zero-copy. One
  untested explanation: notifications for runs from the registered pool
  arrive later, so the half-pool rule binds more often. Recording
  notification latency per run kind would test it.
- So on the rack the saving is real at the send but is offset elsewhere,
  and kcyc/req does not move. On EC2 the same build gained 6.8%. The
  difference between the two is not explained.

### EC2 pool size at 4 MiB (BAKEOFF, from the lead)

Source: bakeoff 37e0b3d, `cachebench/results/ec2-rl64/cells-pool.tsv`.
7.3.4 with the truesize patch, ringline 372a59e2, registered huge-page
pool, 4 workers with 32 connections each, 4 reps, all arms valid.

| send_slots | zc runs/req | kcyc/req | req/s | GET p99 |
|---|---|---|---|---|
| 2048 | 0.81-0.90 | 7578 | 1904 | 47.4 ms |
| 4096 | 5.29-5.90 | 7153 | 2041 | 44.0 ms |
| 8192 | 7.17-7.20 | 6690 | 2165 | 38.5 ms |
| zc off, 2048 | - | 8216 | 1740 | 51.1 ms |

- 8192 against 2048 slots: -11.7% kcyc/req, +13.7% req/s. Against zc
  off: -18.6% kcyc/req, +24% req/s.
- At 8192 slots (about 128 MiB a worker charged to `RLIMIT_MEMLOCK`) the
  half-pool rule stops binding at this connection count; 7.2 runs/req is
  RINGLINE-62's figure before the rule.
- What the rule counts, against pool size, is RINGLINE-65.

### Rack A/B (cachebench, Debian 7.1 guests)

Context `01a23e97-0c6d-7088-8562-f507969fc5ec`, arms in
`experiments/tls-send-zc-arms-rl64/`, read with bakeoff `rack/cells.py`.
4 workers, 128 connections, 2048 send slots, base-page pool, 4 shuffled
reps a cell. "main" is 45687c75; unreg, unreg2 and fixed are db27d695.

| cell | 1 MiB req/s (spread) | 1 MiB kcyc/req (spread) | 4 MiB req/s (spread) | 4 MiB kcyc/req (spread) |
|---|---|---|---|---|
| main zc off | 3130 (1.1%) | 5976 (1.6%) | 738 (1.5%) | 25531 (1.1%) |
| main zc | 4184 (0.5%) | 5121 (2.1%) | 758 (1.3%) | 25086 (2.2%) |
| tokio | 4126 (5.2%) | 5038 (2.7%) | 997 (1.4%) | 20352 (0.9%) |
| unreg | 4175 (1.9%) | 5179 (3.8%) | 761.5 (1.1%) | 25098 (1.3%) |
| unreg2 | 4190 (1.3%) | 5163 (2.1%) | 759.5 (0.5%) | 25011 (2.2%) |
| fixed | 4224 (0.4%) | 5182 (1.7%) | 756 (0.8%) | 25176 (0.8%) |

- Every fixed arm had `tls_send_zc_fixed` equal to `tls_send_zc` and
  `send_zc_enomem` 0, so all its zero-copy runs named the pool.
- Floor, unreg against unreg2: -0.4% req/s and +0.3% kcyc/req at 1 MiB;
  +0.3% and +0.3% at 4 MiB.
- Baseline (acceptance criterion 1). Main zc against main off: +33.7%
  req/s and -14.3% kcyc/req at 1 MiB, so RINGLINE-62's +35% survives the
  half-pool rule there. At 4 MiB: +2.7% req/s and -1.7% kcyc/req (within
  the floor), against RINGLINE-62's +32.9% before the rule: the rule removes
  almost all of it. Zero-copy runs per request were 1.67-1.76 at 1 MiB and
  0.48-0.79 at 4 MiB.
- Main zc against tokio: within the floor at 1 MiB. At 4 MiB tokio is
  ahead by 31.5% req/s and 18.9% kcyc/req: the gap RINGLINE-62 measured
  at main with zc off (tokio +36.1% req/s), which its zero-copy arm had
  closed (978.5 req/s, 64ce4238, before the rule) and the half-pool rule
  reopens (758 req/s here).
- Fixed against unreg: +0.1% kcyc/req and +1.2% req/s at 1 MiB, +0.3%
  kcyc/req and -0.7% req/s at 4 MiB, all within the floor. The prediction
  (-2 to -6% kcyc/req at 1 MiB) is refuted on the rack, though met on EC2
  (-6.8%). I do not know why the two differ; the profiled arms below test
  whether the pinning frames left the rack profile.

### Which kernels take which path

| kernel | pool registered | pages | measured on |
|---|---|---|---|
| before 6.15 (Debian 6.12) | no; runs are unregistered `SENDMSG_ZC` | n/a | gate `01a25999-11e6` |
| 6.15+ without the huge-page charge fix (kernel.org 7.3.4) | yes, base-page pool only; a huge-page pool is refused at launch and runs are unregistered | base | gate `01a25999-1186`, EC2 `k734` |
| with the charge fix (`k734ts`) | yes, either kind | base or huge | EC2 `k734ts` |

Kernel.org 7.3.4 without the charge fix takes the base-page path. The huge-page path
needs a kernel whose probe passes huge pages, and `tls_send_zc_pool_huge_pages`
set.

### Shorter wire segments

- zc ringline's wire segments are about 10% shorter than multiring's on
  6.12, 7.3.4 and 7.3.4 with the truesize patch (7177-7255 B against
  7981-8040 B; BAKEOFF-19), so the kernel version is not the cause.
- The fixed arm's frags probe showed 14.8 frags/skb and 7256 B segments,
  the same as unregistered, so pinning is not the cause either.
- The cause is the pages behind the iovecs (BAKEOFF-20, lead's analysis of
  the frags probe). A zero-copy skb takes one frag per 4 KiB page, so a
  base-page skb reaches the 17-frag cap (`MAX_SKB_FRAGS`; median bucket 17)
  before 64 KB, and GSO leaves a short last segment. From a huge-page pool
  the skb has 4.2 frags and 8014 B mean segments, against 14.7 and 7254 B
  from base pages. Segments under 4 KiB fall from about 991k to 123k, and
  the remaining ones are 64-128 B in both cells. multiring's segments are
  8032 B.
- The hypothesis in the previous build of this entry (segment length
  follows the bytes per `sendmsg` call) was not tested and is not needed:
  fixed sends from base pages left segment length unchanged, and huge pages
  restored it.

### Half-pool rule at 4 MiB: options and inference (RINGLINE-65)

What the design doc records is the measured behaviour. The rest is
inference, not measured. The rule exists to bound the slots that
zero-copy runs hold past their operation CQE while a peer leaves bytes
unacknowledged, but `over_half_used` counts every slot in use: queued
ciphertext not yet submitted, copying sends in flight and zero-copy runs
awaiting notifications. At 2048 slots a worker and 32 connections a worker,
eight 4 MiB replies (256 slots each) sealed ahead of the wire fill half the
pool. I infer that queued ciphertext, not unacknowledged zero-copy runs,
trips the rule at 4 MiB; the 8192-slot cell above (the rule stops binding)
is consistent with that and does not show it.

Options, in the order recommended:

1. Count only slots held by zero-copy entries. `InFlightSendSlab` keeps a
   count of pool slots held by entries submitted as `SENDMSG_ZC` (raised in
   `submit_coalesced_run`, lowered in `release`), and `tls_zc_min` copies a
   run when that count plus the run's slots would exceed half the pool.
   Peers that stop reading still cannot hold more than half the pool
   through notifications. The check is O(1). It needs a test that a
   non-reading peer's runs stop going zero-copy at half the pool, and a
   rack A/B at 1 MiB and 4 MiB against the current rule.
2. A larger default pool when `tls_send_zc_registered` is on. Each slot is
   registered and charged to `RLIMIT_MEMLOCK` per worker, and queued
   ciphertext scales with connections times reply size (32 connections with
   4 MiB replies is 128 MiB a worker), so any fixed size is tripped by a
   large enough load. It moves the threshold and leaves the cause.
3. A rule based on bytes in flight rather than slots. Slots are fixed size,
   so this equals option 1 unless it also counts copying sends, which
   brings back the problem.

## Decision

- Registered send pool (`tls_send_zc_registered`): GO, off by default.
  On EC2 7.3.4 at 1 MiB it cut kcyc/req 6.8% and raised req/s 6.0%
  against unregistered zero-copy, and closed the gap to multiring to
  within the floor. At 4 MiB on EC2 it cut kcyc/req 2.3%. On the rack
  (Debian 7.1) it removed the pinning frames but moved neither kcyc/req
  nor req/s outside the floor at either size. It made nothing worse
  anywhere it was measured. It stays off by default because it charges
  each worker's whole pool to `RLIMIT_MEMLOCK` (16,842,752 bytes at the
  default pool) and the rack shows no gain.
- Huge-page pool (`tls_send_zc_pool_huge_pages`): GO, off by default.
  On a kernel whose probe passes huge pages (EC2 `k734ts`) it cut
  kcyc/req another 4.4% against the base-page pool and restored wire
  segment length to a copying sender's. Kernel.org 7.3.4 refuses it, and
  launch then registers nothing and logs why.
- Proposal 2 (contiguous sealing for kernels before 6.15): NO-GO for now.
  The per-send pinning it would remove cost 0-7% of kcyc/req where
  registration removed it (rack and EC2), while at 4 MiB the half-pool
  rule decides more (RINGLINE-65: up to 11.7% kcyc/req from pool size
  alone). Reopen if RINGLINE-65 makes zero-copy carry most bytes at
  4 MiB and 6.12 deployments still matter.
- Shorter wire segments: caused by one frag per base page against the
  17-frag skb cap; huge pages fix it, registration alone does not.
