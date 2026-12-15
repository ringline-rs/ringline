# Why worker system time rises with aws-lc-rs at 1 MiB TLS replies

- **Status:** closed, explained at 1 MiB and profiled at 4 MiB (see the
  RINGLINE-77 addendum below). In RINGLINE-75, the rise replicated
  (+13.0 µs/req by rezolus, +16.8 by the threads' `/proc` stime, unprofiled
  cells, 4 runs a side; floor +0.4), with refusals provisionally estimated at
  3-6 µs/req and 7-14 µs/req unattributed. In RINGLINE-77 (8 reps per cell on
  kernel 7.3.4 with the registered pool, 2048 vs 4096 send slots), removing
  refusals at 1 MiB (copied runs 0.071 to 0.000) drops aws-lc-rs worker
  system time by 16.4-17.0 µs/req (about 215-226 µs per copied run across
  both sizes and both instruments), leaving only +3.2 to +6.2 µs/req above
  ring/ringb (not resolved). At 4 MiB, 4096 slots cut copied runs from
  0.70-1.00 to 0.012-0.056 and drop worker system time by 154-237 µs/req,
  leaving a resolved +53 to +75 µs/req provider gap (+63 to +69 µs/req in
  OLS controlling for copied runs); one 4096-slot profiled pair (+64.4 µs/req
  in perf) puts 43% of it in `io_sendmsg_zc` (`tcp_stream_alloc_skb`,
  `skb_zerocopy_iter_stream`, setup/lock), 36% in `io_recv`
  (`skb_copy_datagram_iter` / `rep_movs_alternative` on equal receive bytes),
  and 13% in remaining `io_sendmsg` copied runs. Per-connection `ss` shows
  that the longer notification hold time with aws-lc-rs at 1 MiB (+30-45%)
  is on the TCP/network queue side (`rtt` +22-30%, `cwnd` -16-22%, mean
  bytes in flight +28-44%, mean `notsent` +50-69%), with retransmit share
  level across providers (~1.26-1.34%).
- **Span:** Dec 2026 · RINGLINE-75 · RINGLINE-77 · SystemsLab contexts
  `01a23e97-0c6d-7088-8562-f507969fc5ec` (RINGLINE-75),
  `01a27723-6d00-702d-4221-abb092d52605` (RINGLINE-77)

## Goal

RINGLINE-73 (`2026-12-aws-lc-rs-provider.md`, #1106) measured worker system
time per request rising 17.2 µs (206.9 to 224.1 µs/req, 4 runs a side, no
overlap) when the cachebench server used aws-lc-rs in place of *ring* at
1 MiB TLS replies, and did not explain it. The owner asked for a profile at
1 MiB (2026-12-10).

## Setup

RINGLINE-73's 1 MiB arm with instrumentation added; details and the
prediction in `experiments/tls-provider-profile/PREDICTIONS.md`, committed
in b0c6aa91 before any arm was submitted.

- Server guest on hv02 (debian-13-7.1, kernel 7.1.13+deb13-amd64, AMD
  Ryzen Threadripper 1950X host, 12 guest CPUs, SMT off), cachecannon on
  hv01. TLS 1.3, memory tier, 4 workers, 128 connections, one request in
  flight each, 90/10 GET/SET, 2048 send slots, TLS zero-copy threshold
  65536, the registered send pool on huge pages, default `ZeroCopyHeld`,
  run cap 32. One binary (bins-rl71b, ringline d674a7f0); provider from
  cachebench's `--tls-provider`, TLS13_AES_128_GCM_SHA256 and X25519 on both.
  The guest's 7.1 kernel fails the fixed-buffer probe, so zero-copy runs go
  out from plain iovecs (RINGLINE-71 entry).
- Rack scripts: rack-rl71b plus `server-rl75.patch` (staged as
  `rack-rl75.tgz`). Every arm snapshots per-thread and system counters at
  the start of cachecannon's measured window and 10 s later
  (`counters.txt`). `profile=1` arms run `perf record -e cpu-clock -F 997 -g
  -C <worker CPUs>` for those 10 s; `profile=stat` arms run `perf stat` over
  the worker CPUs and bpftrace counts for the server's pid.
- Profiler: perf's `cpu-clock` software event (the guest has no vPMU, so no
  hardware sampling events; rezolus reads cycles through KVM's pmc page).
  Kernel symbols: every kernel sample in the four profiled arms resolved to
  a symbol (17,144 of 17,144 ring, 18,433 of 18,433 aws-lc-rs). User: the
  cachebench binary's frames resolve; libc has no symbols in the guest, so
  its samples (mostly memcpy, by address) show as `[unknown]`: 38-55% of
  user samples are unresolved, nearly all of them libc.
- Cells: `ring`, `ringb` (ring again, the A-vs-A floor), `awslc`,
  unprofiled, 4 reps; `ringP`/`awslcP` (profile) in reps 0-1;
  `ringS`/`awslcS` (counters) in reps 2-3. Each rep shuffled (seed 75).
  20 arms; ids in `submitted-rl75.txt`.

## Results

### Unprofiled arms: the rise replicates

RINGLINE-75 cells, medians with [min-max]; worker CPU figures from rezolus
over cachecannon's window (`experiments/tls-provider-arms/analyze.py`),
copied runs from the server's counter line (runs `ZeroCopyHeld` refused,
sent with a copying `sendmsg`).

| cell | n | req/s | worker Mcycles/req | worker user µs/req | worker system µs/req | copied runs/req | zero-copy runs/req | GET p99 ms |
|---|---|---|---|---|---|---|---|---|
| ring | 4 | 4,207 [4,128-4,239] | 3.463 [3.432-3.546] | 751.1 [735.5-817.1] | 208.4 [204.7-225.3] | 0.007 [0.005-0.028] | 1.79 [1.77-1.80] | 51.0 [50.6-79.2] |
| ringb | 4 | 4,198 [4,159-4,223] | 3.481 [3.463-3.521] | 750.8 [738.6-798.9] | 208.8 [205.3-228.0] | 0.019 [0.003-0.030] | 1.78 [1.77-1.79] | 53.0 [44.6-58.7] |
| awslc | 4 | 4,467 [4,409-4,490] | 3.276 [3.259-3.291] | 672.0 [670.7-675.9] | 221.4 [218.1-228.5] | 0.069 [0.024-0.129] | 1.73 [1.67-1.77] | 59.4 [48.5-103.8] |
| ringP | 2 | 4,152 [4,130-4,173] | 3.489 [3.467-3.512] | 780.3 [750.5-810.1] | 223.2 [217.6-228.8] | 0.012 [0.004-0.019] | 1.79 [1.78-1.79] | 62.3 [51.6-72.9] |
| awslcP | 2 | 4,384 [4,367-4,400] | 3.302 [3.283-3.321] | 694.2 [685.6-702.8] | 217.2 [212.6-221.8] | 0.057 [0.021-0.094] | 1.74 [1.71-1.78] | 54.8 [51.4-58.2] |
| ringS | 2 | 4,206 [4,205-4,207] | 3.468 [3.458-3.478] | 759.9 [743.2-776.6] | 219.6 [207.5-231.6] | 0.004 [0.002-0.006] | 1.80 [1.79-1.80] | 46.9 [42.7-51.1] |
| awslcS | 2 | 4,452 [4,443-4,461] | 3.285 [3.279-3.291] | 673.4 [669.6-677.2] | 225.3 [219.5-231.1] | 0.060 [0.053-0.067] | 1.74 [1.74-1.75] | 59.8 [57.7-61.9] |

The A-vs-A floor (ringb against ring) is +0.4 µs/req of worker system
time at the median; aws-lc-rs is +13.0 µs/req above ring (RINGLINE-73:
+17.2). Copied runs per request vary 5x within a cell, and in rep 0 the
aws-lc-rs run refused fewer than the ring run (0.024 against 0.028) and was
6.5 µs/req above it.

In rep 2, ring's and ringb's worker system time was about 20 µs/req above
their other reps (225 and 228 µs/req) and their user time higher too (817
and 799 µs/req); the aws-lc-rs run of rep 2 (223) was not high. This widens
the ring ranges; the regressions below take a separate offset per rep.

Regression of worker system µs/req over the unprofiled 1 MiB arms of both
studies (RINGLINE-73's 12 and RINGLINE-75's), one offset per study and rep
(`fit2.py`):

- both studies, unprofiled: n=24 blocks=8 provider only: aws-lc-rs +17.3 ± 3.4 µs/req (dof 15); with copied runs: copied 190 ± 49 µs per run/req; aws-lc-rs +4.3 ± 4.1 µs/req (dof 14)
- RINGLINE-75 only, unprofiled: n=12 blocks=4 provider only: aws-lc-rs +10.1 ± 3.7 µs/req (dof 7); with copied runs: copied 90 ± 79 µs per run/req; aws-lc-rs +4.9 ± 5.9 µs/req (dof 6)
- RINGLINE-73 only: n=12 blocks=4 provider only: aws-lc-rs +24.6 ± 4.6 µs/req (dof 7); with copied runs: copied 228 ± 22 µs per run/req; aws-lc-rs +6.5 ± 2.1 µs/req (dof 6)

Pooled, with the copied runs per request in the model, the provider term
falls to +4.3 ± 4.1 µs/req, and the coefficient is 190 ± 49 µs per copied
run per request. Read at face value, that gives refusals about 12 of the
rise (190 × 0.062). The fit does not support that reading:

- It depends on one arm. RINGLINE-73's `r0-rl73awslc` has the most copied
  runs of any arm (0.170 per request) and the highest system time (252.7
  µs/req). Without it the pooled fit gives copied 85 ± 64 µs and provider
  +8.8 ± 4.2 µs/req; dropping RINGLINE-75's `r1-rl75awslc` as well gives
  copied 34 ± 97 and provider +10.6 ± 4.9 (`fit2.py --drop`, commands
  under "How to reproduce").
- RINGLINE-73 alone gives 228 ± 22 µs per run, which excludes the
  profile's 95 µs per run (below). Its precision comes from the same arm.
- In profiled pair 1 (below) the pooled model predicts aws-lc-rs about
  +21 µs/req above ring (190 × 0.090 + 4.3). The measured differences are
  +4.2 (rezolus) and +8.4 (profile).
- RINGLINE-73 at 4 MiB (copied runs 0.91 against 0.93, system time
  +110 µs/req) and rep 0 here (aws-lc-rs refused fewer runs than ring and
  was 6.5 µs/req above it) both show a provider effect that refusals do not
  explain.

Copied runs and the provider are correlated in these arms (aws-lc-rs
refuses more), so a regression over them cannot separate a refusal cost
from a provider effect with 24 runs. The per-run cost below comes from the
profile.

### Profile: pair 1's difference is copied sends replacing zero-copy sends

Two profiled runs a side (cpu-clock at 997 Hz on the four worker CPUs for
10 s, about 40,000 samples a run), µs/req of worker CPU time (`prof.py`;
inclusive = the function anywhere on the kernel stack):

| | pair 1: ring | aws-lc-rs | B-A | pair 2: ring | aws-lc-rs | B-A |
|---|---|---|---|---|---|---|
| copied runs/req (counter line) | 0.004 | 0.094 | | 0.019 | 0.021 | |
| worker kernel total | 208.9 | 217.3 | +8.4 | 204.0 | 203.1 | -1.0 |
| worker user total | 759.0 | 690.9 | -68.0 | 753.7 | 712.2 | -41.5 |
| `io_sendmsg` (copying SENDMSG) | 0.5 | 15.0 | +14.5 | 3.2 | 3.5 | +0.3 |
| of which `_copy_from_iter` | 0.8 | 6.5 | +5.7 | 1.6 | 1.5 | -0.1 |
| of which `skb_page_frag_refill` | 0.4 | 5.4 | +5.0 | 1.1 | 1.4 | +0.3 |
| of which `kernel_init_pages` | 0.2 | 4.4 | +4.2 | 0.9 | 1.2 | +0.3 |
| `io_sendmsg_zc` (zero-copy SENDMSG_ZC) | 118.3 | 108.1 | -10.1 | 111.5 | 110.8 | -0.8 |
| of which `gup_fast_fallback` | 47.7 | 44.1 | -3.6 | 47.1 | 45.6 | -1.5 |
| `tcp_write_xmit` | 30.2 | 25.7 | -4.5 | 27.1 | 25.7 | -1.4 |
| `io_recv` | 66.4 | 68.5 | +2.0 | 64.3 | 66.4 | +2.2 |

Pair 1 is ringP r0 against awslcP r0, pair 2 ringP r1 against awslcP r1
(`profile-pair1-rl75.txt`, `profile-pair2-rl75.txt`; both pairs pooled in
`profile-diff-rl75.txt`).

- In pair 1 the largest kernel differences are the substitution of copied
  runs for zero-copy runs: `io_sendmsg` rises by 14.5 µs/req while
  `io_sendmsg_zc` falls by 10.1, a net +4.4 µs/req of the profile's
  +8.4. Inside `io_sendmsg` the time is the copy of the run's
  plaintext-sized ciphertext from the send pool into the socket
  (`_copy_from_iter`, `rep_movs_alternative`), allocation of the pages it
  is copied into (`sk_page_frag_refill` to `get_page_from_freelist`), and
  zeroing of those pages as they are allocated (`kernel_init_pages`, 4.4
  of the 5.4 µs/req of allocation).
- In pair 2 the two providers happened to refuse about as many runs, and
  the profile's worker kernel totals differ by -1.0 µs/req. This is a
  control for the profile only: over the same 10 s the worker threads'
  `/proc` stime differs by +7.7 µs/req (207.1 against 214.8), and rezolus
  over the whole window by -16.2 (228.8 against 212.6). The
  B-A differences of the three instruments disagree by up to 24 µs/req
  (pair 2, rezolus against `/proc`), and for one arm (ringP r1) rezolus
  and `/proc` differ by 22 µs/req (228.8 against 207.1). Both are larger
  than the effect under study. So one pair cannot show that aws-lc-rs adds
  no kernel time when refusals are equal; it shows that the copied-send
  path, which is where pair 1's difference lies, does not differ.
- Per run: a copied run costs about 160 µs of kernel time in `io_sendmsg`
  (15.0 µs/req at 0.094 runs/req; 3.2 at 0.019 for ring in pair 2, 170 µs),
  and a zero-copy run about 64 µs in `io_sendmsg_zc` (115 µs/req over 1.79
  runs/req), so a refusal adds about 95 µs net. At the unprofiled cells'
  difference of 0.062 copied runs per request that is about 6 µs/req; in
  pair 1, at 0.090, about 8.6, against the +4.4 seen directly (49 µs net
  per run). The profile
  shows no other path that rises with copied runs.
- `io_recv` is 2.0-2.2 µs/req higher with aws-lc-rs in both pairs, whatever
  the copied runs; receives per request are equal (below). It is the one
  kernel difference that appears without refusals. Two runs a side do not
  establish it.
- `tcp_write_xmit` from the workers' own context falls 1.4-4.5 µs/req with
  aws-lc-rs, and bpftrace counts fewer skbs transmitted from the server's
  context (4.53-4.57 against 5.48-5.60 per request, two counter runs a side), which
  suggests that more of the transmission happens elsewhere, in
  softirq on the NIC queue CPUs, which is not worker system time. Where it
  moved was not measured.
- User side, both pairs pooled: libc samples (memcpy, unresolved in the
  guest) fall 143 µs/req and `_aesni_ctr32_ghash_6x` rises 72 µs/req. Inferred from those
  two totals, since libc is unresolved: the seal now takes the first read
  of the reply data that memcpy used to take.
- Profiling changed throughput by under 2% (4,152 and 4,384 req/s against
  4,207 and 4,467 unprofiled).
- The profiled cells do not show the rise. By rezolus, aws-lc-rs is 6.0
  µs/req below ring in them (217.2 against 223.2), and its 217.2 lies
  below the lowest unprofiled aws-lc-rs run (218.1). The profile gives
  +3.7 µs/req and the threads' `/proc` stime +6.4 (217.5 against 211.1,
  `counters-rl75.tsv`). The profile therefore explains pair 1's
  difference, which is the copied-send substitution. It is not a profile
  of the unprofiled cells' +13 to +17 µs/req, and the part of that rise
  not explained by refusals has no profile.

### Counters

Per request, two counter runs a side (perf stat on the worker CPUs and
bpftrace on the server pid, 10 s; `stat.py`; both runs shown, rep 2 then
rep 3), and the per-thread snapshots from every arm (`counters.py`, medians
of the unprofiled cells, `ctab.py`):

| | ring | aws-lc-rs |
|---|---|---|
| syscalls (all) | 1.441, 1.431 | 1.438, 1.444 |
| `io_uring_enter` | 1.434, 1.423 | 1.429, 1.437 |
| `getrandom`, `mmap`, `munmap`, `madvise`, `futex`, `sendmsg`, `recvfrom` | 0 | 0 (`brk` 0.00005 in one run) |
| io_uring SENDMSG_ZC requests | 1.870, 1.861 | 1.831, 1.806 |
| io_uring SENDMSG (copied runs) | 0.0057, 0.0024 | 0.062, 0.055 |
| io_uring SEND / RECV / POLL_ADD | 1.04 / 4.32 / 0.005; 1.03 / 4.27 / 0.002 | 1.05 / 4.33 / 0.006; 1.03 / 4.30 / 0.002 |
| io_uring internal poll arms (`io_uring_poll_arm`) | 0.19, 0.17 | 0.39, 0.36 |
| `tcp_sendmsg` calls | 3.16, 3.14 | 3.17, 3.12 |
| skbs transmitted from the server's context | 5.48, 5.60 | 4.57, 4.53 |
| page faults on the worker CPUs (user + kernel) | 0.0003, 0.0004 | 0.0036, 0.0004 |
| context switches on the worker CPUs | 0.014, 0.014 | 0.016, 0.013 |
| TLB flushes on the worker CPUs | 0.0011, 0.0011 | 0.0015, 0.0010 |
| worker threads' voluntary / involuntary switches (/proc) | 0.0002 / 0.0066 | 0.0002 / 0.0066 |
| worker threads' `stime` µs/req (/proc) | 204.2 (ring), 204.0 (ringb) | 221.0 |
| pages allocated, system-wide (`pgalloc_normal`) | 8.1 (ring), 10.1 (ringb) | 16.4 |

In the unprofiled cells the worker threads' own `stime` from `/proc`
(+16.8 µs/req against ring) agrees with rezolus's per-CPU system time
(+13.0) on the direction of the rise, so the rise is not an artefact of
how rezolus reads the guest's CPU time. Per run the two can differ by
22 µs/req (above).

Pages allocated per request, counted system-wide, rise by about 8 against
ring (6 against ringb) with aws-lc-rs. 0.06 more copied runs per request
at up to 128 pages each is about 8 pages per request.

The counter cells (ringS, awslcS) have no A-vs-A pair, so for the counts
in the first table, "within the floor" in the prediction's tests cannot
be judged; the differences are reported as measured.

RINGLINE-73's 12 recordings at 1 MiB, re-read for the same counters
(`mine.py`, `rl73-rezolus-1048576.tsv`), agree: `io_uring_enter` 1.44 per
request on both providers and no other syscall above 0.0036 per request,
page faults 0.77 against 0.81 system-wide, context switches 0.007 per
request on both.

### Against the prediction

| Candidate | Result |
|---|---|
| 1. More or longer zero-copy sends, a different `sendmsg` path | Refuted in direction: SENDMSG_ZC per request is lower with aws-lc-rs (1.81-1.83 against 1.86-1.87, two counter runs a side) and `io_sendmsg_zc` time falls. Whether the difference is beyond the floor cannot be judged: the counter cells have no A-vs-A pair. The path that changes is the copying one (candidate 4). |
| 2. Page faults or TLB work | Refuted on size rather than on the stated floor test (the counter cells have no A-vs-A pair, and one aws-lc-rs run had 10x ring's faults): at most 0.004 faults and 0.0015 TLB flushes per request on the worker CPUs, under 0.01 µs/req at a few µs each; no fault path in the profile. |
| 3. `getrandom` or other syscalls | Refuted: no syscall other than `io_uring_enter` above 0.004 per request on either provider. |
| 4. More copied runs | Refuted as the main cause by the stated test, and a contributor. The test was the copy-path difference: under 9 µs/req refutes "main cause", under 1 refutes "contributor". `_copy_from_iter` rose 2.8 µs/req in the pooled profile and 5.7 in pair 1. The copied-send path as a whole (`io_sendmsg`: the copy, page allocation and zeroing) costs about 160 µs gross and 95 µs net per run, about 6 µs/req at the cells' 0.062 more copied runs per request. Copied runs per request again 0.07 against 0.007 (cell medians). |
| 5. More context switches or wakeups | Refuted on the counts: enters, context switches and wakeups per request are equal to two or three figures. No floor for the counter cells, as for 1. |
| 6. A different skb shape | Not supported. skbs transmitted from the server's context went the opposite way to the prediction (4.53-4.57 against 5.48-5.60 per request), and worker `tcp_write_xmit` time fell (-1.4 to -4.5 µs/req). io_uring's internal poll arms doubled as predicted (0.36-0.39 against 0.17-0.19 per request), but io_uring's poll function (`io_arm_apoll`, inclusive) differs by +0.42 and -0.11 µs/req in the two pairs; I did not establish what the extra arms are. `tcp_sendmsg` calls and POLL_ADD requests are equal. No floor for the counter cells, as for 1. |
| 7. Accounting or per-cycle effect | Refuted for pair 1's difference by the stated test: over half of it lies in the copied-send path, which the copied-run count explains. Not tested for the unprofiled cells' rise, which has no profile: in the profiled cells the three instruments give -6.0 (rezolus), +3.7 (profile) and +6.4 (`/proc`) µs/req, and per run they disagree by up to 24 µs/req. |

My guess before measuring was 4 and 6 together at 8-15 µs/req. 4
contributes about 3-6 µs/req, 6 contributes nothing measurable, and the
rest of the rise has no attributed mechanism.

## Why aws-lc-rs is refused more often

From the counter line (not profiled): a refusal happens when zero-copy runs
already hold half the 2048-slot pool: in awslcP rep 0 the counter line's
`zcpool_zc_at_refusal` total is exactly 1024 times the refusal count.
From the code, not measured: a run is admitted only while the slots held
plus the run's own stay at or under half the pool
(`(slab.zc_slots() + run_slots) * 2 <= pool.slot_count()`,
`ringline/src/backend/uring/driver.rs` at d674a7f0, the binary's commit,
on the RINGLINE-71 experiment branch; main 746a155e has the same rule at
line 4164).
A total of exactly 1024 per refusal means every refusal found 1024 slots
held, so no run of any length could be admitted. This holds in all 20
arms. Zero-copy runs hold their slots until the kernel's last
notification for them, so the slots held scale with the push rate times
the time to notification. The product gives a provider ratio of 1.43 against
1.27 measured; at the 32-slot run cap, an upper bound on slots per run,
it is 20-30% below the slots held that were measured. When the kernel posts that notification
relative to the peer's acknowledgement was not measured here. The counter
line has both over cachecannon's window (`holdtime.py`,
`holdtime-rl75.txt`, medians of the unprofiled cells):

| | ring | ringb | aws-lc-rs |
|---|---|---|---|
| zero-copy runs pushed per second | 7,510 | 7,480 | 7,720 |
| time from push to last notification (`zc_notif_ns / zc_released`) | 7.3 ms | 8.1 ms | 10.2 ms |
| zero-copy send operation time (`zc_op_ns / zc_op_done`) | 2.88 ms | 2.84 ms | 2.57 ms |
| zero-copy slots held at a check | 626 | 663 | 792 |

With aws-lc-rs, slots wait longer for their notification (10.2 against
7.3 ms, 25-40% against ring and ringb) and runs are pushed 3% faster, so
most of the extra slots held come from the longer wait, and the average
sits closer to the 1024 limit. I do not know why the notification comes
later with aws-lc-rs; the send operation itself is shorter. The
higher request rate (6%) puts more bytes in flight per connection, and
GET p99 is higher in these arms (59 against 51 ms at the median), which
fits a longer wait for the peer's acknowledgement, but I did not measure
where the time goes.

The limit is ringline's (`TlsSendZcPoolLimit::ZeroCopyHeld`,
`ConfigBuilder::tls_send_zc_pool_limit`), independent of the provider.
*ring* reaches it too (0.002-0.03 copied runs per request in these arms);
aws-lc-rs reaches it about 10 times as often at the median at 1 MiB
(0.069 against 0.007 copied runs per request), and the ranges overlap at
the low end.

## Kernel source

Not read.

## Recommendation

A run refused by `ZeroCopyHeld` goes out as a copying `sendmsg`. On this
kernel a copying send costs about 160 µs of worker kernel time per run of
up to 32 slots (about 512 KiB; the size of the copied runs was not
measured), in the copy, page allocation and zeroing of the allocated
pages, against about 64 µs for the zero-copy send it replaces. The limit
and the copying fallback are ringline's. With aws-lc-rs the limit is
reached more often because slots wait longer for notification, for a
reason not known. At the measured 95 µs net per run this accounts for
about 3-6 µs/req of the 13-17 µs/req rise at 1 MiB. Nothing in this
entry's data points to a per-record syscall, fault or allocation that
ringline's use of aws-lc-rs adds.

Options for the refusal share, untested:

- A larger pool, so that 1 MiB replies at this rate stay under the limit.
  cachebench already takes `--send-slots`; 4096 slots under `ZeroCopyHeld`
  gives a 2048-slot limit. This applies to *ring* too, in proportion to
  its smaller refusal rate. RINGLINE-65's EC2 arms (before RINGLINE-73's
  provider change, Linux 7.3.4, registered pool) found 8192 slots within the floor of 2048 at 1 MiB and
  at 4 MiB under `ZeroCopyHeld` (1686 against 1711 kcyc/req at 1 MiB,
  spreads 16.5% and 5.0%), but `ZeroCopyHeld` refused under 0.1% of
  checks there at 2048 slots, so that data does not show what a larger
  pool does where refusals happen, as on the rack.
- A run refused at the limit waits for slots to be released, instead of
  being sent copying. Its saving is bounded by the refusal share above
  (3-6 µs/req), and it delays the reply by up to the notification
  time (7-10 ms here). Not proposed.
- RINGLINE-71's shrink (`RINGLINE_EXP_RUN_SHRINK`), which sends the prefix
  the limit admits zero-copy: it never fired at cap 32 or 128 on the rack
  (RINGLINE-71 batch b), and here every refusal found the limit's 1024
  slots already held, which leaves no prefix to admit, so it does not
  apply as built.

Proposed follow-up task: "RINGLINE-75 follow-up: aws-lc-rs against ring at
1 MiB and 4 MiB with refusals removed by a 4096-slot pool". Arms on the
rack: aws-lc-rs and ring at `send_slots` 2048 and 4096, 1 MiB and 4 MiB, 8
interleaved reps with a ring A-vs-A floor at each pool size; one profiled
run a side at 4096 slots; and in every arm a per-connection capture of
RTT, cwnd and bytes in flight (`ss -ti` snapshots, or a bpf probe) over
cachecannon's window.

Why this one: in these arms copied runs and the provider move together,
so neither the regression nor the profiles separate a refusal cost from a
provider effect, and the part of the rise this entry does not attribute
(7-14 µs/req at 1 MiB, most of the 110 µs/req at 4 MiB) has no profile.
With refusals near zero for both providers, the 4096-slot arms measure
the provider effect alone and their profiles attribute it. The `ss`
capture tests whether the longer notification wait is a longer wait for
the peer's acknowledgement (more bytes in flight, larger RTT) or
something on the server.

Prediction, from the measured per-run cost: at 4096 slots copied runs per
request fall below 0.01 for both providers. aws-lc-rs's worker system
time falls by about 3-6 µs/req against its 2048-slot arms, and ring's by
under 1. aws-lc-rs then stays 7-14 µs/req above ring at 1 MiB. A fall of
12 µs/req or more, to within the floor of ring, would support the
regression's 190 µs per run over the profile's 95. A fall under 1 µs/req
with copied runs below 0.01 would argue against the refusal account,
though at 8 runs a side (standard error about 2.8 µs/req) it still
overlaps the 3 µs/req end. With 4 runs
a side the standard error of such a difference is about 4 µs/req (fit2's
provider term is ±3.4-4.6), so the follow-up needs 8 runs a side, and even
then a fall between 6 and 12 µs/req decides nothing. At 4 MiB the copied
runs did not differ by provider in RINGLINE-73 (0.91 against 0.93), so
the pool size should not change the provider difference there. Cost:
2048 more slots of 16448 bytes per worker, 32 MiB per worker.

Not proposed: avoiding the page zeroing (`kernel_init_pages`, 4.4 µs/req
of the 15 in pair 1). It comes from the guest kernel zeroing pages as it
allocates them; I take this to be the kernel's zero-on-allocation setting
from the symbol name, and did not check the guest's command line or
configuration. Either way it is outside ringline.

## Lessons / open questions

- A regression over few runs, where the regressor and the factor under
  study are correlated, can be set by its highest-leverage run. Check
  leave-one-out before quoting a coefficient: here one arm moved the
  per-run cost from 85 to 190 µs.
- Pair 2's providers refused the same number of runs and its copied-send
  path did not differ, which separates the provider from the refusals in
  the profile. The three CPU-time instruments disagree per run by more
  than the effect, which limits how far one pair goes.
- Copied runs vary 5x between runs of the same cell (0.024-0.129 for
  aws-lc-rs), so any metric that depends on them needs the copied runs
  reported beside it.
- Open: what makes up the 7-14 µs/req not attributed at 1 MiB; why the
  time to notification is 25-40% longer with aws-lc-rs; what io_uring's
  extra internal poll arms are; whether the 2 µs/req `io_recv` rise is
  real; the 4 MiB rise (+110 µs/req with copied runs unchanged), which
  this entry does not explain.

## How to reproduce

- Fits: `python3 experiments/tls-provider-profile/fit2.py
  experiments/tls-provider-arms/cells-rl73.tsv
  experiments/tls-provider-profile/cells-rl75.tsv`; leave-one-out with
  `--drop=r0-rl73awslc` and `--drop=r0-rl73awslc,r1-rl75awslc`.
- Profiles: `prof.py` over each arm's `perf.script.gz` (SystemsLab
  artifacts of the ids in `submitted-rl75.txt`); outputs committed as
  `profile-diff-rl75.txt` and `profile-pair{1,2}-rl75.txt`.

## Addendum: RINGLINE-77, aws-lc-rs against ring at 2048 and 4096 send slots

Question: with a send pool large enough that `ZeroCopyHeld` refuses almost no
runs, how much worker system time per request does aws-lc-rs cost over *ring*
at 1 MiB and 4 MiB TLS replies, where in the kernel does it go, and is the
longer zero-copy notification wait on the wire/socket queue or in the server's
notification path?

### Method

The plan, restated prediction, and pre-run additions are in
`experiments/tls-provider-rl77/PREDICTIONS.md`, committed in 6b75ddac before
any gate or sweep arm was submitted. SystemsLab context
`01a27723-6d00-702d-4221-abb092d52605` (`ringline-77-provider-4096-slots`),
whose description carries the same prediction.

- Server guest on hv02 (`z1.baremetal`), cachecannon on hv01
  (`z2.baremetal`), reusing RINGLINE-78's image and placement: server image
  `debian-13-7.3-mainline` (kernel `7.3.4-mainline`), base-page registered
  send pool, `L3_GROUPS=2` (workers 0, 2, 4, 6; housekeeping 8; NIC-queue IRQ
  CPUs 10, 12, 14). Client image `debian-13-7.1`.
- Binary and certificates: RINGLINE-74's, unchanged: `bins-rl74.tgz` (sha256
  `1ec4b77d2a61d8a4e79d27cb9da54cd5f5d69c63e08d7fe612ea8e1e842e4384`,
  ringline `12c2e211`, cachebench-ringline with `tls-send-zc-limit`),
  `certs.tgz` (sha256
  `0f0fca0821520fd9c945611509dabfeb975959711b20ea6df90f95ca4e916b68`).
  Provider selected by `--tls-provider` (`tls_provider` parameter), pinned to
  `TLS13_AES_128_GCM_SHA256` and `X25519`.
- Rack scripts: `rack-rl77.tgz` (sha256
  `cce3edd46f2f9e17d0b2af5b001ab4d8e65ecd1c25e774f1f6b12a170e59894a`) =
  `rack-rl78-2l3.tgz` (bakeoff branch `rl78` `6ad346a`, sha256
  `b17cad40fd212e2418ffe7ecc97e6b66861b4b2d47fe6e30b3ba00378c23e858`) plus
  `experiments/tls-provider-rl77/server-rl77.patch`. The patch adds
  RINGLINE-75's `counters.txt` snapshots and `profile=1` worker-CPU
  `perf record -e cpu-clock -F 997 -g` (10 s) plus, in every arm,
  `ss -tinmH state established '( sport = :6379 )'` once a second over those
  10 s on housekeeping CPU 8 (`ss.txt`). Nothing in bakeoff was changed.
- Every arm: TLS 1.3, memory tier, 4 workers, 128 connections, 1 request in
  flight each, 90/10 GET/SET, TLS zero-copy threshold 65536 from the
  registered base-page pool, default `ZeroCopyHeld` half-pool limit, run cap
  32 (`exp_run_cap` empty).
- Design (`experiments/tls-provider-rl77/arms.py`): 12 measured cells
  (`{1 MiB, 4 MiB} x {2048, 4096 slots} x {ring, ringb, awslc}`), 8
  interleaved reps shuffled per rep with seed 77 (96 measured arms), plus 4
  profiled arms (`ringP`, `awslcP` at 4096 slots, 1 MiB in rep 0 and 4 MiB in
  rep 1, kept out of all measured-cell medians) and 1 gate arm
  (`01a27723-896d-71b0-0729-ebc7fc08356d`, ring, 4 MiB, 4096 slots,
  `profile=1`, outside the sweep). Experiment ids in
  `experiments/tls-provider-rl77/submitted-rl77.txt` and `submitted-gate.txt`.
- Validity (`experiments/tls-provider-rl77/check.py`): all 101 arms (gate +
  100 sweep) ended `success` and passed. Every arm ran `7.3.4-mainline` with
  `L3_GROUPS=2`, empty `exp_run_cap`, the label's `tls_provider`,
  `tls_send_zc_registered=true` with no turned-off line and
  `tls_send_zc_fixed` matching `tls_send_zc` (five arms had `fx = zc + 1` on
  a live snapshot from concurrent reads of the two counters across 4 workers;
  one arm truncated its final `submit_mid_pass` line on shutdown after the
  window closed), two counter snapshots, 10 `ss` samples (1,280-1,282
  connection lines), and non-empty `perf.txt` (600 lines) and `perf.script.gz`
  (822-925 KB) on all 4 profiled arms and the gate. Pool size was verified in
  both `setup.log` (`--send-slots 4096` on all 4096-slot arms; omitted at
  2048 because `server.sh` omits the default) and `server.log` (all 4 workers
  allocated `33685504` bytes = 2048 × 16,448 at 2048 slots and `67371008`
  bytes = 4096 × 16,448 at 4096 slots; every arm with refusals logged
  `zcpool_zc_at_refusal / zcpool_refused` equal to exactly `1024` at 2048
  slots and `2048` at 4096 slots).

### Results (measured)

#### Measured cells (n=8 per cell, profile=0) and profiled arms (n=1, separate)

From `experiments/tls-provider-rl77/analyze.py` (`cells-rl77.tsv`) and
`counters_rl77.py` (`counters-rl77.tsv`). Medians over 8 reps with `[min-max]`
(profiled arms listed separately and never pooled with measured cells). Worker
system time is shown from both rezolus (`w_sys rez`) and the worker threads'
`/proc` `stime` (`thr_stime`).

| cell | n | req/s | w_Mcyc | w_user rez µs | w_sys rez µs | thr_stime µs | copied runs/req | busy µs | GET p99 ms |
|---|---|---|---|---|---|---|---|---|---|
| 1M 2048 ring | 8 | 4,228 [4,214-4,242] | 3.463 [3.452-3.474] | 778.1 [773.2-786.3] | 167.1 [162.6-172.5] | 161.7 [150.4-170.2] | 0.0101 [0.0029-0.0277] | 1,403 [1,375-1,446] | 50.5 [43.8-66.6] |
| 1M 2048 ringb | 8 | 4,232 [4,156-4,264] | 3.460 [3.435-3.523] | 777.1 [772.9-867.1] | 168.1 [164.6-205.2] | 163.9 [159.2-179.6] | 0.0099 [0.0050-0.0908] | 1,406 [1,387-1,539] | 55.3 [47.7-223.3] |
| 1M 2048 awslc | 8 | 4,450 [4,415-4,490] | 3.289 [3.260-3.314] | 712.3 [711.2-719.1] | 187.0 [173.7-196.7] | 181.6 [168.7-189.6] | 0.0710 [0.0345-0.1255] | 1,370 [1,358-1,398] | 54.4 [48.2-76.0] |
| 1M 4096 ring | 8 | 4,242 [4,234-4,248] | 3.452 [3.447-3.457] | 777.9 [774.7-812.0] | 166.0 [162.4-180.2] | 162.0 [158.1-165.2] | 0.0000 [0-0] | 1,391 [1,376-1,489] | 56.8 [44.0-103.3] |
| 1M 4096 ringb | 8 | 4,236 [4,079-4,259] | 3.458 [3.439-3.591] | 780.7 [775.5-822.2] | 164.0 [158.1-167.1] | 159.0 [151.4-164.0] | 0.0000 [0-0] | 1,409 [1,386-1,452] | 53.0 [46.4-76.0] |
| 1M 4096 awslc | 8 | 4,529 [4,522-4,548] | 3.232 [3.219-3.238] | 713.2 [709.7-732.4] | 170.1 [168.0-173.0] | 165.2 [161.1-168.3] | 0.0000 [0-0] | 1,373 [1,356-1,426] | 68.9 [49.8-79.7] |
| 4M 2048 ring | 8 | 978.5 [954-991] | 14.96 [14.78-15.33] | 3,324 [3,292-3,338] | 766.2 [710.9-895.9] | 740.6 [685.3-873.0] | 0.696 [0.492-1.236] | 5,909 [5,819-6,033] | 289 [172-302] |
| 4M 2048 ringb | 8 | 971.5 [958-981] | 15.07 [14.93-15.29] | 3,308 [3,288-3,416] | 797.4 [758.6-858.4] | 762.6 [731.5-836.8] | 0.809 [0.632-1.128] | 5,950 [5,862-6,066] | 288 [193-333] |
| 4M 2048 awslc | 8 | 998.5 [992-1,017] | 14.65 [14.39-14.74] | 3,081 [3,075-3,104] | 920.3 [829.2-947.8] | 892.6 [799.8-929.2] | 1.001 [0.716-1.249] | 5,845 [5,748-5,971] | 281 [166-329] |
| 4M 4096 ring | 8 | 1,010 [1,002-1,015] | 14.51 [14.44-14.60] | 3,360 [3,340-3,483] | 608.8 [600.5-667.6] | 586.7 [570.3-618.8] | 0.0120 [0.0023-0.0472] | 5,872 [5,796-5,977] | 247 [193-281] |
| 4M 4096 ringb | 8 | 1,008 [1,005-1,014] | 14.50 [14.45-14.58] | 3,329 [3,311-3,350] | 631.0 [623.8-649.0] | 601.5 [594.2-632.3] | 0.0171 [0.0060-0.0731] | 5,850 [5,760-5,868] | 272 [183-275] |
| 4M 4096 awslc | 8 | 1,047 [1,041-1,051] | 13.99 [13.94-14.07] | 3,139 [3,112-3,151] | 683.5 [678.3-697.3] | 661.1 [633.7-690.5] | 0.0559 [0.0129-0.1580] | 5,729 [5,674-5,796] | 271 [187-285] |
| *1M 4096 ringP* | 1 | 4,199 | 3.451 | 785.6 | 166.4 | 163.5 | 0.0000 | 1,493 | 58.7 |
| *1M 4096 awslcP* | 1 | 4,475 | 3.238 | 719.0 | 174.6 | 169.7 | 0.0000 | 1,442 | 62.9 |
| *4M 4096 ringP* | 1 | 997 | 14.54 | 3,365 | 645.8 | 628.1 | 0.0077 | 6,030 | 275 |
| *4M 4096 awslcP* | 1 | 1,038 | 13.87 | 3,126 | 708.5 | 690.0 | 0.0509 | 5,959 | 294 |

Metering-artifact check: in 95 of 100 arms, `(w_user_us + w_system_us) * rps / 1e6`
lies in `3.99-4.00` cores. Five arms read above 4.05 cores in rezolus (the
same rezolus metering artifact seen in RINGLINE-74 and RINGLINE-78; `/proc`
`thr_stime` is unaffected): `r6-ringbs2048` 1M (4.489 cores, rezolus
`w_sys=205.2`, `/proc=172.3`), `r3-rings4096` 1M (4.201, `180.2` vs `162.9`),
`r4-rings4096` 4M (4.200, `667.6` vs `598.1`), `r3-awslcs4096` 1M (4.097), and
`r3-awslcs2048` 1M (4.067). They widen those cells' rezolus maxima; medians
and `/proc` figures are unaffected.

#### Pool-size effect (2048 to 4096 slots) and OLS separation

From `experiments/tls-provider-rl77/score.py` (`score-rl77.txt`, 8 paired reps
per cell; OLS over all 48 measured arms per value with per-rep intercepts):

- **1 MiB**:
  - `awslc`: copied runs fall from `0.0710` to `0.0000` (no overlap). Worker
    system time falls **-17.0 µs/req** at the median (`-15.6 ± 2.7` paired
    mean, no overlap) in rezolus and **-16.4 µs/req** (`-15.4 ± 3.0`, no
    overlap) in `/proc` `thr_stime`. Throughput rises `+78.5 req/s`
    (`+1.8%`, no overlap), worker Mcycles fall `-0.056` (`-1.7%`, no overlap),
    and `vm_pgalloc` falls `15.9` to `6.2` pages/req (`-9.7`). Per-copied-run
    slope: **239 µs/run** by medians (**213 µs/run** by paired means) in
    rezolus; **231 µs/run** (**211 µs/run** paired) in `/proc`.
  - `ring` / `ringb`: copied runs fall from `0.0101` / `0.0099` to `0.0000`.
    Worker system time moves `-1.1` / `-4.1` µs/req rezolus (`+0.2` / `-4.9`
    `/proc`), overlapping ranges.
  - **Residual provider gap at 1 MiB, 4096 slots** (0.000 copied runs on both
    sides): `awslc` is **+4.1 µs/req** above `ring` (`+3.4 ± 2.0` paired,
    overlapping even without the `r3` artifact: `[162.4-169.6]` vs
    `[168.0-173.0]`) and **+6.1 µs/req** above `ringb` (`+7.4 ± 0.9`, no
    overlap) in rezolus (floor `-2.0`). In `/proc` `thr_stime`: **+3.2** above
    `ring` and **+6.2** above `ringb` (floor `-3.0`), overlapping both. Not
    resolved by the committed rule.
- **4 MiB**:
  - `ring`: copied runs fall `0.696` to `0.0120`; worker system time falls
    **-157.4 µs/req** (`-162.5 ± 19.3`, no overlap) rezolus and **-154.0**
    (`/proc`), **230 / 225 µs per copied run** (`225 / 220` paired). `req/s`
    rises `+31.5` (`+3.2%`, no overlap).
  - `ringb`: copied runs fall `0.809` to `0.0171`; worker system time falls
    **-166.4 µs/req** rezolus and **-161.1** (`/proc`), **210 / 203 µs per
    copied run** (`204 / 198` paired). `req/s` rises `+37.0` (`+3.8%`, no
    overlap).
  - `awslc`: copied runs fall `1.001` to `0.0559` (six of eight reps below
    0.1, `0.0129-0.0855`; `r1` `0.1580` and `r2` `0.1082` above 0.1). Worker
    system time falls **-236.7 µs/req** (`-216.1 ± 16.1`, no overlap) rezolus
    and **-231.5** (`/proc`), **250 / 245 µs per copied run** (`241 / 241`
    paired). `req/s` rises `+48.5` (`+4.9%`, no overlap).
  - Across all three cells at 4 MiB, `io_uring_enter` per request also falls
    from `3.31-3.65` to `2.84-2.93` (`-0.47` to `-0.73`), and `vm_pgalloc`
    falls by `86-124` pages/req (~126-131 pages per eliminated copied run).
  - **Residual provider gap at 4 MiB, 4096 slots**: `awslc` (`683.5` rezolus,
    `661.1` `/proc`) stays **+74.8 / +52.6 µs/req** above `ring` / `ringb` in
    rezolus (`+70.4 ± 9.2` / `+53.3 ± 4.3` paired, floor `+22.2`) and
    **+74.5 / +59.7 µs/req** above `ring` / `ringb` in `/proc` `thr_stime`
    (`+73.6 ± 9.9` / `+57.6 ± 8.5`, floor `+14.8`), with zero range overlap
    against either `ring` or `ringb` in both instruments (**resolved**).
    (The 22.2 µs/req rezolus A-vs-A floor between `ring` and `ringb` at 4 MiB
    4096 slots has no parameter difference in `experiment.json` or
    `cachecannon.toml`, shows identical `rps` 1,010 vs 1,008 and `w_Mcyc`
    14.51 vs 14.50, and overlaps in `/proc` `thr_stime` and `cpu_sys_us`.)
- **OLS with `copied_runs` decoupled from provider** (`y ~ awslc + copied_runs + rep`,
  48 measured arms per value, post-hoc check; clean omits the rezolus
  metering-artifact arms):
  - 1 MiB rezolus: `awslc +3.45 ± 1.66` (clean n=44: `+5.35 ± 0.93`, LOO
    `[+5.01, +5.74]`), `copied +262.2 ± 25.6` (clean: `+216.7 ± 14.7`, LOO
    `[+208.1, +222.2]`).
  - 1 MiB `/proc` `thr_stime`: `awslc +5.04 ± 1.28` (LOO `[+4.58, +5.37]`),
    `copied +218.7 ± 19.7` µs/run (LOO `[+209.3, +225.1]`).
  - 4 MiB rezolus: `awslc +62.60 ± 4.95` (clean n=47: `+64.08 ± 4.37`, LOO
    `[+62.56, +65.62]`), `copied +223.9 ± 5.4` µs/run (clean: `+226.0 ± 4.8`,
    LOO `[+224.8, +229.0]`).
  - 4 MiB `/proc` `thr_stime`: `awslc +68.66 ± 5.72` (LOO `[+65.96, +72.26]`),
    `copied +220.2 ± 6.2` µs/run (LOO `[+217.6, +225.4]`).

#### Zero-copy hold times and per-connection TCP state (`ss.txt`)

From `counters_rl77.py` and `ss_analyze.py` (`ss-rl77.tsv`, medians over n=8
measured arms). Per `ss`'s output format, missing `unacked:`, `notsent:`, and
`bytes_retrans:` fields are read as `0`. Because more than half of the 128
connections are between replies at any 1-second snapshot (cell-median
`unacked > 0` fraction 23-46%), the committed per-arm medians of `unacked`,
`bytes_in_flight`, and `skmem w` are `0` in 93 of 96 measured arms (and
`notsent` in 96 of 96); three 1 MiB 4096-slot `awslc` arms had `unacked > 0`
on more than half of samples (`r1` `01a27743-3327`: 53.6%, median 8; `r2`
`01a27743-37aa`: 54.8%, median 12; `r4` `01a27743-47be`: 52.8%, median 1),
leaving all 12 cell medians at `0`. The table therefore reports per-arm means
and the nonzero fraction
of `unacked` (post-hoc summaries) alongside the committed medians of `rtt`
and `cwnd` and the retransmit figures (`bretrans_med` cumulative median per
connection, and `win_ret%` = windowed `delta bytes_retrans / delta bytes_sent`
over the ~9 s between samples 1 and 10).

| cell (n=8) | notif ms | op ms | zc_held | rtt med ms | cwnd med | unacked mean (nz%) | notsent mean kB | skmem w mean kB | bretrans med MB | win_ret% |
|---|---|---|---|---|---|---|---|---|---|---|
| 1M 2048 ring | 7.08 | 3.54 | 655 | 0.673 | 84.5 | 16.5 (31.2%) | 81.8 | 133.2 | 4.36 | 1.30% |
| 1M 2048 ringb | 7.18 | 3.65 | 664 | 0.673 | 85.0 | 17.1 (33.4%) | 82.2 | 134.1 | 4.45 | 1.30% |
| 1M 2048 awslc | 9.31 | 3.67 | 798 | 0.824 | 71.0 | 21.9 (41.5%) | 123.4 | 193.6 | 4.61 | 1.28% |
| 1M 4096 ring | 7.28 | 3.59 | 673 | 0.696 | 81.5 | 17.9 (33.9%) | 94.0 | 151.4 | 4.33 | 1.27% |
| 1M 4096 ringb | 7.36 | 3.64 | 683 | 0.677 | 82.0 | 16.1 (31.4%) | 84.0 | 134.6 | 4.34 | 1.26% |
| 1M 4096 awslc | 10.59 | 3.84 | 947 | 0.879 | 64.0 | 23.3 (46.0%) | 141.8 | 220.8 | 4.92 | 1.34% |
| 4M 2048 ring | 9.83 | 4.70 | 785 | 0.660 | 78.8 | 14.5 (23.1%) | 100.8 | 149.5 | 3.83 | 1.19% |
| 4M 2048 ringb | 10.62 | 4.70 | 800 | 0.648 | 75.8 | 14.6 (23.4%) | 109.6 | 162.8 | 3.95 | 1.24% |
| 4M 2048 awslc | 11.29 | 4.54 | 823 | 0.683 | 75.0 | 14.8 (26.4%) | 122.6 | 178.2 | 4.01 | 1.20% |
| 4M 4096 ring | 9.81 | 6.54 | 1,007 | 0.777 | 78.3 | 17.4 (29.2%) | 98.0 | 156.5 | 4.06 | 1.25% |
| 4M 4096 ringb | 10.38 | 6.69 | 1,062 | 0.790 | 78.0 | 17.2 (29.2%) | 98.2 | 156.0 | 4.02 | 1.22% |
| 4M 4096 awslc | 12.22 | 6.66 | 1,198 | 0.795 | 70.3 | 16.6 (30.9%) | 116.1 | 175.9 | 4.06 | 1.22% |

- At **1 MiB**, aws-lc-rs's longer notification hold time (`+30-31%` at 2048
  slots, `+44-45%` at 4096) is accompanied by `+22-30%` higher median `rtt`,
  `-16-22%` smaller median `cwnd`, `+28-44%` higher mean `unacked` / bytes in
  flight (`31.8-33.7` vs `23.4-25.9` kB — 4 to 6 times the `+5.2-6.9%` req/s
  ratio), `+50-69%` higher mean `notsent`, and `+44-64%` higher mean
  `skmem w`. Individual cell ranges overlap with one of the two ring cells in
  most metrics (e.g., at 1M 4096 slots `awslc` does not overlap `ringb` on
  `rtt`, `cwnd`, `unacked_mean`, `notsent_mean`, or `skmem_w_mean`, and
  overlaps one high `ring` arm), while paired diffs are 4-6 SE above zero.
- At **4 MiB 4096 slots**, `rtt` (`0.795` vs `0.777-0.790` ms) and mean
  `unacked` (`16.6` vs `17.2-17.4`) are level across providers, while `cwnd`
  sits `-10%` lower (`70.3` vs `78.0-78.3`), `notsent` `+18%` higher (`116`
  vs `98` kB), `skmem w` `+12-13%` higher (`176` vs `156` kB), and
  `notif_ms` `+18-25%` longer (`12.2` vs `9.8-10.4` ms, ranges overlap).
- **Retransmits do not explain the provider differences**: `win_ret%` is
  level across providers in all four strata (`1.19-1.34%`, overlapping ranges
  within 0.08 percentage points; rezolus `tcp_retransmit` per request at 4096
  slots is `15.93`/`15.93` vs `16.82` at 1 MiB and `64.12`/`64.88` vs `63.94`
  at 4 MiB, overlapping).

#### 4096-slot profiles (`ringP` vs `awslcP`, n=1 per side)

Mutually exclusive worker-kernel breakdown (`score.py`, `perf.script.gz`,
100% kernel symbol resolution: 6,694/6,694 and 7,718/7,718 at 1 MiB;
6,160/6,160 and 7,073/7,073 at 4 MiB; full symbol tables in
`profile-1m-rl77.txt` and `profile-4m-rl77.txt`). One profiled run a side is
one run and is not counted as resolved.

| category (µs/req, worker kernel) | 1M ringP | 1M awslcP | 1M B-A | 4M ringP | 4M awslcP | 4M B-A |
|---|---|---|---|---|---|---|
| copied runs/req (counter line) | 0.0000 | 0.0000 | 0.0000 | 0.0077 | 0.0509 | +0.0432 |
| `io_recv`: `skb_copy_datagram_iter` | 52.07 | 59.15 | +7.08 | 233.30 | 257.71 | +24.41 |
| `io_recv`: other + ack/xmit | 14.12 | 16.32 | +2.20 | 64.59 | 63.19 | -1.40 |
| `io_sendmsg_zc`: `tcp_stream_alloc_skb` | 22.41 | 23.35 | +0.95 | 86.02 | 100.20 | +14.19 |
| `io_sendmsg_zc`: `skb_zerocopy_iter_stream` | 4.99 | 5.11 | +0.12 | 15.49 | 20.78 | +5.28 |
| `io_sendmsg_zc`: `io_import_reg_vec` | 6.35 | 7.28 | +0.93 | 26.36 | 28.31 | +1.95 |
| `io_sendmsg_zc`: `release_sock` + other | 8.08 | 9.50 | +1.43 | 30.48 | 38.16 | +7.68 |
| `io_sendmsg_zc`: `tcp_write_xmit` | 26.25 | 24.92 | -1.33 | 99.09 | 97.79 | -1.31 |
| `io_sendmsg` (copied runs) | 0.00 | 0.00 | 0.00 | 1.01 | 9.66 | +8.66 |
| `io_send` + `__io_run_local_work` + syscall/other | 25.41 | 27.15 | +1.74 | 62.57 | 67.44 | +4.87 |
| **worker kernel total (perf)** | **159.68** | **172.79** | **+13.10** | **618.91** | **683.26** | **+64.36** |
| worker system (rezolus / `/proc`) | 166.4 / 163.5 | 174.6 / 169.7 | +8.2 / +6.2 | 645.8 / 628.1 | 708.5 / 690.0 | +62.7 / +61.9 |

- In the **4 MiB pair**, all three instruments agree (`+64.4` perf, `+62.7`
  rezolus, `+61.9` `/proc`), matching the 8-rep measured cells (`+53` to
  `+75`). Every one of the four worker threads rose (`+7.4` to `+24.6`
  µs/req). Three mutually exclusive kernel-leaf subtrees (`score-rl77.txt`)
  account for 92% (`+59.5`) of `+64.36`:
  1. `io_sendmsg_zc` (`+27.8`, 43%; `prof.py` inclusive `+27.7`): concentrated
     in `tcp_stream_alloc_skb` / `__alloc_skb` (`+14.2`, containing
     `kmem_cache_alloc_node_noprof` `+9.2`, within which `memset_orig` is
     `+7.9`; across all worker kernel paths `profile-4m-rl77.txt` has
     inclusive `+9.3` / `+8.5`), `skb_zerocopy_iter_stream` (`+5.3`),
     setup/lock (`+5.5`), `release_sock` (`+2.2`), and `io_import_reg_vec`
     (`+2.0`), while `tcp_write_xmit` fell (`-1.3`, with `__tcp_transmit_skb`
     `-5.6` and `iavf_xmit_frame` `-4.3` in `profile-4m-rl77.txt`).
  2. `io_recv` (`+23.0`, 36%; `prof.py` inclusive `+24.0`): concentrated in
     `skb_copy_datagram_iter` (`+24.4`, containing `rep_movs_alternative`
     `+20.7`, `145.3` to `166.0` µs/req, `+14.3%`). Receive volume and call
     count did not differ (`rx_KiB` `410.4` vs `412.6` KiB/req, `tcp_rx`
     `13.81` vs `13.87`/req, SET fraction `10.03%` vs `10.05%`, `net-rl77.tsv`).
  3. `io_sendmsg` (`+8.66`, 13%, for the remaining `+0.0432` copied
     runs/req, `200` µs gross per copied run).
- In the **1 MiB pair** (0 copied runs on both sides), the profile gap
  (`+13.10` perf, `+8.2` rezolus, `+6.2` `/proc`) sits above the 8-rep
  measured gap (`+3.2` to `+6.2`). `io_sendmsg` is `0.00` on both sides;
  `io_recv` (`+9.3`, `skb_copy_datagram_iter` `+7.1`, `rep_movs_alternative`
  `+4.1`) is again the largest difference, with `io_sendmsg_zc` `+2.1`
  (`tcp_stream_alloc_skb` `+1.0`, `io_import_reg_vec` `+0.9`, offset by
  `tcp_write_xmit` `-1.3`).
- Across the 8-rep measured 4096-slot cells (`net_stats.py` -> `net-rl77.tsv`,
  from rezolus `network_host_packets`, `tcp_packets`, and `tcp_bytes`),
  `nic_tx` rises with aws-lc-rs (`40.0`/`39.2` to `43.9` at 1 MiB;
  `155.8`/`158.3` to `162.8` at 4 MiB, `+4.5%` in medians and `+7.5%` in the
  4M profiled pair), and `tcp_tx` (`sends`) rises (`2.97`/`2.98` to `3.14` at
  1 MiB; `9.27`/`9.46` to `9.63` at 4 MiB), while `tcp_rx` and `rx_KiB` are
  level (`4.20`/`4.19` vs `4.20` and `102.7`/`102.3` vs `102.6` KiB at 1 MiB;
  `13.93`/`13.85` vs `13.77` and `414.3`/`411.9` vs `409.4` KiB at 4 MiB).

### Scored against the prediction (`PREDICTIONS.md`, 6b75ddac)

Filed prediction:

1. **At 4096 slots copied runs/req fall below 0.01 for both providers**:
   **Holds at 1 MiB** (`0.0000` for `ring`, `ringb`, and `awslc`, all 24
   measured arms and both profiled arms). **Fails at 4 MiB** (medians
   `0.0120`, `0.0171`, `0.0559`; six of eight `awslc` reps below 0.1, two
   above at `0.158` and `0.108`).
2. **aws-lc-rs 1 MiB worker system time falls ~3-6 µs/req from 2048 to 4096;
   ring by < 1**: **Refuted in size for aws-lc-rs** — it fell **-17.0 µs/req**
   rezolus (**-16.4 µs/req** `/proc`, no overlap), 3-5× larger than 3-6.
   `ring` fell `-1.1` (`+0.2` `/proc`), `ringb` `-4.1` (`-4.9` `/proc`),
   overlapping.
3. **aws-lc-rs stays 7-14 µs/req above ring at 1 MiB, 4096 slots**:
   **Refuted** — it stays only **+4.1 µs/req** above `ring` and **+6.1** above
   `ringb` (rezolus; **+3.2 / +6.2** `/proc`; OLS `+5.0-5.4`), below 7-14 and
   not resolved by the committed rule.
4. **A fall >= 12 µs/req (to within the floor of ring) supports the
   regression's 190 µs/run over the profile's 95**: **Triggered** — the fall
   is **16.4-17.0 µs/req**, supporting the ~190-220 µs/run figure on this
   guest.
5. **At 4 MiB pool size should not change the provider difference**:
   **Refuted** — the provider gap narrowed from `+154 / +123 µs/req` at 2048
   slots (`+152 / +130` `/proc`) to `+74.8 / +52.6` at 4096 slots
   (`+74.5 / +59.7` `/proc`), because at 2048 slots aws-lc-rs refused more
   runs than ring (`1.001` vs `0.696-0.809`), unlike RINGLINE-73's 7.1 arms
   (`0.93` vs `0.91`), and 4096 slots removed almost all of that refusal gap.

Pre-run additions in `PREDICTIONS.md` (scored separately):

- **Per-copied-run slope** (predicted 49-95 µs/run; >= 190 supports the
  regression): **>= 190 in every stratum with delta >= 0.03** — `239`/`231`
  µs/run (paired `213`/`211`) for 1 MiB `awslc`; `230`/`225` (`ring`),
  `210`/`203` (`ringb`), `250`/`245` (`awslc`) at 4 MiB; OLS `217-226` µs/run
  across both sizes and both instruments.
- **4 MiB clause-1 expectation** (predicted 0.3-0.5 at 4096; if > 0.1, do not
  attribute): copied runs fell much further than 0.3-0.5 — to cell medians
  `0.012`, `0.017`, and `0.056` (profiled pair `0.0077` and `0.0509`),
  clearing the 0.1 threshold at the cell median and in the profiled pair,
  though 2 of 8 `awslc` reps exceeded 0.1 (`0.158`, `0.108`). The 4 MiB
  attribution is therefore reported with that caveat (and the profile
  isolates the remaining copied runs explicitly as `+8.66` of `+64.36`
  µs/req).
- **`ss` test**: at 1 MiB, `rtt`, `cwnd`, mean `unacked`/`bytes_in_flight`
  (4-6× the req/s ratio), `notsent`, and `skmem w` all move strongly in the
  direction of longer network/socket queueing, while retransmits are level.
  At 4 MiB 4096 slots, `rtt` and mean `unacked` are level while `cwnd` (-10%)
  and `notsent`/`skmem w` (+12-18%) still move modestly.

### Inferred

- **Why a copied run costs ~215-226 µs net here vs RINGLINE-75's profile's
  95 µs**: two factors, inferred from combining the two profiles and the
  counter lines (not separately controlled on one kernel). First, with the
  registered pool on 7.3.4, `gup_fast_fallback` is gone, so `io_sendmsg_zc`
  falls from ~64 µs/run (RINGLINE-75 on 7.1) to ~36-40 µs/run here, while
  `io_sendmsg` on 7.3.4 measures ~190-200 µs/run gross (`9.66 / 0.0509` in
  `4M awslcP`), giving ~155-165 µs/run net directly. Second, eliminating
  copied runs at 4 MiB also removes 0.47-0.73 `io_uring_enter` calls/req
  (~0.7-0.8 fewer enters per eliminated copied run) and ~126-131 page
  allocations per run; the remaining ~55-65 µs/run above the direct
  `io_sendmsg - io_sendmsg_zc` difference likely includes those extra
  `io_uring_enter` round-trips and page-allocator/cache side effects.
- **Why aws-lc-rs holds zero-copy slots longer at 1 MiB**: aws-lc-rs's lower
  user time drives 5.3-6.8% higher throughput (34.2 vs 32.0 Gbps TX at 1 MiB
  4096 slots), pushing the bonded link / TCP congestion control harder: `rtt`
  rises 22-30%, `cwnd` drops 16-22%, and unsent zero-copy ciphertext queues
  in the socket (`notsent` +50-69%, `skmem w` +44-64%), delaying ACK and
  notification release by 30-45%. Retransmit rate is unchanged, so it is not
  a burst of packet loss.
- **Why aws-lc-rs still costs +53 to +75 µs/req of worker kernel time at
  4 MiB 4096 slots** (and ~4-6 µs/req at 1 MiB): the 4 MiB profile (n=1 a
  side) shows no new syscall or provider-specific kernel path; instead, the
  same two hot memory-touching paths slow down by ~11-16% — `io_recv`'s
  `skb_copy_datagram_iter` (`rep_movs_alternative` `+20.7` µs/req on
  identical 410-413 KiB/req receive volume) and `io_sendmsg_zc`'s
  `tcp_stream_alloc_skb` (`+14.2`, containing `kmem_cache_alloc_node_noprof`
  `+9.2`, within which `memset_orig` is `+7.9`) and `skb_zerocopy_iter_stream` (`+5.3`). Part of the
  `tcp_stream_alloc_skb` rise tracks the `+4.5%` (`+7.5%` in the profiled
  pair) increase in `nic_tx` skbs per request (consistent with smaller `cwnd`
  and more `tcp_tx` retries). The shared ~14% slowdown in `rep_movs_alternative`
  on identical receive bytes and in `__alloc_skb`/`memset_orig` is consistent
  with higher DRAM/L3 cache and slab-working-set pressure on the 4-core
  shared-L3 Zen 1 CCX (faster request rate +3.7-6.8%, 13-40% more zero-copy
  slots held simultaneously, 12-64% larger socket write queues). Because this
  guest has no hardware cache-miss counters, cache/DRAM contention is
  inferred rather than directly measured.
- **No ringline code change is called for**: at 1 MiB with refusals removed,
  the remaining provider system-time difference (~4-6 µs/req) is within noise
  and dwarfed by aws-lc-rs's `-65` µs/req user-time saving (`+6.8%` req/s);
  at 4 MiB with 4096 slots, aws-lc-rs still wins `+3.7%` req/s and `-3.6%`
  worker cycles despite the `+63-69` µs/req kernel-time rise. The practical
  takeaway is pool sizing: raising `send_slots` from 2048 to 4096 on this
  rack workload removes virtually all `ZeroCopyHeld` refusals and gains
  `+1.8%` req/s for aws-lc-rs at 1 MiB and `+3.2-4.9%` req/s for both
  providers at 4 MiB (costing 32 MiB per worker).

### Kernel source

Not read.

### How to reproduce (RINGLINE-77)

- Validity: `python3 experiments/tls-provider-rl77/check.py experiments/tls-provider-rl77/submitted-rl77.txt /tmp/rl77-fetch`
- Per-arm and per-cell metrics: `python3 experiments/tls-provider-rl77/analyze.py <bakeoff rl78>/cachebench/rack experiments/tls-provider-rl77/submitted-rl77.txt /tmp/rl77-data > experiments/tls-provider-rl77/cells-rl77.tsv`
- `/proc` counters and hold times: `python3 experiments/tls-provider-rl77/counters_rl77.py experiments/tls-provider-rl77/cells-rl77.tsv /tmp/rl77-data > experiments/tls-provider-rl77/counters-rl77.tsv`
- Per-connection `ss` stats: `python3 experiments/tls-provider-rl77/ss_analyze.py experiments/tls-provider-rl77/cells-rl77.tsv /tmp/rl77-data > experiments/tls-provider-rl77/ss-rl77.tsv`
- Rezolus network stats and SET fraction: `python3 experiments/tls-provider-rl77/net_stats.py <bakeoff rl78>/cachebench/rack experiments/tls-provider-rl77/submitted-rl77.txt /tmp/rl77-data > experiments/tls-provider-rl77/net-rl77.tsv`
- Scoring, OLS, and profile breakdown: `python3 experiments/tls-provider-rl77/score.py experiments/tls-provider-rl77 /tmp/rl77-data > experiments/tls-provider-rl77/score-rl77.txt`
- Profiles: `experiments/tls-provider-profile/prof.py` on the 1 MiB (`01a27743-30fa` vs `01a27743-2c99`) and 4 MiB (`01a27743-3171` vs `01a27743-36d6`) pairs, saved as `profile-1m-rl77.txt` and `profile-4m-rl77.txt`.
