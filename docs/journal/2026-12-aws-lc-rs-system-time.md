# Why worker system time rises with aws-lc-rs at 1 MiB TLS replies

- **Status:** closed, partly explained. The rise replicates (+13.0 µs/req
  by rezolus, +16.8 by the threads' `/proc` stime, unprofiled cells, 4 runs
  a side; floor +0.4). More runs refused by `ZeroCopyHeld` and sent copying
  account for about 3-6 µs/req of it. The 95 µs of kernel time net per
  refused run derived from the profile's per-run costs, times 0.062 more
  copied runs per request, gives 6; pair 1's direct net (+4.4 µs/req at
  0.090 more copied runs, 49 µs per run) scaled to 0.062 gives 3. The rest,
  about 7-14 µs/req, is not attributed to a kernel path. A regression that
  gives refusals most of the rise rests on one arm. Why zero-copy slots
  wait longer for notification with aws-lc-rs is open.
- **Span:** Dec 2026 · RINGLINE-75 · branch `task/ringline-75-*` ·
  SystemsLab context `01a23e97-0c6d-7088-8562-f507969fc5ec`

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
