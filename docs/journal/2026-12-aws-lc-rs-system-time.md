# Why worker system time rises with aws-lc-rs at 1 MiB TLS replies

- **Status:** closed; most of the rise is more runs refused by
  `ZeroCopyHeld` and sent copying; 0-8 µs/req is not attributed, and why
  slots are held longer with aws-lc-rs is open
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

### Unprofiled arms: the rise replicates, and it follows copied runs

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
falls to +4.3 ± 4.1 µs/req, within its error of zero. The two studies
differ. RINGLINE-73 alone leaves +6.5 ± 2.1 µs/req, about 3 standard errors
from zero. RINGLINE-75 alone gives a copied-run coefficient of 90 ± 79,
which by itself barely separates from zero: its copied runs spread less.
The attribution therefore rests mostly on RINGLINE-73's arms and the
profile. The coefficient (about 190 µs per copied run per request pooled)
is the system time a copied run adds over the zero-copy run it replaces,
plus anything else that rises with refusals.

### Profile: copied sends replace zero-copy sends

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

- In pair 1 the kernel difference is the substitution of copied runs for
  zero-copy runs: `io_sendmsg` rises by 14.5 µs/req while `io_sendmsg_zc`
  falls by 10.1. Inside `io_sendmsg` the time is the copy of the run's
  plaintext-sized ciphertext from the send pool into the socket
  (`_copy_from_iter`, `rep_movs_alternative`), allocation of the pages it
  is copied into (`sk_page_frag_refill` to `get_page_from_freelist`), and
  zeroing of those pages as they are allocated (`kernel_init_pages`, 4.4
  of the 5.4 µs/req of allocation).
- In pair 2 the two providers happened to refuse about as many runs, and
  the profile's worker kernel totals differ by -1.0 µs/req. This is a
  control for the profile only: over the same 10 s the worker threads'
  `/proc` stime differs by +7.7 µs/req (207.1 against 214.8), and rezolus
  over the whole window by -16.2 (228.8 against 212.6). Between arms the
  profile's kernel total and `/proc` stime differ by 3-12 µs/req, which is
  the size of the effect, so one pair cannot show that aws-lc-rs adds no
  kernel time when refusals are equal; it shows that the copied-send path,
  which is where pair 1's difference lies, does not differ.
- Per run: a copied run costs about 160 µs of kernel time in `io_sendmsg`
  (15.0 µs/req at 0.094 runs/req; 3.2 at 0.019 for ring in pair 2, 170 µs),
  and a zero-copy run about 64 µs in `io_sendmsg_zc` (115 µs/req over 1.79
  runs/req), so a refusal adds about 95 µs net. That is half the
  regression's 190 µs per run. I do not know what makes up the rest; the
  profile shows no other path that rises with copied runs, and the
  regression's error (±50 µs) does not exclude 95.
- `io_recv` is 2.0-2.2 µs/req higher with aws-lc-rs in both pairs, whatever
  the copied runs; receives per request are equal (below). It is the one
  kernel difference that appears without refusals, and it is the size of
  the regression's residual provider term. Two runs a side do not
  establish it.
- `tcp_write_xmit` from the workers' own context falls 1.4-4.5 µs/req with
  aws-lc-rs, and bpftrace counts fewer skbs transmitted from the server's
  context (4.53-4.57 against 5.48-5.60 per request, two counter runs a side), so more
  of the transmission happens elsewhere (softirq on the NIC queue CPUs,
  which is not worker system time).
- User side, both pairs pooled: libc samples (memcpy, unresolved in the
  guest) fall 143 µs/req and `_aesni_ctr32_ghash_6x` rises 72 µs/req, as
  in BAKEOFF's profile: the seal now takes the first read of the reply
  data that memcpy used to take.
- Profiling changed throughput by under 2% (4,152 and 4,384 req/s against
  4,207 and 4,467 unprofiled); worker system time in the profiled arms
  (223.2 ring, 217.2 aws-lc-rs) lies inside the unprofiled spread.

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

The worker threads' own `stime` from `/proc` agrees with rezolus's per-CPU
system time and with the profile's kernel samples on the direction and
size of the rise, so it is not an artefact of how the guest charges ticks.
Pages allocated per request, counted system-wide, rise by about 8 against
ring (6 against ringb) with aws-lc-rs: about 0.06
more copied runs per request of up to 32 slots (about 512 KiB, 128 pages)
each is 8 pages.

RINGLINE-73's 12 recordings at 1 MiB, re-read for the same counters
(`mine.py`, `rl73-rezolus-1048576.tsv`), agree: `io_uring_enter` 1.44 per
request on both providers and no other syscall above 0.0036 per request,
page faults 0.77 against 0.81 system-wide, context switches 0.007 per
request on both.

### Against the prediction

| Candidate | Result |
|---|---|
| 1. More or longer zero-copy sends, a different `sendmsg` path | Refuted as stated: SENDMSG_ZC per request is lower with aws-lc-rs (1.81-1.83 against 1.86-1.87) and `io_sendmsg_zc` time falls. The path that changes is the copying one (candidate 4). |
| 2. Page faults or TLB work | Refuted on size rather than on the stated floor test (the counter cells have no ringb arm, and one aws-lc-rs run had 10x ring's faults): at most 0.004 faults and 0.0015 TLB flushes per request on the worker CPUs, under 0.01 µs/req at a few µs each; no fault path in the profile. |
| 3. `getrandom` or other syscalls | Refuted: no syscall other than `io_uring_enter` above 0.004 per request on either provider. |
| 4. More copied runs | Confirmed as the main cause, measured more widely than stated: the prediction's test was the copy alone (`_copy_from_iter` at 9 µs/req or more for "main cause"), which rose only 2.8 µs/req in the pooled profile; the copied-send path as a whole (`io_sendmsg`, adding page allocation and zeroing) costs about 160 µs gross per run against the predicted 50-100, about 95 net of the zero-copy run replaced. In the pooled regression the copied runs account for all but 0-8 µs/req of the rise. |
| 5. More context switches or wakeups | Refuted: enters, context switches and wakeups per request equal. |
| 6. A different skb shape | The stated refutation test failed in the opposite direction: skbs transmitted from the server's context fall (4.53-4.57 against 5.48-5.60), lowering worker kernel time (`tcp_write_xmit` -1.4 to -4.5 µs/req), and io_uring's internal poll arms double (0.36-0.39 against 0.17-0.19 per request). The extra 0.2 poll arms per request do not show in the profile as a path that rises (io_uring poll functions, `io_arm_apoll` and its callees, differ by under 0.2 µs/req); I did not establish what they are. `tcp_sendmsg` calls and POLL_ADD requests are equal. Not a cause of the rise. |
| 7. Accounting or per-cycle effect | Refuted for cell medians: `/proc` thread `stime` (+17 µs/req), rezolus (+13) and the profile's kernel samples rise together across cells. Per run the three disagree by up to 8-17 µs/req (pair 2 above), so single-run comparisons cannot test it. |

My guess before measuring (4 and 6, 8-15 µs/req) was right about 4 and
wrong about 6.

## Why aws-lc-rs is refused more often

From the counter line (not profiled): a refusal happens when zero-copy runs
already hold half the 2048-slot pool: in awslcP rep 0 the counter line's
`zcpool_zc_at_refusal` total is exactly 1024 times the refusal count, and a
run is admitted only while the slots held stay at or under 1024, so every
refusal found 1024 slots held. This holds in all 20 arms. Zero-copy runs hold their slots until the
kernel's notification, after the peer acknowledges the bytes, so the slots
held are about the push rate times the time to notification. The counter
line has both over cachecannon's window (`holdtime.py`,
`holdtime-rl75.txt`, medians of the unprofiled cells):

| | ring | ringb | aws-lc-rs |
|---|---|---|---|
| zero-copy runs pushed per second | 7,510 | 7,480 | 7,720 |
| time from push to last notification (`zc_notif_ns / zc_released`) | 7.3 ms | 8.1 ms | 10.2 ms |
| zero-copy send operation time (`zc_op_ns / zc_op_done`) | 2.88 ms | 2.84 ms | 2.57 ms |
| zero-copy slots held at a check | 626 | 663 | 792 |

The push rate rises 3%, while the time to notification rises 25-40%, so
most of the extra held slots come from slots being held longer, and the
average sits closer to the 1024 limit. I do not know why the notification
comes later with aws-lc-rs; the send operation itself is shorter. The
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

A run refused by `ZeroCopyHeld` goes out as a copying `sendmsg`, and on
this kernel a copying send costs about 160 µs of worker kernel time per
run of up to 32 slots (about 512 KiB; the size of the copied runs was not
measured), in the copy, page allocation and zeroing of the allocated pages,
against about 64 µs for the zero-copy send it replaces. The limit and the
copying fallback are ringline's; aws-lc-rs raises how often the limit is
reached by holding slots longer and pushing slightly faster.

What would remove it, untested:

- A larger pool or a larger zero-copy share of it, so that 1 MiB replies at
  this rate stay under the limit. cachebench already takes `--send-slots`;
  4096 slots under `ZeroCopyHeld` gives a 2048-slot limit. This applies to
  *ring* too, in proportion to its smaller refusal rate.
- RINGLINE-71's shrink (`RINGLINE_EXP_RUN_SHRINK`), which sends the prefix
  the limit admits zero-copy: it never fired at cap 32 or 128 on the rack
  (RINGLINE-71 batch b), and here every refusal found the limit's 1024
  slots already held, which leaves no prefix to admit, so it does not
  apply as built.

Proposed follow-up task: "RINGLINE-75 follow-up: does a larger TLS send pool
remove aws-lc-rs's extra copied runs at 1 MiB and 4 MiB?" Arms on the rack:
aws-lc-rs and ring at `send_slots` 2048 and 4096 (and 8192 at 4 MiB), 1 MiB
and 4 MiB, 4 reps with a ring A-vs-A floor. Prediction: at 4096 slots
aws-lc-rs's copied runs per request fall to *ring*'s and its worker system
time falls to within the floor of *ring*'s at 1 MiB; at 4 MiB, where
RINGLINE-73 measured copied runs unchanged by the provider (0.91 against
0.93) but system time +110 µs/req, the rise is something else, and that
cell tests whether it is. Cost: the pool's memory (2048 more slots of 16448
bytes per worker, 32 MiB per worker).

Not proposed: avoiding the page zeroing (`kernel_init_pages`, 4.4 µs/req of
the 15 in pair 1). It comes from the guest kernel zeroing pages as it
allocates them; I take this to be the kernel's zero-on-allocation setting
from the symbol name, and did not check the guest's command line or
configuration. Either way it is outside ringline.

## Lessons / open questions

- Pair 2's providers refused the same number of runs and its copied-send
  path did not differ, which separates the provider from the refusals in
  the profile; the per-run disagreement between the three CPU-time
  instruments limits how far one pair goes.
- Copied runs vary 5x between runs of the same cell (0.024-0.129 for
  aws-lc-rs), so any metric that depends on them needs the copied runs
  reported beside it.
- Open: why the time to notification is 25-40% longer with aws-lc-rs;
  what io_uring's extra internal poll arms are; what makes up the
  regression's 190 µs per copied run beyond the
  profile's 95 µs; whether the 2 µs/req `io_recv` rise is real; the 4 MiB
  rise (+110 µs/req with copied runs unchanged), which this entry does not
  explain.
