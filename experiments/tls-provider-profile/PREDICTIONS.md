# RINGLINE-75 predictions, written before any arm

Question: why does worker system time per request rise by 17.2 µs (206.9
to 224.1 µs/req, every aws-lc-rs run above every ring run) when the
cachebench server uses aws-lc-rs in place of *ring* at 1 MiB TLS replies
(RINGLINE-73, `docs/journal/2026-12-aws-lc-rs-provider.md`)?

"Worker system time" is rezolus's `cpu_usage{state="system"}` summed over
the four worker CPUs (setup.log `mask=`), divided by cachecannon's req/s.
It counts kernel time of anything running on those CPUs, mostly the
workers; softirq and irq time are separate states and not in it.

## Setup

RINGLINE-73's arm unchanged except for instrumentation: server guest on
hv02 (debian-13-7.1, kernel 7.1.13+deb13-amd64, AMD Ryzen Threadripper
1950X host, 12 guest CPUs with SMT off), cachecannon on hv01; TLS 1.3
memory tier, 1 MiB values, 4 workers, 128 connections, one request in
flight each, 90/10 GET/SET, 2048 send slots, TLS zero-copy threshold
65536 from the registered pool on huge pages, default `ZeroCopyHeld`, run
cap 32. One binary (bins-rl71b, ringline d674a7f0); the provider is
cachebench's `--tls-provider`, pinned to TLS13_AES_128_GCM_SHA256 and
X25519 on both providers.

The rack scripts are rack-rl71b with a patch (`server-rl75.patch`, staged
as `rack-rl75.tgz`):

- every arm: at the client's measuring signal and 10 s later, snapshots
  of `/proc/<pid>/task/*/{stat,status}` (per-thread utime, stime, minor
  and major faults, voluntary and involuntary context switches),
  `/proc/stat`, `/proc/vmstat`, `/proc/softirqs`, `/proc/interrupts`
  (`counters.txt`);
- `profile=1`: `perf record -e cpu-clock -F 997 -g -C <worker CPUs>` for
  10 s in the measured window, kernel and user;
- `profile=stat`: `perf stat` over the worker CPUs (software events and
  tracepoints: syscalls, io_uring submissions and completions, page
  faults, TLB flushes, sched switches and wakeups) and bpftrace counts of
  syscalls by number, io_uring requests by opcode, `tcp_sendmsg` calls and
  bytes, and `__tcp_transmit_skb` skbs and bytes, for 10 s.

Cells (all 1 MiB): `ring`, `ringb` (ring again, the A-vs-A floor),
`awslc`, unprofiled, 4 reps; `ringP`/`awslcP` (profile=1) in reps 0 and
1, `ringS`/`awslcS` (profile=stat) in reps 2 and 3. 20 arms, each rep's
cells shuffled (seed 75).

Also mined, after this file is committed: RINGLINE-73's 12 rezolus
recordings at 1 MiB (syscalls by op, page faults, TLB flushes, dTLB
misses, context switches, softirq time, TCP packet sizes, per-thread CPU).

## Candidate mechanisms and what each predicts

The baseline split (from the ring profile) will set how large each path
can be; the numbers below are what each mechanism needs to show to
account for most of +17 µs/req (about 8% of ring's worker system time).

1. Send path: more or longer zero-copy sends, or a different `sendmsg`
   path, because a different routine writes the ciphertext. Predicts:
   `tcp_sendmsg` calls or io_uring SENDMSG_ZC requests per request differ
   from ring beyond the floor, or bytes per call differ; in the profile the
   extra kernel samples sit under `io_sendmsg_zc`/`tcp_sendmsg_locked`
   (page pinning, skb allocation, zero-copy notification). Refuted if sends
   per request, bytes per send and the send-path kernel samples per
   request are within the ring-ringb floor.
2. Page faults or TLB work, from AWS-LC reading the caller's plaintext in
   place or from its allocations (malloc/free per record that reach
   mmap/munmap/madvise). Predicts: minor faults per request or TLB
   flushes per request higher with aws-lc-rs, and extra samples under
   `asm_exc_page_fault`/`handle_mm_fault`, `clear_page`, or
   `flush_tlb_*`/munmap. Refuted if faults and flushes per request are
   within the floor and those paths differ by under 2 µs/req.
3. `getrandom` or other syscalls AWS-LC makes per record or per
   connection. Predicts: non-io_uring syscalls per request (by number)
   higher with aws-lc-rs, at least a few per request to cost microseconds.
   Refuted if syscalls other than `io_uring_enter` are under 0.01 per
   request on both providers, or equal.
4. More copied runs. RINGLINE-73 measured 0.005 copied runs per request on
   ring and 0.073 on aws-lc-rs. A copied run is at most 32 slots (about
   512 KiB) copied by the kernel; at 5-10 GB/s that is 50-100 µs a run,
   so 0.068 more runs per request is 3-7 µs/req. Predicts: extra samples in
   the kernel's copy from the user iovec (`copy_from_iter`,
   `_copy_from_user` or `rep_movs_alternative` under `tcp_sendmsg`) of
   3-7 µs/req, and copied runs per request again near 0.07 against 0.005.
   This explains part of the rise at most; refuted as a contributor if the
   copy-path difference is under 1 µs/req, and as the main cause if it is
   under 9 µs/req.
5. More context switches, wakeups or `io_uring_enter` calls: the workers
   finish a request's user work sooner, so they may block and wake more.
   Predicts: `io_uring_enter` per request or voluntary context switches per
   request higher, with extra samples in `schedule`, `io_cqring_wait`,
   `__io_uring_enter` entry/exit and `try_to_wake_up`. Refuted if enters
   and context switches per request are within the floor.
6. A different `tcp_sendmsg`/skb shape (smaller or more skbs, more poll
   arms after short sends). Predicts: transmitted TCP packets or skbs per
   request, or io_uring POLL_ADD requests per request (short sends waiting
   for room, `wait_for_room`), higher with aws-lc-rs, and extra samples in
   `tcp_write_xmit`/`__tcp_transmit_skb`/`dev_hard_start_xmit` or
   `io_poll_*`. Refuted if packets, skbs and poll requests per request are
   within the floor.
7. An accounting or per-cycle effect, with no extra kernel work: the same
   kernel functions run more slowly or are charged differently. Two forms:
   (a) user code leaves state that makes kernel entries cost more, e.g.
   dirty upper YMM state that XSAVE/XRSTOR must save on context switch
   (`switch_fpu`, `restore_fpregs_from_fpstate`, `xsaves`); (b) cache
   effects: the kernel finds its data colder because the user side touches
   memory differently. Predicts: kernel samples per request higher spread
   across many paths roughly in proportion to their ring share, with no
   change in event counts per request; for (a), FPU-state functions
   account for the difference. Also checked: whether `cpu-clock` kernel
   samples per request rise by the same amount as rezolus system µs/req;
   if the profile shows no kernel rise while rezolus does, the rise is
   in how the guest kernel charges ticks, not in kernel work. Refuted if
   the difference is concentrated (over half of it) in one path that a
   count change explains.

## What the runs must also show

- The A-vs-A floor (ringb against ring) of worker system µs/req, and that
  aws-lc-rs is again about +17 µs/req above ring (a replication of
  RINGLINE-73; if it is not, the profile has nothing to attribute and the
  entry says so).
- Profiled and counter arms' worker system µs/req against their own
  provider's unprofiled arms, to say whether the instrumentation changed
  the result.
- The profile's kernel and user symbol coverage: the share of kernel
  samples with a resolved symbol and the share of cachebench samples with
  a resolved symbol.

## Expectation

I do not know which mechanism it is. My guess, before measuring: mostly
4 and 6 (aws-lc-rs fills the socket faster, so more runs are refused to
copy and more sends come back short and wait for room), together
explaining 8-15 µs/req, with the rest spread thinly (7b).
