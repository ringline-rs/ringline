# Why worker system time rises with aws-lc-rs at 1 MiB TLS replies

- **Status:** closed (DRAFT: tables to be filled from the final arms)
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
  its samples (mostly memcpy, by address) show as `[unknown]`: 45-55% of
  user samples are unresolved, nearly all of them libc.
- Cells: `ring`, `ringb` (ring again, the A-vs-A floor), `awslc`,
  unprofiled, 4 reps; `ringP`/`awslcP` (profile) in reps 0-1;
  `ringS`/`awslcS` (counters) in reps 2-3. Each rep shuffled (seed 75).
  20 arms; ids in `submitted-rl75.txt`.

## Results

TODO: final tables.

## Lessons / open questions

TODO.
