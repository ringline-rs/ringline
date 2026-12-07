test: small rings where tests set up many in a burst; record memory state when the portable-driver io_uring job fails

## Why

CI's "Test (portable driver on io_uring)" (`--cfg ringline_uring_backend`) failed intermittently on main with `ring setup: io_uring_setup(2): Cannot allocate memory (os error 12)`, at 8190ba6c, 4d116dd0, 836f7d93, 2796b1f0, a57aa470 and the PR run of 328d199b. Every failure was in the job's second nextest invocation (`-p ringline`), which runs straight after cargo rebuilds ringline for that selection. The failing tests were `backend::portable::driver::tests::*` and `listener_sockets_close_after_shutdown`.

## What was measured

Reproduced on a SystemsLab VM (Ubuntu 26.04, kernel 7.0.0-34, 16 GiB) running the job's command sequence with a memory-state dump at the failing ring setup (`experiments/uring-backend-enomem-repro.toml`). In one of three loops, five portable driver unit tests failed with ENOMEM within 0.1 s of each other, at the start of the `-p ringline` run. At the failure:

- RLIMIT_MEMLOCK unlimited; the cgroup had no memory limit and memory.events `max` 0;
- MemFree 0.95 GiB, MemAvailable 14.5 GiB, Cached 13.5 GiB, Dirty 1.2 GiB;
- `/proc/buddyinfo`: no free order-10 (4 MiB) block in the Normal zone.

Probes (`experiments/ring-enomem-probe.toml`, `ring-enomem-cache.toml`), 16 GiB guests on ubuntu-26.04-7.0, debian-13-7.1 and debian-13-6.12, rings built as `UringEngine::setup` builds them:

- In an idle guest each ring at the default sizes (SQ 4096, CQ 65536) took one free 4 MiB block from buddyinfo and about 4.6 MiB of MemFree.
- Idle guest, 40 rings held or 3,200 one-ring processes (8 at a time): no failures on any kernel.
- Free memory fragmented into 4 KiB pieces (no page cache): no failures.
- Page cache filling memory straight after writing a file: debian-13-7.1 failed 31 of 1,600 default-size setups and 1 of 40 held rings, with no free 4 MiB block. With the cache refilled by reads only: 3 failures in 12,800 default-size setups on 7.0 and 7.1, none in 25,600 smaller ones (CQ 32768 down to 1024), none on 6.12. Each failed setup succeeded when retried 10 ms later.
- Under a memory cgroup limit of 64 MiB, setup failed with ENOMEM at the 15th ring on every kernel, so rings are charged to the memory cgroup. The runner's job cgroup has no limit (recorded by "Test"'s resource-state step in three earlier failed runs), and the reproduction failed with none.

The inference: right after the rebuild the page cache holds most of memory and no 4 MiB blocks are free, and the portable driver's unit tests set up 37 rings at the default sizes in about 0.1 s; some setups fail instead of waiting for memory to be reclaimed. In the default "Test" job those unit tests run on mio, and the io_uring driver's own unit tests retry any ring-setup ENOMEM for 5 s (`make_test_loop`), which is why that job does not show it.

## The change

- `test_driver` in the portable driver's tests sets up its ring at SQ 256 and CQ 1024 whatever config it is given; `listener_sockets.rs`'s config sets CQ 1024. No test in either depends on the ring sizes. This is test code only; no library code changed.
- The job now samples meminfo, buddyinfo, memory PSI and the cgroup's memory.events every second during the tests, and on failure prints them with the kernel, limits, meminfo, buddyinfo and the memory files of the job's cgroup and each ancestor.
- `experiments/`: the probe and the specs above, each with its predictions written before it ran.

A/B on the reproduction (`experiments/uring-backend-enomem-ab.toml`, control and fix alternating on the same VM): RESULT-PENDING.

## Not covered

- Integration tests that launch at default ring sizes can still meet the same condition; none failed in the CI history read or in the reproduction.
- A launch at default sizes on a host whose memory is mostly page cache can fail the same way outside tests; filed separately.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
