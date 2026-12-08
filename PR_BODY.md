ci: drop the page cache after building, before the portable-driver io_uring tests

## Why

CI's "Test (portable driver on io_uring)" (`--cfg ringline_uring_backend`) failed intermittently on main with `ring setup: io_uring_setup(2): Cannot allocate memory (os error 12)`, at 8190ba6c, 4d116dd0, 836f7d93, 2796b1f0, a57aa470 and the PR run of 328d199b. Every failure was in the job's second nextest invocation (`-p ringline`), which runs straight after cargo rebuilds ringline for that selection. The failing tests were `backend::portable::driver::tests::*` and `listener_sockets_close_after_shutdown`. The error text in every failure is the form printed when `memlock_cause` finds nothing, so RLIMIT_MEMLOCK was not the cause.

## What was measured

All on SystemsLab guests with 16 GiB. The reproduction runs the job's command sequence with the same RUSTFLAGS, 4 build jobs and 4 test threads, and a patch that dumps memory state at a ring-setup ENOMEM (`experiments/uring-backend-enomem-ab.toml`, `uring-backend-enomem-dropcache.toml`, Ubuntu 26.04, kernel 7.0.0-34).

- It reproduces. Without any change, the sequence failed with ENOMEM in 6 of 14 loops (counting loops not preceded on the same guest by a page cache drop). Failures were in the portable driver's and portable event loop's unit tests and in `listener_sockets` and `mio_short_read`.
- Every failure dump showed RLIMIT_MEMLOCK unlimited, no memory cgroup limit (memory.events `max` 0), MemAvailable over 14.5 GiB, MemFree 1.0-1.7 GiB, the page cache at 13-14 GiB, and no free order-10 (4 MiB) block in the Normal zone (`/proc/buddyinfo`). Every failing setup asked for CQ 65536 (with SQ 4096, or SQ 64 in `mio_short_read`). One failure had Dirty at 16 kB, so dirty pages are not required.
- On an idle guest each ring at the default sizes took one free 4 MiB block and about 4.6 MiB of MemFree (`experiments/ring-enomem-probe.toml`).
- Probes of ring setup alone (`ring-enomem-probe.toml`, `ring-enomem-cache.toml`, on Ubuntu 26.04 with 7.0, Debian 13 with 7.1 and Debian 13 with 6.12): an idle guest, and 3,200 one-ring processes 8 at a time, failed nothing on any kernel; free memory fragmented into 4 KiB pieces with no page cache failed nothing; with the page cache filling memory just after a large write, 31 of 1,600 default-size setups failed on 7.1; with the cache refilled by reads, 3 of 12,800 default-size setups failed on 7.0 and 7.1, none of 25,600 at CQ 32768 and below, and none on 6.12. Each failed setup succeeded when retried 10 ms later.
- Under a memory cgroup limit of 64 MiB, setup failed at the 15th ring on all three kernels, so rings are charged to the memory cgroup. The GitHub runner's job cgroup has no memory limit (recorded by "Test"'s resource-state step in three earlier failed runs), and the reproduction failed without one.

Inferred, not measured directly: a ring at CQ 65536 needs a free 4 MiB block, and right after a build the page cache holds the memory such blocks would come from; a burst of ring setups then fails instead of waiting for reclaim. The default "Test" job does not show this: in that build the portable driver's unit tests run on mio, and the io_uring driver's unit tests retry ring-setup ENOMEM (`make_test_loop`). The GitHub runner's buddyinfo at a failure has not been recorded; the step added here records it.

## The change

- test-uring-backend builds each nextest selection with `--no-run`, then runs `sync`, writes 3 to `/proc/sys/vm/drop_caches` and 1 to `/proc/sys/vm/compact_memory`, prints the Normal zone's buddyinfo line, and then runs the tests. On the reproduction this left 700 to 2,970 free 4 MiB blocks, and the sequence failed in 0 of 9 loops (against 6 of 14 without). The doctests are not preceded by a drop; they did not fail in any run.
- On failure the job prints the kernel, limits, `/proc/meminfo`, `/proc/buddyinfo`, memory PSI, the memory files of its cgroup and each ancestor, `dmesg`, and samples of meminfo, buddyinfo, PSI and memory.events taken every second during the tests.
- `experiments/`: the probe and the specs above, each with its predictions written before it ran, and the results.

An earlier commit on this branch set up small rings in the portable driver's test helper instead; it is reverted, because on the reproduction the portable event loop tests failed with it in place (1 failure in 6 loops, experiment 01a252cc-1030), and `mio_short_read`, which it did not touch, failed in the control arm.

No library code changes. The version goes to 0.7.0-alpha.249.

## Verification

- "Test (portable driver on io_uring)": RESULT of the 10-run matrix commit (dropped before merge).
- `actionlint` clean on `ci.yml`.

## Not covered

- A launch at the default ring sizes on a host whose memory is mostly page cache can fail the same way outside tests; filed separately.
- Integration tests in the default "Test" job launch at default sizes without the drop; none failed with ENOMEM in the CI history read.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
