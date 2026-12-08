ci: drop the page cache after building, before the portable-driver io_uring tests

## Why

CI's "Test (portable driver on io_uring)" (`--cfg ringline_uring_backend`) failed intermittently on main with `ring setup: io_uring_setup(2): Cannot allocate memory (os error 12)`, at 8190ba6c, 4d116dd0, 836f7d93, 2796b1f0, a57aa470 and bba6b383, and in the PR run of 328d199b. Every failure was in the job's second nextest invocation (`-p ringline`), which runs straight after cargo rebuilds ringline for that selection. The failing tests were `backend::portable::driver::tests::*` and `listener_sockets_close_after_shutdown`. The error text in every failure is the form printed when `memlock_cause` finds nothing, so RLIMIT_MEMLOCK was not the cause.

## What was measured

All on SystemsLab guests with 16 GiB. Each spec in `experiments/` holds its results, and its predictions, written before it ran, except `uring-backend-enomem-repro.toml`, which set out only to reproduce the failure.

The reproduction (`uring-backend-enomem-repro.toml`, `uring-backend-enomem-ab.toml`, `uring-backend-enomem-dropcache.toml`; Ubuntu 26.04, kernel 7.0.0-34) runs the job's command sequence with the same RUSTFLAGS, 4 build jobs and 4 test threads, and a patch that dumps memory state at a ring-setup ENOMEM.

- Without any change, the sequence failed with ENOMEM in 8 of 22 loops (counting loops not preceded on the same guest by a page cache drop). Failures were in the unit tests of the portable driver, and in `listener_sockets` and `mio_short_read`.
- Every failure dump showed at most one free order-10 (4 MiB) block in the Normal zone (`/proc/buddyinfo`; one in one dump, none in the rest). The dumps whose meminfo is recorded in the specs (`uring-backend-enomem-repro.toml`, `uring-backend-enomem-ab.toml`) showed RLIMIT_MEMLOCK unlimited, no memory cgroup limit (memory.events `max` 0), MemAvailable over 14.4 GiB and MemFree 0.3-1.6 GiB. Every failing setup asked for CQ 65536 (with SQ 4096, or SQ 64 in `listener_sockets` and `mio_short_read`). Several failures had Dirty under 250 kB, so dirty pages are not required.

Probes of ring setup alone (`ring-enomem-probe.toml`, `ring-enomem-cache.toml`; Ubuntu 26.04 with 7.0, Debian 13 with 7.1, Debian 13 with 6.12):

- On an idle 7.0 guest, holding 40 rings at the default sizes lowered the Normal zone's free order-10 count from 2,631 to 2,588.
- An idle guest (40 held, then 3,200 one-ring processes 8 at a time) and free memory fragmented into 4 KiB pieces with no page cache failed nothing on any kernel.
- Just after writing and reading a file of 90% of MemAvailable, 32 of 1,640 default-size setups failed on 7.1, with no free order-10 block; none on 7.0 or 6.12. With the cache refilled by reads only: at CQ 65536, 1 of 12,800 setups failed on 7.1 and 2 on 7.0, none on 6.12; at CQ 32768 and below, none of 25,600 on each kernel. Each failed setup succeeded on its first retry 10 ms later.
- Under a memory cgroup limit of 64 MiB, setup failed with ENOMEM from the 15th default ring on 7.0 and 7.1, and the probe was OOM-killed on 6.12, so rings are charged to the memory cgroup. The GitHub runner's job cgroup has no memory limit (recorded by "Test"'s resource-state step in three earlier failed runs), and the reproduction failed without one.

Inferred, not measured directly: a ring at CQ 65536 needs a free 4 MiB block, and after a build the page cache holds the memory such blocks would come from; a burst of ring setups then fails instead of waiting for reclaim. Not known: the free order-10 count when the failing arm's builds end (that arm does not record it; the drop arm, before its drops, had 242 to 461 after the first build on a fresh guest, 811 to 944 after the second, and 1 on a guest where the failing arm had run first); whether the runner's kernel behaves as 7.0 does (the probes on 6.12 failed nothing with a full page cache); and the runner's buddyinfo at a failure. The step added here records the runner's kernel and buddyinfo. The default "Test" job does not build the portable driver (`backend/mod.rs` compiles it only without `has_io_uring`), and the io_uring driver's unit tests retry ring-setup ENOMEM (`make_test_loop`), which is why that job does not show this.

## The change

- test-uring-backend builds each nextest selection with `--no-run`, then runs `sync`, writes 3 to `/proc/sys/vm/drop_caches` and 1 to `/proc/sys/vm/compact_memory`, prints the Normal zone's buddyinfo line, and then runs the tests. On the reproduction the sequence then failed in 0 of 13 loops, against 8 of 22 without (about 0.014 by Fisher's exact test, one-sided), with 700 to 1,793 free 4 MiB blocks after each drop in those 13 loops. The doctests are not preceded by a drop; they did not fail in any run.
- On failure the job prints the kernel, limits, `/proc/meminfo`, `/proc/buddyinfo`, memory PSI, the memory files of its cgroup and each ancestor, `dmesg`, and every sample of meminfo, buddyinfo, PSI and memory.events taken each second during the tests.
- `experiments/`: the probe and the specs above.

An earlier commit on this branch set up small rings in the portable driver's test helper instead; it is reverted. On the reproduction the portable event loop's unit tests, which it did not change, still failed with it in place (1 failure in 6 loops, experiment 01a252cc-1030).

No library code changes. The version goes to 0.7.0-alpha.252.

## Verification

- "Test (portable driver on io_uring)": RESULT of the 10-run matrix commit (dropped before merge). On main the job failed in 6 of its last 19 runs.
- `actionlint` clean on `ci.yml`.

## Not covered

- A launch at the default ring sizes on a host whose memory is mostly page cache can fail the same way outside tests (the probes above). This change does not address that, nor `error.rs`'s comment that from Linux 6.10 the rings fall back to single pages, which the failures on 7.0 and 7.1 above, with 0.3-1.6 GiB free, do not match.
- Integration tests in the default "Test" job launch at default sizes without the drop; none failed with ENOMEM in the CI history read.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
