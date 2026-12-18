# Disk tests taking more than 30 s in rack guests

- **Status:** closed; no ringline fault found. In a reproduction on one rack
  host, disk tests and programs with no ringline code stalled together in all
  10 cells that left 4 GiB of written data unsynced. In 9 of the 10, a single
  guest device flush took 23-32 s. That the earlier full-suite failures had
  the same cause is inferred: they recorded no stacks or flush counters. No
  ringline change. The validation spec runs `sync` between the build and the
  tests; in 6 full-suite runs on that host none of the four tests below took
  more than 1.2 s.
- **Span:** Dec 2026 · ringline e6312955 · `experiments/disk-stall-dose.{toml,sh}`,
  `experiments/disk-stall-cells.py`, `experiments/disk-stall-history.py`,
  `experiments/disk-stall-history-runs.txt` ·
  SystemsLab contexts `01a289a9-a94c-709f-f6ac-84eddbce0895`,
  `01a289ca-6a5b-70ec-0db4-7aa8f3832bff`

## Goal

In full-suite runs on rack Linux guests (Debian 13, kernel 6.12.116, 16 vCPU,
16 GiB), these tests sometimes failed at their own 30 s limits, on both
io_uring drivers:

- `direct_io a_direct_dsync_file_round_trips_and_its_fsync_future_resolves`
- `direct_io a_close_with_an_operation_queued_finishes_it_on_the_closed_file`
- `disk_io_in_flight_bound operations_past_max_commands_in_flight_are_refused`
- `backend::uring::event_loop::tests::an_fsync_on_an_o_direct_file_waits_for_an_earlier_write`
  (io_uring driver only; a unit test with no runtime)

The question was whether ringline causes the stalls (for example a lost
completion) or the guest's storage does, and how often they happen per driver.

## What happened

### Rate, from earlier runs

`disk-stall-history.py` reads the `suite.out` artifact (nextest output) of 124
earlier experiments, listed in `disk-stall-history-runs.txt`, and takes the
slowest of the four tests per run. 99 of them ran without a test filter. 91
contain at least one of the four tests; of the other 33, 24 selected other
tests and 9 have no nextest summary. Host A is the rack's validation host
(guest root on a ZFS zvol clone over two striped SATA SSDs with no separate
log device, `cache=none io=native`); hosts B, C and D are three other hosts.

| Host | Driver | Image | Runs | >10 s | >30 s | Median | Max |
|---|---|---|---|---|---|---|---|
| A | portable | debian-13-6.12 | 18 | 11 | 3 | 13.71 s | 41.72 s |
| A | io_uring | debian-13-6.12 | 19 | 13 | 1 | 13.27 s | 34.43 s |
| A (earlier host id) | portable | debian-13-6.12 | 2 | 2 | 0 | 12.90 s | 14.36 s |
| A (earlier host id) | portable | debian-13-7.1 | 1 | 1 | 0 | 13.54 s | 13.54 s |
| A (earlier host id) | portable | ubuntu-24.04-6.8 | 1 | 0 | 0 | 1.78 s | 1.78 s |
| A | portable | debian-13-7.3-mainline | 1 | 0 | 0 | 3.29 s | 3.29 s |
| B, C, D | both | 6.12 and 7.3 | 49 | 0 | 0 | 0.04-1.21 s per group | 2.37 s |

On host A the three integration tests were slow only in portable-driver runs,
and the unit test only in io_uring-driver runs. The unit test exists only in
the io_uring build. My guess is suite order: the slow test is whichever disk
test runs first after the build. That is not measured.

In the four runs that failed, the host's recording
(`sum(rate(blockio_bytes{op="write"}[5s]))`) shows the host writing above 60
MB/s when the suite started:

| Experiment | Driver | Writes above 60 MB/s continued for | Failed tests took |
|---|---|---|---|
| `01a283a6-1ea0-7114-189d-c6fb016f2634` | portable | about 41 s | 30.4-31.9 s |
| `01a2888a-0387-71a7-c6c7-957960df1c20` | portable | about 50 s | 41.7 s |
| `01a28909-769e-71e6-88ee-b235e53c063b` | portable | about 34 s | 31.2-32.1 s |
| `01a28909-7394-71d4-01eb-c176cf554da2` | io_uring | about 44 s | 34.4 s |

The suite start is the log timestamp of nextest's summary minus its reported
duration, which is accurate to about 2 s. The recording covers the whole
host's disks, so it does not show which guest wrote the data. These runs
recorded no stacks or flush counters, so the link to the reproduction below is
inferred (see Outcome).

### Reproduction with dirty data

`disk-stall-dose.sh` runs in a guest. Each cell runs `sync`, writes a dose of
incompressible data into the guest's page cache, and then starts the driver's
tests (four on the io_uring driver, three on the portable one) together with
three controls that contain no ringline code: `dd oflag=direct,dsync`, a
Python loop of 16 O_DIRECT 4 KiB `pwrite` + `fsync`, and `fio
ioengine=io_uring direct=1 fsync=1`. The doses were 0, 1 and 4 GiB left
unsynced, and `d4` (4 GiB written, synced, then deleted without a sync,
because the guest root is mounted with ext4 `discard`). The cell samples
`/proc/meminfo` and `/sys/block/vda/stat` every second. It records the kernel
stacks of any process still running at 10 s. There were 5 rounds × 4 doses × 2
drivers, with dose and driver order reversed on even rounds. Experiment
`01a289ab-b100-7143-2b04-fad65d2e74f3` ran on host A (zvol clone) and
`01a289ab-b165-7184-a44d-620d0aa6be4e` ran on host B, whose guests use qcow2
images on another drive. Both used the same image and memory. The prediction
and the results that would refute it were written into the context description
before the first cell ran.

Results (`disk-stall-cells.py run.log`). The ringline tests stop at their own
30 s limit, so they are counted as pass or fail. Durations are those of the
controls. The script polls about once a second, so 1.02 s means finished by
the second poll. A blocking `wait` in the same loop can make a failing test's
recorded time too small: one recorded as 35.30 s reported 46.96 s itself.

| Host | Dose | Cells | Cells with a ringline test failing | Slowest control per cell |
|---|---|---|---|---|
| A | 0 | 10 | 0 | 1.02 s in every cell |
| A | 1 | 10 | 0 | 1.02-2.04 s |
| A | 4, io_uring driver | 5 | 4 (15 of 20 test runs) | 30.16-51.03 s, median 34.26 |
| A | 4, portable driver | 5 | 4 (12 of 15 test runs) | 28.91-44.07 s, median 33.89 |
| A | d4 | 10 | 0 | 1.02-4.08 s |
| B | 0, 1, d4 | 30 | 0 | 1.03-2.08 s |
| B | 4 | 10 | 0 | 1.03 s in 9 cells; 12.05 s in one |

On host A, every control in every dose-4 cell took at least 28.9 s. In the two
dose-4 cells where the ringline tests passed, they took 26.9-30.2 s, against
controls at 28.9-30.2 s. The failures are the tests' own limits:
`join_workers`' 30 s and the unit test's `wait_for_result` 30 s.

In host A's dose-4 cells, every ringline io-wq worker, `dd` and `python3`
had `jbd2_log_wait_commit` as its `wchan` at 10 s. The workers were in
`io_fsync`, or in `io_write` for the O_DSYNC test. The capture did not reach
`fio`'s I/O process. The ext4 journal thread `jbd2/vda1-8` was in D state.
From this we infer that the processes were waiting for the same ext4 journal
commit.

In 9 of host A's 10 dose-4 cells, the flush count in `/sys/block/vda/stat`
rose by one between two samples while flush time grew by 23-32 s. For example,
round 1 on the io_uring driver went from 1651 to 1652 flushes and from 21924
to 52054 ms. Accumulated flush time per cell was 28-50 s. On host B, the
dose-4 cells completed 0-20 flushes in a total of under 30 ms, except for the
one slow cell. That cell had 69 flushes totalling 8.7 s, and no sample with
exactly one flush added more than 1.1 s. It also differs from host A's stalls
in other ways: its 4 GiB copy took 13.9 s, against about 1.9 s in most cells,
and vda had 51-192 writes in flight in most samples.

I first planned to use `vda/inflight` to tell whether the device was idle
during a stall. It read 0,0 in most samples while flushes were outstanding,
so I changed the criterion after seeing the data. This entry uses the flush
count and flush time from `stat` instead.

Three doses do not show the shape of the effect. At dose 1 the data stayed in
the page cache: Dirty stayed at 1024 MiB and at most 1 MiB was written to vda
during the cell. The guest's `dirty_background_ratio` is 10 and it has about
15 GiB available. At dose 4 on host A, 2.7-3.1 GiB had already left Dirty by
the first sample, because the copy itself triggered writeback. A further
0.17-1.3 GiB was written to vda during the cell. The stall therefore starts
somewhere between 1 and 4 GiB. No 2 or 3 GiB arm was run.

During host A's dose-4 cells, the host wrote 4.1-7.3 GiB at a mean of 142-178
MB/s. Host CPU averaged 3.4-4.3 cores, about the same as its dose-0 cells. The
recording cannot attribute the writes to a particular zvol, so other writers
on the pool are not ruled out.

### Against the prediction

- (a) Stalls at dose 0: none on either host.
- (b) No rise with dose: did not happen. Dose 1 did not stall and dose 4 did.
  The shape between them was not measured.
- (c) A ringline test stalling while the controls finish fast: none in the
  80 cells. No ringline test took more than 5 s in a cell where any control
  finished under 5 s. No ringline test was recorded as
  taking longer than the slowest control in its cell.
- (d) The same rise on host B: partly met. One of host B's 10 dose-4 cells
  stalled (round 4, portable driver: tests 8.3-10.4 s, controls 10.4-12.1 s),
  against 10 of 10 on host A at 28.9-51.0 s.
- `d4` took 1.02-4.08 s on host A, slower than dose 0 but far below dose 4,
  so online discard does not explain the 30 s stalls.

### `sync` between the build and the tests

`experiments/uring-backend-verify.toml` builds the tests, runs `sync` and
prints its duration, then starts the suite. The prediction, written before the
runs, was that `sync` takes the wait and that none of the four tests exceeds
10 s; in the earlier runs on host A with debian-13-6.12 (the first two rows of
the table under "Rate, from earlier runs"), the slowest of the four exceeded
10 s in 24 of 37. Six full-suite runs (`--workspace`) on host A with
debian-13-6.12, in context `01a289ca-6a5b-70ec-0db4-7aa8f3832bff`, all passed:

| Experiment | Driver | `sync` | Slowest of the four tests |
|---|---|---|---|
| `01a289ca-78d2-715c-a356-0a0599b513d4` | portable | 7.8 s | 1.13 s |
| `01a289ca-798a-71a1-b19f-61c1aabded69` | portable | 13.7 s | 0.07 s |
| `01a289ca-7a4a-71be-adec-7c9bb82a7291` | portable | 34.5 s | 1.20 s |
| `01a289ca-792e-7118-f87d-04ed0d319fed` | io_uring | 18.6 s | 0.09 s |
| `01a289ca-79eb-7113-968c-1604822e8ef8` | io_uring | 18.3 s | 0.42 s |
| `01a289ca-7ab0-71e4-a139-d0d9ec4728e0` | io_uring | 10.2 s | 0.19 s |

The prediction held in all six. No run without `sync` was made alongside
them, so the comparison is with the earlier runs, under whatever load host A
had then.

## Outcome

The reproduced stalls are guest device flushes on host A that take about
30 s. They affect both drivers, and programs with no ringline code stall in
the same cells. The full suite was not run in the reproduction. The original
failures fit the same cause: the same tests failed at the same limits on the
same host, while that host was writing heavily. In `01a28909-769e`, the third
portable test passed at 29.9 s, so its operation completed late and was not
lost. This is an inference, and the failed runs' own logs do not rule out a
different cause.

Host B is a different machine, with a different drive and guest storage
format. So these runs point to host A's storage path, but not to one part of
it. Hosts C and D were not run in the reproduction.

Inferred, not measured: the flush waits until the host has written the data
the guest submitted before it. Draining 4-5 GiB at the measured ~150 MB/s
takes about 30 s, which matches the single flush times. No per-zvol figure
confirms this.

Failure rate (>30 s, from history) on host A with debian-13-6.12: 3 of 18
portable-driver runs and 1 of 19 io_uring-driver runs. On the other hosts
it was 0 of 49. The two drivers' counts on host A are not resolved from each
other at these run counts.

The fix belongs in host A's guest storage, which is outside this repository.
Until then, `experiments/uring-backend-verify.toml` runs `sync` between the
build and the tests. In 6 of 6 runs `sync` took 7.8-34.5 s and none of the
four tests took more than 1.2 s. That `sync` took a wait the tests would
otherwise have had is inferred, because no run without it was made alongside.
Raising the tests' 30 s limits might let them pass (the slowest
control was 51 s), but the limits also catch real hangs. This entry does not
recommend raising them.

## Lessons / open questions

- A test that waits on `fsync` can take as long as the slowest device flush.
- `vda/inflight` reading 0 does not show the device is idle while a flush is
  outstanding. Use the flush fields of `stat`.
- Open: why host A drains at ~150 MB/s and whether other guests' writes on
  its pool add to the wait.
- The first two submissions of the reproduction
  (`01a289a9-ce40-71a5-e90f-92037f04b037`,
  `01a289a9-cee4-71c1-38fc-22e036a91446`) built both drivers and then exited
  before any cell: the script's `tests_for` returned 1 for the portable
  driver under `pipefail`. The resubmission fixed it.
