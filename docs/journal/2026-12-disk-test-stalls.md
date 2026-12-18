# Disk tests taking more than 30 s in rack guests

- **Status:** closed. The stalls come from one rack host's guest storage: a
  device flush in the guest took about 30 s while the host was still writing
  data the guest had already submitted. Programs with no ringline code stalled
  in the same cells for as long. No ringline change.
- **Span:** Dec 2026 · ringline e6312955 · `experiments/disk-stall-dose.{toml,sh}`,
  `experiments/disk-stall-cells.py`, `experiments/disk-stall-history.py` ·
  SystemsLab context `01a289a9-a94c-709f-f6ac-84eddbce0895`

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
earlier full-suite experiments and takes the slowest of the four tests per
run. 91 contain at least one of them; 33 stopped before the tests ran. Host A
is the rack's validation host (guest root on a ZFS zvol clone over two
striped SATA SSDs with no separate log device, `cache=none io=native`);
hosts B, C and D are three other hosts.

| Host | Driver | Image | Runs | >10 s | >30 s | Median | Max |
|---|---|---|---|---|---|---|---|
| A | portable | debian-13-6.12 | 18 | 11 | 3 | 13.71 s | 41.72 s |
| A | io_uring | debian-13-6.12 | 19 | 13 | 1 | 13.27 s | 34.43 s |
| A (earlier host id) | portable | not recorded | 4 | 3 | 0 | 12.49 s | 14.36 s |
| A | portable | debian-13-7.3-mainline | 1 | 0 | 0 | 3.29 s | 3.29 s |
| B, C, D | both | 6.12, 7.3 and not recorded | 49 | 0 | 0 | 0.04-1.21 s per group | 2.37 s |

On host A the three integration tests were slow only in portable-driver runs,
and the unit test only in io_uring-driver runs. The unit test exists only in
the io_uring build. My guess is suite order: the slow test is whichever disk
test runs first after the build. That is not measured.

In the three runs that failed (experiments `01a2888a-0387-71a7-c6c7-957960df1c20`,
`01a28909-769e-71e6-88ee-b235e53c063b`, `01a28909-7394-71d4-01eb-c176cf554da2`),
the host's recording (`sum(rate(blockio_bytes{op="write"}[5s]))`) shows the
host writing above 60 MB/s when the suite started. Those writes continued for
about 48, 34 and 41 s after the suite started. The failed tests in the same
runs took 41.7, 31.2-32.1 and 34.4 s. The suite start is the log timestamp of
nextest's summary minus its reported duration, which is accurate to about 2 s.
The recording covers the whole host's disks, so it does not show which guest
wrote the data.

### Reproduction with dirty data

`disk-stall-dose.sh` runs in a guest. Each cell runs `sync`, writes a dose of
incompressible data into the guest's page cache, and then starts the four
tests together with three controls that contain no ringline code: `dd
oflag=direct,dsync`, a Python loop of 16 O_DIRECT 4 KiB `pwrite` + `fsync`, and
`fio ioengine=io_uring direct=1 fsync=1`. The doses were 0, 1 and 4 GiB left
unsynced, and `d4` (4 GiB written, synced, then deleted without a sync,
because the guest root is mounted with ext4 `discard`). The cell samples
`/proc/meminfo` and `/sys/block/vda/stat` every second. It records the kernel
stacks of any process still running at 10 s. There were 5 rounds × 4 doses ×
2 drivers, with dose and driver order reversed on even rounds. Experiment
`01a289ab-b100-7143-2b04-fad65d2e74f3` ran on host A (zvol clone) and
`01a289ab-b165-7184-a44d-620d0aa6be4e` ran on host B, whose guests use qcow2
images. Both used the same image and memory. The prediction and the results
that would refute it were written into the context description before the
first cell ran.

Results (`disk-stall-cells.py run.log`). The ringline tests stop at their own
30 s limit, so they are counted as pass or fail. Durations are those of the
controls.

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

In the stalled cells, every waiting thread had `jbd2_log_wait_commit` as its
`wchan`: the ringline tests' io-wq workers in `io_fsync`, `dd` and `python3`.
The ext4 journal thread `jbd2/vda1-8` was in D state. That means each process
was waiting for the same ext4 journal commit.

Most dose-4 cells on host A show one long device flush. The flush count in
`/sys/block/vda/stat` rose by one while flush time grew by 23-32 s. For
example, round 1 on the io_uring driver went from 1651 to 1652 flushes and
from 21924 to 52054 ms. Accumulated flush time per cell was 28-50 s. On
host B, the dose-4 cells completed 0-20 flushes in a total of under 30 ms,
except for the one slow cell. That cell had 69 flushes totalling 8.7 s, with
no single flush over 1.1 s.

I first planned to use `vda/inflight` to tell whether the device was idle
during a stall. It read 0,0 in most samples while flushes were outstanding,
so I changed the criterion after seeing the data. The doc uses the flush
count and flush time from `stat` instead.

The dose does not scale the effect. At dose 1 the data stayed in the page
cache: Dirty stayed at 1024 MiB and nothing was written to vda during the
cell. The guest's `dirty_background_ratio` is 10 and it has about 15 GiB
available. At dose 4, 2.7-3.1 GiB had already left Dirty by the first sample,
because the copy itself triggered writeback. A further 0.18-1.3 GiB was
written to vda during the cell. The result is a threshold between 1 and
4 GiB, followed by a slow device flush after data was submitted. No 2 or
3 GiB arm was run.

During host A's dose-4 cells, the host wrote 4.1-7.3 GiB at a mean of 142-178
MB/s. Host CPU averaged 3.4-4.3 cores, about the same as its dose-0 cells.
So the recording shows no other CPU load. It cannot attribute the writes to
a particular zvol, so other writers on the pool are not ruled out.

### Against the prediction

- (a) Stalls at dose 0: none on either host.
- (b) No rise with dose: refuted on host A. The rise is a threshold
  (above), not a slope.
- (c) A ringline test stalling while the controls finish fast: none in the
  80 cells. No ringline test took more than 5 s in a cell where any control
  finished under 5 s. No ringline test took more than 1.1 s longer than the
  slowest control in its cell.
- (d) The same rise on host B: partly met. One of host B's 10 dose-4 cells
  stalled (round 4, portable driver: tests 8.3-10.4 s, controls 10.4-12.1 s),
  against 10 of 10 on host A at 28.9-51.0 s.
- `d4` behaved like dose 0, so online discard of the freed blocks is not
  what the commit waits on.

## Outcome

The stalls are flushes on host A's guest storage path. They wait about 30 s
while the host writes out data the guest has already submitted. They affect
both drivers alike, and programs with no ringline code are affected the
same way. The host also differs from host B in its storage format: host B's
guests use qcow2 and host A's a zvol clone. So these runs identify host A's
storage path as the cause, but not which part of it. Hosts C and D were not
run in the reproduction.

Inferred, not measured: draining 4-5 GiB at the measured ~150 MB/s takes
about 30 s, which matches the single flush times. That fits a guest flush
completing only after the host has written everything the guest submitted
before it. No per-zvol figure confirms this.

Failure rate (>30 s, from history) on host A with debian-13-6.12: 3 of 18
portable-driver runs and 1 of 19 io_uring-driver runs. On the other hosts
it was 0 of 49. The two drivers' counts on host A are not resolved from each
other at these run counts.

The fix belongs in host A's guest storage, which is outside this repository.
Until then, running `sync` between the build and the tests in validation
specs should move the wait out of the tests. That is inferred and not
measured. Raising the tests' 30 s limits would let them pass (the slowest
control was 51 s), but the limits also catch real hangs. This entry does not
recommend raising them.

## Lessons / open questions

- A test that waits on `fsync` inherits the storage stack's worst flush. In
  this case an `fsync` alone took 30 s on one host, outside ringline.
- `vda/inflight` reading 0 does not show the device is idle while a flush is
  outstanding. Use the flush fields of `stat`.
- Open: why host A drains at ~150 MB/s and whether other guests' writes on
  its pool add to the wait. Open: why the first submission of the
  reproduction printed no test binaries from its build (its stderr was not
  kept; the resubmission built normally).
