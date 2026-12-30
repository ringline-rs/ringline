# Cross-thread wake cost against the number of waking threads (#844)

- **Status:** closed. The cost of the lock shows up under contention. The
  slab index for the inbox lookup landed as RINGLINE-153 (follow-up below);
  an `IORING_OP_MSG_RING` evaluation is separate backlog work, and #844
  stays open pending the owner's call.
- **Span:** Dec 2026 · RINGLINE-4 · bench `experiments/wake-contention-bench.rs`
  and spec `experiments/ringline-4-wake-contention.toml` (a0f5e44d), built
  at main c31a0cdb · SystemsLab context
  `01a2bdbb-53c7-7002-1e11-ce32da377eda`, experiment
  `01a2bdbb-e204-715c-dd22-69dfd5b33b45`

## Goal

Measure the cost of a cross-thread wake (`wake_remote` in
`ringline/src/runtime/waker.rs`: a read of the global `RwLock<HashMap>` of
inboxes, an `Arc` clone and drop, the inbox `Mutex` push, the `nonempty`
swap, and the eventfd write when the swap sets the flag), and find out
whether it grows with the number of threads waking at once. This entry
measures only; the wake path is not changed.

Prediction, recorded in the context before the first run: about 1 µs per
uncontended wake, most of it the eventfd write, with the cost per wake
growing measurably from 1 to 8 waking threads. The prediction is refuted
if the cost per wake stays within the noise floor.

## What happened

One ringline worker owns 16 tasks. N threads, each pinned to its own
CPU, wake one task each through the task's real waker. Three modes ran:
`flood`, a tight loop of wakes; `pingpong`, one wake per poll of the
target task, with each wake call timed; and `lockonly`, a replica of the
RwLock read and the `Arc` clone and drop alone, which is not ringline's
path. Each arm ran 6 times with SECS=2, interleaved in a rotating order.
The two N=1 arms of `flood` and `pingpong` form A-vs-A pairs. The host was
an anvil-vm on delta with 16 vCPUs, 8 cores × 2 SMT threads on an AMD
EPYC 4564P, running debian-13 on kernel 6.12. All 84 runs exited 0 and
were pinned. Each N=8 arm placed two wakers on the SMT siblings of the
target and main threads, so the claims rest on N = 1, 2 and 4. perf could
not be installed in the guest, so there is no profile.

Medians of 6 runs:

| | N=1 | N=2 | N=4 | N=8 (SMT shared) |
|---|---|---|---|---|
| flood ns per wake (floor 11.4 ns) | 95.6 | 83.3 | 348.9 | 834.3 |
| flood wakes/s in aggregate (floor 1.41 M/s) | 10.46 M | 24.02 M | 11.47 M | 9.74 M |
| lockonly ns per lookup (replica) | 11.2 | 50.6 | 184.9 | 346.3 |
| pingpong wake call, mean ns (floor 20 ns) | 658 | 597 | 515 | 858 |
| pingpong wake call, p99 ns (floor 20 ns) | 800 | 2235 | 2295 | 3710 |
| pingpong wake to poll, p50 ns (floor 70 ns) | 1720 | 2060 | 1980 | 2525 |

## Outcome

- In `flood`, the cost per wake grows 3.65× from N=1 to N=4 (+253 ns), and
  the replica of the lock and the `Arc` alone grows by 174 ns over the same
  range. That is an upper bound on the share a slab index could remove, by
  inference: the replica hits the shared cache lines more often than the
  real path does. The per-target inbox `Mutex` stays contended either way.
- When each wake is paced by a poll of the target, the mean wake call does
  not grow with N; it falls, because more wake calls find the flag already
  set and skip the eventfd write. Its p99 grows by about 1.5 µs.
- A wake call that writes the eventfd costs 658 ns mean (600 ns p50)
  uncontended. One that skips the write costs about 96 ns.

Follow-up work: RINGLINE-153 (the slab index, P3) and RINGLINE-154 (an
experiment on `IORING_OP_MSG_RING`, P3). The full write-up is the autobahn
doc `experiments/ringline-4-wake-contention`.

## Lessons / open questions

- The 8-core guest cannot run 8 wakers, the target and main on separate
  cores. A rerun at N=8 needs a host with at least 10 physical cores.
- N=2 measured 12 ns cheaper per wake than N=1, just past the floor, and
  the cause is not known.
- The rise from N=2 to N=4 may be partly a crossing between the EPYC's two
  CCDs, which the guest topology does not show. This was not tested.

## Follow-up (2026-12-29, RINGLINE-153)

The slab index landed and its first A/B (SystemsLab experiment
01a2c1cf-9432-7164-53fd-b75d3e07e594, same guest shape, spec
`experiments/ringline-153-wake-slab-ab.toml`) measured flood
N=4 falling from 399 to 201 ns per wake — a 198 ns drop, more than the
174 ns the replica bounded above. The bound was an inference and it was
wrong: the replica measured only the lookup, but arm B also polled its
target less often per wake (0.013 polls per wake against 0.083 at N=1), so
the eventfd writes were probably spread over more wakes, lowering the mean
beyond the lookup's own share (inferred, not measured directly). This run
measured the wake handle behind a `Mutex`; the merged code uses an
`RwLock`.

A third run (experiment 01a2c2e4-43e1-7109-1576-47a21c3ba209, on hv01: a
Threadripper 3970X guest, 8 cores in two L3 domains) measured the merged
code, with A-vs-A pairs at N=1 and N=4. Flood N=4 fell from 1094 to 503 ns
per wake against a per-round A-vs-A floor of 163 ns, and N=1 from 152 to
48 ns (floor 10.5 ns). The paced mean wake call fell by 54 ns at N=1 and
142 ns at N=4; the paced p99s moved within their floors; the paced mean
round trip at N=4 rose by 267 ns against a 248 ns floor. Split by waker
after the run, all of the rise is in the two wakers on the other L3 domain
from the target (2886 to 3727 ns per wake and wait, floor 274 ns); the two
on the target's own domain did not change by more than their floor. The
mechanism is not known.
The CHANGELOG quotes this run; the spec header holds both runs, which are
not compared with each other (different CPUs). Analysis: autobahn doc
`experiments/ringline-153-wake-slab-ab`.
