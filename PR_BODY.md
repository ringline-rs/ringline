## Why

The `CompletionBackend` contract's rule 6 says the driver makes no system call on a registered descriptor outside the backend. On mio, the driver still made several itself:

- it created and registered connecting streams with mio, read `SO_ERROR` and then handed the stream to the backend;
- it called `shutdown(2)` on a stream that was still connecting, and set `SO_LINGER` on one it aborted;
- it registered and drained a wake pipe;
- its wait for I/O was at most 10 ms whatever `tick_timeout_us` said, and connect and close deadlines were found only when that tick ended the wait.

A backend that does not give the driver the socket, such as Ringkern's, cannot run those paths. This is P5 of the completion-backend work.

## What changes

- Connect: `start_connect` creates the socket (`connect_socket`, with `TCP_NODELAY` set before the connect when configured), registers it with `MioBackend` and submits `Op::Connect`. The address stays in a per-operation slot (`connect_slots`) until the completion. The connect is the connection's send-side operation (`SendSide::Connect`), so no send is submitted while it is in flight. `complete_connect` resolves it. `tcp_streams` is gone.
- Shutdown and close: `shutdown_write` always defers to the backend's `ShutdownWrite`, including on a stream that is still connecting. Main already closed streams through `Op::Close`. What is new is that a connecting connection is a backend stream too, so `finish_close` closes it with `Op::Close { reset }`, and abort uses the backend's reset (`SO_LINGER {1, 0}` inside `MioBackend`) instead of the driver's own `setsockopt(SO_LINGER)`.
- Cross-thread wake: a mio worker's `WakeHandle` no longer owns a pipe. The worker installs its `MioBackend`'s waker (`mio::Waker`) into the handle when it creates the backend (`WakeFd::install`). A wake made before the install is counted under a lock the install takes, and the install delivers it. `MioWaker::wake` also sets a flag that `MioBackend::wait` checks before it polls: under mio's poll selector (Hermit) every register, reregister and deregister drains the selector's notify descriptor, so a wake made before `wait` armed a socket was otherwise lost (see Review). The acceptor's stop signal, which the acceptor polls as a descriptor, keeps a pipe (`create_signal_fd`; on io_uring an alias of `create_wake_fd`).
- Wait timeout: the mio loop's wait is bounded by the earliest of the configured tick, the earliest timer, TLS handshake deadline, connect deadline and close deadline (`compute_poll_timeout`). With `tick_timeout_us(0)` and nothing due it has no bound, as on io_uring.
- Contract rule 6, `docs/architecture.md`, `docs/syscalls-and-copies.md`, the `tick_timeout_us` doc and the doc-diagrams claim are updated.

io_uring code is unchanged: the shared files change only by type and `use` aliases.

Two Unreleased CHANGELOG entries that described the mio wake pipe are corrected, and comments in shared code that said "wake fd" now say "wake handle".

## Behaviour changes a user can see

- Breaking (mio): `tick_timeout_us` takes effect. At the default (10 ms) nothing changes. A handler that set a longer tick, or 0, now sees `on_tick` that much less often on an idle worker.
- mio: an error that `connect(2)` returns at once (for example `ENETUNREACH`) keeps its kind, where it was wrapped in `Other`.
- mio: each worker holds two descriptors fewer (the pipe's ends). On epoll and kqueue a wake costs no read; under the poll selector mio's waker does one.

## Where to look

- `ringline/src/handler.rs` mio `start_connect` and `shutdown_write`.
- `ringline/src/backend/mio/event_loop.rs`: `complete_connect`, `compute_poll_timeout`.
- `ringline/src/backend/mio/driver.rs`: `connect_socket`, `finish_close`, `next_connect_deadline`, `next_close_deadline`.
- `ringline/src/wakeup.rs`: the mio `WakeFd`/`WakeFdInner`, `install` and the early-wake count.
- `ringline/src/backend/completion_backend/mio_backend.rs`: `MioWaker` and the wake flag in `wait`.

## Tests

New tests, each with a mutation shown failing it (macOS):

| Mutation | Test that failed |
| --- | --- |
| install drops an early wake | `wakeup` `a_wake_before_the_install_ends_the_first_wait` |
| an installed wake does nothing | `wakeup` `a_wake_from_another_thread_ends_the_wait` |
| `tcp_nodelay` ignored on outbound sockets | `an_outbound_socket_has_tcp_nodelay_as_configured` |
| a cancelled connect does not free its slot | `a_connect_cancelled_by_its_close_gives_back_its_slot` |
| `SendSide` not reset after the connect | `a_completed_connect_opens_the_connection_and_arms_its_hangup` |
| no `queue_recv_idle` after the connect | `a_completed_connect_opens_the_connection_and_arms_its_hangup` |
| connect deadline left out of the wait bound | `the_wait_is_bounded_by_connect_and_close_deadlines_and_not_otherwise` |
| close deadline left out of the wait bound | that test, and both `tls_close_before_handshake` `the_close_deadline_fires_without_a_tick_*` tests |
| tick ignored (fixed 10 ms) | `the_wait_is_bounded_by_the_configured_tick`, `the_wait_is_bounded_by_connect_and_close_deadlines_and_not_otherwise` |
| `wait` ignores the wake flag | `wakeup` `a_wake_before_an_arm_ends_the_wait`, under the poll selector (macOS and Linux): "the wake was lost: waited 3.0 s". Under epoll and kqueue it passes, since those selectors keep the wake |
| `wait` ignores the wake flag | contract `a_wake_before_an_arm_ends_the_next_wait`, both mio harnesses, under the poll selector (macOS): the wait ran to its 10 s deadline. The test backend's harnesses pass, as they do not use the flag |
| the scan in `fire_expired_timers` does not update the cached connect-deadline minimum | `a_completed_connect_no_longer_bounds_the_wait` (macOS). Without the update, a completed connect's deadline stays the minimum and, once it passes, the wait gets a zero timeout on every pass while another connect is pending |
| the cached connect-deadline minimum is never set (both the arm and the scan) | `connect_timeout_tick` (Linux): "the connect did not resolve within 5 s with a 300ms timeout". Removing either writer alone does not fail it, because the other sets the minimum before the wait |

Runs:

- macOS at 99ddab55 (the later commits are a merge of main's journal change and the version bump): `cargo nextest run --workspace` 1741/1741 passed; `-p ringline` under `--cfg mio_unsupported_force_poll_poll` 1256/1256 (one flagged "leaky", as on main).
- Linux (SystemsLab VM, Debian 13, kernel 6.12), main 45d9128d with the branch applied at 62c96fec, experiment `01a23ce2-9526` (the run at afccadbe, `01a23ca4-c876`, also passed every suite; the run at 62c96fec includes the two tests 9a40efbf added after the second review, and the final commit changes one atomic operation and comments):
  - mio workspace 1814/1814 passed;
  - ringline force-mio 1328/1328;
  - force-mio with tls-buffered 1268/1268;
  - poll selector 1328/1328, including both new tests;
  - hangup staging 1328/1328;
  - io_uring workspace 2256/2256.
  - `connect_timeout_tick`, `wake_fd_lifetime`, `cross_thread_wake`, `local_abort_errors`, `shutdown_drop`, `teardown_drops` and `tls_close_before_handshake` passed on mio, and in the io_uring workspace run.
  - clippy (io_uring, mio, stub engine) and rustdoc clean.
  - The mutations in the rows for `wakeup` `a_wake_before_an_arm_ends_the_wait` and `connect_timeout_tick`, applied in the same VM, failed their tests as shown. The two rows added after the second review were run on macOS only.
- macOS under the poll selector, `disk_handle_generation` (`a_stale_fs_handle_stays_stale_after_65536_reuses`, 65536 file operations with a 30 s bound on the workers' exit) failed in several runs on a host with a load average of 40–79. In 6 interleaved runs per build under that load, main failed once and took 3.3–21.8 s otherwise, round 1's head failed twice, and this branch failed once. In the last two rounds (load 40–46), main took 3.3–4.0 s, round 1's head 2.2–2.3 s and this branch 2.8–2.9 s. The Linux poll-selector suite passed it. Its timeout depends on host load and is not caused by this branch.
- io_uring function sizes: `nm -S` of the release `echo_async_server` and `echo_tls_server` before and after the patch. The sizes of all 3873 and 4737 text symbols match, once hashes are stripped.
- Ringkern: spillcache built for `x86_64-unknown-hermit` with force-mio and Ringline's `ringkern` feature, against this branch by path at afccadbe. The QEMU NVMe disk test (`g2disk_qemu.py`) passed 3 of 3 runs, each storing 6000 values with 6000 hits and 4068 drive reads.

## Review

An independent review of 64e60559 found that a cross-thread wake could be lost under mio's poll selector, which Hermit uses. mio 1.2's poll selector writes and then drains its notify descriptor on every register, reregister and deregister, and `select` does not check for a pending wake before it blocks. `MioBackend::wait` arms sockets before it polls, so a wake made while the worker ran was erased, and the wait lasted up to one tick, or without bound with `tick_timeout_us(0)`. Main did not have this because its wake was a pipe registered as its own source. The fix keeps the `mio::Waker` and adds a flag: `MioWaker::wake` sets it before waking the selector, and `wait` swaps it immediately before the poll and polls with a zero timeout when it was set. I chose the flag over going back to the pipe because it keeps the two descriptors the pipe cost per worker and the read per wake on epoll and kqueue, and needs no change outside `mio_backend.rs`. The same review asked that the connect-deadline minimum not be found by a second scan of every connection slot on each pass (`next_connect_deadline`). It is now cached (`Driver::connect_deadline_min`), lowered when a deadline is armed and recomputed by the scan `fire_expired_timers` already makes while a connect is pending. The message of 99ddab55 says this removes the scan, which overstates it: the scan in `fire_expired_timers` remains.

A fresh-agent review of d92bda6e found no correctness defect. It asked for two tests, a contract case for a wake made before a wait that arms an operation, and a test that the scan raises the cached minimum, plus four comment fixes. 9a40efbf adds the tests and the comment fixes, and 9f2dfdb4 updates this body. A third review, of 62c96fec, found that `MioWaker::wake` stored the flag with a plain release store. Under the Rust memory model, a second waker's plain store ends the first waker's release sequence, so the worker's acquire could miss the first waker's writes; x86 and ARMv8 order this in hardware. `wake` now sets the flag with a read-modify-write.

## Benchmark

`cargo bench -p ringline --bench echo --features force-mio` in one Linux VM (SystemsLab, Debian 13, kernel 6.12):
- 5 rounds per arm, with arm order rotated each round, under the epoll and the poll selector.
- base2 runs the base binary again as a separate arm, to give the A-against-A floor.
- Each cell is the median of the criterion point estimates in µs, with [min–max].
- Every iteration opens a new connection, which the acceptor hands to the worker with a cross-thread wake, and closes it.

Run 3, main 45d9128d against the branch at afccadbe, with the wake fix (`01a23ca4-c8d5`):

| selector | bench | base | branch | base2 | branch vs base | base2 vs base |
| --- | --- | --- | --- | --- | --- | --- |
| epoll | echo_64b | 108.3 [107.2–109.8] | 105.7 [105.1–107.0] | 109.0 [107.6–109.1] | -2.4% | +0.6% |
| epoll | echo_4kb | 109.8 [108.2–111.2] | 107.0 [106.7–108.0] | 109.7 [108.7–110.5] | -2.5% | -0.1% |
| epoll | pipeline_100 | 228.9 [228.7–231.7] | 227.6 [225.4–229.1] | 228.8 [227.8–230.0] | -0.6% | -0.1% |
| poll | echo_64b | 109.4 [108.2–110.2] | 106.1 [106.0–108.2] | 109.1 [108.7–112.3] | -3.0% | -0.2% |
| poll | echo_4kb | 109.8 [109.4–110.5] | 107.5 [106.2–109.6] | 110.5 [109.7–112.7] | -2.1% | +0.6% |
| poll | pipeline_100 | 223.1 [222.3–224.2] | 221.4 [220.3–226.5] | 223.9 [222.0–227.4] | -0.7% | +0.4% |

Runs 1 and 2, main f03eb85d against the branch at c9bea1b7, before the wake fix (`01a23c51-f22b`, `01a23c63-f136`), had the same picture except `pipeline_100` under the poll selector:

| run | selector | bench | base | branch | base2 | branch vs base | base2 vs base |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | poll | pipeline_100 | 228.0 [225.9–230.2] | 231.3 [230.2–236.5] | 229.5 [226.3–231.9] | +1.5% | +0.6% |
| 2 | poll | pipeline_100 | 224.2 [223.5–227.4] | 228.2 [225.9–230.0] | 225.4 [222.5–227.0] | +1.8% | +0.6% |

In runs 1 and 2 the other rows showed the same as run 3: echo 1.8–2.9% faster on both selectors, `pipeline_100` 0.7% faster on epoll, base2 within 0.9% of base. With the fix, `pipeline_100` under the poll selector moved from 1.5% and 1.8% slower to 0.7% faster; in the same run base2 was 0.4% slower than base. That is one run after the fix. A wake erased by a reregister and recovered at the next tick or event would cost time in exactly this case, but I have not measured how many wakes were lost in runs 1 and 2. The review's syscall counting rules out the earlier guess (an eventfd read per wake): the branch makes fewer system calls per wake than main.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
