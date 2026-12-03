## Why

The `CompletionBackend` contract's rule 6 says the driver makes no system call on a registered descriptor outside the backend. On mio, the driver still made several itself:

- it created and registered connecting streams with mio, read `SO_ERROR` and then handed the stream to the backend;
- it called `shutdown(2)` on a stream that was still connecting, and set `SO_LINGER` on one it aborted;
- it registered and drained a wake pipe;
- its wait for I/O was at most 10 ms whatever `tick_timeout_us` said, and connect and close deadlines were found only when that tick ended the wait.

A backend that does not give the driver the socket, such as Ringkern's, cannot run those paths. This is P5 of the completion-backend work.

## What changes

- Connect: `start_connect` creates the socket (`connect_socket`, with `TCP_NODELAY` set before the connect when configured), registers it with `MioBackend` and submits `Op::Connect`. The address stays in a per-operation slot (`connect_slots`) until the completion. The connect is the connection's send-side operation (`SendSide::Connect`), so no send is submitted while it is in flight. `complete_connect` resolves it. `tcp_streams` is gone.
- Shutdown and close: `shutdown_write` always defers to the backend's `ShutdownWrite`. `finish_close` submits `Op::Close { reset }` for every connection, with `reset` set for an aborted or abandoned one. The backend's `Close` cancels the descriptor's other operations, and the reset sets `SO_LINGER {1, 0}`.
- Cross-thread wake: a mio worker's `WakeHandle` no longer owns a pipe. The worker installs its `MioBackend`'s waker (`mio::Waker`) into the handle when it creates the backend (`WakeFd::install`). A wake made before the install is counted under a lock the install takes, and the install delivers it. The acceptor's stop signal, which the acceptor polls as a descriptor, keeps a pipe (`create_signal_fd`; on io_uring an alias of `create_wake_fd`).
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

Runs:

- macOS: three full `cargo nextest run --workspace` runs on the branch, 1740 of 1740 passed each time. Two of them flagged one test "leaky" (a different test each time). Three runs of main flagged up to three leaky tests, also on unrelated tests, so the flag predates this branch.
- Linux (SystemsLab VM, Debian 13, kernel 6.12), main f03eb85d with the branch applied at c9bea1b7. The commits after it change only comments, docs and the CHANGELOG, plus the removal of a `#[cfg(has_io_uring)]` that repeats its impl block's.
  - mio workspace 1807/1807 passed;
  - ringline force-mio 1321/1321;
  - force-mio with tls-buffered 1261/1261;
  - poll selector 1321/1321;
  - hangup staging 1321/1321;
  - io_uring workspace 2253/2253.
  - `connect_timeout_tick`, `wake_fd_lifetime`, `cross_thread_wake`, `local_abort_errors`, `shutdown_drop`, `teardown_drops` and `tls_close_before_handshake` passed on mio, and in the io_uring workspace run.
  - clippy (io_uring, mio, stub engine) and rustdoc clean.
- io_uring function sizes: `nm -S` of the release `echo_async_server` and `echo_tls_server` before and after the patch. The sizes of all 3873 and 4737 text symbols match, once hashes are stripped.
- Ringkern: spillcache built for `x86_64-unknown-hermit` with force-mio and Ringline's `ringkern` feature, against this branch by path at c9bea1b7. The QEMU NVMe disk test (`g2disk_qemu.py`) passed 3 of 3 runs, each storing 6000 values with 6000 hits, 128 drive writes and 4068 drive reads.

## Review

A fresh-agent review of d6d09fdc found no behaviour defect. Its findings were stale or inaccurate comments and docs, fixed in fb5c002c. A second review of fb5c002c found one more stale comment and some wording; cfacbdc4 fixes those and the same "wake fd" wording elsewhere in shared code. cfacbdc4 changes only comments.

## Benchmark

`cargo bench -p ringline --bench echo --features force-mio` in one Linux VM (SystemsLab, Debian 13, kernel 6.12), main f03eb85d against the branch at c9bea1b7 (the later commits change only comments, docs and the CHANGELOG):
- 5 rounds per arm, with arm order rotated each round, under the epoll and the poll selector.
- base2 runs the base binary again as a separate arm, to give the A-against-A floor.
- Each cell is the median of the criterion point estimates in µs, with [min–max].
- Every iteration opens a new connection, which the acceptor hands to the worker with a cross-thread wake, and closes it.

Run 1 (`01a23c51-f22b`):

| selector | bench | base | branch | base2 | branch vs base | base2 vs base |
| --- | --- | --- | --- | --- | --- | --- |
| epoll | echo_64b | 110.0 [109.1–111.4] | 106.9 [106.1–108.7] | 110.4 [109.0–112.3] | -2.8% | +0.4% |
| epoll | echo_4kb | 110.1 [109.1–112.4] | 108.2 [106.8–110.0] | 110.6 [109.4–111.1] | -1.8% | +0.4% |
| epoll | pipeline_100 | 231.9 [229.5–232.3] | 230.3 [227.6–235.4] | 232.2 [230.4–233.8] | -0.7% | +0.1% |
| poll | echo_64b | 110.9 [109.9–112.3] | 107.7 [107.2–110.6] | 110.9 [108.8–112.6] | -2.9% | +0.0% |
| poll | echo_4kb | 111.7 [111.2–113.8] | 108.5 [107.8–109.7] | 112.4 [110.9–114.5] | -2.9% | +0.7% |
| poll | pipeline_100 | 228.0 [225.9–230.2] | 231.3 [230.2–236.5] | 229.5 [226.3–231.9] | +1.5% | +0.6% |

Run 2 (`01a23c63-f136`):

| selector | bench | base | branch | base2 | branch vs base | base2 vs base |
| --- | --- | --- | --- | --- | --- | --- |
| epoll | echo_64b | 108.5 [107.9–110.6] | 106.0 [105.3–109.8] | 109.5 [108.7–110.7] | -2.2% | +0.9% |
| epoll | echo_4kb | 110.2 [109.0–112.3] | 107.5 [106.9–108.9] | 109.4 [108.2–113.5] | -2.5% | -0.7% |
| epoll | pipeline_100 | 230.4 [230.1–233.6] | 228.8 [228.2–229.6] | 230.3 [229.6–232.0] | -0.7% | -0.0% |
| poll | echo_64b | 109.8 [109.0–111.0] | 107.8 [107.1–108.3] | 110.3 [109.8–111.4] | -1.8% | +0.4% |
| poll | echo_4kb | 110.8 [109.8–111.2] | 108.2 [107.3–108.5] | 110.7 [110.4–112.1] | -2.3% | -0.0% |
| poll | pipeline_100 | 224.2 [223.5–227.4] | 228.2 [225.9–230.0] | 225.4 [222.5–227.0] | +1.8% | +0.6% |

Across both runs base2 is within 0.9% of base. The branch is 1.8–2.9% faster on `echo_64b` and `echo_4kb` under both selectors, and 0.7% faster on `pipeline_100` under epoll. Under the poll selector it is 1.5% and 1.8% slower on `pipeline_100`, with the ranges barely overlapping. I don't know the cause of that one. A guess I have not tested: under the poll selector mio's waker reads its eventfd on each wake, where the epoll waker does not, and the old wake pipe was read once per drain.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
