feat: the portable driver on io_uring, opt-in with `--cfg ringline_uring_backend`

## What this adds

An opt-in build, `RUSTFLAGS="--cfg ringline_uring_backend"` on Linux, in which the portable driver (the driver the mio backend uses) runs on io_uring through a new `CompletionBackend`, `UringBackend` (`ringline/src/backend/portable/uring.rs`). Without the cfg, the io_uring build compiles to the same code as before (the symbol comparison below). The mio build gains the deferred-receive and disk-cancel branches, which never run there because `MioBackend` reports neither `Caps::DEFER_RECV_ARM` nor `Caps::CANCEL`.

`build.rs` emits `uring_engine_only` in place of `has_io_uring` when the cfg is set (Linux, no `force-mio`, a 6.8 or later build host), and keeps `uring_engine`. Under `uring_engine_only`, `backend/uring` compiles only the ring, the engine, the SQE encoding, the ABI types, the provided-ring and ring-memory modules, and launch's kernel-floor and memlock functions; the io_uring driver, its event loop and its connection code are left out. `ringline-bench`'s `build.rs` does the same, so `bench-server --print-backend` reports `portable-io_uring`.

`UringBackend` provides:

- The base operations: `Recv`, `Send`, `SendV`, `Writable`, `Hangup`, `Connect`, `ShutdownWrite`, `SockOpt`, `RecvFrom`, `Read`, `Write`, `Fsync`, `Close`, and the new `Cancel`.
- Contract 1 inside the backend: an SQE the kernel refuses waits in an overflow queue and is pushed again before each enter. `UringEngine::push` already submits to make room when the SQ is full, so the queue only takes refused pushes.
- Contract 4 inside the backend: a short send or `-EAGAIN` posts a progress completion, arms a `POLLOUT` poll and sends the remainder when the poll fires. io_uring always reports `POLLRDHUP`, so after a peer FIN the one-shot poll fires at once; the wait then moves to a multishot poll, cancelled when the send finishes.
- A send backstop: once a second, every send still waiting for room is sent again, for the case where a send has room and the socket does not poll writable (the same rule as the io_uring driver's).
- Fixed files: each descriptor gets a slot in a sparse fixed-file table sized `min(max_fds, RLIMIT_NOFILE soft limit)`, and falls back to its raw descriptor when the table is full. A reset calls `connect(AF_UNSPEC)` first, on every kernel. Before Linux 6.13 a removed fixed file is released only after every earlier request on any fixed file, so there a graceful close calls `shutdown(SHUT_RDWR)` first.
- Ring setup through the existing `Ring::setup` (`SINGLE_ISSUER`, `DEFER_TASKRUN`, `COOP_TASKRUN` or `SQPOLL`, `TASKRUN_FLAG` under `defer_recv_arm` without SQPOLL). Launch checks the 6.8 kernel floor and `RLIMIT_MEMLOCK` with the io_uring driver's functions; the memlock count covers the ring only (see Decisions).
- `IORING_RECVSEND_POLL_FIRST` on a receive after one that left a TCP socket empty; never on a Unix-domain socket.
- `Cancel` for fs and direct I/O reads and writes: a dropped `fs::read_into`/`write_from` future cancels its operation, also after the file's `Close` was submitted (a file's `Close` waits for its operations), and worker exit cancels every file operation still in flight before waiting for it.
- `completion_pending()`, a new `CompletionBackend` method whose default is `false`. Under `defer_recv_arm` the portable driver defers a receive arm only when the backend reports `Caps::DEFER_RECV_ARM`, which only `UringBackend` does. A deferred receive is armed before a wait that would block (no completion pending), and otherwise after the wait. Under SQPOLL the ring has no `TASKRUN_FLAG`, so `Ring::completion_pending` always returns true and deferred receives are always armed after the wait, which does not block while any are deferred.
- `Backend::PortableIoUring` (displayed `portable-io_uring`), a variant that exists only in this build.

`disk-latency` (ringline-bench) and the remote UDP benchmark (ringline-benchmarks) wrote `"mio"` for every backend other than `Backend::IoUring`; they now write `ringline::backend().to_string()`, so their reports name this build `portable-io_uring`. The JSON field values are unchanged for the two existing backends.

`supports(UdpSendSlots)` and `supports(UdpRecvBufferRing)` return false in this build: the portable driver sends datagrams synchronously and receives into its own buffer on every backend. The expression is `cfg!(all(has_io_uring, not(uring_engine_only)))`, so the cfg set beside `has_io_uring` also gives false.

## Decisions

- The portable driver names its backend through a type alias, `PortableBackend` (with `BackendFd` and `BackendWaker`), chosen by cfg. The driver refers to the backend type in about 27 places; a generic parameter would have spread through `Driver`, `DriverCtx` and every function that takes them.
- `UringBackend` lives in `backend/portable/` beside `MioBackend`, since only the portable driver uses it. It reuses `Ring` and `UringEngine` from `backend/uring/`.
- `ShutdownWrite`, `SockOpt` and the datagram receive itself run as synchronous calls on the raw descriptor. A UDP receive is a `POLLIN` poll followed by `recvfrom`/`recvmsg` (for the `UDP_GRO` segment size); datagram sends were already synchronous in the portable driver.
- `Hangup` reads `FIONREAD` after its poll fires to decide between 0 and 1, which leaves the socket's pending error (`SO_ERROR`) for the next `Recv` to report, as `Op::Hangup`'s documentation requires.
- No opcode probe: every opcode used is in Linux 6.0 or earlier, below the 6.8 floor launch enforces.
- File operations: `Caps::FILE_OPS` routes fs and direct I/O reads and writes to the ring; opens, fsyncs and the other file operations stay on the disk-I/O thread pool, and the fsync ordering behind earlier writes (`write_orders`) applies to both. A file's `Close` waits for its queued operations, as `MioBackend`'s does.
- `in_flight` drops when a final completion is collected by `wait`/`poll`/`drain`, as in `MioBackend`; the driver's UDP receive retry test relies on that.
- `take_socket_error` and `raw_fd` (test-only) are inherent methods on `UringBackend`, as they are on `MioBackend`, since the driver calls them through the alias.
- The memlock check counts the ring only: this build registers neither `registered_regions` nor a provided buffer ring per UDP socket, so the portable launch leaves both out of the io_uring driver's count.

## Test gates

Every `not(has_io_uring)` gate in `ringline/tests`, and the unit-test gates that the Linux runs showed to matter:

| Test | On this build | Why |
| --- | --- | --- |
| `abort.rs`, `ticket_order.rs` (`fill`) | runs | portable send path, same as mio |
| `batch_admitted.rs` | runs | its non-io_uring branch is the portable driver's |
| `echo.rs` (`mio_half_close_resolves_every_bounded_send_without_hanging`) | runs | portable driver behaviour |
| `fs_fd_ownership.rs` (`mod mio`) | runs | counts process descriptors; opens still go through the pool |
| `late_result_fds.rs`, `wake_fd_lifetime.rs` | runs | FIFO opens on the disk-I/O pool, which this build keeps |
| `mio_short_read.rs` | runs | checks no bytes are stranded after a short read, which holds for either backend |
| `udp_send_errors.rs` | runs | datagram sends are synchronous on the portable driver |
| `half_closed_send_wait.rs` | runs; `iou_threads()` counts real `iou-wrk` threads, and `a_connection_with_a_multishot_poll_closes` and the `MSG_WAITALL` control now run too | this build has io-wq and multishot room polls |
| `disk_io_owned_buffers.rs` (`dropped_read`) | runs the FIFO-read-on-the-ring variant | reads go to the ring |
| `disk_io_teardown_buffers.rs`, `disk_io_graveyard_exit.rs` | limited to the pool build | they queue a read behind a held pool thread; reads here go to the ring |
| `worker::disk_exit_tests` | `worker_exit_cancels_a_disk_read_in_flight` runs (FIFO variant); `waits`, `leaks` and `skips` limited to the pool build | exit here cancels every ring operation, and `TestFault::keep_disk_commands_at_exit` belongs to the io_uring driver; `skips` is about the pool's queue |
| `event_loop::tests::an_fsync_waits_in_the_worker_for_an_earlier_write`, `a_held_fsync_delays_no_later_write_or_read` | limited to the pool build | they stage the write in the pool's queue and read results from its channel |
| `ringline-redis/tests/zero_copy_cap_set.rs` | excluded under `ringline_uring_backend` | the portable driver copies guards and has no send slab, so the connection never reaches the cap |

Two test helpers changed for both portable builds: `fill_socket` (event loop tests) and the close-notify test's fill now pass `MSG_DONTWAIT`, since `UringBackend` leaves stream sockets blocking and sends with `MSG_DONTWAIT`.

Tests that need a capability return early with a `skipped: needs Capability::...` line on stderr. nextest hides the output of passing tests, so those lines are not visible in a normal run; they show with `--no-capture`. `tests/supports_guard.rs` checks each UDP capability against what the runtime does (a send one byte over the send-slot size, a datagram longer than a receive-ring buffer), so a wrong `supports` answer fails a test instead of turning other tests into silent passes.

## CI

- `clippy-uring-backend`: clippy with `--cfg ringline_uring_backend`, for the default selection and for `--workspace --exclude ringline-bench`.
- `test-uring-backend`: checks `bench-server --print-backend` prints `portable-io_uring`, then runs `cargo nextest run --workspace`, the doctests, and `cargo nextest run -p ringline` (without `unstable-accept`) with the cfg, with `RLIMIT_MEMLOCK` lifted as in the io_uring jobs.

Test counts, `cargo nextest run --workspace` on Linux 6.12 (numbers from the runs below):

- This build against force-mio (epoll): 1973 = 1876 − 7 + 104. The 7 are the pool-only tests in the table above. The 104 are the contract suite twice (27 × 2, at the default SQ size and on an 8-entry SQ), the overflow, cancel-after-close and deferred-receive tests, 44 unit tests of the ring, engine, ABI, provided-ring, ring-memory, launch and memlock modules this build compiles, `worker_exit_cancels_a_disk_read_in_flight`, and the two `half_closed_send_wait` tests.
- This build against the io_uring default: 1973 = 2336 − 634 + 271. The 634 are tests compiled only for the io_uring driver (its unit tests and its integration tests); the 271 are tests compiled only for the portable driver, the contract suites and the three new tests included.

## Evidence

Linux runs were in a Debian 13 VM, kernel 6.12.116, 16 vCPU, Rust 1.100.1, cargo-nextest 0.9.152, on 5699a74d applied to ff5423b9:

| Build | Backend reported | Result |
| --- | --- | --- |
| `--cfg ringline_uring_backend` | `portable-io_uring` | 1973 run, 1973 passed, 45 skipped |
| default | `io_uring` | 2336 run, 2336 passed, 46 skipped |
| `--features force-mio` | `mio` | 1876 run, 1876 passed, 44 skipped |
| `--features force-mio`, `--cfg mio_unsupported_force_poll_poll` | `mio` | 1876 run, 1876 passed, 44 skipped |

The contract suite by name on this build (`-E 'test(/uring::tests::/) | test(a_deferred_recv_waits_while_a_completion_is_pending)'`), at a63ffbce, before the cancel-after-close test was added: 56 run, 56 passed. At 5699a74d the 57 tests that filter matches all passed in the workspace run above.

`--test udp --test supports_guard --no-capture` on this build: the guard printed `backend portable-io_uring: oversized send refused with InvalidInput: false; 4000-byte datagram dropped: false` and passed; `udp_concurrent_inflight_sends_recycle_slots`, `udp_oversized_send_does_not_corrupt_state`, `udp_send_ready_unblocks_after_exhaustion` printed `skipped: needs Capability::UdpSendSlots`; `udp_recv_ring_exhaustion_under_burst` and `udp_truncated_datagram_recoverable` printed `skipped: needs Capability::UdpRecvBufferRing`; `udp_recv_batch_timed_captures_arrival_before_callback` printed `strict recv_at check: false`. On the io_uring default the guard printed `true` for both, no test printed a skip line, and the strict check was `true`.

The `--no-capture` run above and the first four mutations ran on f4d08f71; the commits after it change only the `Cancel` check, the memlock count, two benchmark reports and docs, none of which those runs cover.

Mutations, each run on this build, seen red, then restored:

| Mutation | Result |
| --- | --- |
| A short send completes as final instead of waiting for room | `send_is_never_short`, `send_reports_progress_before_waiting_for_room`, `sends_are_attempted_in_the_next_wait` and `a_send_on_a_full_socket_reports_progress_zero` fail, at both SQ sizes |
| `completion_pending()` always returns false | `a_deferred_recv_waits_while_a_completion_is_pending` fails: the wait timeout is 1 s where 0 is expected, since the receive was armed early |
| `supports()` returns true for both UDP capabilities | `supports_matches_the_udp_paths_behaviour` fails (left true, right false); also on macOS with mio |
| A refused push is dropped instead of queued | `pushes_the_ring_refuses_wait_in_the_overflow_queue` fails (overflow length 0, expected 8) |
| A `Cancel` on a file whose `Close` is pending is refused again | `a_cancel_after_a_files_close_ends_its_read` fails: the cancel completes `-EBADF` (-9) and the read does not end |

Symbol sizes of the default io_uring build, release, ff5423b9 against 5699a74d: every text symbol whose demangled name starts with `ringline::` or `<ringline::`, compared by name and size (`experiments/uring-backend-sizes.toml`). No entry differs in any binary:

| Binary | `ringline::` symbols | bytes | entries that differ |
| --- | --- | --- | --- |
| `benches/echo.rs` | 477 | 392,763 | 0 |
| `tests/tls_echo.rs` | 966 | 2,086,703 | 0 |
| `tests/udp.rs` | 966 | 2,245,209 | 0 |
| `tests/direct_io.rs` | 594 | 712,850 | 0 |
| `bench-server` | 741 | 1,064,950 | 0 |
| `bench-server` with `ringline/tls-buffered` | 732 | 1,050,735 | 0 |

As a control, the same comparison with one added line in `AsyncEventLoop::run` (`if std::hint::black_box(false) { panic!(..) }`) reported every monomorphisation of `run` 48 to 64 bytes larger, in all six binaries.

Lint and docs on macOS: `cargo fmt --check`; clippy `-D warnings` default, `--workspace --exclude ringline-bench`, `force-mio`, `tls-buffered`, and `force-mio` on the poll selector; `cargo-zigbuild clippy -p ringline --target aarch64-unknown-linux-gnu --all-targets` with and without the cfg; `cargo doc -D warnings` plain and `--all-features`.

## Not covered

- `defer_recv_arm` under SQPOLL is covered by reading `Ring::completion_pending`, not by a test on this build.
- No performance comparison between this build and the io_uring driver.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
