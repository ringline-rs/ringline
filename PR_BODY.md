## Summary

A new `ringkern-backend` feature (implies `ringkern`; no effect off Hermit) runs the portable driver on `RingkernBackend` (`ringline/src/backend/portable/ringkern.rs`). That backend submits TCP socket operations and NVMe reads, writes and flushes to Ringkern's ring2 kernel ring. Each worker waits in one `sys_ring2_enter` in place of `poll(2)`.

- `sys.rs` declares `sys_ring2_setup`, `sys_ring2_enter`, `sys_ring2_wake` and `sys_ring2_register` and the `#[repr(C)]` structs. Const assertions check their sizes and field offsets: SQE 40 bytes, CQE 16, setup 32, enter 64.
- `RingkernBackend` implements `CompletionBackend`: `setup`, `register`, `file_ops`, `caps`, `completion_pending` (always false), `submit`, `try_send_to` (`Unsupported`), `wait`, `poll`, `waker`, `drain`.
- The waker holds an `Arc` of the ring fd and calls `sys_ring2_wake`, so a wake after the worker exits reaches an open ring.
- `Backend::Ringkern` (displayed as `ringkern`) exists only under the feature. `backend()` returns it and `supports()` reports neither UDP capability.
- `Runtime::register_region` registers the region with each worker's ring. A direct I/O read or write from a buffer inside the region names the region in the SQE, and the NVMe driver transfers it without its bounce buffer.

## Decisions

- Three translations of ring2 results to the contract:
  - An NVMe `CANCEL` answered `-EALREADY` means the target is already in the device. The driver's Cancel completes with 0, and the target completes with its own result.
  - `POLL` results carry poll bits and no errno. For `Writable`, `POLLERR` gives `-ECONNRESET`, since Ringkern sets `POLLERR` only for a socket closed by a reset. `POLLHUP`, or no `POLLOUT`, gives `-EPIPE`. `Hangup` completes with 0 on `POLLRDHUP`, `POLLHUP` or `POLLERR`. Ringkern's `SO_ERROR` reports `ECONNREFUSED` for any closed socket, so the backend does not read it.
  - A `Close` of an NVMe file lets the file's queued and in-flight operations finish with their real results. The Close completes after them. `MioBackend` and `UringBackend` already let a file's operations finish on Close. Contract rule 2 now says that a file's Close cancels nothing.
- `-EBUSY`: ring2 fails a second receive-side operation on a socket (`RECV`, a read `POLL`) or a second send-side one (`SEND`, `SENDV`, a `POLLOUT` `POLL`, `CONNECT`, `SHUTDOWN_WR`) with `-EBUSY`. Contract rule 3 allows that failure. The portable driver never submits one: its `RecvArm` and `SendSide` states admit one operation of each side per connection. ring2 also fails an operation beyond `max_ops` in flight with `-EBUSY`, which contract rule 1 does not allow. The backend therefore keeps at most `max_ops` operations in the kernel and queues the rest until completions free slots (`submissions_beyond_max_ops_wait_in_the_backend`).
- `CANCEL`s bypass the backend's `max_ops` queue, because ring2 completes a `CANCEL` at submission without taking a slot. Without the bypass, drain at worker exit deadlocked once `max_ops` operations were in flight. A cancel of an operation still queued in the backend completes both the target (`-ECANCELED`) and the Cancel (0) without entering the ring.
- `SEND_WAITED` is reported, because ring2 sets `F_WAITED` on a final completion that waited for room. `RECV_HINTS` is reported. `FILE_OPS` and `CANCEL` are reported when file operations are configured.
- UDP is not supported: `register` refuses a datagram socket with `Unsupported`, so a UDP bind fails at launch. Build without the feature for UDP on Hermit.
- `Runtime::register_region` is wired into the portable driver under the feature (`launch.rs`, `driver.rs` `drain_region_control`, `event_loop.rs`). A `RegionId` comes only from `Runtime::register_region`, so without this no registered transfer can reach the ring. Registration is not possible for a buffer outside a registered region or at an address that is not 4-byte aligned. Those transfers still take the bounce buffer.
- `fsync` stays on the disk-I/O pool, as on mio.
- The ring is sized from the driver's `max_in_flight`, 7 × `max_connections` plus the file operations: three operations (receive side, send side, Close) on each of up to 2 × `max_connections` descriptors. Ringkern allocates every slot's state at setup. From reading Ringkern's setup, I estimate 250 to 300 bytes per slot, so about 30 MB per worker at the default 16,000 connections; I did not measure this. A smaller ring would let an operation wait behind idle polls indefinitely, so the sizing is unchanged. `lib.rs` and the CHANGELOG say memory grows with `max_connections`.

## QEMU evidence (this Mac, x86_64 guest, 1 vCPU)

The test app is a scratch crate (not in the PR) that depends on this branch with `ringkern-backend`. It runs one worker with a direct I/O NVMe file and an echo listener. The guest prints `rkecho:` lines; `rkecho.py` drives the host side.

```
cargo +nightly-2026-11-12 build --release --target x86_64-unknown-hermit -Zbuild-std=std,panic_abort
python3 rkecho.py <hermit-loader-x86_64-multiboot> <rkecho image> --workdir DIR --port N
```

QEMU: `-machine q35 -smp 1 -m 1G`, virtio-net with user-mode networking, an NVMe device on a 64 MiB raw disk. The cancel boot adds `nvme.delay=50000`. Output of one run (4 of 4 runs passed):

```
rkecho.py: ok   guest wake and disk checks
rkecho.py: ok   echo: 20 active connections x 200 round trips beside 100 idle ones (0 wrong, 6.2 s)
rkecho.py: ok   the 100 idle connections still echo (after the active echo) (100)
rkecho.py: ok   guest closes 3 connections with a receive pending; host sees EOF (3 of 3)
rkecho.py: ok   the 100 idle connections still echo (after the receive-pending closes) (100)
rkecho.py: ok   the 100 idle connections still echo (after the reset) (100)
rkecho.py: ok   guest fills the send buffer
rkecho.py: ok   guest sees the peer reset
rkecho.py: ok   writable after the reset reports ECONNRESET
rkecho.py: ok   the 100 idle connections still echo (at the end) (100)
rkecho.py: ok   guest exits with PASS
--- guest console (console-main.log)
  rkecho: mode main, backend ringkern
  rkecho: ok   register_region: RegionId(0)
  rkecho: ok   cross-thread wake: 5 blocking-pool results, overshoot us [164867, 5052, 2952, 1593, 2054]
  rkecho: ok   32 unregistered writes from concurrent tasks
  rkecho: ok   32 registered reads match
  rkecho: ok   32 registered writes read back
  [DEBUG ringline::backend::portable::ringkern] ring2: file operation on closing descriptor 0: result 4096
  (8 such lines)
  rkecho: ok   close with reads in flight: 8 of 8 reads completed with their data
  rkecho: ok   disk checks
  rkecho: ready
  rkecho: idle connection closed with a receive pending
  (3 such lines)
  rkecho: peer reset seen: ConnectionReset
  rkecho: send buffer full after 655688 bytes; waiting for writable
  [DEBUG ringline::backend::portable::ringkern] ring2: POLL events 0x1c: Writable -104
  rkecho: writable after the peer's reset: Some(104) (Connection reset by peer (os error 104))
  rkecho: shutdown requested
  rkecho: PASS
  [INFO  nvme] nvme: 64 ring2 transfers without the bounce buffer
rkecho.py: ok   cancel boot exits with PASS
rkecho.py: ok   ring2 answered -EALREADY and the Cancel completed with 0
--- guest console (console-cancel.log)
  rkecho: mode cancel, backend ringkern
  rkecho: shutting down with 4 reads in the device
  [DEBUG ringline::backend::portable::ringkern] ring2: CANCEL -EALREADY (target in the device): Cancel 0
  (4 such lines)
  rkecho: PASS
rkecho.py: PASS
```

The cases this covers:
- Echo with idle connections: 20 active, 100 idle, checked four times.
- Close with a receive pending: 3 connections; the host sees EOF.
- A peer reset: seen as `ConnectionReset`.
- Writable after a reset: `POLL events 0x1c` (`POLLOUT|POLLERR|POLLHUP`) translated to `-ECONNRESET`.
- A cross-thread wake: blocking-pool results wake the worker. The first overshoot, 165 ms, includes thread start-up; the others are 1.6 to 5 ms under QEMU's emulated timer.
- NVMe on the ring: registered and unregistered reads and writes. The driver counts 64 transfers without the bounce buffer, the 32 registered reads plus the 32 registered writes.
- A file Close with 8 reads in flight: all 8 complete with their data, and the Close completes after them.
- A CANCEL of reads already in the device: `-EALREADY`, translated to 0.

Connects are paced at 50 ms in `rkecho.py`. Back-to-back connects through QEMU's user-mode network to Ringkern are sometimes reset, on either backend: a connect-only script measured 10 resets in 600 connects on the Ringkern backend and 20 in 600 on a mio-backend build (`ringkern` alone). With 50 ms between connects there were 0 in 600. Ringkern keeps 4,096 listening handles at Ringline's backlog, so running out of handles does not explain the resets. I did not find the cause; it is in Ringkern's TCP stack or QEMU's user-mode network, not in this change.

## Contract suite

The contract suite (`completion_backend/contract.rs`) does not run on `RingkernBackend`. Its harness needs host loopback sockets and a `CompletionBackend` that runs on the host, and ring2 exists only inside a Ringkern guest. The `completion_backend/mod.rs` docs say this. Coverage instead:
- 13 host tests run `RingkernBackend` on a scripted ring (`Ring2Sys`).
- The QEMU app above.

## Mutation checks

Each mutation was applied, seen to fail only its target test, and restored:

| Mutation | Failing test |
|---|---|
| `-EALREADY` not translated | `cancel_of_an_nvme_operation_in_the_device_completes_with_0` |
| `POLLERR` not read as a reset | `writable_reports_pollerr_as_a_reset` |
| Close not held behind its operations | `a_file_close_keeps_its_operations_results_and_completes_last` |
| File results on Close rewritten to `-ECANCELED` | `a_file_close_keeps_its_operations_results_and_completes_last` |
| Waker holds the raw fd number, not an `Arc` | `a_wake_after_the_backend_drops_reaches_the_open_ring` |

## Symbol sizes

Every `ringline::` text symbol in six release binaries was compared between this branch at abee1e05 and main (3a824530): the `echo` bench, the `tls_echo`, `udp` and `direct_io` test binaries, and `bench-server` with and without `ringline/tls-buffered`. The later commits (6fbd7a1c, d672b2db, 5ec412ab) change comments and docs only. Names were compared with hashes and `.llvm.N` suffixes removed.

- macOS (mio): Mach-O records no symbol sizes, so this compared instruction counts per function from `llvm-objdump -d`, excluding trailing `udf #0` and `nop` alignment padding. 0 differences in all six binaries.
- Linux force-mio and Linux io_uring: cross-built here with cargo-zigbuild and `strip = "none"`, using `nm -S` sizes. The io_uring build passes `--cfg has_io_uring --cfg uring_engine`, because `build.rs` reads the build host's kernel; its `echo` has 293 io_uring driver symbols. 10 of 12 binaries are identical. The two differences:
  - io_uring `udp`: three `UdpRecvBatchFuture`/`UdpWithDatagramFuture` polls for the test's `PanicInCallback` are emitted out of line (640, 640, 511 bytes) where main inlines them into `futures_util`'s `CatchUnwind::poll`.
  - force-mio `bench-server`: `send_completion::index_remove` is 249 bytes on main and 233 here.

  Main's source with only the version bump (0.7.0-alpha.239 to .240) reproduces both differences exactly. That build against this branch shows 0 differences. A copy of main's source in another directory, without the bump, shows 0 differences against main. The version feeds cargo's `-C metadata` hash, which changes symbol hashes, codegen-unit partitioning, and so inlining.

## Checks run

- Hermit (`nightly-2026-11-12`, `x86_64-unknown-hermit`): `cargo clippy -p ringline -- -D warnings` with `--features ringkern-backend`, with `--features ringkern`, and with neither. CI's `check-hermit` job gains a `--features ringkern-backend` check.
- macOS: `cargo clippy --locked --all-targets -- -D warnings`; `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`.
- `cargo test -p ringline --lib ringkern`: 13 passed.
- The io_uring path cannot be built on macOS for clippy. Lint on it is left to CI. The size check above compiled it.

## Review

A fresh agent reviewed the branch against the Ringkern source and found no correctness bug. Its findings were doc fixes, all applied:
- The feature docs said flushes run on the ring. `fsync` runs on the disk-I/O pool.
- A Ringkern commit hash was replaced with the ABI version.
- The `POLLERR` cases are now as Ringkern reports them: a reset, a socket that never connected, or an expired TIME-WAIT.
- Configured regions and the ring's slot memory are documented.
- `worker.rs` and CLAUDE.md wording.

## Size

About 2,120 lines inserted: `ringkern.rs` is 1,655, about 620 of them tests, and `sys.rs` is 238. That is above the 700 to 1,000 line estimate. The `register_region` plumbing (about 80 lines) was not in the estimate.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
