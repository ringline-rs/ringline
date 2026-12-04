## What

`ringline/src/tls/buffered.rs`, `tls/mod.rs`, `worker.rs` and `wakeup.rs` no longer pick a driver with `cfg(has_io_uring)` / `cfg(not(has_io_uring))` arms. Each driver-specific body now lives with its driver. Shared code reaches the driver through `backend::ActiveDriver` or a `backend` re-export, so every call is static.

- `worker.rs`: a new trait, `DriverLaunch` in `ringline/src/driver_ops.rs`, carries what launch and the region methods ask of the driver. It is implemented in `backend/uring/launch.rs` and `backend/portable/launch.rs`. Its items:
  - the kernel floor check, `ensure_memlock_limit`, and the fixed-buffer send probe's preparation, as `check_kernel`, `ensure_memlock_limit` and `prepare_fixed_buffer_sends`;
  - building a worker's event loop (`new_event_loop`);
  - the bodies of `Runtime::register_region`, `fixed_buffer_sends`, `region_fixed_buffer_sends` and `unregister_region`;
  - the constants `MERGED_ACCEPT`, which replaces `cfg!(has_io_uring)` in the three merged-mode checks, and `PER_TABLE_FILES`, which replaces the cfg arm in `nofile_requirement`.

  The io_uring launch code (`check_kernel_floor`, `ensure_memlock_limit`, `reserve_probe_memlock` and their tests) moved to `backend/uring/launch.rs`. `memlock_required` and `memlock_required_for` moved to `memlock.rs` with their tests, which still run on both drivers. On the portable driver the launch steps do nothing, and the region methods return what they returned before.
- `wakeup.rs`: each driver's `WakeFd`, `WakeFdInner`, `WakeSource`, `create_wake_fd` and `create_signal_fd` moved to `backend/uring/wake.rs` or `backend/portable/wake.rs`. They are re-exported as `backend::wake` and from `crate::wakeup`, so callers keep their paths. `WakeHandle` stays in `wakeup.rs`. Its `wake` and `as_wake_fd` call `WakeFdInner::wake` and `WakeFd::new`, which both drivers define with one signature.
- `tls/buffered.rs`: the io_uring half of the buffered engine moved to a child module of the io_uring TLS module, `tls/backend_uring/buffered_engine.rs`. That half is the receive feed, `PoolWriter`, and the code that writes output into send-pool slots. The portable half and its tests moved to `tls/backend_mio/buffered_engine.rs`. `buffered.rs` keeps the engine both drivers share.
- `tls/mod.rs`: the `TlsTable` methods only the io_uring driver calls (`take`, `install`, `has_undelivered_plaintext`, `close_notify_sent`, `send_close_notify_queued`, `place_sealed`, `close_notify_dropped`) and `build_pool_send` moved into `tls/backend_uring.rs`. `borrow_conn_and_buf` moved into `tls/backend_mio.rs`. The glob re-exports `pub use backend_mio::*` and `pub use backend_uring::*` are gone. Driver code names `crate::tls::backend_uring::…` or `crate::tls::backend_mio::…`, and no code outside `backend/` calls either module.

No behaviour change is intended. These are the differences:

- On io_uring, `TlsTable` has the portable driver's `write_buf` field: an empty `Vec<u8>`, 24 bytes per worker, never allocated. It carries `cfg_attr(has_io_uring, allow(dead_code))`.
- On io_uring, `WakeHandle::wake` reaches the eventfd write through `WakeFdInner::wake`, one more call level.
- Four unit-test modules have new paths: `wakeup::tests` is now `backend::portable::wake::tests`, `worker::memlock_required_tests` is `memlock::memlock_required_tests`, `worker::kernel_floor_tests` is `backend::uring::launch::kernel_floor_tests`, and `buffered::mio_flush_tests` is `tls::backend_mio::buffered_engine::mio_flush_tests`. Each runs on the same driver as before, and no filter in `.config/` or `.github/` names them.

No caller in a worker can observe these differences.

## Decisions

- One trait, `DriverLaunch`, for the launch and region sites. They hold neither a `DriverCtx` nor a driver: they run before any driver exists, or on the thread that calls a `Runtime` method. So they are associated functions and constants of `ActiveDriver`, not `DriverOps` or `DriverIo` methods.
- No trait for wakeup or TLS. Shared code calls nothing driver-specific in either. Wakeup shares two items, `WakeFdInner::wake` and `WakeFd::new`, which both drivers define with one signature; the build of each backend checks them. The TLS entry points are called only by their own driver.
- What stays under `has_io_uring` in the four files:
  - In `tls/mod.rs`, the two module declarations `mod backend_uring` and `mod backend_mio`. Each is one driver's own module, and neither compiles on the other driver: `backend_uring` names `backend::uring::sqe`, `backend_mio` names portable types. They stay children of `tls` because they use `TlsTable`'s private fields.
  - The lint attribute on `write_buf`.
  - In `worker.rs`, the test modules, which assert each driver's own values (`nofile_requirement`, `extra_fixed_file_slots`, the disk-exit and merged-listener tests).
- Moved code is otherwise unchanged. The changes inside the moved bodies are paths, visibility (`buffered_mut` and `build_pool_send` are now `pub(super)`, and test-only `handshaked_with` is now `pub(crate)`), and the `tools/doc-diagrams` claim for the wake endpoint, now one claim per driver file.

The change is larger than the 300-500 edited and roughly 600 moved lines I estimated. `git diff --color-moved` counts about 760 edited lines (added plus removed) and about 1,650 moved lines. The estimate covered moving `buffered.rs`; the wake carriers (about 300 lines), the io_uring launch and memlock code (about 270) and the io_uring `TlsTable` methods (about 180) also had to move to remove the arms.

## Where to look

- `ringline/src/driver_ops.rs`, the `DriverLaunch` trait at the end.
- `ringline/src/backend/uring/launch.rs` and `backend/portable/launch.rs`, from `impl DriverLaunch for Driver` down; below the impl, the uring file holds code moved from `worker.rs`.
- `ringline/src/worker.rs`, the `ActiveDriver::` calls in `launch`, `launch_inner` and the `Runtime` region methods.
- `ringline/src/wakeup.rs`, then `backend/{uring,portable}/wake.rs`.
- `git diff --color-moved=dimmed-zebra 30ab743a HEAD` separates moved lines from edited ones.

## Tests

Linux, in a SystemsLab VM (Debian 13, kernel 6.12, rustc 1.100.1), on this branch's head applied to 30ab743a:

- io_uring: `cargo nextest run --workspace --locked`: 2316 passed, 45 skipped. `cargo nextest run -p ringline --locked`: 1824 passed, 5 skipped. `cargo test --workspace --doc --locked`: 77 passed.
- mio on epoll: `cargo nextest run -p ringline --features force-mio --locked`: 1370 passed, 3 skipped.
- mio's poll selector: the same command with `RUSTFLAGS="--cfg mio_unsupported_force_poll_poll"`: 1370 passed, 3 skipped.

`tls_echo` and `cross_thread_wake` pass in all three runs. `tls_sealed_output` is `#![cfg(has_io_uring)]` and passes in the io_uring run.

macOS (mio on kqueue):
- `cargo nextest run --workspace --locked`: 1787 passed, 41 skipped.
- `cargo test -p ringline --doc --locked` passes, and `cargo fmt --all --check` is clean.
- `cargo clippy --all-targets -- -D warnings` is clean for the workspace, for `-p ringline --features tls-buffered`, and for `--features force-mio` on the poll selector.
- On the io_uring path, clippy is clean when cross-checked for aarch64 Linux (`cargo-zigbuild clippy -p ringline --target aarch64-unknown-linux-gnu --all-targets`), also with `tls-buffered` and with `RINGLINE_STUB_ENGINE=1`.
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` is clean on both targets, and with `--all-features`.
- `cargo run -p doc-diagrams -- --check` passes.

### Static dispatch

The release `bench-server` of 30ab743a and of this change applied to it, built in the same VM:

```
$ nm -C bench-server | grep -E 'DriverOps|DriverIo|DriverLaunch'
000000000034f940 T <ringline::backend::uring::driver::Driver as ringline::driver_ops::DriverLaunch>::check_kernel
000000000034f9f0 T <ringline::backend::uring::driver::Driver as ringline::driver_ops::DriverLaunch>::register_region
000000000034fc18 T <ringline::backend::uring::driver::Driver as ringline::driver_ops::DriverLaunch>::ensure_memlock_limit
000000000034fc20 T <ringline::backend::uring::driver::Driver as ringline::driver_ops::DriverLaunch>::region_fixed_buffer_sends
000000000034fda0 T <ringline::backend::uring::driver::Driver as ringline::driver_ops::DriverLaunch>::prepare_fixed_buffer_sends
0000000000263010 t <ringline::backend::uring::driver::Driver as ringline::driver_ops::DriverIo>::take_forward_zc_consumed
00000000003b41d0 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::file_close
00000000003b42e0 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner
00000000003b4df0 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::start_connect
00000000003b5420 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::start_connect_tls
00000000003b5e50 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::start_connect_unix
00000000003b65e0 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::close
$ nm -C bench-server | grep -i vtable | grep -iE 'DriverOps|DriverIo|DriverLaunch|DriverCtx'
$ nm -C bench-server | grep -E 'dyn .*Driver'
```

- No vtable names `DriverOps`, `DriverIo`, `DriverLaunch` or `DriverCtx`, and no relocation holds the address of any of the listed methods.
- The `DriverOps` and `DriverIo` symbols are the same seven as in the base. `send_inner` is 591 instructions and makes 12 GOT calls in both binaries.
- Five `DriverLaunch` methods are out of line. Each runs once per launch, or once per call of a `Runtime` region method. The other three (`new_event_loop`, `fixed_buffer_sends`, `unregister_region`) have no symbol: each is inlined into its caller or not called by `bench-server`.
- Calls through a GOT slot (`call *slot(%rip)`): 42,029 in the base binary, 41,985 in the head's.

### Rack A/B

Release builds of a7544ea1 (base) and of this change applied to it (patch), from one build job. The A/B ran before main gained #1057. Outside CI and the h2, h3 and http tests, #1057 changes the version and one comment in a test module of `ringline-http/src/h2_conn.rs`, so the benchmark binaries build from the same code.

- tcp and tls: the echo rig, with the server guest and the client guest on two hosts joined by an X710 LAG, Debian 13 with kernel 7.3, 8 server workers, 16 client threads, a 5 s warm-up and 20 s measured per run. Cells are named `protocol:connections:message bytes`. tls runs pass `--tls-handshake-timeout 60`.
- udp: two-host mode, 64-byte messages, 16 clients.
- disk: `disk-latency --op direct-read --qd 1` on hv02, 4 KiB direct reads over the first 1 GiB of a Samsung 960 EVO, 10 s per run.

Each cell ran 8 base runs first, then 8 patch runs alternating with 8 more base runs. Medians are of the alternating runs. The base spread is half the difference between the medians of the first 8 base runs' two groups of 4, as a fraction of their overall median.

| cell | metric | base median | patch median | patch − base | base A-vs-A spread | runs (first base, alternating base, patch) |
|---|---|---|---|---|---|---|
| disk:direct-read:qd1 | p50 | 86.58 µs | 86.56 µs | -0.03% | 0.61% | 8, 8, 8 |
| disk:direct-read:qd1 | p99 | 105.78 µs | 105.39 µs | -0.37% | 1.01% | 8, 8, 8 |
| tcp:512:256 | throughput | 708790 ops/s | 706371 ops/s | -0.34% | 0.05% | 8, 8, 8 |
| tcp:512:256 | cpu/op | 9.60 µs | 9.57 µs | -0.31% | 0.71% | 8, 8, 8 |
| tcp:512:256 | p99 | 1007.13 µs | 1003.56 µs | -0.35% | 0.77% | 8, 8, 8 |
| tcp:1:256 | throughput | 17521 ops/s | 17424 ops/s | -0.55% | 0.92% | 8, 8, 8 |
| tcp:1:256 | cpu/op | 27.38 µs | 27.60 µs | +0.81% | 0.30% | 8, 8, 8 |
| tcp:1:256 | p99 | 70.79 µs | 71.78 µs | +1.39% | 1.79% | 8, 8, 8 |
| tcp:512:16384 | throughput | 173923 ops/s | 175393 ops/s | +0.85% | 0.35% | 8, 8, 8 |
| tcp:512:16384 | cpu/op | 36.98 µs | 36.77 µs | -0.57% | 0.25% | 8, 8, 8 |
| tcp:512:16384 | p99 | 3660.22 µs | 3688.58 µs | +0.77% | 0.94% | 8, 8, 8 |
| tls:512:256 | throughput | 654997 ops/s | 652210 ops/s | -0.43% | 0.17% | 8, 8, 8 |
| tls:512:256 | cpu/op | 10.41 µs | 10.39 µs | -0.17% | 0.08% | 8, 8, 8 |
| tls:512:256 | p99 | 1006.81 µs | 884.38 µs | -12.16% | 0.87% | 8, 8, 8 |
| tls:512:16384 | throughput | 146965 ops/s | 147372 ops/s | +0.28% | 0.19% | 8, 8, 8 |
| tls:512:16384 | cpu/op | 51.06 µs | 50.93 µs | -0.25% | 0.36% | 8, 8, 8 |
| tls:512:16384 | p99 | 40059.06 µs | 41361.82 µs | +3.25% | 2.48% | 8, 8, 8 |
| udp:16:64 (run 1) | throughput | 184931 ops/s | 186824 ops/s | +1.02% | 1.46% | 8, 8, 8 |
| udp:16:64 (run 1) | cpu/op | 14.74 µs | 14.36 µs | -2.57% | 3.00% | 8, 8, 8 |
| udp:16:64 (run 1) | p99 | 134.66 µs | 132.11 µs | -1.89% | 2.11% | 8, 8, 8 |
| udp:16:64 (run 2) | throughput | 185822 ops/s | 186221 ops/s | +0.21% | 0.38% | 8, 8, 8 |
| udp:16:64 (run 2) | cpu/op | 14.36 µs | 14.40 µs | +0.32% | 0.19% | 8, 8, 8 |
| udp:16:64 (run 2) | p99 | 141.40 µs | 134.25 µs | -5.06% | 3.05% | 8, 8, 8 |

The tls:512:256 base p99 of 1007 µs is higher than the 883 µs base median of an earlier run of the same cell on this rig; the patch median of 884 µs is close to that earlier figure. I do not attribute the -12% to this change.

udp:16:64 throughput falls into two groups across runs, one around 183-187k ops/s and one around 205-217k ops/s. A control run with no source change between its two arms differed by -7.6% in throughput, +7.5% in cpu/op and -5.7% in p99. The udp differences in both runs are smaller than that control's, and this measurement does not separate binary layout from a per-run condition.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
