## What

Shared code in `ringline/src/runtime/io.rs` no longer picks a driver with `cfg(has_io_uring)` / `cfg(not(has_io_uring))` arms. It reaches the driver through traits, and the driver-specific bodies live with each driver.

- `ringline/src/driver_ops.rs` gains `DriverIo`, a trait for the operations `runtime/io.rs` asks of the driver itself, where it holds `&mut ActiveDriver` rather than a `DriverCtx`: arming a parked reader, the zero-copy `forward_recv_buf` path, graceful close, park offers, sealed TLS output, close_notify state, recorded connection errors, the `writable` and `send_buffer_size` futures' bodies, and UDP send, buffer release and `send_ready`. Each driver implements it in a new file, `backend/uring/conn_io.rs` and `backend/portable/conn_io.rs`. Shared code calls it through the `backend::ActiveDriver` alias, so every call is static.
- `DriverOps` gains `batch_zero_copy`, `batch_zero_copy_slots` and `submit_batch_zero_copy`, for a send batch that goes through the zero-copy builder. On the portable driver the first returns `false` and the other two return `Unsupported`.
- The items each driver has in its own form move into its `conn_io.rs` without other changes: `ForwardFuture` and `ConnCtx::forward_to` (the io_uring forward sends from the accumulator under a guard; the portable one is relayed by the event loop), the `AsyncSendBuilder` methods, `MioSendBuilder`, `ConnCtx::zero_copy_capped` and `ConnCtx::send_parts`. `ForwardFuture` is re-exported where it was, so the public path is unchanged.
- What remains of `has_io_uring` in `runtime/io.rs` is three `cfg_attr(not(has_io_uring), allow(dead_code))` lint attributes.

No behaviour change is intended. On the portable driver four edge cases now run differently:

- `BatchAdmission`'s immediate submit (a batch of guards only) withdraws its send id if a guard panics, as the io_uring driver already did.
- `UdpSendReadyFuture::poll` goes through `with_state`, so polling it outside a worker panics, as every other ringline future does. It used to touch no state.
- `send_to_gso` validates `segment_size` inside `with_state`.
- `disk_io_error` decodes an NVMe status word on both drivers. Only the io_uring driver produces one, and for an errno the result is the same.

A separate commit adds `--tls-handshake-timeout` to `bench-client`, used by the TLS cells below. It is a separate commit and touches only the benchmark tool.

## Decisions

- Driver-level trait or context trait, per site. Where the call site holds `&mut ActiveDriver` (every future in `runtime/io.rs`), the operation is a `DriverIo` method implemented on the driver. Where it holds a `DriverCtx` (batch submission), it is a `DriverOps` method implemented on the context.
- Fields both drivers hold under the same name and type (`connections`, `accumulators`, `send_queues`, `send_copy_pool`, `arrival` and others) are still read as fields, not through accessors. Shared code borrows several of them at once, which methods taking `&mut self` would not allow, and the build of each backend checks that both drivers have them.
- Six inherent methods both drivers already have with one signature (`make_ctx`, `recv_buffered`, `recv_readable`, `close_connection`, `abort`, `send_idle`) are not repeated on the trait. A trait method of the same name would never be called, since an inherent method takes precedence. For the same reason, trait methods that wrap a method only one driver has get their own names (`offer_for_park` over the io_uring `offer_park`, `close_graceful` over `close_connection_graceful`, `sync_sealed_output`, `sealed_output_waiting`, `is_recv_direct`).
- The reader-callback mark that `forward_recv_buf` reads now compiles on both drivers. It is entered only when `DriverIo::ZERO_COPY_FORWARD` is true, so the portable driver does not set it.

## Where to look

- `ringline/src/driver_ops.rs`, the `DriverIo` trait.
- `ringline/src/backend/uring/conn_io.rs` and `backend/portable/conn_io.rs`, from `impl DriverIo for Driver` down. Everything above that line in each file was moved: `git diff --color-moved=dimmed-zebra 84e43870 HEAD` shows it.
- `ringline/src/runtime/io.rs`: `park_recv`, `WritableFuture`, `SendBufferSize`, `submit_batch_parts`, `UdpSendHalf::send_to`.

## Tests

Linux, in a SystemsLab VM (Debian 13, kernel 6.12, rustc 1.100.1), on the branch head merged with main (01c3f6fd):

- io_uring: `cargo nextest run --workspace --locked`: 2316 passed, 32 skipped. `cargo nextest run -p ringline --locked`: 1824 passed, 5 skipped. `cargo test --workspace --doc --locked`: 77 passed.
- mio on epoll: `cargo nextest run -p ringline --features force-mio --locked`: 1370 passed, 3 skipped.
- mio's poll selector: the same command with `RUSTFLAGS="--cfg mio_unsupported_force_poll_poll"`: 1370 passed, 3 skipped.

The tests the change most directly exercises (`echo`, `awaited_send`, `writable_gate`, `forward_recv_buf_slice`, `udp`, `close_on_drop`) pass in all three runs.

macOS (mio on kqueue): `cargo nextest run --workspace --locked`: 1787 passed, 28 skipped; `cargo test -p ringline --doc --locked` passes; `cargo fmt --all --check` is clean. `cargo clippy --all-targets -- -D warnings` is clean on macOS (workspace, `-p ringline --features tls-buffered`, and `--features force-mio` on the poll selector). On the io_uring path it is clean when cross-checked for aarch64 Linux (`cargo-zigbuild clippy -p ringline --target aarch64-unknown-linux-gnu --all-targets`, also with `tls-buffered` and `RINGLINE_STUB_ENGINE=1`). `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` is clean on both targets, and with `--all-features`.

### Static dispatch

The release `bench-server` of main (01c3f6fd) and of this change merged with it, built in the same VM:

```
$ nm -C bench-server | grep -E 'DriverOps|DriverIo'
0000000000262e50 t <ringline::backend::uring::driver::Driver as ringline::driver_ops::DriverIo>::take_forward_zc_consumed
0000000000360820 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::file_close
00000000003609b0 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner
00000000003614c0 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::start_connect
0000000000361af0 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::start_connect_tls
0000000000362520 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::start_connect_unix
0000000000362cb0 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::close
$ nm -C bench-server | grep -i vtable | grep -iE 'DriverOps|DriverIo|DriverCtx'
$ nm -C bench-server | grep -E 'dyn .*Driver'
```

- No vtable names `DriverOps`, `DriverIo` or `DriverCtx`, and no relocation holds the address of any of these methods.
- The six `DriverOps` symbols are the ones the base has. `send_inner` is 591 instructions and makes 12 GOT calls in both binaries.
- Every other `DriverIo` method is inlined into its callers.
- The one `DriverIo` symbol, `take_forward_zc_consumed`, is local (`t`). It is called directly (`call 262e50`) once from each of the four `WithDataFuture::poll` instances in `bench-server`. That function has two call sites for it, the normal return and the panic path, so one of the two is inlined. In the base it was a free function in `runtime/io.rs`; the base binary was not searched for its symbol.
- Calls through a GOT slot (`call *slot(%rip)`): 42,059 in the base binary, 42,029 in the head's.

### Rack A/B

Release builds of 84e43870 (base) and of this change applied to it, from one build job. Both arms' `bench-client` carry the `--tls-handshake-timeout` commit; the TLS cells pass `--tls-handshake-timeout 60`. Main has moved since 84e43870; the merge brought no change to `runtime/io.rs`.

- Echo cells: server guest and client guest on two hosts, X710 LAG between them, Debian 13 with kernel 7.3, 8 server workers, 16 client threads, 5 s warm-up, 20 s measured. `tcp` is `bench-server --echo-mode copy`, `tls` the same with `--tls`; a cell is kind:connections:message size. cpu/op is the server process's CPU time over the window divided by requests.
- `udp:16:64`: `ringline-benchmarks --udp-server` in two-host mode, 64-byte datagrams, 16 clients.
- Disk: 4 KiB direct reads at queue depth 1 over the first 1 GiB of an NVMe device (Samsung 960 EVO), io_uring, Debian 13 with kernel 7.3, 10 s measured per run.

Each cell ran 8 base runs first, then 8 patch and 8 base runs alternating. `udp:16:64` was run twice, as separate experiments. The base spread is half the difference between the medians of the first and last four of those 8 base runs, as a fraction of their median. No run was invalid.

| cell | metric | base median | patch median | patch − base | base A-vs-A spread | runs (base pilot, base, patch) |
|---|---|---|---|---|---|---|
| disk:direct-read:qd1 | p50 | 87.42 µs | 87.00 µs | -0.47% | 0.03% | 8, 8, 8 |
| disk:direct-read:qd1 | p99 | 107.17 µs | 106.51 µs | -0.61% | 0.13% | 8, 8, 8 |
| tcp:512:256 | throughput | 711283 ops/s | 710370 ops/s | -0.13% | 0.01% | 8, 8, 8 |
| tcp:512:256 | cpu/op | 9.44 µs | 9.42 µs | -0.23% | 0.24% | 8, 8, 8 |
| tcp:512:256 | p99 | 993.89 µs | 1009.68 µs | +1.59% | 1.37% | 8, 8, 8 |
| tcp:1:256 | throughput | 17761 ops/s | 17544 ops/s | -1.22% | 1.10% | 8, 8, 8 |
| tcp:1:256 | cpu/op | 27.26 µs | 27.25 µs | -0.05% | 0.06% | 8, 8, 8 |
| tcp:1:256 | p99 | 70.67 µs | 70.87 µs | +0.28% | 0.95% | 8, 8, 8 |
| tcp:512:16384 | throughput | 174352 ops/s | 173537 ops/s | -0.47% | 0.21% | 8, 8, 8 |
| tcp:512:16384 | cpu/op | 36.94 µs | 36.98 µs | +0.10% | 0.26% | 8, 8, 8 |
| tcp:512:16384 | p99 | 3612.20 µs | 3657.20 µs | +1.25% | 0.90% | 8, 8, 8 |
| tls:512:256 | throughput | 656517 ops/s | 654523 ops/s | -0.30% | 0.06% | 8, 8, 8 |
| tls:512:256 | cpu/op | 10.42 µs | 10.49 µs | +0.67% | 0.58% | 8, 8, 8 |
| tls:512:256 | p99 | 883.28 µs | 915.47 µs | +3.65% | 1.98% | 8, 8, 8 |
| tls:512:16384 | throughput | 147603 ops/s | 147612 ops/s | +0.01% | 0.15% | 8, 8, 8 |
| tls:512:16384 | cpu/op | 50.52 µs | 50.74 µs | +0.43% | 0.22% | 8, 8, 8 |
| tls:512:16384 | p99 | 41057.16 µs | 40938.05 µs | -0.29% | 0.62% | 8, 8, 8 |
| udp:16:64 (run 1) | throughput | 183163 ops/s | 185260 ops/s | +1.15% | 0.62% | 8, 8, 8 |
| udp:16:64 (run 1) | cpu/op | 14.44 µs | 14.18 µs | -1.78% | 2.67% | 8, 8, 8 |
| udp:16:64 (run 1) | p99 | 134.28 µs | 134.59 µs | +0.23% | 5.18% | 8, 8, 8 |
| udp:16:64 (run 2) | throughput | 186478 ops/s | 186500 ops/s | +0.01% | 0.28% | 8, 8, 8 |
| udp:16:64 (run 2) | cpu/op | 13.54 µs | 13.53 µs | -0.06% | 0.16% | 8, 8, 8 |
| udp:16:64 (run 2) | p99 | 131.88 µs | 136.55 µs | +3.54% | 3.42% | 8, 8, 8 |

In a separate control, the base binary against itself with its `.text` reordered moved `udp:16:64` throughput by -7.6%, cpu/op by +7.5% and p99 by -5.7% (8 runs a side), so code layout alone moves that cell by more than the differences in either of its runs.


🤖 Generated with [Claude Code](https://claude.com/claude-code)
