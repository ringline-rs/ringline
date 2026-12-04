## What

Puts the two drivers' `DriverCtx` behind one trait, so shared code calls one set of operations whatever driver the build runs.

- `ringline/src/driver_ops.rs`: `DriverOps<'a>`, the operations both drivers' `DriverCtx` have (sends, close and shutdown, connects, NVMe, fs and direct I/O) plus `send_parts`, and `DriverCore<'a>`, the eleven fields both contexts hold under the same names and types (`connections`, `send_copy_pool`, `tls_table`, `shutdown_requested`, `tcp_nodelay`, `send_queues`, `settled_sends`, `capacity_released`, `fs_files`, `direct_io_files`, `ticket_waiting`).
- The io_uring `DriverCtx` moves from `handler.rs` to `backend/uring/ctx.rs` and the portable one to `backend/portable/ctx.rs`; each implements `DriverOps` on its own context. `backend::ActiveDriver` (a type alias) replaces the cfg'd `backend::Driver` re-export, and `backend::DriverCtx` re-exports the active context. Every call is static: nothing names `dyn DriverOps`.
- The eight operations whose bodies are the same on both drivers once those signatures match are default methods: `request_shutdown`, `tls_info`, `file_table`, `file_table_mut`, `send`, `send_awaited`, `fs_open`, `fs_fsync`.

No behaviour change is intended.

## Decisions

- One signature for each operation that differed. `send_inner` takes `bounded` on both drivers; the portable driver ignores it, since its bounded sends take another path. `file_open` takes `nocache` on both; the io_uring driver ignores it, since `O_DIRECT` is in its flags. `validate_file` returns the associated type `FileRef`: a fixed-file slot on io_uring, the fd on the portable driver.
- `send_parts` (the zero-copy scatter-gather builder) is a trait method returning `io::Result<Self::PartsBuilder<'_>>`. On io_uring it is `SendBuilder` and never fails; the portable driver refuses it with `Unsupported`. Its four callers in `runtime/io.rs` are io_uring arms, adapted with `?` or `and_then`.
- `DriverCore` is a struct of borrows inside each `DriverCtx`, filled by `make_ctx`, not a struct embedded in each driver. Embedding it in the drivers would rename about 1,600 field accesses in the two drivers' `driver.rs` and `event_loop.rs`. The context form edits about 140.
- The io_uring-only per-connection state stays in the io_uring driver and its context. `runtime/io.rs`, TLS, worker launch and wakeup are unchanged apart from the type names, field paths that now go through `ctx.core`, and the four `send_parts` sites.

## Where to look

- `ringline/src/driver_ops.rs`, the whole new surface.
- The first commit only moves code; `git show --color-moved 06e36246` shows that.
- `ringline/src/runtime/io.rs`, the four `send_parts` sites.
- `make_ctx` in `backend/uring/driver.rs` and `backend/portable/driver.rs`.

## Tests

Linux, in a SystemsLab VM (Debian 13, kernel 6.12, rustc 1.100.1), the branch head (4e6c95f9, main 1a776ebf merged in) applied as a patch on 1a776ebf:

- io_uring: `cargo nextest run --workspace --locked`: 2287 passed, 32 skipped. `cargo nextest run -p ringline --locked`: 1795 passed, 5 skipped. `cargo test --workspace --doc --locked` passes.
- mio on epoll: `cargo nextest run -p ringline --features force-mio --locked`: 1356 passed, 3 skipped.
- mio's poll selector: the same command with `RUSTFLAGS="--cfg mio_unsupported_force_poll_poll"`: 1356 passed, 3 skipped.

macOS (mio on kqueue), at the branch head: `cargo nextest run --workspace --locked`: 1773 passed, 28 skipped; `cargo test --workspace --doc --locked` passes; `cargo fmt --all --check` is clean. mio's poll selector, `cargo nextest run -p ringline --features force-mio` with `RUSTFLAGS="--cfg mio_unsupported_force_poll_poll"`: 1288 passed, 1 skipped. `cargo clippy --all-targets -- -D warnings` is clean on macOS (default, `--features force-mio` on the poll selector, `--features tls-buffered`, `--workspace --exclude ringline-bench`), and on the io_uring path cross-checked for aarch64 Linux (default, `tls-buffered`, `RINGLINE_STUB_ENGINE=1`, `--exclude ringline-bench`, `force-mio`). `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` is clean.

### Static dispatch

The release `bench-server` of 1a776ebf and of the branch head, built in the same VM (rustc 1.100.1, rust-lld):

```
$ nm -C bench-server | grep DriverOps
00000000003a1570 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::file_close
00000000003a1700 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::send_inner
00000000003a2220 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::start_connect
00000000003a2850 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::start_connect_tls
00000000003a3280 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::start_connect_unix
00000000003a3a00 T <ringline::backend::uring::ctx::DriverCtx as ringline::driver_ops::DriverOps>::close
$ nm -C bench-server | grep -i vtable | grep -iE 'DriverOps|DriverCtx'
$ nm -C bench-server | grep -E 'dyn .*Driver'
```

No vtable names `DriverOps` or `DriverCtx`. The other trait methods are inlined into their callers or not used by `bench-server`.

The rest of this section comes from the binaries of the A/B below (f3d9ca75, and f3d9ca75 plus this change through bc393f53, rustc 1.100.0, rust-lld 23.1.5), which have the same six `DriverOps` symbols. Each of the six methods is called through one GOT entry. Five of them (`send_inner`, `start_connect`, `start_connect_tls`, `start_connect_unix`, `file_close`) were inherent methods with local symbols in the base (`nm` type `t`), called directly. `close` had no symbol in the base: it was inlined into its one caller, `encrypt_tls_send`, on the path where TLS encryption fails; in the branch `encrypt_tls_send` calls it (`encrypt_tls_send` is 527 instructions in the base, 245 in the branch). As trait impl methods the six are global symbols (`T`), and this build calls global symbols through the GOT (`call *slot(%rip)`). Each slot is an `R_X86_64_RELATIVE` entry in `.got`, inside the `GNU_RELRO` segment, so it holds one fixed address and is read-only after relocation. Both binaries make about 41,900 calls of this form (base 41,892, branch 41,888). For `send_inner`, from `llvm-readelf -r` and `llvm-objdump -d` of the branch binary:

```
000000000053c5c0  0000000000000008 R_X86_64_RELATIVE                 3c38f0

callers of slot 0x53c5c0:
  2 Admission::poll_waiting
  1 ConnCtx::forward_recv_buf
  1 ConnCtx::send
  1 ForwardFuture::poll
  3c7d21:  callq  *0x174899(%rip)   # 0x53c5c0
```

`close`, `start_connect`, `start_connect_tls`, `start_connect_unix` and `file_close` have one slot and one call site each. No receive-path function is a `DriverOps` method. `send_inner`'s body is 593 instructions and makes 12 GOT calls in both binaries, and in the head's binary built on 1a776ebf.

### Rack A/B

f3d9ca75 against f3d9ca75 plus this change through bc393f53, before main was merged in. The later commits change doc comments and add `SendBuilder::with_send_id`. Release builds; 8 base runs first, then 8 base and 8 branch runs interleaved. Each figure is the median of the interleaved runs. The base spread column is half the difference between the medians of the first and last four base-only runs, as a fraction of their median.

Echo rig: server VM on one host, client VM on another, Debian 13 on kernel 7.3, `bench-server --echo-mode copy` (TCP, and the same with `--tls`) and `ringline-benchmarks` two-host UDP; 20 s per run; CPU is the server process's CPU time per operation. Disk: `disk-latency --op direct-read --qd 1 --block-size 4096` over the first 1 GiB of an NVMe drive (Samsung 960 EVO), Debian 13 on kernel 7.3.4; every submitted read completed, with no errors.

| cell | metric | base median | branch median | branch − base | base spread | runs (base first eight, base, branch) |
|---|---|---|---|---|---|---|
| tcp:512:256 (run 1) | throughput | 434916 ops/s | 432390 ops/s | -0.58% | 1.13% | 8, 8, 8 |
| tcp:512:256 (run 1) | server CPU/op | 16.11 µs | 16.14 µs | +0.15% | 1.45% | 8, 8, 8 |
| tcp:512:256 (run 1) | p99 | 2025.74 µs | 2039.44 µs | +0.68% | 2.41% | 8, 8, 8 |
| tcp:512:256 (run 2) | throughput | 705136 ops/s | 705744 ops/s | +0.09% | 0.30% | 8, 8, 8 |
| tcp:512:256 (run 2) | server CPU/op | 9.26 µs | 9.31 µs | +0.61% | 0.41% | 8, 8, 8 |
| tcp:512:256 (run 2) | p99 | 1042.32 µs | 1031.04 µs | -1.08% | 1.08% | 8, 8, 8 |
| tcp:1:256 (run 1) | throughput | 6509 ops/s | 6496 ops/s | -0.20% | 0.05% | 8, 8, 8 |
| tcp:1:256 (run 1) | server CPU/op | 127.20 µs | 127.26 µs | +0.05% | 0.11% | 8, 8, 8 |
| tcp:1:256 (run 1) | p99 | 200.13 µs | 199.88 µs | -0.12% | 0.17% | 8, 8, 8 |
| tcp:512:16384 (run 1) | throughput | 153503 ops/s | 153657 ops/s | +0.10% | 0.30% | 8, 8, 8 |
| tcp:512:16384 (run 1) | server CPU/op | 41.88 µs | 42.19 µs | +0.73% | 0.13% | 8, 8, 8 |
| tcp:512:16384 (run 1) | p99 | 3843.38 µs | 3975.44 µs | +3.44% | 1.36% | 8, 8, 8 |
| tls:512:256 (run 1) | throughput | 450214 ops/s | 449906 ops/s | -0.07% | 0.81% | 8, 8, 8 |
| tls:512:256 (run 1) | server CPU/op | 16.12 µs | 15.97 µs | -0.92% | 1.61% | 8, 8, 8 |
| tls:512:256 (run 1) | p99 | 1811.67 µs | 1794.45 µs | -0.95% | 4.94% | 8, 8, 8 |
| tls:512:16384 (run 1) | throughput | 146128 ops/s | 145909 ops/s | -0.15% | 0.08% | 8, 8, 8 |
| tls:512:16384 (run 1) | server CPU/op | 50.48 µs | 50.77 µs | +0.59% | 0.42% | 8, 8, 8 |
| tls:512:16384 (run 1) | p99 | 46799.80 µs | 49706.03 µs | +6.21% | 3.09% | 8, 8, 8 |
| udp:16:64 (run 1) | throughput | 88096 ops/s | 85744 ops/s | -2.67% | 0.36% | 8, 8, 8 |
| udp:16:64 (run 1) | server CPU/op | 28.53 µs | 29.26 µs | +2.53% | 2.51% | 8, 8, 8 |
| udp:16:64 (run 1) | p99 | 302.20 µs | 314.51 µs | +4.07% | 0.29% | 8, 8, 8 |
| udp:16:64 (run 2) | throughput | 187552 ops/s | 185438 ops/s | -1.13% | 0.72% | 8, 8, 8 |
| udp:16:64 (run 2) | server CPU/op | 13.88 µs | 14.20 µs | +2.34% | 2.37% | 8, 8, 8 |
| udp:16:64 (run 2) | p99 | 135.95 µs | 134.42 µs | -1.13% | 1.01% | 8, 8, 8 |
| udp:16:64 (run 3) | throughput | 187162 ops/s | 183613 ops/s | -1.90% | 1.83% | 8, 8, 8 |
| udp:16:64 (run 3) | server CPU/op | 14.32 µs | 14.11 µs | -1.46% | 1.39% | 8, 8, 8 |
| udp:16:64 (run 3) | p99 | 134.77 µs | 140.85 µs | +4.51% | 1.25% | 8, 8, 8 |
| disk:direct-read:qd1 (run 1) | p50 | 128.69 µs | 128.09 µs | -0.46% | 0.27% | 8, 8, 8 |
| disk:direct-read:qd1 (run 1) | p99 | 165.01 µs | 164.19 µs | -0.50% | 0.58% | 8, 8, 8 |

Cells are kind:connections:message size. Runs of one cell were separate experiments at different times; absolute numbers moved between them (tcp:512:256 at 435k and 705k ops/s, UDP at 88k and 187k), and each run compares the two builds interleaved.

- tls:512:256 has one valid run, which had no connect failures. In two further runs, 21 and 19 of the 24 client runs failed to connect between 1 and 50 of their 512 connections (`TLS handshake did not complete within tls_handshake_timeout`) and exited 1. Those failures occurred with both builds, including the eight base-only runs. Counting those runs anyway, the branch differs from the base by −0.14% and −0.49% in throughput, −0.55% and +0.52% in server CPU/op, and −3.13% and +0.94% in p99.
- udp:16:64: the branch's throughput median is lower in all three runs (−2.67%, −1.13%, −1.90%). Its server CPU/op differs by +2.53%, +2.34% and −1.46%. Single base runs ranged from 82,193 to 89,393 ops/s over the first eight runs of run 1. In the two `ringline-benchmarks` binaries, 536 functions of the io_uring event loop, driver, ring, engine and UDP code disassemble to the same instructions (addresses aside). The five that differ are `make_ctx`, which stores the same fields in the new struct order, the accept-placement functions `choose_placement` and `choose_park_target`, `UringEngine::setup`, and `sealed_output_too_large`.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
