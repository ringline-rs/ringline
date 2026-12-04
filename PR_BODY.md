feat!: #[non_exhaustive] Backend and ringline::supports(Capability)

## Why

A third backend is planned for an opt-in build. Tests today choose to skip by comparing `ringline::backend()` against `Backend::Mio` or `Backend::IoUring`; with a third variant those checks would skip, or run, the wrong tests. `Backend` is also public and exhaustive, so adding a variant would break callers' exhaustive matches. This PR fixes both before any variant exists. No variant is added and nothing changes at run time.

## What changed

- `Backend` is `#[non_exhaustive]`.
- New `ringline::Capability` (`#[non_exhaustive]`) and `ringline::supports(Capability) -> bool`, defined at the crate root in `ringline/src/lib.rs`. It is answered from `cfg!(has_io_uring)`; it opens no ring or socket. It reports only user-visible behaviour. The mio driver's internal `Caps` bits are not exposed.
- Five of the six `backend()` checks in `ringline/tests/udp.rs` ask for a capability instead, and print a `skipped: needs Capability::X` line when they return early, so a skip is visible in test output. The sixth keeps `backend()` (see below) and prints `strict recv_at check: <bool>`.
- The six `== Backend::Mio` early returns in `ringline-quic/tests/echo.rs` and `ringline-h3/tests/round_trip.rs` are removed (see below).
- CHANGELOG entries under `[Unreleased]`; version 0.7.0-alpha.233.
- `experiments/capability-query-verify.toml` and `experiments/capability-query-base-instrument.patch`: the SystemsLab spec used for the evidence below, and the patch it applies to the base to log the base's skips.
- `UdpSendHalf::send_ready`'s doc said it is immediately ready on mio; it yields to the executor once and then resolves.

## Variants and the tests that use them

| Variant | True on | Tests |
| --- | --- | --- |
| `UdpSendSlots`: `send_to` copies into a send slot and returns before the kernel sends; `PoolExhausted` means no slot is free, `send_ready` waits for one, and a datagram longer than the pool's slot is refused with `Io(InvalidInput)`. False: `send_to` is a synchronous non-blocking send. | io_uring | `udp_send_ready_unblocks_after_exhaustion`, `udp_oversized_send_does_not_corrupt_state`, `udp_concurrent_inflight_sends_recycle_slots` |
| `UdpRecvBufferRing`: receives land in a ring of `udp_recv_buffer` buffers. On an unconnected socket a datagram that does not fit with its 144-byte receive header and address region is dropped; on a connected socket a longer datagram is cut short; a burst can fill the ring. False: each receive reads into a 64 KiB buffer. | io_uring | `udp_truncated_datagram_recoverable`, `udp_recv_ring_exhaustion_under_burst` |

No variant for zero-copy sends or NVMe passthrough: no test or caller in the workspace asks for either at run time (their tests are gated with `#[cfg(has_io_uring)]`), so they would be variants nothing uses. They can be added later without a breaking change.

## QUIC and HTTP/3 skips removed

The six `== Backend::Mio` early returns came in with 074fbd1b (#97, April 2026) under "skip TLS-dependent tests ... TLS not yet implemented on mio"; at that time mio also had no UDP. QUIC carries its own TLS through `ringline-quic-proto`, and mio has UDP now, so the skips have no remaining reason. With them removed, the six tests pass on mio: 15/15 runs on macOS, and on Linux on both force-mio jobs below. These six tests therefore run on mio where they returned early before; that is the one deliberate change in which tests run.

## `backend()` uses kept

`udp_recv_batch_timed_captures_arrival_before_callback` does not skip; on io_uring it also asserts that at least one `recv_at` delta is non-zero. That holds because the io_uring driver's `drain_completions` stamps every UDP receive completion of a batch with one `Instant` before reaping the batch, while the mio driver stamps each datagram as it completes. That is one driver's event loop, not a capability a caller would query, so the check keeps `backend() == Backend::IoUring`. A future backend that runs the portable driver on io_uring would correctly not take the strict branch.

`ringline-bench/src/bin/disk-latency.rs` and `ringline-benchmarks/src/protocols/udp_remote.rs` use `backend()` to label a report or log line with the backend's name. That is identity, not a capability, so they keep `backend()`. Both already have a wildcard arm and compile unchanged.

## Evidence

### Linux (SystemsLab, `anvil-vm` debian-13 kernel 6.12)

`experiments/capability-query-verify.toml` runs, on one VM per build, the whole workspace suite on the base commit and then with the change applied, then reruns the twelve affected tests with `--no-capture`. The base side has `capability-query-base-instrument.patch` applied, which prints `skipped: base backend check` in each `backend()` early return and `strict recv_at check: <bool>` at the tightened assertion. A test that returns early still counts as a pass in nextest, so the per-test table below is read from those lines, not from the counts. Each side also checks `bench-server --print-backend` against the expected backend.

Run 2 is base 759faae2 (main) against 1c074f5f. The later commit, df4e687b, changes only doc comments, a test comment and the CHANGELOG. Run 1 (base ece6f6a9 against 5118dc38, before the review fixes) gave the same per-test results and suite counts of 2326/2326 (io_uring) and 1872/1872 (each mio build) on both sides.

Workspace suite, `cargo nextest run --workspace --locked --no-fail-fast` plus the build's features:

| Build | Base 759faae2 | Change 1c074f5f |
| --- | --- | --- |
| io_uring default | 2326 run, 2326 passed, 45 skipped | 2326 run, 2326 passed, 45 skipped |
| `--features force-mio` (epoll) | 1873 run, 1873 passed, 43 skipped | 1873 run, 1873 passed, 43 skipped |
| `--features force-mio`, `RUSTFLAGS="--cfg mio_unsupported_force_poll_poll"` | 1873 run, 1873 passed, 43 skipped | 1873 run, 1873 passed, 43 skipped |

Per test (ran = no skip line; returned early = skip line printed):

| Test | io_uring base / change | epoll base / change | poll base / change |
| --- | --- | --- | --- |
| `udp_send_ready_unblocks_after_exhaustion` | ran / ran | returned early / returned early | returned early / returned early |
| `udp_oversized_send_does_not_corrupt_state` | ran / ran | returned early / returned early | returned early / returned early |
| `udp_truncated_datagram_recoverable` | ran / ran | returned early / returned early | returned early / returned early |
| `udp_concurrent_inflight_sends_recycle_slots` | ran / ran | returned early / returned early | returned early / returned early |
| `udp_recv_ring_exhaustion_under_burst` | ran / ran | returned early / returned early | returned early / returned early |
| `udp_recv_batch_timed_captures_arrival_before_callback` | strict / strict | not strict / not strict | not strict / not strict |
| `quic_echo`, `quic_multi_stream`, `quic_large_message` | ran / ran | returned early / ran, passed | returned early / ran, passed |
| `h3_request_response`, `h3_request_with_body`, `h3_multiple_requests` | ran / ran | returned early / ran, passed | returned early / ran, passed |

On both mio builds the six QUIC/H3 tests took 0.003 s each on the base (early return) and about 0.06 s each with the change.

### macOS

`cargo nextest run --workspace --locked` on 1c074f5f: 1802 run, 1800 passed, 2 failed: `a_stale_fs_handle_stays_stale_after_65536_reuses` (30 s timeout) and `tls_close_before_handshake::the_slot_returns_after_a_handshake_timeout_with_an_unsent_flight`. Both are known flakes on main, and both passed when rerun alone. `cargo test --workspace --doc --locked` passed.

### Mutation

On macOS (mio), `supports(Capability::UdpRecvBufferRing)` changed to return `true`:

```
START udp_recv_ring_exhaustion_under_burst
panicked at ringline/tests/udp.rs:1942:5   (the flood should have emptied the ring)
FAIL  udp_recv_ring_exhaustion_under_burst
START udp_send_ready_unblocks_after_exhaustion
skipped: needs Capability::UdpSendSlots
PASS  udp_send_ready_unblocks_after_exhaustion
START udp_truncated_datagram_recoverable
panicked at ringline/tests/udp.rs:1070:23   (did not expect echo of truncated datagram)
FAIL  udp_truncated_datagram_recoverable
```

The two tests that need the mutated capability ran on mio and failed, where they skip unmutated. `udp_send_ready_unblocks_after_exhaustion`, which needs the unmutated `UdpSendSlots`, still skipped (control). Restored afterwards.

### macOS gates

`cargo fmt --all -- --check`; `cargo clippy --locked --all-targets -- -D warnings` (default, `--features force-mio`, `--features tls-buffered`, force-mio with `--cfg mio_unsupported_force_poll_poll`); `cargo-zigbuild clippy -p ringline --target aarch64-unknown-linux-gnu --all-targets --locked -- -D warnings`; `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps` and `--all-features`: all pass.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
