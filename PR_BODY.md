## Why

On mio the driver wrote to registered sockets itself, calling `write`/`writev` from `driver.rs` and `event_loop.rs` outside the completion backend. The `CompletionBackend` contract's rule 6 (no system call on a registered descriptor outside the backend) listed the send path as an exception. A backend that does not give the driver the socket, such as Ringkern's, could not run that path.

## What changes

- The mio driver sends through the backend's `Send`, `SendV` and `Writable` operations. `MioBackend`'s operations make their system calls only inside `wait` and `poll`.
- Each connection has one send-side operation in flight (`SendSide`: `Idle`, `Send`, `Writable`, `Shutdown`), and later sends wait in `queued_sends`. A `SendV` carries the sends queued when it is submitted, up to 1024 entries or 1 GiB (`Driver::max_send_bytes`), and is written with one `sendmsg`/`writev` per 1024 slices. Its entries settle when the whole operation completes.
- A send counts as having waited for room (`SendCompletion::waited_for_room`, `SendAdmissionOrder::Budget`'s `room_waited`) in two cases:
  - its completion carries the new `F_WAITED` hint, which the backend sets when a write is short or returns `EAGAIN`;
  - it was submitted before a backend wait and was still in flight after it. The driver makes this inference only for a backend that does not report the new `Caps::SEND_WAITED`. The inference is correct only for a backend that attempts every send within the wait after its submission, as `MioBackend` does. A backend that can keep a send in flight while the socket has room must report `Caps::SEND_WAITED` and set `F_WAITED` on every send that waited. Contract rule 7 states this.
- `MioBackend` sets `F_WAITED` on every send that waited, but reports `Caps::NONE`. With the inference off, three `writable_gate` tests and two driver tests fail, because they read `waited_for_room` before the send settles, and only the inference marks a send while it is still in flight.
- A `shutdown_write` that was due goes out before sends queued after it. A `Writable` in flight holds back later sends.
- TLS output (handshake records, alerts, application data) is queued as sends.
- A TLS close works as follows:
  - It queues its close_notify once the earlier sends are written.
  - It waits up to 5 s for the alert to be written. If the alert is not written by then, it is dropped and the connection closes with a FIN.
  - A TLS send made after the alert is queued returns `NotConnected`, as on io_uring. A bounded send that is waiting for send-pool capacity when the alert is queued fails the same way.
  - After an abort, the connection closes with a reset (`Close { reset: true }`).
  - A close before the handshake completed, or after an encrypt error, has a 5 s bound on its queued sends. If sends are left when it passes, the connection closes with a reset and those sends fail with `ConnectionAborted`.
- A close waits for queued sends and a `Send` in flight (`Driver::close_waits_for_sends`). It does not wait for a `Writable` left behind by a dropped `writable()` gate.
- At worker exit, `send_queued_at_exit` makes up to 64 zero-timeout passes, so queued sends that fit in the socket buffers go out before the connections close.
- Rule 6's exception now covers only the `SO_SNDBUF` read. The contract text, `docs/architecture.md`, `docs/syscalls-and-copies.md` and the `SendHalf::send` and `SendHalf::close` docs are updated.
- CHANGELOG, under Changed:
  - two **Breaking** entries for the TLS changes: sends after the alert return `NotConnected`, and the reset at the 5 s bound;
  - a **Breaking** entry for batch settling: an awaited send resolves when its whole write is in the socket;
  - an entry for the close_notify wait;
  - an entry for the sends written at worker exit.

## Batch settling (decision needed)

On main each mio send resolved, and returned its copy-pool permit, when its own last byte was written. io_uring still settles each fully written send of a partially written run (`take_sent_sends`). Here a send settles when the whole `Send`/`SendV` carrying it completes, because contract 4 forbids a partial completion. A reviewer showed the consequence. A task awaits a small send that shares a write with a later send too large for the socket's free buffer space. The awaited send stays pending until the peer reads enough of the large one. A peer that stops reading leaves it pending forever. The CHANGELOG marks this **Breaking**.

I tried ending each operation at the first entry that carries a send id or a permit (73af6fdc). It was reverted (32e87c70) because every `SendHalf` send carries an id, even when its `SendCompletion` is dropped:
- Every send became its own write and its own run-loop pass. In a reviewer's driver probe, 20000 queued sends took 20000 passes and 141 ms, against 20 passes and 1.4 ms with batching.
- Worker exit makes 64 passes, so it wrote at most 64 sends per connection. A probe that queued 200 sends got 640 of 2000 bytes; main and batching got 2000.

Settling per send while keeping the batch needs `Send`/`SendV` to report partial progress: a second kind of completion, which contract 4 and "Reserved for later extensions" exclude today. Whether to take that contract change, here or in a follow-up, is the owner's call.

## Re-gated tests

| File | Now runs on mio | Still io_uring-only, and why |
|---|---|---|
| `segment_backpressure` | idle reader, `forward_to_conn` throttling, zero-copy-cap copy, batch-before-read, resume-on-read | the four `forward_recv_buf` hold tests: on mio a `forward_recv_buf` is a copy send, and no cap holds the receive |
| `half_closed_send_wait` | the send-wait tests that do not depend on io_uring operations | zero-copy, multishot poll, `MSG_WAITALL`, and the two Unix `SHUT_RD` tests (mio has no send backstop, so a send to a full Unix socket whose peer shut its read side never fails) |
| `send_error_recv` | none | on mio a failed send ends the read half at once (`fail_connection_on_send_error`), without reading the bytes still in the socket |
| `tls_sealed_output` | none | it tests TLS output waiting for send-pool slots; on mio TLS output holds no send-pool slots |

`half_closed_send_wait` on mio:
- The coalesced, guard and TLS stalled-peer tests stall 4 peers x 12 MiB, not 16 x 4 MiB. macOS autotunes a loopback socket's send and receive buffers up to `net.inet.tcp.autosndbufmax` and `autorcvbufmax`, 4 MiB each. So a 4 MiB send could be written whole before the peer read, and finish inside the check that none has. 12 MiB is above that and above Linux's default `tcp_wmem`/`tcp_rmem` maxima (4 and 6 MiB). Four TLS peers use about 3072 of the 4096 pool slots.
- The paced 64 MiB transfer checks its 10 s limit on io_uring only. The limit catches a transfer held to io_uring's 1 s send backstop, which mio does not have. On a loaded macOS host the transfer took 12.9 s.

Test counts, main against this branch:
- Linux (Debian 13, kernel 6.12), mio workspace: 1747 → 1773.
- Linux, `-p ringline --features force-mio`: 1261 → 1287, on mio's epoll selector, its poll selector, and the poll selector with Hangup staging.
- macOS, `cargo nextest run --workspace --features force-mio` (what `test-macos` runs on mio): 1680 → 1706 tests run, with 28 skipped on both.

## Testing

- Linux VM through SystemsLab, context `01a23960-7da6-7030-ef24-03a882a833b9`, at the final head `08c55407` (experiment `01a239b9-7b69`):
  - mio workspace: 1773 passed.
  - `-p ringline` force-mio: 1287 passed on epoll, poll, and poll with staging.
  - force-mio,tls-buffered: 1227 passed.
  - io_uring workspace: 2240 passed.
  - clippy on io_uring, mio and the stub engine, and rustdoc with `-D warnings`: clean.
- macOS at `32e87c70`, whose code differs from the final head only in one `TestBackend::caps` line, at a load average of 5–12:
  - three consecutive force-mio workspace runs: 1706 of 1706 passed each time;
  - `-p ringline --features force-mio,tls-buffered`: 1161 passed.
- macOS at the final head: clippy (force-mio, tls-buffered), `cargo fmt --check` and `cargo doc --all-features` with `-D warnings` are clean.
- io_uring function sizes: `nm -S` of release `echo_async_server` (2944 function symbols) and `echo_tls_server` (3697) shows no size difference by name between main and `08c55407`.
- Mutation checks. Each change below makes a test fail:
  - submitting the due shutdown after the queue;
  - putting the close_notify at the front of the queue;
  - removing `note_sends_waited`;
  - removing its `infer_send_waits` guard;
  - closing an abandoned connection with a FIN instead of a reset;
  - removing `send_queued_at_exit`;
  - removing the writable-gate wake in `abort_connection`;
  - counting a `Writable` in the close wait;
  - not setting `F_WAITED` in the backend;
  - dropping `F_WAITED` in `complete_send` or in the event loop;
  - not clearing a stale writable event;
  - resetting when only the close_notify is left (the peer loses about 380 KB);
  - removing the TLS refusal after the alert, in `send`/`send_bounded` or in the `Admission` and `BatchAdmission` futures;
  - not failing a bounded send that is waiting when the alert is queued.
- Ringkern: spillcache built for `x86_64-unknown-hermit` with force-mio, against this branch at `8ec0b475` by path. The QEMU NVMe disk test (`g2disk_qemu.py`) passed 3 of 3 runs, each storing 6000 values with 6000 hits, 128 drive writes and 4068 drive reads. The commits after `8ec0b475` do not change the send path's code, apart from one `bool` check in `note_sends_waited`.

## Benchmark

`cargo bench -p ringline --bench echo --features force-mio` in one Linux VM:
- 5 rounds per arm, with arm order rotated each round.
- base2 runs the base binary again as a separate arm, to give the A-against-A floor.
- Each cell is the median of the criterion point estimates in µs, with [min–max].
- "prev" is `8ec0b475`. The final head's send path is `8ec0b475`'s plus one `bool` check in `note_sends_waited`, so prev stands for the final head.

Two runs (`01a23960-8aa4` and `01a23991-d2d2`), pipeline_100:

| run | selector | base | prev | base2 | prev vs base | base2 vs base |
|---|---|---|---|---|---|---|
| 1 | epoll | 233.77 [226.28–235.24] | 236.05 [234.96–239.21] | 231.03 [229.53–231.88] | +1.0% | -1.2% |
| 1 | poll | 227.59 [227.15–230.05] | 233.78 [232.13–238.61] | 229.37 [227.29–234.78] | +2.7% | +0.8% |
| 2 | epoll | 228.16 [228.08–247.68] | 237.30 [233.83–238.58] | 227.84 [225.52–231.73] | +4.0% | -0.1% |
| 2 | poll | 226.56 [225.14–231.98] | 232.78 [232.14–235.32] | 224.88 [224.35–227.42] | +2.7% | -0.7% |

- echo_64b and echo_4kb show no difference: across both runs prev is −1.4% to +0.8% from base, and base2 is −1.3% to +0.5%.
- pipeline_100 is 1–4% slower. Each iteration opens a connection, sends 100 4-byte requests, reads the echoes and closes.

What was tested about the pipeline_100 slowdown:
- Counted on macOS, the run loop made about 13.5 passes per pipeline_100 iteration on the branch against 8.2 on main, with the same number of polls (about 7.8). A send the socket takes whole completes inside the backend wait that starts it. `MioBackend::wait` then returns without polling, and the loop makes a pass with nothing to do.
- `62b7cdd1` waited again in that case. That cut passes to 7.9–10.3 per iteration (main 8.3–9.4, macOS). It bought no time on Linux: run 1's third arm (`62b7cdd1`) measured +1.6% (epoll) and +4.8% (poll) against prev's +1.0% and +2.7%. It was reverted (`2df70925`). The extra pass is ruled out as the main cost.
- The one-write-per-send variant (`73af6fdc`, run 2's third arm) measured +4.4% and +2.6%, the same as prev.

## Where to look

- `ringline/src/backend/mio/driver.rs`: `submit_sends`, `complete_send`, `mark_waited`, `note_sends_waited` and `infer_send_waits`, `close_waits_for_sends`, `queue_close_notify`, `finish_close`.
- `ringline/src/backend/completion_backend/mod.rs`: contract rules 6 and 7, `F_WAITED`, `Caps::SEND_WAITED`.
- `ringline/src/backend/mio/event_loop.rs`: `drain_pending_closes`, `send_queued_at_exit`, and the unit tests at the end of the file.
- `ringline/src/backend/completion_backend/mio_backend.rs`: the `Send`/`SendV` write loop and `F_WAITED`.
- `ringline/src/handler.rs` and `ringline/src/runtime/io.rs`: the TLS refusal after the close_notify.

## Not covered

- Batch settling (above): an awaited send can stay pending behind later sends in the same write. Fixing it needs a contract change.
- The pipeline_100 slowdown has no known cause. The extra run-loop pass and `skipped_poll` are ruled out as its main cost.
- mio has no send backstop, so a send to a full Unix socket whose peer has shut its read side never fails. Main had the same gap.
- A `shutdown_write` with no close, queued behind the `Writable` of a dropped `writable()` gate, is not sent until the socket reports writable.
- On mio a TLS send made after `close()`, but before the earlier sends are written, is accepted and goes out ahead of the alert. On io_uring it is refused. The CHANGELOG states this.
- A local Hermit `cargo check` was not reproduced. The Ringkern build above is the cross-target check that ran.
- Timing tests seen failing on macOS during this work, all at load averages of 30–130 from other jobs on the host:
  - `tls_close_before_handshake the_slot_returns_after_a_handshake_timeout_with_an_unsent_flight` failed 4 of 360 stressed runs on the branch and 1 of 360 on main.
  - `tls_close_before_handshake a_peer_that_reads_after_the_close_receives_the_alert` failed once in a full run, and 0 of 96 stressed runs on either the branch or main.
  - `disk_handle_generation a_stale_fs_handle_stays_stale_after_65536_reuses` runs past its 30 s bound under load, on main too.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
