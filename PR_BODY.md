## Why

#1029 moved the mio driver's sends onto the completion backend's `Send`/`SendV`. A `SendV` carries up to 1024 queued sends, and contract 4 forbade a partial completion, so its sends settled only when the whole operation completed. A task awaiting a small send queued ahead of a send larger than the socket's free space stayed pending, holding its copy-pool permit, until the peer read enough of the large one; if the peer stopped reading, forever. Before #1029 each mio send settled when its own last byte was written, and io_uring still does (`take_sent_sends`). The CHANGELOG carried this as a Breaking entry.

One operation per send was tried and reverted in #1029 (73af6fdc, 32e87c70): 20000 queued sends took 20000 loop passes and 141 ms against 20 passes and 1.4 ms with batching.

## Design

A `Send` or `SendV` can now have progress completions before its final one.

- New flag `F_PROGRESS` on a `Send`/`SendV` completion. The operation is still in flight, and `result` is the number of bytes written so far, counted from the start of the operation: `0 <= result < total`.
- Contract 4 is amended. Sends are still never short and the driver still never resubmits a remainder. At every stop for room a backend first posts a progress completion with `F_PROGRESS`, `F_WAITED` and the bytes written so far, also before the first byte (result 0) and at a count it has already reported. A stop is the operation starting to wait for room, before its first write or after one; a write attempt that takes no byte continues the current stop. A backend may post progress at other times too, without `F_WAITED`. One operation's progress results do not decrease, are less than its length, and arrive before its final completion.
- On a progress completion `F_WAITED` means the operation stopped for room after the bytes in its result, and the driver marks the sends still unsettled at that count, and those queued behind the operation, as waited (contract 7). So a backend never changes a progress completion it has posted: merging two into the later count would leave a send that straddled the earlier stop unmarked. A backend that must bound the progress completions it holds, such as a kernel ring with a fixed completion queue, may hold an operation's next one back until the previous one is returned, and then posts it no later than the driver's next `wait` or `poll`, whether or not the operation is waiting. A held-back completion reports the first stop since the previous one, with `F_WAITED`; with no stop, the backend may drop it or post a count below the length without `F_WAITED`. A later stop it does not report leaves no send unmarked: sends of the operation unsettled at the later stop were unsettled at the reported one, and sends queued before the later stop are still queued when the driver handles the reported completion. Such a backend has at most one progress completion and the final completion of each operation posted and not returned, so a completion queue of twice `Limits::max_in_flight` holds them. `MioBackend` needs no bound: every `wait` and `poll` that returns `Ok` empties its queue, and each advances an operation at most twice.
- The operation's buffers stay the backend's until the final completion. The final completion still carries the full length, or an error; a `Close` still cancels it with `-ECANCELED`, and bytes already reported were written.
- Contract 5 now says that completions of one operation arrive in order.
- `F_WAITED` on a final completion still means the socket was full at some point during the operation. A backend without `Caps::SEND_WAITED` may still leave it unset there. Contract 7 now says that with `Caps::SEND_WAITED` a send is marked as waited no earlier than the first completion carrying `F_WAITED`, progress or final, of its own operation or of an operation it was queued behind.
- A progress completion does not end the operation, so it does not free a slot under `Limits::max_in_flight`, which now counts operations whose final completion has not been returned.
- "Reserved for later extensions" now says that the first extension of "more than one completion" is in the base contract: progress completions of `Send`/`SendV`. Zero-copy notifications and multishot receives stay reserved.

`F_PROGRESS` is a new bit, not `F_MORE` reused. `F_MORE` is a receive hint that a backend is free never to set (contract 7), while progress at a stop is required. The reserved zero-copy send will also need its own "more completions follow" signal.

Progress is required, not a capability, because the mio driver's per-send settling depends on it. A backend that never reported progress would bring the stall back, though the driver would still be correct in every other way: it settles everything left at the final completion.

### MioBackend

`run_send_side` records the bytes it last reported in `Pending::reported`, and whether it has posted a progress completion in `Pending::posted`. When a write leaves the operation waiting for room (the writable flag is clear, or the write returned `EAGAIN`) and either `progress > reported` or nothing has been posted, it queues a completion with `F_PROGRESS | F_WAITED` and the progress. So an operation submitted to a full socket posts progress 0; without that, its head could settle unmarked when a later stop in the same `wait` settled it, where main marks it (the operation was in flight after the wait). A later stop at the same count posts nothing. `collect` subtracts only final completions from `in_flight`. One `writev`/`sendmsg` still carries up to 1024 slices.

### Driver

`InFlightSend` gains `settled` (entries from the front that have settled), `settled_bytes` (their bytes) and `written` (bytes the backend has reported). `complete_send` takes the completion's flags. On a progress completion of a live connection it settles, in order, every entry whose last byte is at or before `written`: it returns the permit, settles the id, and applies the `SendAdmissionOrder::Budget` accounting, as `settle_entries` does. Then, with `F_WAITED`, it marks the entries still unsettled and the sends queued behind them (`mark_stopped`), on every such completion, so a send queued after an earlier stop is marked by the next one. The slot and the connection's `SendSide::Send` stay. Settled entries' bytes stay in the `InFlightSend` until the final completion, since the operation names them. On the final completion the entries after `settled` settle as before. The last entry of a `partial` operation (one entry longer than `MAX_SEND_BYTES`) has bytes after `total`, and progress is below `total`, so no progress settles it. `mark_stopped` counts only unsettled entries in `waited_entries`. A final completion's `F_WAITED` marks only an operation nothing has marked yet (`mark_waited`), since it does not say where the operation stopped. `unsent_entries`, which `forward_sink_full` compares with `forward_hold_cap`, still counts settled in-flight entries, since their bytes are held until the final completion.

An entry written whole before the operation's first stop for room settles on that stop's progress completion and is not marked: it did not wait. An entry that straddles a stop is marked by that stop's progress completion and keeps the mark when a later one settles it. For a backend without `Caps::SEND_WAITED` (`MioBackend`), `note_sends_waited` runs after the wait's completions are handled and marks the entries still unsettled; the progress completions mark the rest.

## Tests added

- `a_send_ahead_of_one_the_socket_cannot_hold_settles_while_the_peer_reads_nothing` (driver): a 4-byte bounded send queued ahead of a 16 MiB send, with a peer that reads nothing. The head settles and returns its permit while the `SendV` waits; only the second send is marked as waited; the second settles once the peer reads. Fails with the driver ignoring `F_PROGRESS`, and with `MioBackend` emitting none.
- `progress_up_to_an_entry_s_last_byte_settles_it` and `each_stop_for_room_marks_the_sends_unsettled_or_queued_at_it` (driver, hand-fed progress): exact boundaries; a stop at byte 0 marks both sends of the operation, the head keeps its mark when later progress settles it, and the later stop marks a send queued in between. The first fails with `end >= written` in `progress_send`; the second fails with a once-per-operation guard in `mark_stopped`.
- `a_send_that_meets_a_full_socket_is_marked_when_later_progress_settles_it` (driver, real socket filled before the sends): both sends of a `SendV` that meets a full socket are marked, the head included, though a later progress completion settles it. Fails with `MioBackend` posting nothing at a byte-0 stop: 2 of 3 runs here, 7 of 7 in review.
- `a_final_completion_after_a_stop_marks_no_later_send` (driver, hand-fed): a final `F_WAITED` after a progress `F_WAITED` does not mark a send queued in between. Fails without the guard in `mark_waited`.
- `twenty_thousand_queued_sends_take_about_twenty_passes` (driver): the batching probe. 20000 queued 1-byte awaited sends drain in 20 passes of the send loop (3 of 3 runs on macOS); the test bounds it at 4 × ⌈20000/1024⌉ = 80.
- `worker_exit_writes_the_queued_sends_that_fit` (event loop): 3000 sends of 10 bytes queued at exit (three `SendV`s) all reach the peer. Fails with the exit pass count lowered from 64 to 2.
- Contract suite, run on `MioBackend` (epoll/kqueue, and with Hangup staging) and three `TestBackend` configurations: `send_reports_progress_before_waiting_for_room` (a `SendV` of 10 bytes plus more than the socket holds reports at least 10 bytes with `F_PROGRESS` while the peer reads nothing) and `sends_are_attempted_in_the_next_wait` (#1029's review: without `Caps::SEND_WAITED`, a fitting `Send` completes in one `wait(Some(ZERO))` without `F_WAITED` and an oversized one stays in flight; with it, the oversized one completes with `F_WAITED`). `a_send_on_a_full_socket_reports_progress_zero` (on a stream from the new `Harness::full_stream`, whose send buffer is already full; `MioHarness` fills it with `contract::fill_send_buffer`, which writes large chunks and then single bytes until `EAGAIN`, in rounds 200 ms apart, so that a delay of a few hundred milliseconds before the `Send` does not leave room; on macOS loopback room for a 4-byte send reappears about 4.7 s after the fill, so the test submits its `Send` at once): a `Send` submitted to a full socket posts progress 0 with `F_WAITED` before its final completion. It fails on either backend posting progress only for new bytes (`MioBackend` 3 of 3 runs). `check_progress` validates every progress sequence the suite sees. `MioHarness` streams now use 16 KiB socket buffers set before the handshake, so "more than the socket holds" is 4 MiB on any host.
- Mutation found during review: marking before settling in `progress_send` fails the first driver test.

## Testing

- macOS at e90153f3: `cargo nextest run --workspace --features force-mio` 1728/1728; `-p ringline --features force-mio,tls-buffered` 1183/1183; clippy (default, force-mio, force-mio,tls-buffered), `cargo fmt --check` and rustdoc with `-D warnings` clean.
- Linux VM (debian-13-6.12) through SystemsLab, context `01a23aa6-5089-7066-5b10-a2fafaf5d2ef`, branch at e90153f3 applied on main (83114506), experiment `01a23b2c-e106`:
  - mio workspace (`--workspace --features force-mio`): 1795 passed.
  - `-p ringline --features force-mio`: 1309 passed on epoll, on the poll selector, and on the poll selector with Hangup staging.
  - `-p ringline --features force-mio,tls-buffered`: 1249 passed.
  - io_uring workspace: 2249 passed.
  - clippy on io_uring, mio and the stub engine, and rustdoc with `-D warnings`: clean.
- io_uring function sizes: `nm -S` of release `echo_async_server` and `echo_tls_server` built from main and from the branch, text symbols by name with hash suffixes dropped (2944 and 3697 names), show no size difference. The branch changes no io_uring code.

## Not covered

- io_uring behaviour: unchanged, and the contract's progress rule is not implemented there.
- The progress path under sustained backpressure is not benchmarked; the echo benches never fill a socket.
- `segment_backpressure::unread_forward_to_peers_are_throttled_alone` failed once in 11 full macOS workspace runs on the branch (message not captured) and in none of 9 on main, interleaved. It passed 6/6 alone and 24/24 at eight-way concurrency. Forward sends carry no id or permit and `unsent_entries` still counts settled entries, so I found no path from this change to that test; its 2 s write and 3 s read timeouts are the likelier cause under load. I don't know which.

## Benchmark

`cargo bench -p ringline --bench echo --features force-mio`, benches `ringline_pipeline_100`, `ringline_echo_64b` and `ringline_echo_4kb`, on a debian-13-6.12 VM through SystemsLab (experiment `01a23ad7-e527`, context `01a23aa6-5089-7066-5b10-a2fafaf5d2ef`). Arms: main (83114506), the branch at fc14c4f1, and main again (base2) as the A-against-A floor. Each arm was built once per selector (epoll, and mio's poll selector via `--cfg mio_unsupported_force_poll_poll`) and run in 5 rounds with the arm order rotated each round. The table gives the median of the 5 rounds' criterion point estimates, in µs, with the range. fc14c4f1..ed6e94e1 changes only tests and comments.

| bench | selector | main | branch | main again | branch vs main | main again vs main |
|---|---|---|---|---|---|---|
| pipeline_100 | epoll | 232.96 [231.79–235.22] | 232.51 [231.90–233.73] | 233.85 [233.44–236.33] | −0.2% | +0.4% |
| pipeline_100 | poll | 227.11 [226.88–230.50] | 226.18 [225.40–228.01] | 227.54 [226.53–228.47] | −0.4% | +0.2% |
| echo_64b | epoll | 110.37 [109.52–112.38] | 109.69 [107.80–110.29] | 109.78 [109.51–111.78] | −0.6% | −0.5% |
| echo_64b | poll | 110.66 [109.76–111.25] | 110.91 [110.23–111.47] | 110.45 [109.04–111.05] | +0.2% | −0.2% |
| echo_4kb | epoll | 111.65 [110.37–119.49] | 110.41 [109.80–112.94] | 110.05 [109.79–110.82] | −1.1% | −1.4% |
| echo_4kb | poll | 111.81 [110.61–111.98] | 112.06 [111.30–114.29] | 111.77 [111.02–112.11] | +0.2% | −0.0% |

Every branch-vs-main difference is within the spread between the two main arms, at most 1.4%. An earlier run at b4be792d against c8e6d514 (experiment `01a23aa6-5e3f`) gave the same picture: differences of at most 0.4%, apart from one round of `echo_64b` on poll at 164 µs. None of these benches fills the socket, so none takes the progress path; they measure the cost of the bookkeeping on the common path, not of progress completions.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
