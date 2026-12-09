# TLS large replies: zero-copy sends of the sealed ciphertext

- **Status:** closed on the rack. GO for zero-copy runs of TLS ciphertext,
  default off. At TLS 1 MiB a 64 KiB threshold gives +35.3% req/s and
  -14.3% kcyc/req against main's send path, and closes the gap to
  tokio-rustls (+2.7% req/s); the kernel's copy into the socket falls from
  152 to 1 µs/req. EC2 cells are pending.
- **Span:** Dec 2026 · RINGLINE-62 · branch `task/ringline-62-b-*` on
  brayniac/ringline, based on 250aa400 · SystemsLab contexts
  `01a25700-d240-70ec-77e0-db678dabcba8` (io_uring gate) and
  `01a23e97-0c6d-7088-8562-f507969fc5ec` (cachebench arms)

## Goal

At TLS replies of 64 KiB and up, ringline spends about 3x as long as
tokio-rustls in the kernel's copy of the ciphertext into socket buffers,
for the same bytes. RINGLINE-55 (`2026-12-tls-large-reply-copy-cost.md`)
inferred that the sealed records have left the cache by the time the kernel
copies them, and submitted the ring mid-pass after 64 KiB of sealed records
(edf6de24). RINGLINE-56 (`2026-12-tls-piecewise-sealing.md`) sealed each
send 64 KiB at a time and was NO-GO: its copy of the unsealed plaintext cost
more than the kernel copy saved.

On EC2 (Graviton4, c8gn.8xlarge, ringline alpha.207, before RINGLINE-55),
L2-refill profiles put 87% of ringline's excess L2 misses at TLS 1 MiB in
that kernel copy: 4974 refills per request under `tcp_sendmsg` against
tokio's 31. That run is BAKEOFF-8 and BAKEOFF-9 (brayniac/bakeoff#4, #5).

This effort removes the kernel copy instead of making it warmer: the sealed
slots go out as `SENDMSG_ZC`, so the NIC reads them and nothing copies them.

## Design

Read from the code at 250aa400:

- `encrypt_to_sends` (`tls/backend_uring.rs`) seals each record into its
  own `SendCopyPool` slot and returns one `BuiltSend` per slot, all queued
  on the connection's send queue.
- `submit_coalesced_run` (`backend/uring/driver.rs`) sends up to
  `MAX_IOVECS` (32) consecutive queued pool slots as one `sendmsg`, through
  an `InFlightSendSlab` entry that holds the run's msghdr, the slots, and
  the ids of the awaited sends it carries. A connection has one send in the
  kernel at a time, and the next run is pushed from the previous run's
  completion, so record order is queue order (Domain Invariant 2).
- `handle_send_msg_zc` already handles a `SENDMSG_ZC` of a slab entry:
  partial sends, `-EAGAIN` waits, `-ENOMEM` (memlock, Linux 6.15+) falling
  back to plain `send`s, Unix-domain sockets as plain `sendmsg`, stale
  completions, and release on the last notification.
- `SendCopyPool` is not registered as a fixed buffer: `register_buffers` in
  `Driver::new` registers `config.registered_regions` only.

The change (64ce4238):

- `ConfigBuilder::tls_send_zc_threshold(bytes)`, default 0 (off). When a
  coalesced run on a TLS connection holds at least `bytes`,
  `submit_coalesced_run` pushes it as `SENDMSG_ZC` tagged `SendMsgZc`
  instead of `sendmsg` tagged `SendMsgCoalesced`. The slab entry and its
  msghdr are the same. The measured arms (64ce4238) used an
  `RINGLINE_EXP_TLS_ZC` override of the threshold so one binary measured
  both; it was removed before merge (see Review findings), and
  `bench-server` has `--tls-send-zc-threshold` instead.
- Order: unchanged. The run is still one operation at the head of the
  connection's queue, and the next run is pushed from its operation CQE,
  not from its notification.
- Slot lifetime (Domain Invariant 1): the slots stay with the slab entry
  until its last notification. `InFlightSendSlab::release` now returns every
  pool slot the entry holds (the `send_parts` copy slot, or the run's slots),
  and each release site frees them, so the existing zero-copy paths
  (completion, stale completion, abandoned retry, shutdown) free a run's
  slots without new code of their own.
- Settling: an awaited send settles at the operation CQE, as a zero-copy
  `send_parts` does. A short result settles the sends whose bytes are all
  sent (`take_sent_sends`), as the copying coalesced handler does.
- Unix-domain connections keep the copying `sendmsg` (the kernel refuses
  `SENDMSG_ZC` there, #829).
- `zero_copy_hold_cap`: a connection that holds the cap while the slab is
  over half used sends its run with the copying `sendmsg`. Nothing is
  refused, since the ciphertext is already in the pool.
- The threshold compares the run's bytes, not one send's. 64 KiB is the
  value measured. A 64 KiB value's reply is at least four full records of
  16,384 bytes plus 22 bytes of record overhead each, 65,624 bytes, so its
  run qualifies.
- Not registered: a fixed-buffer `SENDMSG_ZC` (Linux 6.15) would skip the
  per-send page pinning but needs the pool registered and the probe of
  `fixed_send.rs` to pass for its pages. It is left for a profile that
  shows the pinning.
- Cost: one more CQE per run (the notification), and the run's slots held
  until the peer acknowledges the bytes, so more of the pool is in use and
  admission can wait more. Counter: `ringline/ring` `op=tls_send_zc`.

## Prediction (written before any measurement)

Arms: cachebench, the method of RINGLINE-55 and RINGLINE-56 (4 workers, 128
connections, 90/10 GET/SET, TLS 1.3 AES-128-GCM on ring, memory tier), from
one bins (ringline 64ce4238 with bakeoff be41bca). Control: threshold 0;
treatment: 65536; tokio from the same bins. 64 KiB, 1 MiB, 4 MiB; a second
control at 1 MiB for an A-vs-A floor; 4 interleaved reps.

- 1 MiB: kcyc/req falls by more than the floor, by 3-8%. RINGLINE-56's
  control profile put 149 µs/req of 1,279 in the kernel's copy into the
  socket; removing most of it, less the pinning and notification costs,
  gives about that. req/s rises by about the same.
- 4 MiB: at least as large a fall as 1 MiB.
- 64 KiB: a smaller fall, since the kernel copy is a smaller share there.
- Refuted if kcyc/req at 1 MiB is within the floor or higher.
- The cycles profile should show the copy under `tcp_sendmsg` mostly gone.
  If it is gone and kcyc/req does not fall, the costs added (pinning, the
  notification, slots held longer) cancel it.

## What happened

### Verification

The io_uring gate (`experiments/tls-send-zc-verify.toml`, Linux 6.12) passed
at ada86efc, run `01a2573d-f3c1-71df-b475-bcd5651b1a37`: fmt, clippy with
`-D warnings` on io_uring, `force-mio`, `tls-buffered` and the stub engine,
rustdoc, `cargo test -p ringline` on io_uring, and the lib TLS tests with
`tls-buffered`. The tests are in `event_loop.rs` under "Zero-copy TLS
ciphertext runs (RINGLINE-62)". One sends two TLS replies as zero-copy runs
over a loopback TCP connection through the kernel, decrypts what arrives at a
rustls peer, and checks every pool slot comes back after the notifications.
The others inject completions: the slots are held from the operation CQE to
the notification, a short run settles the send it covered and waits for both
notifications, a run that outlives its connection, an abort, and worker
exit release every slot, and a run below the threshold, with the threshold
off, on a Unix-domain connection, at `zero_copy_hold_cap`, or on a plaintext
connection is copied.

Each of five mutations, applied in the same run, turned a test red
(`cargo test --lib tls_run` exit 101):

| mutation | |
|---|---|
| `release` returns only an entry's own slot, not a run's | 5 tests fail |
| no run goes zero-copy | 5 tests fail |
| every run goes zero-copy, whatever the threshold | `tls_runs_below_the_threshold_on_unix_or_at_the_cap_are_copied` |
| a Unix-domain connection goes zero-copy | same test |
| a short run settles nothing until its last byte | `a_short_zero_copy_tls_run_settles_what_it_sent_and_waits_for_every_notification` |

The first gate run (`01a25700-e3b5-7193-0f10-2a5a9ddda7b1`) failed clippy on
an unused accessor and two tests under `tls-buffered`, whose test peer read
plaintext only after all the ciphertext, so 40 KB overflowed rustls'
received-plaintext buffer. Both were test-side (ada86efc).

### Measurement

40 arms on context `01a23e97-0c6d-7088-8562-f507969fc5ec`, 4 reps a cell,
each rep shuffled (seed 62); IDs in `experiments/tls-send-zc-arms/`
(`submitted-rl62.txt`, list `arms-rl62.json`). All 40 succeeded and passed
cachebench's gates. Both ringline arms run the same binary (bins-rl62a,
ringline 64ce4238, bakeoff be41bca plus `bakeoff-be41bca.patch`); only
`RINGLINE_EXP_TLS_ZC` differs. tokio is the comparison server from the same
bins. Cells from bakeoff be41bca's `cachebench/rack/cells.py`. "real" means
the difference of medians exceeds the larger of the two cells' spreads
((max-min)/median).

| value | arm | req/s | kcyc/req | kins/req | GET p99 us | cores |
|---|---|---|---|---|---|---|
| 64 KiB | control | 50,899 | 386.9 | 264.1 | 2,670 | 4.00 |
| 64 KiB | zero-copy | 57,340 | 343.1 | 270.4 | 2,400 | 4.00 |
| 64 KiB | tokio | 58,036 | 347.7 | 265.5 | 3,825 | 3.94 |
| 1 MiB | control | 3,140 | 5,984 | 3,750 | 31,456 | 4.00 |
| 1 MiB | control 2 | 3,142 | 5,950 | 3,745 | 31,719 | 4.00 |
| 1 MiB | zero-copy | 4,250 | 5,131 | 4,009 | 50,331 | 4.00 |
| 1 MiB | tokio | 4,138 | 4,997 | 3,889 | 61,342 | 4.00 |
| 4 MiB | control | 736 | 25,550 | 15,183 | 203,948 | 4.00 |
| 4 MiB | zero-copy | 978.5 | 19,992 | 15,975 | 343,932 | 3.56 |
| 4 MiB | tokio | 1,002 | 20,383 | 15,391 | 266,862 | 4.00 |

Spreads: req/s 0.4-2.0% at 64 KiB and 1 MiB, 4.2% for zero-copy at 4 MiB;
kcyc/req 1.0-3.3%. The two 1 MiB controls differ by 0.1% in req/s and
0.6% in kcyc/req (within the floor).

| comparison | value | req/s | kcyc/req | kins/req | GET p99 |
|---|---|---|---|---|---|
| zero-copy against control | 64 KiB | +12.7% (real) | -11.3% (real) | +2.4% (real) | -10.1% (within) |
| | 1 MiB | +35.3% (real) | -14.3% (real) | +6.9% (real) | +60.0% (real) |
| | 4 MiB | +32.9% (real) | -21.8% (real) | +5.2% (real) | +68.6% (within) |
| zero-copy against tokio | 64 KiB | -1.2% (within) | -1.3% (within) | +1.9% (real) | -37.3% (real) |
| | 1 MiB | +2.7% (real) | +2.7% (real) | +3.1% (real) | -17.9% (within) |
| | 4 MiB | -2.3% (within) | -1.9% (within) | +3.8% (real) | +28.9% (real) |
| control against tokio (the gap at main) | 64 KiB | tokio +14.0% | tokio -10.1% | | |
| | 1 MiB | tokio +31.8% | tokio -16.5% | | |
| | 4 MiB | tokio +36.1% | tokio -20.2% | | |

The prediction (-3 to -8% kcyc/req at 1 MiB) is beaten: -14.3%. At 64 KiB
and 1 MiB the arms are CPU-bound (4.00 cores) and req/s follows cycles. GET
p99 rose at 1 MiB with throughput, since each of the 128 closed-loop
connections now waits behind more completed requests per second; it stays
below tokio's.

At 4 MiB the zero-copy arms used 3.35-3.58 cores (the control 4.00), so
req/s rose less than cycles fell, and GET p99 rose 69%. The hypothesis is
send-pool exhaustion: a 4 MiB reply takes 256 of a worker's 2,048 slots,
and zero-copy holds them until the peer acknowledges the bytes instead of
until the kernel copies them. See the pool test below.

### Profile

Five more arms at 1 MiB, profiled and left out of the cells (`profile=1`;
`submitted-rl62-prof.txt`): zero-copy `01a2573e-3ed5`, control `01a2573e-3f46`,
tokio `01a2573e-3fb5`, control `01a2573e-4022`, zero-copy `01a2573e-408e`.
`perf record -e cpu-clock` with DWARF call graphs, about 7,960 samples
each; µs/req is a bucket's share of samples times 4 cores over the arm's
req/s. The two reps of each ringline side agree within 6 µs/req on every
line; the table gives their means. Profiled req/s: zero-copy 4,224 and 4,225,
control 3,135 and 3,124, tokio 4,040.

| µs/req | zero-copy | control | tokio |
|---|---|---|---|
| total | 947 | 1,278 | 990 |
| AES-GCM | 260 | 254 | 286 |
| the copy into the socket (copy leaf under `tcp_sendmsg`) | 1 | 152 | 48 |
| page zeroing for socket buffers (`kernel_init_pages` under `tcp_sendmsg`) | 0 | 125 | 109 |
| other `tcp_sendmsg` | 62 | 126 | 110 |
| zero-copy page pinning and skb setup (`gup_fast_fallback`, `zerocopy_fill_skb_from_iter`) | 56 | 0 | 0 |
| everything else | 568 | 621 | 437 |

- The kernel's copy of the ciphertext into the socket is gone from the
  profile: 152 to 1 µs/req. The acceptance criterion holds on the rack.
- Zero-copy also removes the allocation and zeroing of the socket-buffer
  pages that the copy writes into (`kernel_init_pages`, 125 µs/req; the
  guest kernel zeroes pages on allocation). tokio pays it too (109).
- Pinning the pages per send costs 56 µs/req, most of it in
  `gup_fast_fallback`. A registered send pool (fixed-buffer `SENDMSG_ZC`,
  Linux 6.15) would avoid it; not tried.
- The notification completions do not show as a bucket of their own; the
  rise in instructions per request (+6.9%) is not attributed.
- Bucketing is by stack keywords (`bucket.py` logic: copy leaf under
  `tcp_sendmsg`, `kernel_init_pages`, `aes`/`gcm`, the zero-copy kernel
  functions); "everything else" includes user-space copies attributed to
  libc.

## Outcome

GO for the mechanism, with the default left at 0 (off) until the EC2 cells
and the 4 MiB pool question are answered.

- The kernel's copy of the ciphertext into the socket is gone from the
  profile (152 to 1 µs/req at 1 MiB), and so is the zeroing of the socket
  pages it wrote into (125 µs/req). Pinning the pages costs 56 µs/req.
- Against main's send path: +12.7% req/s at 64 KiB, +35.3% at 1 MiB,
  +32.9% at 4 MiB, with kcyc/req -11.3%, -14.3% and -21.8% (4 runs a side,
  spreads at most 1.8% at 1 MiB).
- Against tokio-rustls, the gap this work started from (tokio +14%, +32%
  and +36% req/s at main) is closed: zero-copy is within the floor at 64 KiB
  and 4 MiB and 2.7% ahead at 1 MiB.
- At 4 MiB the zero-copy arms were not CPU-bound (3.56 cores). That a
  2,048-slot pool runs out because slots are held until the peer's ACK is a
  hypothesis; see the pool test.
- Proposal 2 (sealing bounded ahead of the socket) is not pursued: the gap
  it was meant to close is closed, and RINGLINE-56 measured its one tried
  form as NO-GO.

The `RINGLINE_EXP_TLS_ZC` override was removed before merge; the rack arms
stay on 64ce4238, which has it.

### Review findings and fixes

The lead's review of the first attempt found two blocking problems, and
asked for docs and cleanup changes. All are fixed on this branch:

- Pool bound. `zero_copy_over_cap` counts slab entries, and a zero-copy run
  holds 2 to 32 pool slots against one entry (4 or more at a 65536
  threshold). At the defaults (512 entries,
  1024 slots, cap 16) the pool runs out before the cap applies, so peers
  that stop reading could hold a worker's whole pool until their bytes are
  acknowledged or reset. `tls_zc_min` now also returns 0 while
  `SendCopyPool::over_half_used` (fewer than half the slots free), on both
  paths (`DriverCtx` and `Driver::submit_next_queued_inner`). Test:
  `a_tls_run_is_copied_while_the_pool_is_over_half_used`; mutation
  `no_pool_bound`.
- `-ENOMEM`. A coalesced run refused by the memlock charge used to go out as
  per-iovec plain `send`s, one send and one POLLOUT wait per slot, and set
  the room-wait flags though no socket was full. It now takes a copying
  `sendmsg` of its remaining iovecs, one per attempt, (`set_plain_msg`, the Unix-domain
  path). Test:
  `a_zero_copy_tls_run_refused_with_enomem_is_sent_with_one_copying_sendmsg`;
  mutation `enomem_per_slot`. The `send_zc_enomem` count is kept.
- The Unix-domain test is one helper (`conn_is_unix` in `driver.rs`), and
  the `Driver` path has a test
  (`a_queued_tls_run_on_a_unix_connection_is_copied`).
- Docs: `CAP_IPC_LOCK` is qualified as in the initial user namespace; the
  threshold applies only to runs of two or more slots; the wording "NIC
  reads the slots" became "the kernel sends from the slots instead of
  copying them" (loopback and devices without scatter-gather still copy).

### Pool test (4 MiB, 4096 send slots)

Two arms were submitted before the pool bound existed; they ran without it,
and the half-pool rule changes their behaviour (with 4096 slots a run that
finds under 2048 free is now copied). Their results do not describe this
branch.

- 01a257b8-cac2-7154-8a35-80dd1c7945ae (label s0, `exp_tls_zc=65536`,
  `send_slots=4096`): finished, success, at 2026-12-09T02:09Z. Its numbers
  have not been extracted into this entry.
- 01a257b8-cb29-7156-d937-f80dd04bd3f5 (label s1, same parameters): still
  running at 2026-12-09T02:10Z.

### Gate on the merged head

Experiment 01a25893-16a3-71f4-ff73-a64eb421402e (context
01a25893-064a-702a-5031-00708e4e47e7) runs `experiments/tls-send-zc-verify.toml`
on a tarball of 5044b150 (upstream/main merged in). At 2026-12-09T03:12Z it
was still unscheduled, 60th of 100 in the queue. Its result is not recorded
here: the gates and the seven mutations (`run_slots_kept`, `never_zc`,
`always_zc`, `unix_zc`, `no_pool_bound`, `enomem_per_slot`,
`no_partial_settle`) have not been seen to pass. The new unit tests were
written without a compile on Linux (macOS cannot build the io_uring path),
so a compile error in them is possible.

## Lessons / open questions

- The copy's cost included the page allocation and zeroing behind it,
  which the earlier profiles counted as "other kernel send-path time". A
  remedy that removes the copy removes both; one that warms the copy
  (RINGLINE-55, RINGLINE-56) removes neither.
- Instructions per request rose 5-7% with zero-copy; the profile does not
  attribute them (the notification completions are a candidate).
- A registered send pool (fixed-buffer `SENDMSG_ZC`) would remove the
  pinning; not tried.
- Plaintext copy sends of large buffers would take the same kernel copy;
  the threshold applies to TLS connections only, and plaintext is not
  measured.
