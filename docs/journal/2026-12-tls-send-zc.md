# TLS large replies: zero-copy sends of the sealed ciphertext

- **Status:** open.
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
  msghdr are the same. `RINGLINE_EXP_TLS_ZC` overrides the threshold, so
  one binary measures both arms (experiment knob, not for merging).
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

(in progress: 40 cell arms and 5 profiled arms on the pilot context, IDs
in `experiments/tls-send-zc-arms/`)

## Outcome

(open)
