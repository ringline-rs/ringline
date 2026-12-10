# TLS 16 MiB replies: is send-pool admission the limit?

- **Status:** open
- **Span:** Dec 2026 · RINGLINE-72 · base aefaab26 (0.7.0-alpha.267) ·
  counters b3f822bc · SystemsLab context
  `01a23e97-0c6d-7088-8562-f507969fc5ec`

## Goal

BAKEOFF-22 (brayniac/bakeoff#12, `cachebench/RESULTS.md`, "EC2: TLS at 256
KiB to 16 MiB on ringline's default limit") measured ringline at aefaab26 on
EC2 c8gn.8xlarge (Linux 7.3.4, TLS, 4 workers, 128 connections, one request
in flight each, 90/10 GET/SET, 4 reps a cell):

| cell | req/s against multiring | GET p99 against multiring |
|---|---|---|
| 16 MiB, 2048 slots | -13.5% | +48% |
| 16 MiB, 8192 slots | -2.4% | -24.9%, within floor |

At 2048 slots the worker CPUs ran at 2.13 G cycles/s against 2.78 G at
saturation (3.03 busy cores of 4). `ZeroCopyHeld` refused at most 58 of
348,575 checks. 8192 slots gave +12.9% req/s at the same kcyc/req.

The question: is the worker idle because a 16 MiB reply waits for its
send-pool cost, and if so, what fixes it?

## Mechanism, from the code (not measured)

- cachebench's ringline server (bakeoff `cachebench/server-ringline/src/main.rs`,
  `send`) sends each reply with one `send_backpressured`.
- `send_backpressured` is `Admission` then `SendCompletion`
  (`ringline/src/runtime/io.rs`). At its first poll `Admission` computes the
  send's worst-case pool cost (`bounded_send_slots`: on TLS, the ciphertext
  bound) and joins the worker's admission FIFO; it is admitted when the pool's
  free slots cover the whole cost. Once admitted, every record is sealed into
  pool slots before the first goes to the kernel.
- A 16 MiB reply is 1025 records and reserves about 1026 slots of 16448 B.
  Two do not fit in 2048 slots. With TLS zero-copy runs (threshold 64 KiB) a
  slot is released after the kernel's notification, which follows the peer's
  acknowledgement, so a reply holds slots until its bytes are acknowledged.
- So a worker with 2048 slots has at most one whole reply and the tail of
  the one before it in the pool; the next reply waits until all but about
  1022 slots of the older ones are released. The worker's other 31
  connections wait in the FIFO meanwhile. If the network drains one
  connection slower than the worker seals, the worker idles.
- `SendAdmissionOrder::Budget { slots: 32 }` (the default) lets a send of
  at most 32 slots pass a head that does not fit. A 16 MiB reply is never
  such a send, so option (c), Budget against Strict, does not change which
  16 MiB reply waits; it only decides whether the SET replies (`+OK`) pass.
  It applies on both backends.

## Instrument

b3f822bc adds the `ringline/send_admission` counter group
(`ringline/src/metrics.rs`, `send_admission`):

- `admitted`, `waited`: bounded sends (`send_admitted`, `send_backpressured`)
  admitted, and those not admitted on their first poll;
- `wait_ns`, `waited_slots`: the nanoseconds from first poll to admission and
  the slots, summed over the sends that waited;
- io_uring only, once a millisecond of event-loop time per worker:
  `samples`, `used_sum` (slots in use, reservations included),
  `waiters_sum` (connections waiting in the FIFO), `samples_waiting`.

The cachebench side is on a local bakeoff branch `rl72` (54e0027, on
5027e9d): feature `send-admission` logs the group on the per-second counter
line as `adm_*`, and `--send-piece N` (arm parameter `send_piece`) sends a
reply longer than N bytes as pieces of at most N bytes through
`send_admitted`, starting each piece once the one before it is admitted and
queued, and awaiting the completions after the last. `rack/build.toml` gains
a `features` parameter.

## Prediction (written before any measurement)

Arms on the rack (server guest on hv02, client on hv01, Debian 7.1 guests),
cachebench as BAKEOFF-22 configures ringline: TLS, memory tier, 4 workers,
128 connections, pipeline 1, 90/10 GET/SET, keys = 4 GiB / value, zero-copy
TLS runs at 64 KiB from the registered pool on huge pages, `ZeroCopyHeld`.
Cells: `base` (2048 slots), `base2` (the same, for the A-vs-A floor),
`s8192` (8192 slots), `piece` (2048 slots, `--send-piece 1052672`, 1 MiB +
4 KiB, so a 1 MiB reply is one send and a 16 MiB reply 16 pieces). 16 MiB
for all four; 1 MiB and 4 MiB for `base` and `piece` as controls. 4 reps,
shuffled within each rep.

1. Admission binds at 16 MiB / 2048 (`base`): at least half the GET replies
   wait (`waited` / GETs >= 0.5), the mean wait is at least 5 ms, a
   connection is waiting in at least 80% of samples, and the pool's mean use
   is at least 1200 slots. Refuted if fewer than 20% of replies wait or the
   mean wait is under 1 ms while the workers are idle; then the idle time
   comes from somewhere else (the socket, notifications), and neither (a)
   nor (b) is the fix.
2. The rack may not reproduce the idle workers: EC2 limits one TCP flow's
   rate and the rack's LAG does not in the same way. If `base` at 16 MiB
   saturates its 4 worker CPUs, the rack cannot answer the question and
   EC2 cells are needed; record that and stop there.
3. If the rack reproduces it: `s8192` and `piece` each raise req/s at 16
   MiB by more than the `base`/`base2` floor and bring the workers to
   saturation; `piece` comes within the floor of `s8192`. kcyc/req moves
   within +3% for `piece` (16 admissions per reply in place of 1).
4. Controls: `piece` against `base` at 1 MiB is the same code path (one
   send per reply) and must be within the floor. At 4 MiB (4 pieces per
   reply, 257 slots each reply, 7 replies fit in 2048 slots) within the
   floor or better; a loss there is the cost of piecewise admission.

## What happened

### Verification

`experiments/send-admission-verify.toml` at a8e71c80 (the counters and the
`ticket_order` test), Linux 7.3.4 (`debian-13-7.3-mainline`), run
`01a25ed4-b2b6-7169-6e25-7bd2d91efd07`: fmt, clippy with `-D warnings` on
io_uring, `force-mio`, `tls-buffered` and the stub engine, rustdoc, and
`cargo test -p ringline` on io_uring all pass. `ticket_order` asserts that
five bounded sends were admitted and one waited for six slots with a
non-zero wait. With the wait timestamp removed, it fails on mio with
`(5, 0, 0)` (local run). The per-millisecond samples have no test; their
readings on the rack are checked against the pool size below.
