# Send-completion overhead: CQE-skip analysis, short sends, zero-copy RX scoping

## 1. Why IOSQE_CQE_SKIP_SUCCESS does not apply to ringline sends

Diag counters (cachecannon client, GET-heavy p32) show ~15% of event-loop
iterations wake for send CQEs that wake no task ("dead iterations"). The
obvious-looking fix — `IOSQE_CQE_SKIP_SUCCESS` on fire-and-forget sends —
is unsound here, for two independent reasons:

1. **Slot lifecycle runs on the CQE.** Every send references ringline-owned
   memory (a `SendCopyPool` slot, or an `InFlightSendSlab` entry whose guards
   keep the caller's or the accumulator's bytes alive). The completion CQE is the *only*
   signal that the kernel is done with that memory; skipping it leaks the
   slot. There is no send path with no resource to release.
2. **Partial sends are silent with skip.** CQE_SKIP_SUCCESS suppresses all
   `res >= 0` completions, including short writes. A short send with no CQE
   means the remainder is never resubmitted — data loss on backpressure.

So the CQE must stay. The realistic levers are (a) making dead iterations
cheaper (done: #239 no-block-with-ready-queue, #245 pre-block replenish),
and (b) reducing the *number* of send CQEs under backpressure — see next.

## 2. Short sends

A stream send carries `MSG_DONTWAIT` (`STREAM_SEND_FLAGS`). It takes what the
socket has room for and returns, and never waits on an io-wq worker thread. A
short result or `-EAGAIN` waits for room as §4 describes, and the final CQE
settles the send with its full length.

The sends of a `send_chain` carry `MSG_WAITALL` (`CHAIN_SEND_FLAGS`): the kernel
retries a short send until the buffer is sent or an error occurs. Its parts are
linked, so a short part would be followed by the next one across a gap (#734).

## 3. io_uring zero-copy RX (kernel 6.15+) — scoping

On io_uring a plaintext connection receives directly into its accumulator:
the kernel copies from its socket buffers into the accumulator, and no copy
follows in user space, except when the accumulator grows to fit a longer
message and moves the part already received. A TLS connection's ciphertext
is received into its TLS engine's buffer and goes to rustls; the copies on
that path are counted in `docs/syscalls-and-copies.md`.
io_uring zcrx (`IORING_OP_RECV_ZC`, netdev queue + refill ring, merged
~6.15) removes the kernel's copy: it DMA-places packet payload into
user-registered memory; completions carry
(offset, len) into that area, and userspace returns regions via the refill
ring.

What adopting it would mean for ringline:

- **Hardware/config gated**: needs NIC header-data split + flow steering
  to a dedicated RX queue per worker; falls back to copy mode otherwise.
  This is a deployment feature, not a default.
- **Accumulator model changes**: data arrives as non-contiguous regions of
  the registered area with kernel-controlled lifetime (region is pinned
  until returned via refill). Either (a) copy into the accumulator, which
  adds a user-space copy in place of the kernel's, or (b) make the accumulator
  a rope over zcrx regions with `Bytes`-like refcounts driving refill
  returns. (b) is real surgery: `with_data(&[u8])` needs a contiguous
  view, so a rope must linearize on demand (copy only when a message
  spans regions) or the parser API must accept iovecs.
- **Interaction with #246**: the frozen-remainder design already
  refcounts; a zcrx region handle could slot into a new enum arm of the
  accumulator. The `try_into_mut` recovery path would not
  apply (region memory is never uniquely owned by the accumulator).
- **Sizing**: refill-ring starvation replaces ENOBUFS as the stall mode;
  the #245 event-driven re-arm pattern transfers.

Verdict: large, worthwhile only after a workload shows the kernel's receive
copy at the top of a profile on >=6.15 kernels with capable NICs. Not this
phase. Prereq checklist for revisiting: kernel >= 6.15 on the rig, NIC with
HDS (mlx5/bnxt/ice), a profile showing the kernel's receive copy >= ~5% of
worker CPU.

## 4. Waiting for room

A send that comes back short or with `-EAGAIN` waits in the event loop, behind a
`POLLOUT` poll. Its pool slot or slab entry stays allocated, nothing of it is in
the kernel, and `in_flight` stays true, so byte order holds.
`docs/half-closed-send-wait-design.md` has the design, the kernels it was
measured on, and the options not chosen.

io_uring adds `POLLRDHUP` to every poll's event mask. Once a peer has half-closed
(sent its FIN), a `PollAdd(POLLOUT)` on the socket completes at once with
`POLLRDHUP` even while the send buffer is full, so a send retried behind a
one-shot poll spins the worker's event loop (#603). That result moves the send to
a multishot poll, which is edge-triggered: it reports `POLLRDHUP` once and then
`POLLOUT` when room appears.

`MSG_WAITALL` waits in the kernel instead, on an io-wq worker from the
unbound pool, which `ConfigBuilder::iowq_max_workers` does not cap: one
thread for each connection whose send waits on a half-closed socket (#605).
A `send_chain` uses it, because its parts are linked. Zero-copy sends inside a
`send_chain` can fail instead: an `-EAGAIN` there fails the chain and closes the
connection, so a chain part larger than the send buffer's free space cannot reach
a half-closed peer, even one that is reading. `send_parts` waits for room.

### `-ENOMEM` from a zero-copy send

From Linux 6.15, a `SendMsgZc` from memory that is not a registered buffer
charges `len / page_size + 2` pages to the user's `RLIMIT_MEMLOCK` while it is
in flight (the `-ENOMEM` is tested in `tests/zc_send_enomem.rs`; the formula is
from reading kernel source before the owner's 2026-12-07 rule; not verified by
measurement). On a kernel that charges rings (`ringline/src/memlock.rs`) the
same limit also holds every io_uring ring. When the pages do not fit, the
operation
fails with `-ENOMEM` and sends nothing. The handler sends that entry with a
plain `send` of its first non-empty unsent iovec, under the `SendMsgZcDrain`
tag, and marks the entry so that the rest of it, including a resubmission that
waited on a full SQ or for room, also goes out as plain `send`s rather than as
further `SendMsgZc`s. A plain `send` pins no memory and posts no notification.
Each send therefore takes at most one memlock `-ENOMEM`, counted by the
`ringline/pool` counter `send_zc_enomem`. A zero-copy run of TLS ciphertext
(section 6) is the exception to the plain `send`s: its slots hold the
bytes, and it is resent with a copying `sendmsg` of the iovecs not yet
sent. If that `sendmsg` also fails with `-ENOMEM` (an allocation failure,
not counted), the rest goes out as plain `send`s. A process with
`CAP_IPC_LOCK` in the initial user namespace is not charged and does not
reach this path. Inside a `send_chain`, `-ENOMEM` fails the chain and closes the connection (#642,
#734).

### A zero-copy send the kernel copied

The engine sets `IORING_SEND_ZC_REPORT_USAGE` on every `SEND_ZC` and
`SENDMSG_ZC`, so a notification's `res` carries
`IORING_NOTIF_USAGE_ZC_COPIED` when the submission did not send from its
pages. On loopback the kernel copies: the probe in
`experiments/zc-loopback-bench.rs` saw the bit on every notification at 4, 16
and 64 KiB on Linux 6.12 and 7.3. Such a send pays for the pin, a
notification CQE and a slab entry held until it, and for the kernel's copy.
On a saturated worker, copying into a pool slot and sending with `SEND` moved
2.7–5.2× the bytes per second at 4 and 16 KiB and 1.7–1.8× at 64 KiB, all
measured with 64 KiB pool slots, `send_pool(256, 65536)`
(`experiments/zc-loopback-ab.toml`, #842).

A NIC connection can report copies too. On one rig (two Debian 13 guests,
Linux 6.12, on two hosts over a bonded NIC, 16 KiB sends, no packet
capture), a probe that submitted each send on the previous send's main CQE,
before its notification arrived, as ringline does, saw about 70% of
notifications report a copy (70.0–70.4% in each short run, 70.9% over a
10 s run). When each send waited for the previous notification, 0 of
704,684 did. ringline itself flagged all 16 connections observed in two
reference runs, each after 8 to 43 zero-copy sends (257 on one)
([RINGLINE-156](journal/2026-12-zc-nic-copied-cause.md)). On the same rig a
packet capture on the sending host made the notifications of a probe with
one blocking send in flight report copied for as long as it ran
([RINGLINE-146](journal/2026-12-zc-capture-flagging.md)). No kernel
mechanism for either was established. These figures are from that rig,
kernel and size only; there, a connection that pipelined zero-copy sends
fell back to copy sends early. The owner kept one report as the rule (RINGLINE-144);
`zero_copy_copied_fallback(false)` keeps such a connection sending
zero-copy. The fallback acts only on a guard send that one send-pool slot can
take, so at the default 16448-byte slot 32 KiB and 64 KiB guard sends stay
zero-copy with it on. On that rig, with a 66560-byte slot, no difference above
the noise floor was measured at 16 KiB or 64 KiB, in throughput or in CPU per
GB; the link held 40 of 48 runs at about 2.35 GB/s, and the floors were wide
([RINGLINE-163](journal/2026-12-zc-nic-fallback-ab.md)). With the same
66560-byte slot, a 65535-entry send slab, 8 connections on one worker and
sends paced at 1.8 GB/s, keeping zero-copy at 64 KiB used 17.6% less process
CPU per GB than the fallback (median of 8 paired rounds, floor 7.7%, both as a
share of the fallback's); 32 KiB was not measured
([RINGLINE-169](journal/2026-12-zc-nic-64k-confirm.md)).

A submission that sent nothing also reports the bit: on Linux 6.12 a
`SEND_ZC` with `MSG_DONTWAIT` on a full loopback socket completed with
`-EAGAIN` and `F_MORE`, and its notification carried
`IORING_NOTIF_USAGE_ZC_COPIED`, where without the report flag its `res` was 0
(the `probe-eagain` mode of the same bench, run by
`experiments/zc-copied-fallback-verify.toml`). Stream sends use `MSG_DONTWAIT`, so this happens on
any path whenever the socket is full. The main CQE of such a submission, `res
<= 0` with `F_MORE`, counts a notification owed in the slab entry
(`note_unsent_notif`; `SendState::unsent_notifs` in `UringBackend`), and a
copied report consumes one of those before it counts as a copy.

The first notification that reports a copy not accounted for that way, on a
connection whose generation matches, sets `ConnSendState::zc_copied` and counts the `ringline/pool`
counter `send_zc_copied`. From then on, until the slot is reused,
`guard_zc_threshold` gives that connection's guarded sends a threshold of
`u32::MAX`: a send that fits one pool slot is gathered into it and sent as a
plain `SEND`, and its guards drop at once. A send wider than a slot, or one
that finds the pool empty, still goes out zero-copy, as below the threshold.
Its TLS runs go out as copying `sendmsg`s, as a Unix-domain connection's do
(`tls_zc_min`). The decision lasts for the rest of the connection.
`ConfigBuilder::zero_copy_copied_fallback(false)` turns the fallback off:
the report then sets `ConnSendState::zc_copied_reported`, which
`send_zc_copied` counts once per connection, and not `zc_copied`, so guarded
sends and TLS runs go on as on an unflagged connection. The
notification's `res` is otherwise ignored, as before. On the portable driver
(a `ringline_uring_backend` build), `UringBackend` posts the operation's
`F_NOTIF` with `F_ZC_COPIED` when any of its notifications reported a copy,
and `complete_send` sets the same flag.

### At worker shutdown

`run_shutdown` releases each send waiting for room first, since nothing of it
is in the kernel. It closes every connection with the `CancelAll` lead, on every
kernel, so a send in the kernel is cancelled, and a coalesced send's slab entry
is released on its completion. A connection holding
slab entries gets the cancel alone, and its `Close` waits for them, as below. Coalesced and
zero-copy entries parked on `pending_resubmit_retries`, with no operation in
flight, are released first; a copy send parked there keeps its pool slot until
the pool drops with the driver, since nothing in the kernel can read it. It then waits,
for at most 10 s (`SHUTDOWN_BOUND`), until every connection's `Close` has completed and
every send-slab entry is released. A zero-copy entry, a
zero-copy run of TLS ciphertext (section 6) included, is
released only once its notifications land, and the kernel posts them when the
peer has acknowledged the data and the kernel has freed it. A peer that does
not read keeps that data queued, so a connection whose entries are not released
within 1 s is closed with `SO_LINGER {on, 0}`, which sends an RST and discards the
queued data, so the notifications land at once (#607). That includes a peer that
is reading too slowly to take its data in that second. Setting the option on a
fixed file needs io_uring's setsockopt command (Linux 6.7, below the backend's
6.8 floor). For an entry whose connection had closed before exit began, nothing
can abort it: the entry holds the worker for the 10 s bound, and its guards and
the send pool's memory are then leaked, since the kernel can still read them.

## 5. Admission and parking

Copied sends are admitted transactionally. On io_uring `DriverCtx::send`
reserves every send-pool slot the buffer needs (`SendCopyPool::reserve_slots`
— a count, not popped slots) before copying the first byte, so a pool `Err`
from `ConnCtx::send` (and from `send_nowait`, removed in 0.7.0-alpha.141)
means nothing was queued or transmitted and the same buffer may be resent; a
buffer wider than the whole pool is
refused up front with `InvalidInput`. The hole this closes (a retry after a
mid-buffer refusal duplicated the already-queued prefix) and the design are
in [copied-send-reservation-design.md](copied-send-reservation-design.md).

A built SQE that cannot be pushed because the SQ is still full after
`submit()` is parked, never dropped: it stays at the head of its connection's
send queue with `in_flight = true`, the connection is registered on
`pending_send_retries`, and the event loop's `drain_send_retries` re-pushes
the same bytes on the next iteration, and on every iteration after until the
ring takes it. A partial-write resubmit the ring refuses goes on
`pending_resubmit_retries` the same way, whatever its kind.
Neither has a cap: a full SQ is backpressure, not a connection error (Domain
Invariant 7). Until #830, two failed attempts failed the send and closed the
connection. While a retry is owed the worker's wait is bounded by the next
retry (`Driver::push_retry`): zero for the first refusal of a run if it
was made while tasks ran, otherwise 50 µs, doubling on each refused retry up to 10 ms. The retries
also run after every wait a completion ends. A submit the kernel refuses
with `EAGAIN` returns before its wait with the SQEs still queued; the
engine records it (`Ring::submit_refused`), and a timed wait then waits
again without submitting for the same bound.

Consequence: on io_uring `DriverCtx::send` fails only before it has committed
anything (stale token, or pool admission). TLS pool exhaustion during
encryption is closed on io_uring: `encrypt_tls_send` reserves the slots of
`TlsTable::ciphertext_capacity` before encrypting and encrypts into them. A
failure after rustls has sealed a record still fails the operation and closes
the connection.

## 6. Zero-copy runs of TLS ciphertext

`ConfigBuilder::tls_send_zc_threshold` (default 0, off) sends a coalesced run
of TLS ciphertext slots as one `SENDMSG_ZC` when the run holds at least that
many bytes (RINGLINE-62; `docs/journal/2026-12-tls-send-zc.md`).

- `submit_coalesced_run` builds the same slab entry and msghdr for either
  form; only the opcode and the tag differ (`SendMsgZc` against
  `SendMsgCoalesced`). The run is one operation at the head of the
  connection's send queue, and the next run is pushed from its operation
  CQE, so record order is the queue's order as for the copying form.
- The run's pool slots stay with the slab entry until its last
  notification lands, not its operation CQE (Domain Invariant 1).
  `InFlightSendSlab::release` returns every pool slot an entry holds, so the
  zero-copy release paths (completion, a completion that outlived its
  connection, an abandoned retry, worker exit) free a run's slots.
- An awaited send settles at the operation CQE, as a zero-copy `send_parts`
  does; a short result settles the sends whose bytes are all sent.
- The threshold applies to runs of two or more queued slots only, whichever
  sends the slots came from. `submit_coalesced_run` coalesces when n >= 2,
  so a slot sent alone, including the head of a run when the send slab is
  full, is a copying `send` (`OpTag::Send` or `TlsSend`).
- A Unix-domain connection, which refuses `SENDMSG_ZC` (#829), and a
  connection holding `zero_copy_hold_cap` slab entries while the slab is
  over half used, send the run with the copying `sendmsg` (`tls_zc_min`,
  on both submit paths). So does a run the half-pool rule refuses
  (`zc_pool_allows`, called from `submit_coalesced_run`, where the run's
  slot count is known). Nothing is refused, since the ciphertext is
  already in the pool. The rule is needed because a run holds 2 to
  32 slots against one slab entry, so the cap on entries does not bound
  the pool: peers that stop reading could hold every slot until their
  bytes are acknowledged or the connection is reset.
- The half-pool rule (RINGLINE-65, made unconditional by RINGLINE-69;
  `docs/journal/2026-12-tls-send-zc-pool-limit.md` has the measurements).
  A run goes out copying when the slots held by zero-copy runs, with the
  run's own, would exceed half the pool.
  `InFlightSendSlab` counts those slots from the run's
  first push (`note_run_pushed`) to its release after the last
  notification, so the count includes runs still in the kernel and runs
  waiting only for notifications, and a run sent copying after `-ENOMEM`
  stays counted until its release. Zero-copy runs thus hold
  at most half the pool, and the other half is left to queued ciphertext,
  copying sends and reservations; the non-reading-peer test
  (`a_peer_that_does_not_read_holds_at_most_half_the_pool`)
  shows a peer whose notifications never come holding 15 of 32 slots
  while another connection takes 16. Only the slots of runs already sent
  zero-copy count, so ciphertext queued behind a connection's send in the
  kernel does not turn zero-copy off. That is the rule RINGLINE-65 chose
  over one that counted every slot in use: at 4 MiB and 2048 slots this
  rule used 12.9% fewer cycles per request on EC2 and 12.7% fewer on the
  rack, and at 8192 slots on EC2 the two were within 0.1% (the journal has
  the cells). At 2048 slots and 4 MiB replies, zero-copy runs held about
  450 slots a check, and a run was refused under 0.1% of checks in the
  steady-state measurement window; over a whole run it was refused 0-2
  times at 2048 slots and 10-28 times at 8192 slots (4 MiB). The rack
  (Debian, Linux 7.1, base-page pool, 4 repetitions a cell, 4 workers,
  128 connections) reached its 1024-slot bound on 15% of checks; the
  cause is not known.
- Sizing the pool. A run is refused when zero-copy
  holdings, with the run, would pass half the pool, so a pool smaller
  than twice the peak holdings refuses some runs. Holdings
  depend on the platform;
  `ringline/tls_zc_pool` reports the mean holdings of a given workload.
  The pool must also hold the ciphertext sealed ahead of
  the wire, the replies queued on each connection. With
  `tls_send_zc_registered` every slot is registered and
  charged to `RLIMIT_MEMLOCK` (16448 B a slot at the default slot size);
  the rule itself allocates nothing. `ringline/tls_zc_pool` shows how
  often the rule refuses and what holds the pool when it does.
- Domain Invariants 1-4 are unchanged by the rule: it only chooses the
  opcode before the push. The run's slots stay with the slab entry until
  its last notification (1); the run is one operation at the head of the
  queue (2); its completions are validated as before (3); a copied run is
  still a pool-backed send that needs its CQE (4).
- From Linux 6.15 the send is charged to `RLIMIT_MEMLOCK` while in flight
  (unless the process has `CAP_IPC_LOCK` in the initial user namespace). On
  `-ENOMEM` the run is sent with a copying `sendmsg` of its remaining iovecs
  (`set_plain_msg`, the path of a Unix-domain connection), and a short
  result resubmits another such `sendmsg`; it does not take the per-iovec
  plain `send`s of section 4. A main CQE with `-ENOMEM` can carry
  `F_MORE`; its notification is counted and still releases the slots.
- Without `tls_send_zc_registered` the pool is not a registered buffer,
  so the kernel looks up and pins the run's pages on each send.

### Runs from the registered send pool

`ConfigBuilder::tls_send_zc_registered` (default false) sends a zero-copy
run as a `SENDMSG_ZC` that names the send pool as a registered buffer
(`IORING_RECVSEND_FIXED_BUF`), so the kernel takes the pages from the
registration instead of looking them up and pinning them per send
(RINGLINE-64; `docs/journal/2026-12-tls-send-zc-registered.md`). It takes
effect only with a non-zero `tls_send_zc_threshold`,
`fixed_buffer_sends` on, and `tls` or `tls_client` configured.

- Registration is decided at launch. Before it counts `RLIMIT_MEMLOCK`,
  launch runs the fixed-buffer send probe (`decide_send_pool_registration`
  in `backend/uring/launch.rs`) and turns `tls_send_zc_registered` off,
  logging the reason at `warn`, unless the probe passed a fixed
  `SENDMSG_ZC` for the pool's kind of memory: base pages by default, huge
  pages with `tls_send_zc_pool_huge_pages`. With it off nothing is
  registered or charged, and runs go out as the unregistered `SENDMSG_ZC`
  above. That covers kernels before 6.15 (see
  `docs/fixed-buffer-sends.md`), a huge-page pool on a kernel without the
  charge fix, and a probe that could not run. A `max_registered_regions` of
  16384 (the most `build()` accepts) leaves no slot for the pool, and the
  setting has no effect.
- With it on, each worker, in `Driver::new`, maps its pool and registers
  it before the first send. On base pages the whole mapping is advised
  `MADV_NOHUGEPAGE` before anything touches it
  (`SendCopyPool::registration_region`) and prefaulted only with
  `prefault_buffers`. On huge pages the mapping is 2 MiB-aligned, rounded
  up to 2 MiB, advised `MADV_HUGEPAGE` (`PoolMemory::new_huge`) and
  prefaulted. The worker reads `/proc/self/smaps` and registers the pool
  only if it is in the kind of memory the probe passed; a huge-page pool
  shows as not in base pages whether or not THP backed it, and its
  `AnonHugePages` says how much THP backed. A registered pool takes the
  slot past `max_registered_regions` (`FixedBufferRegistry::push_send_pool`),
  so no `RegionId` names it, and `Driver::tls_zc_fixed_buf` holds that
  slot. The worker logs one line with the pool's size, the kind
  requested, `base_pages`, `AnonHugePages`, and whether runs name the pool:
  at `info` when they do, at `warn` when not. Launch counts the pool
  mapping per worker in the `RLIMIT_MEMLOCK` it raises or reports
  (`memlock_required_for`, `Config::send_pool_mapping_bytes`).
- Which runs name it. Only a run that would go zero-copy anyway names
  the pool; the threshold, the Unix-domain rule, `zero_copy_hold_cap` and
  the half-pool rule decide that exactly as above.
- TLS configured on a listener with `RinglineBuilder::bind_tls` counts as
  TLS configured (`listener_tls`).
- Record order is unchanged (Domain Invariant 2): the run is still one
  operation at the head of the connection's send queue, built by
  `submit_coalesced_run` with the same slab entry and msghdr; only the
  opcode's flag and `buf_index` differ. It carries the `SendMsgZc` tag, so
  `handle_send_msg_zc` handles its completion and notifications as for an
  unregistered run.
- A short send. The slab entry records the buffer
  (`InFlightSendSlab::set_fixed_buf`), and `resubmit_send` resends the rest
  as a fixed `SENDMSG_ZC`: the advanced iovecs still lie in the pool. An
  `-ENOMEM` sets `plain_msg`, which `resubmit_send` checks first, so the
  rest goes out as a copying `sendmsg` as for an unregistered run.
- Buffer lifetime (Domain Invariant 1). The slots stay with the slab entry
  until its last notification, as for an unregistered run; registration
  changes nothing there. The registration lasts as long as the ring, and
  the ring drops before the pool (`field_order_tests`). At worker exit
  with entries still unreleased after the shutdown bound, the pool's
  memory is leaked as before, so a send the kernel still holds reads
  mapped memory.
- The half-pool rule is independent of registration: the whole pool is
  registered, so a run that the rule sends copying goes out as a plain
  `sendmsg` from registered memory, which the kernel copies as from any
  other memory. Registration does not change how many slots a run holds
  or for how long.
- `ringline/ring` `op=tls_send_zc_fixed` counts runs that named the pool;
  `op=tls_send_zc` counts every zero-copy run.
- Which path a kernel takes. Before 6.15 nothing is registered. From
  6.15 a base-page pool is registered where the probe passes it (measured
  on kernel.org 7.3.4). A huge-page pool is registered only on a kernel
  with the huge-page charge fix: kernel.org 7.3.4 refuses it, and a 7.3.4
  build carrying the truesize patch passes it.
- Pages and segment length. A zero-copy skb takes one frag per page. From
  a base-page pool a 64 KB skb needs 16 or more frags and stops at the
  17-frag cap, so GSO cuts short segments; from a huge-page pool the
  segments match a copying sender's (about 8,000 B against 7,250 B on
  EC2; the journal has the counts). Registration by itself does not change
  segment length.

#### The half-pool rule at 4 MiB replies

RINGLINE-65 measured what holds the pool at a refusal of the half-pool
rule and added it (the rule bullet above). At 4 MiB a rule that counted
every pool slot in use, queued ciphertext included, sent most runs
copying (0.5-0.95 zero-copy runs per request, against 7.1-7.3 before any
half-pool rule, at 64ce4238, RINGLINE-62); RINGLINE-69 removed that
rule and the setting that selected it, leaving one rule. On EC2
7.3.4, registration gains 2.3% kcyc/req at 4 MiB against 6.8% at 1 MiB; on
the rack neither size moved outside the floor.
