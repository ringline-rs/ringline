# Send-completion overhead: CQE-skip analysis, MSG_WAITALL, zero-copy RX scoping

## 1. Why IOSQE_CQE_SKIP_SUCCESS does not apply to ringline sends

Diag counters (cachecannon client, GET-heavy p32) show ~15% of event-loop
iterations wake for send CQEs that wake no task ("dead iterations"). The
obvious-looking fix — `IOSQE_CQE_SKIP_SUCCESS` on fire-and-forget sends —
is unsound here, for two independent reasons:

1. **Slot lifecycle runs on the CQE.** Every send references ringline-owned
   memory (SendCopyPool slot, InFlightSendSlab entry, provided-buffer bids
   for recv-forward). The completion CQE is the *only* signal that the
   kernel is done with that memory; skipping it leaks the slot. There is no
   send path with no resource to release.
2. **Partial sends are silent with skip.** CQE_SKIP_SUCCESS suppresses all
   `res >= 0` completions, including short writes. A short send with no CQE
   means the remainder is never resubmitted — data loss on backpressure.

So the CQE must stay. The realistic levers are (a) making dead iterations
cheaper (done: #239 no-block-with-ready-queue, #245 pre-block replenish),
and (b) reducing the *number* of send CQEs under backpressure — see next.

## 2. MSG_WAITALL on stream sends (prototype candidate)

io_uring honors MSG_WAITALL for `IORING_OP_SEND`/`SENDMSG` on stream
sockets: on a short send the kernel re-arms internally and retries until
the full buffer is sent or an error occurs. Today, each short send costs:
CQE → userspace resubmit of the remainder (new SQE) → another CQE. With
MSG_WAITALL those intermediate round trips collapse into one final CQE.

- Win regime: backpressured connections (slow readers, deep pipelines,
  large values). No effect when sends complete fully (the common case at
  low load — this is a tail optimization).
- Correctness: the final CQE still fires with the total length (or error),
  so slot release and queue progression are unchanged. The userspace
  partial-resubmit machinery stays as a fallback for kernels where a path
  doesn't honor WAITALL.
- Risk: a WAITALL send on a stuck peer holds its pool slot until the
  socket errors or is closed — but the userspace resubmit loop has the
  same property (the slot is held across resubmits), so no new hazard.
- Non-goal: SendMsgZc + WAITALL interaction is murkier (notif semantics);
  prototype plain Send/SendMsg first.

## 3. io_uring zero-copy RX (kernel 6.15+) — scoping

The last mandatory copy on the ringline recv path is
ProvidedBufRing → RecvAccumulator (`extend_from_slice`). io_uring zcrx
(`IORING_OP_RECV_ZC`, netdev queue + refill ring, merged ~6.15) DMA-places
packet payload into user-registered memory; completions carry
(offset, len) into that area, and userspace returns regions via the refill
ring.

What adopting it would mean for ringline:

- **Hardware/config gated**: needs NIC header-data split + flow steering
  to a dedicated RX queue per worker; falls back to copy mode otherwise.
  This is a deployment feature, not a default.
- **Accumulator model changes**: data arrives as non-contiguous regions of
  the registered area with kernel-controlled lifetime (region is pinned
  until returned via refill). Either (a) copy into the accumulator —
  pointless, that's the copy we're removing — or (b) make the accumulator
  a rope over zcrx regions with `Bytes`-like refcounts driving refill
  returns. (b) is real surgery: `with_data(&[u8])` needs a contiguous
  view, so a rope must linearize on demand (copy only when a message
  spans regions) or the parser API must accept iovecs.
- **Interaction with #246**: the frozen-remainder design already
  refcounts; a zcrx region handle could slot into `PendingUdpBuf`-style
  enum arms of the accumulator. The `try_into_mut` recovery path would not
  apply (region memory is never uniquely owned by the accumulator).
- **Sizing**: refill-ring starvation replaces ENOBUFS as the stall mode;
  the #245 event-driven re-arm pattern transfers.

Verdict: large, worthwhile only after a workload shows the recv memcpy at
the top of a profile on >=6.15 kernels with capable NICs. Not this phase.
Prereq checklist for revisiting: kernel >= 6.15 on the rig, NIC with HDS
(mlx5/bnxt/ice), a profile showing accumulator append >= ~5% of worker CPU.

## `-ENOMEM` from a zero-copy send

From Linux 6.15, a `SendMsgZc` from memory that is not a registered buffer
charges its pages to the user's `RLIMIT_MEMLOCK` while it is in flight. When
the pages do not fit, the operation fails with `-ENOMEM` and sends nothing.
`handle_send_msg_zc` marks the slab entry `plain_send` and sends the rest of
it with plain `sendmsg`s from the same iovecs (same `SendMsgZc` tag; a plain
`sendmsg` CQE has no `IORING_CQE_F_MORE`, so no notification is counted for
it). Partial-write resubmits and a resubmit parked on a full SQ
(`drain_zc_retries`) stay plain. An `-ENOMEM` from the plain fallback is a
send error, so each send takes at most one, counted by the `ringline/pool`
counter `send_zc_enomem`. A process with `CAP_IPC_LOCK` in the initial user
namespace is not charged. Inside a `send_chain`, `-ENOMEM` fails the chain
(#642).

## `-EOPNOTSUPP` from a zero-copy send

A socket that does not do zero-copy, such as a Unix-domain one, fails a
`SendMsgZc` with `-EOPNOTSUPP`, having sent nothing. `handle_send_msg_zc`
takes it the way it takes `-ENOMEM`: the entry is marked `plain_send` and the
rest goes out as plain `sendmsg`s, so a guarded send on a Unix-domain
connection arrives whole and the connection stays usable (as on main, #829).
It is not counted in `send_zc_enomem`. Since a failed send ends the
connection, treating it as a send error would close every Unix-domain
connection that sends a guard above `send_zc_threshold`, where 0.6.12 only
returned the error. Inside a `send_chain` it still fails the chain, which
ends the connection.

## `-EAGAIN` from a zero-copy send

After the peer shuts down its write half, a `SendMsgZc` whose rest does not
fit in the socket buffer completes with `-EAGAIN`, having sent nothing of
that attempt (measured: a 6,291,456-byte guarded send to a peer that shut
down its write half and kept reading). `handle_send_msg_zc` keeps the slab
entry, with its guards and the iovecs advanced past what was sent, and arms
a one-shot `PollAdd(POLLOUT)` (`OpTag::SendMsgZcPollOut`); its CQE resubmits
the entry, as the copy sends' `-EAGAIN` paths do. Notifications for parts
already sent keep counting while it waits; the entry is final only once a
resubmit completes it, or the wait fails or outlives its connection. A peer
that reads slowly makes each resubmit a short send with its own notification,
so an entry can have more than 255 outstanding (`pending_notifs` is a `u32`).

On a half-closed peer that poll completes at once with `POLLRDHUP` and
without `POLLOUT`, so resubmitting at once spins (in the measured run, 544
polls while the peer paused 200 ms). A poll without `POLLOUT` therefore arms
a timeout (`OpTag::SendMsgZcRetry`) before the resubmit: 1 ms, doubling to
64 ms while polls keep reporting no room, reset when a send makes progress
(`ConnSendState::send_wait_backoff`). The same run took 7 polls. The cost is up
to 64 ms of extra latency after a long pause by a half-closed reader. main
(#603) answers the same problem with a multishot poll and a once-a-second
backstop; that machinery is not on this line.

The copy sends' POLLOUT waits take the same delay (`delay_retry`, RINGLINE-187):
`SendPollOut` (`Send`, `TlsSend`), `SendMsgCoalescedPollOut`,
`SendRecvBufsCoalescedPollOut` and `ForwardWritePollOut`, with the timeouts
`SendRetry`, `SendMsgCoalescedRetry`, `SendRecvBufsCoalescedRetry` and
`ForwardWriteRetry`. A timeout carries its poll's payload and its completion
goes back into the poll's handler, which checks that the slot or entry is
still in use and still the connection's (generation), and that no Close has
been submitted, before it resubmits; while it is armed the timeout is the
send's only operation in the kernel. A connection's sends go out one at a
time, so one counter per connection serves them; a forward write keeps its
own (`ForwardWriteState::wait_backoff`), and a close cancels its timeout as
it does its poll. Measured on Linux 7.2 in a 2 s pause by a half-closed peer
(`tests/half_close_copy_send.rs`): the `sendmsg`-based sends (coalesced,
recv-forward) got 15,386 and 13,469 `-EAGAIN` before, about 30 after; the
`send`-based ones (one pool slot, TLS, a forward write to a socket) got none
either way.
