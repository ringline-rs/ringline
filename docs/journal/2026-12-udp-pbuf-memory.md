# UDP provided-ring memory, empty rings and fill under GRO

- **Status:** closed (measurement only; no code change). The decision it
  feeds, whether to withdraw or rescope
  [the `IOU_PBUF_RING_INC` entry](2026-09-incremental-buffer-consumption.md),
  was the owner's: rescope to UDP (RINGLINE-10, 2026-12-29).
- **Span:** 2026-12-28 · RINGLINE-151 · harness and spec in 511725e6
  (`experiments/ringline-151-udp-pbuf-bench.rs`,
  `experiments/ringline-151-udp-pbuf.toml`), run at c31a0cdb · SystemsLab
  context `01a2bdbd-6040-708f-6f02-3c168849a876`, experiment
  `01a2bdbd-ff2d-716b-a93c-2201c0077382`

## Goal

TCP and Unix connections no longer receive through a provided ring, so only
UDP does, one ring per socket. Before deciding what the INC entry is for,
measure whether today's one-buffer-per-completion UDP rings have a problem:
(a) the memory they hold, (b) how often one runs empty (`pool::BUFFER_RING_EMPTY`,
the `udp_awaiting_buffers` re-arm path), and (c) how much of each selected
buffer a completion uses.

Prediction, written into the context before the run: memory is large with
GRO-sized buffers, empty rings are rare at moderate rates, and waste is high
only for small datagrams on GRO-sized buffers. Refuted (INC worth a rescope)
if empty rings are frequent at realistic rates, or small-datagram waste is a
large multiple at socket counts that make the memory material.

## What happened

One ringline worker echoing on N loopback UDP sockets inside one anvil-vm
guest (debian-13-6.12, kernel 6.12.116, THP `always`), ring depth 128, buffers
66048 B with GRO and 2048 B without. Cells varied the datagram size (256 B, or
44 × 1400 B `UDP_SEGMENT` sends that loopback coalesces for a GRO socket),
socket count (1, 16, 64), and rate (20k/s, 100k/s, unpaced). 16 cells × 4
interleaved rounds; gS16 repeated as an A-vs-A pair; GRO off at 256 B as the
control. All 64 runs completed.

Measured (experiment `01a2bdbd-ff2d-716b-a93c-2201c0077382`, 4 runs per cell,
medians):

| | 256 B, GRO on | 256 B, GRO off (control) | 44 × 1400 B, GRO on |
|---|---|---|---|
| payload fill per completion (ignores the recvmsg header) | 0.39% (258×) | 12.5% (8×) | 93% (1.07×) |
| RSS growth, 16 / 64 sockets | 128.3 / 516.4 MiB | 4.4 / 16.3 MiB | 129.0 / 516.4 MiB |
| ring empty, 100k/s paced, 16 / 64 sockets | 0 / 0 per s | 0 / 0 per s | 0 / 0 per s |
| ring empty, unpaced, 16 sockets | 3817 per s, 7811 per 1M completions | 3836 per s, 7811 per 1M | 0 |

Segments per completion were 1.00 in every 256 B run, paced and unpaced
alike, and 44.00 in every GSO run, so GRO did not coalesce back-to-back
256 B datagrams and the fill figures stand as shown.

At 1 socket and 100k/s the ring ran empty 0 or 1 times per 10 s run, with GRO
on or off. The A-vs-A pair differed by 0.8 MiB in median RSS growth and not at
all in payload fill or empty-ring counts. The control behaved: waste 8×
(payload fill 12.5%), memory 29–32× below the GRO cells (32.25× by
configuration).

## Outcome

- The memory is real: configured ring bytes (8.06 MiB per GRO socket per
  worker) appear as resident memory even when each buffer takes 256 B. The
  cause is inferred, not measured: THP `always` backs the anonymous ring
  mapping with 2 MiB pages, so one write per buffer faults whole regions.
- Waste is the measured problem: small datagrams on GRO-sized buffers use
  0.39% of each buffer.
- Empty rings are not: 0 or 1 per 10 s run at paced rates. Unpaced, one per
  128 completions for 256 B datagrams at both buffer sizes (66048 B and
  2048 B), and none for 44 × 1400 B GSO flows.

The doc `experiments/ringline-151-udp-pbuf-memory` (autobahn) holds the
per-cell table, the result claims and the recommendation for RINGLINE-10:
rescope the INC entry to UDP with GRO small-datagram waste and ring residency
named as the problem, and weigh a shallower GRO ring and `MADV_NOHUGEPAGE` on
the ring mapping, both possible on the 6.8 floor, against INC.

## Lessons / open questions

- Loopback coalesces only `UDP_SEGMENT` sends for a GRO socket; datagrams sent
  one at a time arrive one per buffer, the worst case for fill.
- Open: whether a shallower GRO ring raises the empty-ring rate at realistic
  rates; whether THP explains the residency (an `AnonHugePages` or THP-off
  arm); more than one worker. Reopen with any of those, or with a real UDP
  workload's datagram sizes and rates.
