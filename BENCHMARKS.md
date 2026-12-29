# Benchmarks

Point-in-time performance numbers for the ringline **server**, checked in so
future changes have a baseline to beat (or to flag a regression against).

**The ringline-vs-tokio comparison moved to the bakeoff repository**
(`brayniac/bakeoff`), which owns every runtime comparison: the TCP echo
comparison servers and the 2x2 matrix harness (bakeoff commit `49b48fe`), the
multi-protocol comparison clients (`12e629d`), and the cache-server comparison
(`0089c34`). ringline's own history of those comparisons — what the September
2026 grid found, the November 2026 rerun of its 512 x 256 B cell, and the June
2026 segcache run — is summarized below with ringline's numbers kept and the
comparison conclusions stated; the tokio-side tables and the comparison
harness live in bakeoff. `docs/journal/` keeps the full working records.

Two runs are recorded here, on different rigs and different workloads. Both
are two-machine (client and server on separate physical hosts); neither is
co-located.

| | workload | rig | date / commit |
|---|---|---|---|
| [TCP echo](#tcp-echo-two-machine-x710-40g) | TCP echo; one cell rerun Nov 2026 | VM guests on AMD Threadripper (Zen 1 server, Zen 2 client), X710 4x10G LAG | Sept 2026, `a685e16` (pre-0.7); 512 connections x 256 B rerun Nov 2026, `da8bf12c` |
| [Segcache](#segcache-cache-server-two-machine-aws-graviton4) | Segcache GET, read-heavy | AWS Graviton4 c8g | June 2026, `c77cfba` (0.1.3) |

### Read this first

**What the comparison found, before it moved.** In the September grid,
ringline was faster than the best tokio configuration in 13 of 16 cells, by
1.5–8.9%, and slower in three, by up to 10.3% (16 KiB, 64 connections).
Against tokio's *default* multi-thread runtime the lead was 27–71%; most of
that gap is the scheduler shape, not io_uring — a per-core tokio recovers the
bulk of it. A November rerun of the 512 connections x 256 B cell no longer
showed ringline ahead of tokio-uring at saturation (585,635 ops/s against
641,809; 21.21 µs of server CPU per operation against 19.94), while below
saturation the order reversed. `ConfigBuilder::defer_recv_arm` (#814, off by
default) closed the saturation gap in later runs (the merged variant's run
had no tokio-uring arm; an earlier variant beat tokio-uring directly in one
run). Re-running the comparison is
bakeoff's job now.

**Neither run measures a protocol server.** Echo is a byte pipe: no parsing,
no response building, no application work. Segcache is the closer proxy and
has not been re-run since June 2026.

---

## TCP echo (two-machine, X710 40G)

**Run:** September 2026, commit `a685e16`; the 512 x 256 B cell rerun in
November 2026 at `da8bf12c` (0.7.0-alpha.33).

### ringline configurations

| config | what it is | can a protocol use it? |
|---|---|---|
| `uring` | `run_direct_echo` — echo submitted from the completion handler, no task wakeup (removed; see Reproducing) | no, echo only |
| `uring-fwd` | `with_data` + `forward_recv_buf` — the ordinary read loop | **yes, this is the general path** |
| `rfwd` | `enable_recv_forward` + `forward_held` — byte pipe (removed; see Reproducing) | no, proxy only |
| `mio` | ringline's epoll fallback (the forward loop; `--echo-mode forward` to rerun) | yes |

### Test rig

| Item | Value |
|:-----|:------|
| Server | anvil VM guest (`z1.c`, 24 vCPU) on hv02, an AMD Threadripper 1950X (Zen 1) |
| Client | anvil VM guest (`z2.c`, 56 vCPU) on hv01, an AMD Threadripper 3970X (Zen 2) |
| Network | one Intel X710 per host, all four 10G ports passed through to the guest and bonded (802.3ad), through a switch |
| Server workers | 8 |
| Client threads | 16 |
| Load | closed loop, 20 s steady window after 5 s warmup; the November runs also offer fixed rates (open loop) |
| Reps | 3 per cell in September; 4 closed-loop and 3–4 open-loop in November; tables report the median |

The server and client are different CPU generations. hv01's X710 has trained
at PCIe 3.0 x8 (about 63 Gb/s) since a BIOS slot setting changed on 2026-09-06,
so the 40G bond, not PCIe, is the network limit. The 16 KiB cells, at about
22 Gb/s per direction, come closest to it; whether it limited them was not
measured. Neither run's logs record the bond state, so whether all four of
hv02's ports were up during either run is not known.

### Validity gates

Every arm was gated on **Little's law** — `connections = throughput x mean
latency` within 15% — plus a load floor and a funnel check on per-core CPU
concentration. In September, 426 of 432 arms passed; the rejections were tokio
arms at 2048 connections x 16 KiB, a corner that is systematically
unmeasurable on this rig. The gate is checked against the **mean**, not p50: a
closed-loop arm whose tail has taken over still has a healthy median, and that
is exactly the arm the gate exists to catch.

### Baseline — 512 connections, 256 B (November 2026)

Rerun at `da8bf12c` (0.7.0-alpha.33), on the rig above with Linux 6.12 guests
(`debian-13-6.12`). Closed loop, 4 interleaved reps per arm (SystemsLab run
`01a1bc9d`); every cell met Little's law within 1.1%. CPU is the server
guest's `user` + `system` time from rezolus `cpu_usage`, divided by the
client's operations. Median, with the range over the 4 reps:

| config | ops/s | ops/core-s | µs-CPU/op | syscalls/op |
|---|---:|---:|---:|---:|
| uring-fwd | 585,635 [570,350–595,573] | 47,147 | 21.21 [21.15–21.30] | **0.03** |
| mio | 584,108 [572,725–590,305] | 47,132 | 21.22 [21.13–21.23] | 2.01 |
| mio before #756 | 523,659 [508,326–535,347] | 44,706 | 22.37 [22.29–22.49] | 3.01 |

> RINGLINE-158: the ops/s in this table, and the per-operation figures
> divided by them, are closed-loop `bench-client` counts, which until
> 0.7.0-alpha.340 could be off by up to 255 operations per connection over
> the measured window, in either direction (warmup operations counted, and a
> connection still waiting at the end losing its last ones). Here that bound
> is 255 × 512 / (R × 20 s): 1.10% at 595,573 ops/s to 1.28% at 508,326. The
> closed-loop rows of runs `01a1c070` and `01a1c104` below (577,670 and
> 652,015 ops/s, and their µs-CPU/op) state no connection count or window;
> at this cell's 512 and 20 s the bound is 1.00–1.13%. The September grid's
> cells at 512 and 2048 connections ("Read this first") carry bounds of
> about 1–21%; see `docs/journal/2026-09-release-comparison-campaign.md`
> and `docs/splice-forward-design.md`. tokio-uring's 641,809 ops/s and
> 19.94 µs-CPU/op below, here and in "Read this first", are from the same
> rerun, at a bound of 255 × 512 / (641,809 × 20) = 1.02%. Not rerun.

The strongest tokio arm in that rerun (tokio-uring) did 641,809 ops/s at
19.94 µs-CPU/op; `tokio-pc` and default `tokio` cost 20.85 and 22.82. The full
comparison table is bakeoff's to re-run.

`uring` and `rfwd` have no row: ringline no longer has `run_direct_echo` or
`forward_held`. Run `01a1be78` measured both paths at #699's parent
(`6f85d94c`), where they still exist: direct echo at 20.72 µs/op, level with
that commit's forward path at 20.76, and receive-forward at 21.31. #699 made an
accepted plaintext connection receive into its accumulator; in the same run it
cost 0.47 µs/op on this path (21.23 against its parent's 20.76).

In September `uring-fwd` measured 20.95 µs/op, so by November it had become 1%
more expensive. #699 alone added 0.47 µs/op in run `01a1be78`, so other
changes offset about 0.2. Between the runs the guest image and the harness
changed; which of them moved the arms is not known.

**The closed-loop figure is a saturation effect.** ringline arms a
connection's receive in the same submission as the response it sends, so the
receive finds the socket empty. In the profile of perf run `01a1bee6` the
receive's samples fall under the perf symbols `__io_arm_poll_handler`,
`io_queue_async` and `__io_run_local_work`. Offered a fixed rate below
saturation, the cost per operation is higher but the ordering against
runtimes that submit their read later reverses (open-loop run `01a1bef1`,
3 reps; every cell delivered its offered rate):

| offered ops/s | uring-fwd µs-CPU/op |
|---:|---:|
| 200,000 | 34.17 [34.00–34.18] |
| 400,000 | 25.40 [25.23–25.46] |
| 550,000 (near saturation) | 22.21 [22.03–22.34] |

**`defer_recv_arm` removes the poll arm at saturation.** With
`ConfigBuilder::defer_recv_arm(true)` (#814), the receive for a connection
whose task is waiting for data is armed after the worker's next wait. Two runs
measured it, each running one binary (`52d6ad57` plus unmerged patches) with
and without the flag. In run `01a1c070` the patch deferred past every wait.
#814 merged a second variant, which arms before a wait that would block. Run
`01a1c104` measured both variants at 19.10 µs/op in closed loop, against 21.11
without the flag. Run `01a1c070` (earlier variant; 4 closed-loop reps and 3
reps per open-loop rate):

| load | uring-fwd µs-CPU/op | uring-fwd + defer (earlier variant) |
|---|---:|---:|
| closed loop | 21.30 [21.25–21.44] | **19.34** [19.31–19.42] |
| closed loop, ops/s | 577,670 | **652,015** |
| 400,000 offered | 25.37 [25.06–25.76] | 25.63 [25.38–26.12] |
| 550,000 offered | 22.06 [21.80–22.33] | 22.26 [22.13–22.32] |

In the closed-loop profiles of these runs the option cuts the perf symbol
`__io_run_local_work` from 15.8% to 0.7% of server samples (inclusive), and
`__io_arm_poll_handler` no longer appears. Below saturation the receive still
finds the socket empty: the 200,000 profiles in runs `01a1c0fb` and `01a1c104`
keep the poll arm and the task work. There the merged variant costs up to 2%
more CPU per operation, within the run-to-run range. In run `01a1c104` it
measured 34.47 µs/op against 33.77 without the flag at 200,000 offered, and
25.66 against 25.41 at 400,000. At 200,000 it also issued 0.96–0.99
syscalls/op against 0.81–0.85. The earlier variant's 200,000 range in that run
sits entirely above `uring-fwd`'s (34.21–35.39 against 33.35–34.10).

**Syscall count is not what separates the runtimes.** In the November rerun,
epoll-shaped arms issuing 2.01 syscalls per operation cost within 2% of
`uring-fwd`'s CPU per operation at 0.03 syscalls.

`mio` here includes #756, which ends a socket's read drain on a short read
instead of reading until `EAGAIN`. The row before it, built at #756's parent,
pays one more read per operation (3.01 syscalls) and 5.4% more CPU.

### Caveats specific to this run

- **Echo is a byte pipe.** It measures the I/O path with no parsing,
  allocation, or application work. `uring-fwd` is an upper bound on what a
  parsing server would see, not an estimate of it. The segcache section below
  is the closer proxy for a real server.
- **High-connection cells are directional**, not quotable: in September,
  Little's law errors reached 6–8% at 2048 connections even where they passed.
- **Do not measure server CPU from `/proc/stat`.** A worker blocked in
  io_uring's `submit_and_wait` is accounted as **iowait**, not idle. A sampler
  counting iowait as busy reads an idle io_uring server at 806% CPU, and the
  error biases against io_uring specifically, since epoll runtimes have no
  equivalent quirk. These figures come from rezolus `cpu_usage`, which has
  only `user`/`system` states.
- **Depends on a client-side fairness fix.** Before #392 the reference echo
  server read with `read_exact`, one syscall per message, while ringline read
  in bulk. Numbers from before that fix are not comparable to these.

### Reproducing

Build the server on the rack's build host, then run one arm per configuration
through SystemsLab anvil-vm jobs on two hosts with the X710 PFs passed through
(`ports = 4`, bonded, fixed `172.31.0.1/.2`).

Server: `bench-server --runtime ringline --workers 8 --echo-mode forward`. The
mio arm is a `--features force-mio` build. `--defer-recv-arm` turns on
`ConfigBuilder::defer_recv_arm`. The `uring` and `rfwd` arms cannot be rerun:
ringline has no `run_direct_echo` or `forward_held`. `--echo-mode` is
required: `copy` is a `with_data` + `send` loop and `forward` is `with_data` +
`forward_recv_buf`; `direct` and `recv-forward` are refused. From
0.7.0-alpha.5 an accepted plaintext connection receives into its accumulator
and `forward_recv_buf` sends the accumulator under a guard, so a rerun of
`--echo-mode forward` measures that path. From 0.7.0-alpha.141 `copy` and
`forward` register a `SendCompletion` per send, which bench-server drops; the
checked-in rows predate it. The September `uring-fwd` figure (20.95 µs/op)
measured the provided-buffer receive that #699 replaced. The tokio arms rerun
from bakeoff (`49b48fe` or later).

Client: `bench-client --clients <n> --msg-size <bytes> --threads 16 --warmup 5
--duration 20`.

---

## Segcache cache-server (two-machine, AWS Graviton4)

**Run:** June 2026, ringline 0.1.3 (commit `c77cfba`). Not re-run on the
current release.

This is the only workload here that parses a request and builds a response, so
it is the only one that says anything about ringline as a *protocol server*
rather than as a byte pipe — and it is eighteen months of development stale.
It also predates the harness fairness fix (#392) and compared against a single
tokio configuration, so the "which tokio?" caveat that reshaped the echo
section was never applied to it. Treat the ratios as indicative and the
absolutes as historical.

The run compared the **ringline server** against a **tokio server**, both
serving the same read-heavy cache workload: a real Segcache
(segment-structured TTL cache) answering rotating-key `GET`s. On a hit the
value is borrowed zero-copy from segment memory (`ValueRef`) and written to
the socket — ringline serves it through its send path. Client and server ran
on **separate physical instances**. What it found, at a load-appropriate
matched worker count: ringline delivered ~30% more throughput, ~25% lower p50
and 15–18% lower p99 at ~22% better CPU efficiency on 256 B and 1 KiB values;
at 4 KiB the workload is bandwidth-bound and throughput tied, with ringline
still ~14% cheaper in CPU with an 8% lower p99; at open-loop saturation both
runtimes hit the instance's network/PPS ceiling and tied. The comparison
server now lives in bakeoff.

### Test rig

| Item | Value |
|:-----|:------|
| Server | AWS EC2 `c8g.4xlarge` — 16 vCPU, Graviton4 (Neoverse-V2), aarch64 |
| Client | AWS EC2 `c8g.8xlarge` — 32 vCPU, Graviton4, aarch64 |
| Placement | Same AZ (`us-west-2b`), cluster placement group |
| Network | VPC-private ENA between the two instances (data plane); the SystemsLab control plane is out-of-band over Tailscale |
| OS / kernel | Debian 13 (trixie), Linux 6.12 |
| Rust | stable |
| Cache | Segcache, 16384 keys pre-populated, value size per row; GET-only |
| Server workers | per-core pinned; worker count noted per table |

### Methodology

- **Closed-loop** (throughput/latency/CPU tables): 128 connections (8 client
  processes × 16 connections), each connection issuing the next request on
  response. Reported throughput is the aggregate; latency percentiles are
  coordinated-omission-free service latency.
- **Server CPU** is measured on the server instance only (it runs alone): the
  `bench-server` process `utime+stime` from `/proc/<pid>/stat` over a 30 s steady
  window (warmup excluded). An **idle baseline** (server up, zero connections) is
  subtracted, so `cores busy` reflects load-attributable CPU. `ops/core` =
  achieved ops ÷ load-attributable cores busy. Idle baseline was ≤ 0.08 cores —
  the workers park when idle, so the loaded figure is real per-op work.
- **Open-loop** (saturation): 24 client processes at a high offered rate to find
  the throughput ceiling.
- The runtime was pinned one worker thread per core and **swept across worker
  counts**; the headline compares at the best (matched) worker count.

### ringline closed-loop baseline (4 workers, 128 connections)

| value | throughput (ops/s) | p50 | p99 | ops / server-core-s |
|------:|-------------------:|----:|----:|--------------------:|
| 256 B | 803,916 | 149 µs | 260 µs | 214,000 |
| 1 KiB | 772,533 | 158 µs | 268 µs | 207,000 |
| 4 KiB | 451,155 | 279 µs | 422 µs | 146,000 |

At 4 KiB the per-request bytes dominate and throughput is bandwidth-bound.

### Worker count: efficiency vs. throughput

A thread-per-core runtime wants its worker count matched to the offered
concurrency — **not** set to the full core count. Sweeping the ringline server's
workers at fixed 128-connection load (256 B):

| workers | throughput (ops/s) | ops / server-core-s | p50 | p99 |
|--------:|-------------------:|--------------------:|----:|----:|
| 4 | 825,518 | **221,000** | 146 µs | 249 µs |
| 8 | 928,976 | 157,000 | 138 µs | 218 µs |
| 16 | 982,153 | 127,000 | 136 µs | 202 µs |

More workers buy **more throughput** (982k at 16w, +19% over 4w) and slightly
lower latency, but at a **steep CPU cost** — efficiency falls from 221k to 127k
ops/core because the same 128 connections are spread thinner across more event
loops. For this load, 4 workers is the efficiency-optimal point; if you are
throughput-bound and CPU-rich, ringline scales further by adding workers.

At 4 KiB the throughput is flat across worker counts (~451k regardless) — the
workload is bandwidth-bound, so extra workers only erode efficiency.

### Peak throughput (open-loop saturation) — a network-bound tie

Driven open-loop at maximum offered rate (24 client processes, 16 server
workers), ringline converges on the instance's network/packet-per-second
ceiling: ~7.03 M ops/s at 256 B, ~1.79 M at 1 KiB, ~441 k at 4 KiB, ~109 k at
16 KiB. The server's event loop reports ~50% idle iterations at this point —
the **server is not the bottleneck**, the NIC/PPS ceiling is. Peak throughput
on this rig is a property of the network, not the runtime.

### Caveats (segcache run)

- **Single rig, aarch64 Graviton4.** Absolute numbers are specific to this
  instance pair; ratios should travel better than absolutes, but a different CPU
  or NIC will shift them.
- **GET-only, read-heavy.** This measures cache reads with zero-copy value
  serving. SET/mixed workloads and other protocols are not covered here.
- **Worker count matters.** Over-provisioning workers reduces CPU efficiency;
  size workers to your concurrency.
- **Large values are bandwidth-bound.** At ≥ 4 KiB and at open-loop saturation
  the bottleneck moves off the runtime onto network bandwidth / PPS.
- **Two real machines.** Client and server are separate EC2 instances in a
  cluster placement group; there is no shared-host or shared-switch incast
  artifact.

### Reproducing (segcache run)

The distributed runs are SystemsLab experiments against an EC2 Graviton pair
(`aws.server` / `aws.client` tags). These numbers were produced from a
benchmark branch written against 0.1.3. `bench-server --protocol segcache` and
the vendored Segcache (`vendor/README.md`) are on `main`, ported from that
branch without its `--direct-respond` path. The closed-loop cells run from
`experiments/segcache-ec2-pilot.toml`, which differs from the June setup in
having no cluster placement group and in not subtracting the idle CPU; its
first run is recorded in `experiments/segcache-ec2/README.md`.

The server is `bench-server --runtime ringline --protocol segcache
--cache-keys 16384 --workers <N> --msg-size <B>`. Closed-loop runs use a
closed-loop client (`bench-client ... --clients 16` without `--open`, 8
processes) plus a server-side `/proc/<pid>/stat` CPU sampler with an idle
baseline. The tokio comparison server is bakeoff's.

## Updating this file

Re-run the experiments above on an equivalent two-machine rig, re-derive the
ratios from the raw `ops_per_sec` / latency / CPU figures, and update the
tables. State the worker counts, whether load was sub-saturation, and how CPU
was attributed. Runtime comparisons run from bakeoff; this file keeps
ringline's own baselines.

Four traps this file has actually fallen into, each of which produced a
plausible wrong number that survived review:

1. **Comparing your best against their default.** ringline has had four ways
   to serve echo and tokio five; they differ by more than the runtimes do.
   Name the configuration on both sides or the number means nothing.
2. **Measuring CPU from `/proc/stat`.** iowait is not idle, and a worker parked
   in `submit_and_wait` is accounted to it — which biases against io_uring
   specifically. Use rezolus `cpu_usage`.
3. **Picking a statistic by habit.** `Mean` over a whole recording diluted
   syscall rates below the floor the protocol demands (0.83 reads/op for an
   echo server, which is impossible). `Max` over a rate window fixed that — and
   then over-reported a bursty allocation metric by 100x. Ask whether the
   quantity is sustained or bursty before choosing.
4. **Reporting a null from a setup that could not have produced a positive.**
   Three separate runs here came back flat because the baseline did not
   reproduce the defect, because nothing exercised the code under test, or
   because the bottleneck was the harness. Before believing a null, check the
   configuration could have shown the effect.

The gate script and per-arm rezolus recordings are the evidence for the current
tables; a re-run that cannot reproduce the gate results should be treated as a
rig problem before it is treated as a result.
