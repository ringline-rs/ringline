# Is zero-copy worth anything on a pipelining NIC connection?

- **Status:** open — experiment submitted, waiting on the rig
- **Span:** Dec 2026 · RINGLINE-163 · probe change, spec and report script in
  `experiments/zc-capture-probe.rs` / `experiments/zc-nic-fallback-ab.toml` /
  `experiments/zc-nic-fallback-report.py`, ringline at e9c98c60 ·
  SystemsLab context `01a2c275-db6c-70ea-e3cf-bb555508bc22`, experiment
  `01a2c276-5577-71cd-0f4c-15da30f0e912`
- **Doc:** autobahn `experiments/ringline-163-zc-nic-fallback-ab`

## Question

RINGLINE-156 (`2026-12-zc-nic-copied-cause.md`) found that on the two-guest
NIC rig at 16 KiB, about 70% of zero-copy notifications report
`IORING_NOTIF_USAGE_ZC_COPIED` when sends are pipelined as ringline does, and
the #842 fallback flagged every connection measured after 8–43 zero-copy
sends (257 on one). So with the default `zero_copy_copied_fallback(true)`,
every such connection soon sends copies. Does guarded-send throughput or CPU
per byte differ between the default (`on`) and `false` (`off`, zero-copy
kept), at 16384 and 65536 B?

## Prediction

Filed in the task and in the SystemsLab context description before the first
run: turning the fallback off is not better at 16 KiB — `off` throughput is
not higher and CPU per byte (probe-process CPU ns/GB, and whole-guest busy
CPU ns/GB from `/proc/stat`) is not lower than `on` by more than the noise
floor, because the kernel already reports about 70% of those sends copied
and each still costs a notification. The same at 64 KiB, with less
confidence. Refuted, per size, if `off` beats `on` on throughput or either
CPU metric by more than the floor.

## Method

`experiments/zc-capture-probe.rs` `send` mode (1 worker, 8 connections,
guard sends, up to 4 in flight per connection), extended with three optional
arguments: the fallback knob, a warmup, and the send-pool slot size. Over
the measured window (15 s runs, first 2 s left out) the probe prints one
WINDOW line: bytes sent, process CPU (`CLOCK_PROCESS_CPUTIME_ID`) and the
whole guest's `/proc/stat` cpu deltas. The slot is 66560 B (1024 slots) in
every arm, so one slot holds a whole message at both sizes — the flagged
fallback gathers a guard send only when one slot can take it.

Sink guest on hv02 (z1.c), sender on hv01 (z2.c), image debian-13-6.12, data
network over `bond0`, as RINGLINE-156; no capture runs. Loopback control in
the sending guest first (4 rounds at 16384: `on`, which copies from the
first notification on loopback, must beat `off` by more than the floor —
 #842 measured 2.7x+ for a send-only loopback bench), then 6 NIC rounds per
size, 4 runs per round alternating `on_a off off on_b` / `off on_a on_b off`.
Compared statistic: per-round mean(on_a,on_b) − mean(off,off), median and
range; floor = the largest per-round |on_a − on_b|. Per-run arm checks in
the spec's check step (`on`: `send_zc_copied=8`, gathers, zc stops by t=5;
`off`: no gathers; both: `send_zc_enomem=0`, sane window).

The copied-notification share in `off` is not recorded: ringline counts
`send_zc_copied` once per connection (with the fallback off too) and keeps
no per-notification counter, so the probe cannot read it without changing
ringline, which is out of scope here.

## Result

Pending — the experiment had not finished when this entry was opened. The
result claims (one per metric per size), the control verdict and the
recommendation for the owner land here and in the autobahn doc when it has.

## Reopen if

The rig, kernel (guests run 6.12), NIC or driver changes in a way that
changes the copied-report rate RINGLINE-156 measured (~70% at 16 KiB), or
ringline's send path changes what a flagged connection does with guard
sends.
