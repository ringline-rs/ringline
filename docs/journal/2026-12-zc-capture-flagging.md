# Does a packet capture make `IORING_SEND_ZC_REPORT_USAGE` report copies?

- **Status:** closed. The answer is below; the hardening choice it informs is the owner's, on RINGLINE-144.
- **Span:** Dec 2026 · RINGLINE-146 · probe and spec in `experiments/zc-capture-probe.rs` / `experiments/zc-capture-flagging.toml`, ringline at ef2b03f2 (#842 fallback) ·
  SystemsLab context `01a2bb24-3a01-70c3-549f-1dd283cc3f20`, experiment `01a2bb24-4780-715f-1491-1788c8bf0f78`
- **Doc:** autobahn `experiments/ringline-146-zc-capture-flagging` (per-run counts, method, result claims)

## Result

Two Debian 13 guests (Linux 6.12.116) on hv01 and hv02, data network over `bond0`.
Four runs per arm in ABBA order. In arm b, tcpdump ran in the sending guest from t=10 s to t=20 s.

- A raw `SEND_ZC` probe (blocking socket, one send in flight) reported no copied
  notifications in 4/4 runs without a capture. With a capture, 78,571 to 78,778 of
  about 237,000 notifications were copied (4/4 runs), and they were the
  notifications inside the capture window, to within the probe's 1 s tick
  resolution. A capture does make the kernel report NIC sends as copied, for as
  long as it runs.
- ringline's `send` mode flagged all 8 NIC connections (`ringline/pool`
  `send_zc_copied=8`) within about 10 ms of the start, in every run of **both**
  arms. The no-capture control failed, so this rig cannot show whether a capture
  flags ringline connections, because they were flagged before any capture began.
  Why ringline's NIC sends report copied when the raw probe's do not is open.
  The candidates are `MSG_DONTWAIT` sends that come back short (including the
  resubmits after an `-EAGAIN`; an `-EAGAIN`'d submission's own copied report is
  already discounted by `take_unsent_notif`), or coalescing into queued skbs,
  with several sends in flight. None has been measured.

On loopback the control reproduced RINGLINE-6: 8/8 connections flagged, and 126,730/126,730 raw notifications copied.
