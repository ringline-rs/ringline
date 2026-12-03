## feat(bench): two-host UDP echo, --sqpoll and --registered-region, disk latency tool

No change under ringline/src. `ringline/Cargo.toml`, the workspace requirement and `Cargo.lock` carry the version bump to 0.7.0-alpha.198.

### Why

These are the measurement tools that later comparisons of the completion backend build from their own commit. They land first so every arm of those comparisons, the baseline included, runs the same harness.

### What changes

- **ringline-benchmarks** (`src/protocols/udp_remote.rs`): `--udp-server` and `--udp-target` run the UDP echo server and client as separate processes, normally on two hosts. A TCP control listener beside the server (`--udp-control`) answers `cpu` with the server process's CPU time. The client samples it at both ends of each steady window, so each cell reports server CPU per operation and utilization over that window, plus throughput, latency percentiles and loss (`lost = sent - received`; a reply after the request's timeout counts as lost). A cell whose loss exceeds 0.1% is marked INVALID and the client exits 1. The client sets `max_connections(64)`; the comment there says why (see "Found while testing").
- **bench-server** (ringline-bench): `--sqpoll` (`--sqpoll-idle-ms`, `--sqpoll-cpu`) runs each worker's ring with SQPOLL. `--registered-region` (`--region-pages huge|base`, `--region-parts N`, `--msg-size`) answers each request with `--msg-size` bytes sent as guard parts from a buffer registered with `Runtime::register_region`, prints the fixed-buffer send probe's result, and at exit prints replies, the `send_fixed_buffer` counter and process CPU per GB sent. Existing invocations are unchanged; the flags are additive.
- **disk-latency** (new binary in ringline-bench): `--op direct-read|direct-write|nvme-read|nvme-write` at `--qd` operations in flight (one task each), `--block-size`, random offsets in `--offset`/`--span`; prints IOPS and latency percentiles (submit to completion) as JSON. Writes require `--allow-write`.
- **Specs**: `experiments/bench-harness-build.toml` (builds the binaries on an io_uring guest, compares ringline rlib function sizes against the base, smoke-tests `--sqpoll` and `--registered-region`), `experiments/udp-two-host.toml` (server guest on hv02, client guest on hv01), `experiments/disk-latency-hv02.toml` (hv02's spare 960 EVO by PCI role `960evo-1tb`, stopping write cells at a 64 GB SMART host-write budget). `experiments/nvme-smoke-hv02.toml` moves from the retired role `nvme` to `960evo-1tb`.

### Verification

- `cargo fmt --all -- --check`, `cargo clippy -p ringline-bench -p ringline-benchmarks --all-targets --locked -- -D warnings` (also with `--features force-mio`), `cargo nextest run -p ringline-bench -p ringline-benchmarks` (57 pass), on macOS (mio).
- Rack build (`bench-harness-build.toml`, Debian 13, Linux 6.12.116, rustc 1.100.0, io_uring backend): ringline rlib has 1900 functions at base and head, sizes identical. `--sqpoll` starts one `iou-sqp` thread and none without it. Smoke runs, 1 worker, 4 clients, 3 s on loopback:

  | server flags | msg size | ops/s | send_fixed_buffer |
  | --- | --- | --- | --- |
  | `--sqpoll --sqpoll-idle-ms 10` | 256 B | 15.8k | - |
  | `--registered-region` (huge pages; probe reports the region overcharged) | 16 KiB | 104.7k | 0 |
  | `--registered-region --region-pages base` | 16 KiB | 104.0k | 416,219 (= replies) |
  | `--registered-region --region-pages base --region-parts 2` | 16 KiB | 94.5k | 0 (the 6.12 probe does not enable multi-guard fixed sends) |

  These are single runs on loopback with client and server in one guest; they show the flags work, not performance.

- Two-host UDP (`experiments/udp-two-host.toml`, run 01a23890-7b15-713a-5f16-7adc7ee53999, binaries from 20917be4; later commits change comments and specs only): server guest on hv02 (8 workers), client guest on hv01, X710 LAG, Debian 13, Linux 6.12.116, io_uring on both ends. One run per cell, 5 s warmup, 20 s window. Server CPU is the server process's CPU time over the client's window, sampled through the control port; "cores" is that time divided by the window. All cells valid (loss at most 0.1%).

  | clients | size | ops/s | sent | lost | p50 | p99 | p99.9 | server CPU/op | server CPU (cores) |
  | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
  | 1 | 64 B | 7,200 | 144,006 | 0 | 135 us | 187 us | 266 us | 53.2 us | 0.39 |
  | 1 | 1400 B | 6,910 | 138,204 | 0 | 140 us | 193 us | 273 us | 52.8 us | 0.37 |
  | 16 | 64 B | 99,474 | 1,989,498 | 1 | 157 us | 237 us | 313 us | 31.0 us | 3.09 |
  | 16 | 1400 B | 91,384 | 1,827,687 | 1 | 172 us | 268 us | 338 us | 27.7 us | 2.53 |

  An earlier run, with binaries from 63d9a0a5 (before the client set `max_connections(64)`), failed the 16-client cells at launch on the RLIMIT_NOFILE gap described below.

- disk-latency (`experiments/disk-latency-hv02.toml`, run 01a238ef-3be0-7111-7bad-d95aff80d16d, binaries from 20917be4, spec at 55a6f23b, which lacks only e25c08f6's error-status check): hv02's spare Samsung 960 EVO 1TB passed through to a Debian 13 guest, Linux 6.12.116, io_uring. 4 KiB random offsets in the first 1 GiB, 2 s warmup, 10 s window, one run per cell. The drive reports a write-back cache with FUA; writes are not `--dsync`. SMART Data Units Written rose by 45,432 units (23.3 GB) over the run.

  | op | path | QD | IOPS | errors | p50 | p99 | p99.9 | max |
  | --- | --- | --- | --- | --- | --- | --- | --- | --- |
  | direct-read | /dev/nvme0n1 | 1 | 7,743 | 0 | 129 us | 168 us | 248 us | 747 us |
  | direct-read | /dev/nvme0n1 | 32 | 148,627 | 0 | 223 us | 346 us | 471 us | 895 us |
  | direct-write | /dev/nvme0n1 | 1 | 19,832 | 0 | 60 us | 95 us | 134 us | 1634 us |
  | direct-write | /dev/nvme0n1 | 32 | 206,090 | 0 | 166 us | 219 us | 330 us | 1913 us |
  | nvme-read | /dev/ng0n1 | 1 | 7,912 | 0 | 126 us | 163 us | 219 us | 1688 us |
  | nvme-read | /dev/ng0n1 | 32 | 160,724 | 0 | 202 us | 356 us | 439 us | 1013 us |
  | nvme-write | /dev/ng0n1 | 1 | 20,686 | 0 | 56 us | 91 us | 115 us | 1702 us |
  | nvme-write | /dev/ng0n1 | 32 | 228,374 | 0 | 142 us | 184 us | 276 us | 2635 us |

### Found while testing (not fixed here)

`ensure_nofile_limit` (`ringline/src/worker.rs`) raises RLIMIT_NOFILE to `max_connections + 8 * workers + 64`, while the io_uring fixed file table is `max_connections` plus one slot per UDP socket plus the fs, direct I/O and NVMe slots (`backend/uring/driver.rs`). With one worker, the default `max_connections` and fs on, a launch with more than 8 UDP sockets fails with EMFILE when the inherited soft limit is below the requirement. The first rack run of the UDP client hit this at 16 sockets. This PR works around it in the bench client; the launch check needs its own issue.

### Reviews

Two fresh-agent reviews on earlier heads (74986b0d, 3ac660ec; fixes in the history), then a fresh review of 20917be4 whose findings (disk-spec budget watcher, comment wording, the stale PCI role) are fixed in cf601046 and ca8f166e, and a re-review of those: merge. A fresh review of 09a32287 and 55a6f23b (the disk spec reads SMART through the NVMe admin ioctl, since the guest image has no nvme-cli): merge, with one finding (an NVMe error status read as a count of 0) applied as written in e25c08f6. The review is recorded for e25c08f603f772caf9195ed43c080c33b0f0e83b.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
