# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Removed

- The ringline-vs-tokio comparison arms of the unpublished benchmark tools
  moved to the bakeoff repository (`brayniac/bakeoff`): bench-server's
  `--runtime tokio` and `--runtime tokio-uring` arms (`--tokio-scheduler`,
  `--tokio-echo`, the `tokio-uring-arm` feature and segcache's tokio mode),
  bench-client's tokio client, the
  ringline-bench matrix binary's tokio cells, and ringline-benchmarks'
  multi-protocol comparison harness (tcp/udp/redis/memcache/http1/2/3/quic
  loopback matrix, its tokio/hyper/quinn peers and transports).
  `ringline-benchmarks` keeps the ringline-only two-host UDP echo
  (`--udp-server`/`--udp-target`/`--udp-control`), and `ringline-bench`
  keeps every ringline arm. The comparison experiment specs under
  `experiments/` went with them; BENCHMARKS.md now keeps ringline's own
  baselines and points at bakeoff for the comparisons.

### Added

- `ConfigBuilder::tcp_user_timeout(Duration)` sets `TCP_USER_TIMEOUT` on
  accepted TCP connections, so a connection whose peer stops reading, or
  stops acknowledging, ends with `ETIMEDOUT` once data has waited that
  long, and the sends queued on it and their `SendGuard`s are released.
  Off by default. The option is set on each TCP listener the runtime
  creates and accepted sockets take it from there, through the acceptor
  thread and merged accept; a `bind_fd` socket is left unchanged and the
  acceptor sets it on each connection instead. It also drops a peer that
  reads slowly, or pauses for longer than the timeout, while data waits for
  it. Unix-domain listeners and outbound connections are not affected.
  Linux-only, a no-op elsewhere.
- `ConfigBuilder::zero_copy_copied_fallback(bool)` (default `true`) turns
  off the fallback to copy sends on a connection whose zero-copy send the
  kernel reported copying (#842). With `false`, such a report changes
  nothing: guarded sends at or above `send_zc_threshold` keep going out
  zero-copy, `send_zc_threshold(0)` sends every guard zero-copy, and TLS
  runs keep following `tls_send_zc_threshold`. `ringline/pool`
  `send_zc_copied` counts the connections that reported a copy either way.
  `false` keeps zero-copy on a connection the kernel has reported, which
  can be a NIC connection as well as a loopback one, and is for measuring
  zero-copy where the kernel copies.
  Applies on io_uring and in a `ringline_uring_backend` build. ringline-bench's
  `bench-server` sets it with `--zc-copied-fallback on|off|auto`; `auto`, the
  default, is `false` with `--protocol segcache` and for the echo server with
  `--tls-send-zc-threshold` above 0, and `true` otherwise.

- bench-server `--zc-copied-fallback on|off|auto` chooses
  `ConfigBuilder::zero_copy_copied_fallback` for the ringline echo, segcache
  and proxy arms. `on` and `off` force it; `auto` (the default) turns it off
  with `--protocol segcache`, or for the echo server with
  `--tls-send-zc-threshold` above 0, and leaves it on otherwise, the proxy
  included. Each arm's ready line names the value it runs with.

- bench-server's `--echo-mode copy` and `--echo-mode forward` handlers
  resend a reply that `send` or `forward_recv_buf` refused for capacity (a
  full send pool or send slab, or a reply larger than the whole pool) with
  `send_admitted`, which waits for capacity, instead of dropping it and
  leaving a closed-loop client waiting forever (RINGLINE-149). At shutdown
  they print `echo_refused`, the replies refused and resent, and
  `echo_send_failed`, the sends that failed for any other reason (usually
  that the peer had gone) plus resends that failed. A run with a nonzero
  `echo_refused` did not send every reply with the call its mode names.
  `--send-slab-slots N` (default 512) sets `ConfigBuilder::send_slab_slots`
  for the echo server; the mio backend ignores it outside a
  `ringline_uring_backend` build.

- `ConfigBuilder::loop_diag(true)` logs on mio (the portable driver,
  including the `ringline_uring_backend` build) as well as on io_uring: each
  worker logs a `[ringline diag]` line with `iters`, `dead`,
  `completions_avg` and `tasks_avg`, and a `[ringline stall]` line with the
  io_uring fields, at `info` when it exits. Its wait buckets time the
  backend's wait call, which on `MioBackend` includes the system calls it
  makes for ready descriptors. Before, it logged nothing on mio.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), the worker
  counts `ringline/ring` `op=cqe_processed` (every completion reaped from
  the ring), `op=cqe_unknown_tag`, `op=push_retry_waits` (waits that start
  while a push or submit the ring refused is still owed, each at most 1 ms),
  `ringline/pool` `op=send_eagain`, and publishes what is owed in
  `ringline/ring/push_retries_pending`; once something has been owed for
  1 s, the worker logs one line at `warn`, as on io_uring. Some stay at
  zero there:
  `op=close_submit_failures`, since that build closes a connection by
  removing its socket from the ring's fixed file table and submits no
  `Close`; `op=recv_arm_failures`, since its
  backend queues a refused receive arm, hangup poll or hangup peek and
  pushes it again before the next enter; `op=shutdown_stale`, since it
  frees a connection's slot only after every shutdown on it has completed;
  and `ringline/cqe_by_tag`, since it has no
  operation tags.

- `ConfigBuilder::flush_interval_us` takes effect in the opt-in
  portable-driver build on io_uring: while the worker handles a batch of
  completions, it submits the queued sends and SQEs once the interval
  (default 100 µs) has passed, checked every 16 completions, as the
  io_uring driver does. Off at 0 and under `sqpoll`.

- `Capability::IoUringWorkers`: `ringline::supports(Capability::IoUringWorkers)`
  is true when the workers' I/O goes through io_uring on Linux, that is on
  the io_uring backend and in the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"`). It is false where the
  portable driver runs on mio itself (including `force-mio` builds on Linux)
  and on the Ringkern backend.
  Launch refuses a kernel older than 6.8, or a kernel setting or seccomp
  profile that refuses `io_uring_setup(2)`, with `Error::RingSetup`. After a
  successful launch, a thread with the privileges and seccomp filters the
  workers had at launch can set up rings of its own; on a kernel that charges
  rings to `RLIMIT_MEMLOCK`, such a ring needs room left in that limit. A
  caller that runs its own io_uring alongside the workers should test the
  capability in place of comparing `backend()` with `Backend::IoUring`,
  which does not cover the portable driver on io_uring.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), a plaintext
  `SendHalf::send` (and `Connection::send`, `ConnStream`'s `poll_write`, and
  the copy path of `forward_recv_buf`) copies into send-pool slots, as on the
  io_uring driver. It is refused with `Other` ("send copy pool exhausted")
  when the pool cannot admit the whole buffer, having queued nothing, and
  with `InvalidInput` when the buffer needs more slots than
  `ConfigBuilder::send_pool` provides (`poll_write` writes at most one slot,
  so it gets only `Other`). Use `send_backpressured` or `send_admitted` to
  wait for capacity, or raise `send_pool`. `MioBackend` builds keep a heap
  buffer per send.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+),
  `SendHalf::forward_recv_buf` of a reader's whole accumulator, called inside
  that connection's `with_data`, `with_data_result` or `try_with_data`
  closure, detaches the accumulator and sends it under a guard instead of
  copying it, as on the io_uring driver (copied into the send pool below
  `send_zc_threshold`, and encrypted on TLS). `ConfigBuilder::forward_hold_cap`
  now applies to those sends as on the io_uring driver: a connection holding
  that many send slab entries, while the worker's slab is over half used,
  stops receiving until they are released, and such a send is not refused at
  `zero_copy_hold_cap`. mio builds still copy, and the cap still applies there
  only to `forward_to_conn` sinks.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+),
  `RecvHalf::forward_to_conn` sends each chunk of at least
  `send_zc_threshold` bytes zero-copy, detached from the source's
  accumulator and held under a guard until the kernel releases it, as on the
  io_uring driver. Smaller chunks, and chunks for a sink at
  `zero_copy_hold_cap` or with the send slab full, are copied into the queued
  send, as before.

- On the portable driver (mio on macOS and Linux, and the opt-in
  `ringline_uring_backend` build on io_uring), `connect_unix` and (on Linux)
  `connect_unix_abstract` now work, reporting
  `PeerAddr::Unix(path)` for filesystem paths and `PeerAddr::Unix("")` for
  abstract names (and returning `Unsupported` on Hermit, which has no
  Unix-domain sockets). On Linux, a full Unix listener backlog (`-EAGAIN`) is
  retried with exponential backoff from 50 µs to 10 ms until the connect
  timeout expires, and resolves `WouldBlock` immediately when no timeout is
  set, matching the io_uring driver.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), NVMe passthrough
  (`open_nvme_device`, `close_nvme_device`, `nvme_lba_size`, `nvme_read`,
  `nvme_write`, and `nvme_flush`) executes on `UringBackend` through
  `IORING_OP_URING_CMD` (with `IORING_URING_CMD_FIXED` for buffers in
  registered memory regions, `NvmeStatus` decoding, cancel-on-drop, and
  exit-time draining), matching the io_uring driver. Added an NVMe integration
  test suite (`ringline/tests/nvme.rs`) that exercises `nvme_read`,
  `nvme_write`, `nvme_flush`, registered-region commands, and device close
  when pointed at an NVMe-generic character device via
  `RINGLINE_NVME_TEST_DEV` and skips cleanly otherwise.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), UDP sockets use
  multishot `RECVMSG` with per-socket provided buffer rings (preserving
  `UDP_GRO` segment boundaries and `MSG_TRUNC` dropping on both connected and
  unconnected sockets, zero-copy `with_datagram`, and `ENOBUFS` re-arm on
  replenish) and asynchronous datagram sends backed by the send copy pool (up
  to `ConfigBuilder::udp_send_slots` in flight per socket, `UDP_SEGMENT` GSO,
  connected-peer `ECONNREFUSED` single retry, `UdpSendHalf::send_ready`, and
  `UdpSendHalf::take_error`). `ringline::supports(Capability::UdpSendSlots)`
  and `ringline::supports(Capability::UdpRecvBufferRing)` now return `true` on
  this build, and launch includes per-socket UDP provided buffer rings in its
  `RLIMIT_MEMLOCK` calculation.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+),
  `process::Child::wait` waits on the child's pidfd via io_uring `PollAdd`
  (with best-effort cancel when `WaitFuture` is dropped), and filesystem
  metadata operations (`fs::open` / `fs::create`, `direct_io::open`,
  `fs::stat`, `fs::symlink_metadata`, `fs::rename`, `fs::remove`, `fs::mkdir`)
  plus `fs::fsync` / `direct_io::fsync` execute on `UringBackend` instead of
  the blocking disk-I/O thread pool, with in-flight fd-bearing completions
  reaped and closed before the ring drops on worker exit.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), TLS records are
  sealed into send-pool slots (with receive-path sealed output waiting for
  slots when the pool is full and `SendHalf::send_pool_held` counting held
  slots), and `ConfigBuilder::tls_send_zc_threshold`,
  `tls_send_zc_registered`, and `tls_send_zc_pool_huge_pages` send coalesced
  runs of two or more TLS ciphertext slots zero-copy (`SENDMSG_ZC`, naming the
  registered send pool when enabled and permitted by the fixed-buffer send
  probe) with `F_NOTIF` slot release, the half-pool zero-copy slot limit,
  `RLIMIT_MEMLOCK` accounting (including per-listener `bind_tls` configs),
  copying fallback on Unix-domain sockets, `zero_copy_hold_cap`, half-pool
  refusal, or `-ENOMEM`, and the `ringline/tls_zc_pool` and `ringline/ring`
  (`tls_send_zc`, `tls_send_zc_fixed`) counters, matching the io_uring driver.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), plaintext
  zero-copy sends (`SendHalf::send_parts`, `AsyncSendBuilder::build`,
  `AsyncSendBuilder::submit_batch`, `AsyncSendBuilder::submit_batch_admitted`,
  and `SendHalf::zero_copy_capped`) run on `UringBackend` using `SEND_ZC` /
  `SENDMSG_ZC` with `F_NOTIF` notification completions, holding each guard and
  copy-pool slot in `InFlightSendSlab` until its kernel notification lands
  while freeing the connection's send side on the operation completion.
  `ConfigBuilder::send_zc_threshold`, `send_slab_slots`, and
  `zero_copy_hold_cap`, `-ENOMEM` fallback to plain `send`s, Unix-domain plain
  `sendmsg` fallback, and the 1 s shutdown grace window before resetting peers
  that do not read match the io_uring driver.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), registered memory
  regions (`ConfigBuilder::registered_regions`, `Runtime::register_region`,
  `Runtime::unregister_region`), fixed-buffer sends from one registered region
  (`IORING_RECVSEND_FIXED_BUF`, `ConfigBuilder::fixed_buffer_sends`,
  `Runtime::fixed_buffer_sends`, `Runtime::region_fixed_buffer_sends`), and
  fixed-buffer file reads and writes (`READ_FIXED` / `WRITE_FIXED` for
  transfers up to `0x7fff_f000` bytes) are supported as on the io_uring driver.

- `SendHalf::set_max_pacing_rate(bytes_per_sec)` and
  `Connection::set_max_pacing_rate` cap the rate at which the kernel sends
  a TCP connection's data (`SO_MAX_PACING_RATE`, a 64-bit value in bytes
  per second; `u64::MAX` removes the cap). A server sending large replies
  can use it to keep one connection's bursts from overflowing a queue on
  the path. On io_uring the option is set on a descriptor installed for
  the fixed file, as `send_buffer_size` reads `SO_SNDBUF`. Linux only:
  elsewhere the future fails with `Unsupported`.

- The `ringline/send_admission` counters: bounded sends (`send_admitted`,
  `send_backpressured`) and pieces of split sends admitted; those that
  waited for send-pool slots;
  and the nanoseconds and slots they waited for; and a per-worker sample
  once a millisecond of the pool's slots in use and of the connections
  waiting for admission.

- The `contract-suite` feature, for backend test harnesses and outside
  semver, compiles the completion-backend contract suite into the library.
  On Hermit with `ringkern-backend`, the hidden
  `ringline::__contract::ringkern_tests()` returns the suite's functions on
  the Ringkern backend over loopback TCP, for an application to run inside a
  Ringkern guest whose kernel uses its loopback device and boots with
  `ip=127.0.0.1/8`. On other targets, and on Hermit without
  `ringkern-backend`, the feature adds no public item.

- `ConfigBuilder::tls_send_zc_threshold(bytes)` sends sealed TLS records
  zero-copy (`SENDMSG_ZC`) on io_uring when a run of two or more send-pool
  slots queued on a connection holds at least `bytes`, whichever sends the
  slots came from; a slot sent alone is always copied. Default 0, off. A
  zero-copy run holds its slots until the kernel's notification, after the
  peer has acknowledged the bytes, so more of the pool is in use at once. Unix-domain connections, connections at
  `zero_copy_hold_cap`, and runs the half-pool rule refuses
  keep the copying send.
  `ringline/ring` `op=tls_send_zc` counts the runs. No effect on mio.

- `ConfigBuilder::tls_send_zc_registered(bool)` registers each worker's
  send pool as a fixed buffer and sends the zero-copy TLS runs of
  `tls_send_zc_threshold` as a `SENDMSG_ZC` naming it, so the kernel does
  not look up and pin the pages on each send. Default false. A run names
  the pool only where the fixed-buffer send probe passes a fixed
  `SENDMSG_ZC` for it (Linux 6.15 and later); elsewhere runs are sent as
  without the setting: launch runs the probe first and, when it did not
  pass, turns the setting off with a `warn` line, and the pool is neither
  registered nor charged. Launch also turns it off, with a `warn` line,
  when `RLIMIT_MEMLOCK`'s hard limit has no room for the probe beside what
  the workers need at the default ring sizes. Otherwise the registration charges the whole pool
  (`count * slot_size`, rounded up to a page per worker, or to 2 MiB per
  worker with `tls_send_zc_pool_huge_pages`) to
  `RLIMIT_MEMLOCK`, which launch counts, and each worker logs one `info`
  line describing the pool. `ConfigBuilder::tls_send_zc_pool_huge_pages`
  maps that pool 2 MiB-aligned on transparent huge pages instead; fixed
  sends from it need a kernel with the fix to how they are charged
  (`docs/fixed-buffer-sends.md`). `ringline/ring` `op=tls_send_zc_fixed`
  counts the runs that named the pool. No effect on mio. bench-server
  takes `--tls-send-zc-registered on|off` and
  `--tls-send-zc-pool-pages base|huge`, and prints ringline's `info` and
  `warn` log lines to stderr.
- The TLS zero-copy runs of `tls_send_zc_threshold` are kept to half the
  send pool: a run goes out copying when the slots held by zero-copy runs,
  the run's own included, would exceed half the pool, so ciphertext queued
  behind a connection's send does not turn zero-copy off. No effect on
  mio. On EC2 (c8gn.8xlarge, Linux 7.3.4 patched for the huge-page socket
  memory charge, 4 MiB TLS replies, 32 connections a worker, 2048 slots, 4
  repetitions a cell) it sent 7.2 runs per request zero-copy, and
  zero-copy runs held about 450 slots at a check. The
  `ringline/tls_zc_pool` counters record the runs checked and refused and
  the slots held at each. bench-server takes `--send-pool-slots N`.

- On Linux, `RinglineBuilder::bind_unix_abstract(name)` adds a Unix-domain
  listener bound to an abstract name, and `connect_unix_abstract(name)`
  connects to one, with the same `timeout` builder as `connect_unix`.
  `name` is the bytes after the leading NUL, as std's
  `SocketAddr::from_abstract_name` takes it, with no trailing NUL added.
  An abstract listener has no file, so nothing is probed or removed;
  `Runtime::bound_addrs` reports `None` for it, as for a path listener. A
  connection from `connect_unix_abstract` reports `PeerAddr::Unix` with an
  empty path.

- `ringline::supports(Capability) -> bool` reports whether this build's
  backend has a feature, so a caller can choose a code path, or skip a
  test, by the feature it needs rather than by comparing `backend()`
  against a `Backend`. `Capability` is `#[non_exhaustive]` and has two
  variants: `UdpSendSlots` (UDP sends are copied into send slots and
  complete later; `PoolExhausted` means no slot is free, and a datagram
  longer than a send pool slot is refused with `Io(InvalidInput)`) and
  `UdpRecvBufferRing` (UDP receives land in a ring of `udp_recv_buffer`
  buffers; a datagram that does not fit in a buffer with its 144-byte
  receive header and address region (176 bytes with `udp_gro`) is
  dropped). Both are true on the io_uring backend and false on mio and on
  the portable driver over io_uring (below).

- An opt-in build, `RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8
  or later, runs the portable driver (the one the mio backend uses) on
  io_uring instead of mio. `backend()` returns `Backend::PortableIoUring`,
  which exists only in that build. Stream sockets, connects, waits for a
  datagram to arrive, and fs and direct I/O reads and writes go through the
  ring; datagram sends and receives are system calls on the socket, and
  opens, fsyncs and the other file operations stay on the disk-I/O thread
  pool. The launch checks the kernel floor and `RLIMIT_MEMLOCK` (for the
  ring) as the io_uring backend does. NVMe passthrough, zero-copy sends and
  provided-buffer UDP receives are not available in it. A ring setup the
  kernel refuses is reported as `Error::Io` carrying the same message, not
  `Error::RingSetup`. Without the cfg, the io_uring and mio builds behave as
  before.

- The `ringkern-backend` feature (implies `ringkern`; no effect off
  Hermit): on Hermit, runs the portable driver on Ringkern's ring2 kernel
  ring instead of mio, so TCP sockets, and reads and writes on the NVMe
  block device, complete on one ring per worker, and the worker waits
  in one `sys_ring2_enter` instead of `poll(2)`. `backend()` returns
  `Backend::Ringkern` (displayed as `ringkern`), which exists only in that
  build, and `supports()` reports neither UDP capability. UDP is not
  supported: a UDP bind fails at launch with `Unsupported`; build without
  the feature for UDP on Hermit. `Runtime::register_region` works in this
  build: it registers the region with each worker's ring, and a read or
  write on the block device from a buffer in the region transfers without
  the kernel driver's bounce buffer (a transfer at an address that is not
  4-byte aligned, or not inside the region, still takes the bounce buffer).
  Regions in `ConfigBuilder::registered_regions` are registered at launch;
  one the kernel refuses is logged and takes the bounce buffer. fsync stays
  on the disk-I/O pool. Ringkern allocates each ring's slots when it is set
  up: 7 per connection in `max_connections`, plus each enabled fs and
  direct I/O subsystem's commands in flight and two per file, up to
  262,144. A worker's memory therefore grows with `max_connections`; lower
  it on a small VM. Past 262,144, operations other than cancels wait in the
  backend in submission order for a slot, which one queued behind idle
  receives may never get. A build with the feature needs a Ringkern kernel built
  with its `ring2` and `nvme` features to link. Without the feature every
  build is unchanged.

- `UdpSendHalf::take_error` and `UdpSocket::take_error` return and clear a
  UDP socket's pending send error, as `std::net::UdpSocket::take_error`
  does. On io_uring it is the first error a send completed with since the
  last report (see Changed); on mio it is the socket's `SO_ERROR`, which
  the worker's receive on the socket usually takes first, so there it
  usually returns `Ok(None)`.

- The `ringkern` feature: on Hermit, positional reads and writes (file and
  direct I/O on the mio backend's disk-I/O pool) use the `sys_pread` and
  `sys_pwrite` calls of Ringkern, a Hermit fork, instead of a seek and a
  read or write under one process-wide lock, so the pool's threads run
  them in parallel. Files on file systems where Ringkern has no such calls
  (it returns `ENOSYS`) keep the locked path. A build with the feature
  needs a Ringkern kernel built with its `nvme` feature to link; without
  the feature, nothing changes. Reads and writes on a block device go
  instead to Ringkern's completion ring, submitted and reaped by the
  worker's event loop, so they are not limited by the pool's thread count;
  the ring's descriptor wakes the loop when completions wait. fsync stays
  on the pool, held behind the writes before it as on every other file.

- The mio backend builds for `x86_64-unknown-hermit` (Hermit unikernels), with
  `--features force-mio`. Building it needs a `[patch.crates-io]` entry for
  `linkme-impl` with Hermit support: stock `linkme` (used by `metriken`) has
  no Hermit `distributed_slice`. `linkme` requires
  `linkme-impl` at exactly its own version, so the locked `linkme` must
  match the patched `linkme-impl` (for example `cargo update -p linkme
  --precise 0.3.37`). TLS uses aws-lc-rs on Hermit as on every other
  target, and every Hermit build of ringline compiles AWS-LC's C sources:
  set `CC_x86_64_unknown_hermit` to clang, `AR_x86_64_unknown_hermit` to
  llvm-ar and `CFLAGS_x86_64_unknown_hermit` to `-nostdlibinc -isystem
  <newlib>/include -D__hermit__ -DOPENSSL_NO_SOCK -DOPENSSL_NO_TTY
  -DAWSLC_PLATFORM_DOES_NOT_FORK`, with newlib's headers from Hermit's C
  toolchain image (`tools/hermit-newlib.sh` fetches them). An application
  that links a Hermit image with AWS-LC must provide the 13 pthread
  functions AWS-LC calls (`pthread_once`, the mutex lock and unlock, the
  rwlock functions and the thread-specific key functions), link newlib's
  `libc.a` (the `hermit` crate's `libc` feature, with its `mman` feature),
  and run on a kernel that runs `.init_array`; on one that does not, TLS
  works but without the CPU's AES instructions. Without
  `-DAWSLC_PLATFORM_DOES_NOT_FORK` AWS-LC reseeds its random generator on
  every draw. On Hermit AWS-LC runs X25519 and ML-KEM in portable C:
  measured on Ringkern, a Hermit fork, with 4 interleaved boots a side, a
  full `X25519MLKEM768` handshake took about 1.68 times the worker CPU of an
  X25519-only handshake with rustls's *ring* provider, and about 1.44 times
  (1.53 without that define) that of *ring* with `libcrux-ml-kem` for
  ML-KEM. The list is in `ringline_tls_config`'s crate docs, "Hermit". The
  `libc` requirement is now 0.2.190, the first release with public `iovec`
  fields on Hermit. TCP and UDP listeners and connections work; on Hermit:
  - Hermit has no Unix-domain sockets: binding a Unix listener fails at
    `socket(2)`, and `connect_unix` returns `Unsupported`. Process spawn, kill
    and wait return `Unsupported`.
  - File and direct I/O work on files in Hermit's file systems. Hermit has no
    `pread` or `pwrite`, so each positional read or write seeks and then reads
    or writes under one process-wide lock. Positional reads and writes do
    not run in parallel, except, with the `ringkern` feature (above), on
    files whose file system has Ringkern's calls. `O_DSYNC` and `O_DIRECT`
    are not passed; `fs::rename` returns `ENOSYS`. Hermit's RAM file system
    ignores `O_TRUNC`, so `fs::create` on an existing file keeps its old
    bytes.
  - `SO_REUSEPORT` is not set, so a UDP address serves one worker. TCP
    listeners, accepted on one thread by the mio backend, take any worker
    count. `RLIMIT_NOFILE` is not checked or raised.
  - There are no signals: `signal::wait()` blocks forever, and
    `Runtime::wait_on_signal()` and `Runtime::next_signal()` return only for
    a task panic or a worker exit.
  - A stream registers `WRITABLE` only while a write waits for room, since
    mio's poll selector, which Hermit uses, reports a stream registered
    `WRITABLE` as writable after every read.
  - `RinglineBuilder::bind_fd` cannot check that the socket is a stream
    socket (Hermit has no `SO_TYPE`), so a datagram socket fails later.
- `ConfigBuilder::fixed_buffer_sends`, on by default (#841). On io_uring, a
  send whose parts are all guards in one registered region names the
  region's buffer with `IORING_RECVSEND_FIXED_BUF`: a send of one guard as
  `SEND_ZC`, a send of several as `SENDMSG_ZC`. The kernel then takes the
  pages from the registered buffer instead of looking up and pinning them on
  each send.
  - A probe of the running kernel decides, once per process. It runs at the
    first launch with `registered_regions`, the first
    `Runtime::register_region` or the first `Runtime::fixed_buffer_sends`,
    whichever comes first. The kernel must take the flag on the send's
    opcode (`SEND_ZC` from Linux 6.0, `SENDMSG_ZC` from 6.15). It must also
    charge such a send to the socket's send buffer by the bytes sent:
    some kernels without the fix to this accounting (6.6.13 among them,
    6.1 not; `docs/fixed-buffer-sends.md`) charge a send from a huge page
    by its offset in the page, which stalls the connection.
    On those kernels sends from a region keep using plain iovecs, unless the
    region is in base pages only: private anonymous memory advised
    `MADV_NOHUGEPAGE` before it was first touched, with no huge page in it,
    as `/proc/self/smaps` shows at registration, while no multi-page folio
    size below a PMD is set to `always`. Sends from such a region were
    charged correctly on every kernel the probe was run on, and use its
    buffer wherever the kernel takes the flag and the probe's base-page
    result is `Enabled`.
  - Each registration logs one line through the `log` crate saying whether
    the region's sends use its buffer, for which sends, and if not why (at
    `debug` when they do; when they do not, at `warn` for the first region
    of its kind and at `debug` after that). The probe sets the
    gauges `ringline/ring/fixed_buffer_sends` and
    `ringline/ring/fixed_buffer_sends_base_pages` (0 no fixed sends, 1 one
    guard, 2 one or several guards).
  - `Runtime::fixed_buffer_sends` returns the result for a region not in base
    pages only as a `FixedBufferSends`, and
    `Runtime::region_fixed_buffer_sends(id)` the result that applies to a
    registered region; `Enabled { multi_guard }` says whether sends of
    several guards use the buffer too.
    `ringline/ring` `op=send_fixed_buffer` counts the sends.
  - The probe maps 6 MiB, collapses a 2 MiB transparent huge page inside it,
    maps four base pages advised `MADV_NOHUGEPAGE`, and registers both on a
    ring of its own. Without a huge page its result for other regions is
    `Inconclusive` and the base-page result is still measured; without
    `RLIMIT_MEMLOCK` room for it both are `Inconclusive`, and fixed sends
    stay off.
  - Changed for existing callers, with the default config: each launch, until
    the probe has run, raises the process's soft `RLIMIT_MEMLOCK` when it is
    below what the workers need plus the probe's charge (2 MiB and four base
    pages, plus a small ring on a kernel that charges rings), to that sum if
    the hard limit
    allows, whether or not regions are registered.
    A guard-only send whose guards all name one region now holds the region's
    slot until it completes, including while it waits in the send queue.
    `Runtime::unregister_region` called before such a send is submitted makes
    it fail with `EFAULT` and closes the connection, so await those sends
    first, or turn the setting off.

- `Runtime::next_signal()`: waits for `SIGINT`, `SIGTERM`, a task panic or a
  worker stop, as `Runtime::wait_on_signal` does, and returns it without
  shutting the runtime down itself. The first task panic under
  `TaskPanicPolicy::Shutdown`, and each worker stop, is returned once. With
  `stop_accepting`, it lets a server wait for `SIGTERM`, stop accepting,
  finish its work and then call `shutdown`.
- `signal::install()`: installs the `SIGINT` and `SIGTERM` handlers now.
  Before they are installed, by this or by the first wait, either signal ends
  the process if its action is the default.
- `Runtime::stop_accepting(timeout)`: stops every listener accepting without
  shutting the workers down, and returns once each acceptor thread has exited
  and each running worker has taken the connections already placed in its
  accept channel (spawned their accept tasks, or closed them). The workers
  keep serving their connections until `Runtime::shutdown`. A listener from
  `bind_fd` keeps listening, so new connections wait in its backlog for the
  next process; a listener from `bind`, `bind_unix` or `bind_tls` is shut
  down with `SHUT_RD`. It returns `TimedOut` if an acceptor has not exited,
  or a worker has not taken its connections, within `timeout`, and
  `Deadlock` on a worker thread. After it, `ListenHandle` calls return an
  error.
- `RinglineBuilder::bind_fd`: a listener on a socket the caller made or
  received, such as one systemd passes in `LISTEN_FDS` or keeps in its fd
  store. It must be a bound, unconnected `SOCK_STREAM` socket in `AF_INET`,
  `AF_INET6` or `AF_UNIX`, and may already be listening. The runtime never
  calls `shutdown(SHUT_RD)` on it, so it keeps listening after
  `Runtime::shutdown` and connections wait in its backlog for the next
  process. The runtime sets close-on-exec, `O_NONBLOCK` and `SO_REUSEADDR`
  on the socket and calls `listen(2)` with `ConfigBuilder::backlog`. It works
  with `defer_listen()`. `launch()` refuses it under the `unstable-accept`
  feature's `AcceptMode::Merged` on io_uring. Each TCP connection accepted
  from it has `TCP_NODELAY` as `ConfigBuilder::tcp_nodelay` sets it, on or
  off, whatever the socket's own option; the runtime does not change that
  option on the socket.
- `SendAdmissionOrder` and `ConfigBuilder::send_admission_order`: the order in
  which each worker admits `send_admitted` and `send_backpressured` sends that
  wait for send-pool capacity. `Strict` admits only the oldest waiter.
  `Budget { slots }` (default 32) also admits a waiter that fits ahead of an
  older waiter on another connection that does not. A waiter passes only while
  the slots held by passed sends, with its own, are at most min(`slots`, pool
  slots - the head's need), and only when its connection has no send queued or
  in flight and its last send did not wait for room in the socket. Sends on
  one connection are admitted in order under either. `build()` refuses
  `Budget { slots: 0 }`.
- `AsyncSendBuilder::submit_batch_admitted`: a batch of `SendPart`s that
  waits in the worker's admission FIFO for its own send-pool cost, as
  `send_admitted` waits for a copied send's, and is submitted once admitted.
  On io_uring a plaintext batch with copy parts waits for one slot, a batch of
  guards alone joins no FIFO, and a TLS batch waits for the ciphertext bound
  of its length; on mio a batch waits for its length. A refusal is a
  `BatchRefused`, which returns every part, guards included, and converts to
  an `io::Error`; `BatchAdmission::into_parts` takes the parts back from a
  waiting batch, after a timeout for example. On a plaintext io_uring
  connection a full send slab, checked once the batch is admitted, is refused
  with `WouldBlock`. `submit_batch` is unchanged.
- `ConfigBuilder::zero_copy_hold_cap` (default 16): once a worker's send
  slab is over half used, a guarded send on a connection that holds that
  many slab entries is refused. A zero-copy send holds its entry until the
  peer has acknowledged the bytes, so before this cap peers that stopped
  reading could take every entry, and every zero-copy send on the worker
  failed. The cap does not prevent a full slab: with the defaults, 17
  connections whose peers do not read can still fill the 512 entries.
  `submit_batch_admitted` returns the parts with `WouldBlock`, so
  the caller can send their bytes as a copy; `submit_batch` and `build` fail
  with `Other` and drop the guards. Entries of coalesced copy
  sends and of `forward_recv_buf` count toward the cap; `forward_recv_buf`
  itself is not refused at it, and `forward_to_conn` copies a chunk whose
  sink is at the cap. A connection that sends many guarded batches now has
  the ones past the cap refused once the slab is over half used, even when
  that connection's own entries are what put it over half used.
  `SendHalf::zero_copy_capped` and
  `Connection::zero_copy_capped` report whether a guarded send would be
  refused now, so a caller of `submit_batch` or `build` can copy instead.
  ringline-redis's and ringline-memcache's guarded sets and `Client::flush`
  do: at the cap they send the bytes as one copy send. The guarded sets wait
  for send-pool capacity; `flush` fails with `Other` when the pool cannot take
  the copy now, or `InvalidInput` when it is wider than the whole pool.
  `usize::MAX` turns the cap off.
- `SendHalf::writable` and `Connection::writable`: wait until the socket
  reports room (`POLLOUT`), after the connection's queued sends have been
  handed to the kernel, without taking a send-pool slot. A server that sends
  a large reply in pieces awaits it before each piece, so a peer that stops
  reading holds no pool slots for the pieces it has not taken. The future
  borrows its half (or the whole `Connection`) mutably, so a task that reads
  while it waits splits the connection first. It has no bound of its own;
  wrap it in `ringline::timeout`.
- `SendHalf::send_buffer_size` and `Connection::send_buffer_size`: the
  socket's `SO_SNDBUF`, for sizing those pieces. On io_uring it is one round
  trip through the ring (`IORING_OP_FIXED_FD_INSTALL`). Worker exit closes
  the fd an install completion carries when no handler has read it.
- `SendCompletion` (`SendFuture` in 0.6) implements `Debug`, showing the
  connection the send targets and whether its result is known.
- `ringline::buf`: the buffer traits the disk reads and writes take by
  value (#825). `IoBuf` (a write's source) is implemented for `Vec<u8>`,
  `BytesMut`, `Bytes`, `AlignedBuf` and `AlignedBytes`; `IoBufMut` (a read's destination)
  for `Vec<u8>`, `BytesMut` and `AlignedBuf`. Both are `unsafe` to
  implement: an implementer promises the memory stays valid and in place
  while ringline holds the value, which lasts until the kernel completes the
  operation even when the future is dropped. `AlignedBuf` is a heap buffer
  at a chosen power-of-two alignment, and at least 4096 bytes
  (`buf::DIRECT_IO_ALIGN`), for direct I/O and NVMe. `AlignedBuf::freeze`
  turns it into an `AlignedBytes`, an immutable buffer whose clones share
  the allocation, so a caller can keep a handle to a write's source while
  the write is in flight. `Bytes::from` converts an `AlignedBytes` without
  copying. `try_into_mut` returns the `AlignedBuf` from the last handle.
  Both types implement `PartialEq`, `Eq` and `Hash` over their bytes.
  `IoBufAligned` marks a buffer whose start is a multiple of 4096 bytes;
  direct I/O reads and writes take only such buffers, such as `AlignedBuf`
  and `AlignedBytes`.
- `IoBuf::region`: a disk buffer whose memory is in a region registered
  with `Runtime::register_region` returns its `RegionId` (#841). On
  io_uring, fs and direct I/O reads and writes from it are then
  `IORING_OP_READ_FIXED` / `IORING_OP_WRITE_FIXED`, and NVMe commands set
  `IORING_URING_CMD_FIXED`, so a direct I/O or NVMe operation does not pin
  and unpin the buffer's pages. A buffered fs read or write pins nothing
  either way. A buffer whose range is not inside the region it names is
  refused with `InvalidInput`. The method defaults to
  `RegionId::UNREGISTERED`. The mio backend ignores it.
- `nvme_lba_size(device)` returns the namespace's logical block size, which
  `open_nvme_device` now reads with Identify Namespace.
- `SendHalf::send_admitted` and `Connection::send_admitted`, returning an
  `Admission`: a send that waits for send-pool capacity in the worker's FIFO,
  as `send_backpressured` does, and resolves when it is admitted and queued,
  with a `SendCompletion` that resolves when it settles. A timeout around
  `send_backpressured` also times the bytes queued ahead of it on the
  connection, so a server could close a peer that is reading slowly as if the
  pool had no room; `send_admitted` lets it bound the two waits separately.
  `send_backpressured` is now `send_admitted` followed by awaiting the
  `SendCompletion`, with no change in behaviour. Removing a waiter from the
  FIFO, on a timeout, a cancel or a connection's release, no longer searches
  it (`docs/send-admission-design.md`, section 2).
- `SendHalf::abort` and `Connection::abort` close a connection without draining
  its sends, for a peer that has stopped reading, where `close()` waits for it.
  Every send on the connection that has not resolved fails with
  `ConnectionAborted`: queued sends, sends waiting for send-pool capacity, and
  sends in flight. A send made after the abort fails the same way until the
  connection is released, a parked `with_data` resolves to 0, and
  `with_data_result` returns `ConnectionAborted`. The sends' send-pool slots and
  zero-copy buffers are released without waiting for the peer. No close_notify
  is sent, and a TCP peer on Linux reads `ECONNRESET`. On io_uring the socket is
  disconnected (`IORING_OP_CONNECT` to `AF_UNSPEC`) ahead of its `Close`, so
  before Linux 6.13 the zero-copy buffers come back even while other
  connections' requests hold the fixed file. On mio the socket is closed with
  `SO_LINGER {1, 0}`. The connection is also reset when the worker exits
  before the `Close` has run. The disconnect's completions count under the
  `disconnect` value of the `op` label on `ringline/cqe_by_tag`.
- io_uring: `ConfigBuilder::sqpoll_cpus(&[u32])` pins worker `i`'s SQPOLL
  thread to logical CPU `cpus[i]` (#834). Entries may repeat, so several SQ
  threads can share one CPU. With `sqpoll(true)`, `launch` fails with
  `Error::RingSetup`, on either backend, when the list's length is not the
  worker count.
  `ConfigBuilder::sqpoll_cpu(c)` pins worker `i`'s SQ thread to logical CPU
  `c + i`. Of the two, the last one called applies. When the kernel refuses a
  worker's SQ CPU with `EINVAL`, `launch` fails with an `Error::RingSetup`
  naming the worker and the CPU, instead of the generic `EINVAL` message
  about a missing setup flag. The kernel refuses a CPU at or beyond its
  CPU count or offline, and on recent kernels a CPU outside the process's
  cpuset (versions in `docs/worker-startup-errors-design.md`).
- On io_uring, when `RLIMIT_MEMLOCK`'s hard limit is too low for the
  workers' rings and `cq_entries` was left at its default, launch fits the
  rings to the limit instead of failing with `Error::ResourceLimit`. It halves
  `cq_entries` until the rings fit, down to 1024, and lowers `sq_entries` and
  `max_connections` left at their defaults in proportion (`cq / 16` and
  `cq * 16000 / 65536`), and logs one line at `warn` naming the sizes. At
  the 8 MiB systemd sets by default, four workers run at 32768 CQ entries,
  2048 SQ entries and 8000 connections each, where the defaults need about
  10 MiB. Sizes set on the builder are kept: a `cq_entries` set there is
  never lowered, and a `max_connections` or `sq_entries` the fitted CQ could
  not hold ends the fit, which fails as before. `Runtime::max_connections`,
  `Runtime::sq_entries` and `Runtime::cq_entries` report each worker's sizes.
- io_uring: three `ringline/ring` counters for completion queue overflow
  (#831): `cq_overflow`, reaps that found completions waiting in the kernel's
  overflow list; `cqe_dropped`, completions the kernel dropped, from its own
  count; and `cqe_dropped_reported`, enters that returned `EBADR`.
- `fs::symlink_metadata`, which returns the metadata of a symbolic link
  itself (`lstat`; on io_uring a statx with `AT_SYMLINK_NOFOLLOW`).
  `fs::stat` follows the link, as before, so `Metadata::is_symlink()` from it
  is always false; `symlink_metadata` is the only way to get `true` (#863).
- `ConfigBuilder::tls_handshake_timeout`, default 10 s, greater than zero and
  at most 60 s. A TLS connection whose handshake has not completed within it
  is closed: inbound, from its worker registering it; outbound, from the TCP
  connect completing, and the `connect(..).tls(..)` resolves `TimedOut`.
  Before, an inbound TLS connection whose peer sent nothing, or sent a
  warning-level close_notify before TLS 1.3 was negotiated, held its slot
  until the worker exited, because no task holds it before its handshake
  completes. An outbound `connect(..).tls(..)` to such a peer did not
  resolve. `metrics::conn::TLS_HANDSHAKE_TIMEOUT` (8,
  `op=tls_handshake_timeout` on `ringline/connections`) counts the closes.
  On io_uring the earliest handshake deadline bounds the worker's wait for
  I/O, so it is checked on time whatever `tick_timeout_us` is (#838).
  Send and recv paradigms audit L18
  (`docs/journal/2026-11-send-recv-paradigms-audit.md`).
- `ConfigBuilder::defer_recv_arm`, off by default. On io_uring, a plaintext
  connection's reader that parks has its receive armed after the worker's next
  wait, not in the same submission as the sends queued before it parked, so the
  receive more often finds the next request queued and completes inline instead
  of arming a poll. When the wait would block, the receives are armed before
  it; the ring is set up with `IORING_SETUP_TASKRUN_FLAG` to tell. Under
  `sqpoll`, which cannot use that flag, receives are always deferred and the
  worker does not block while one is queued. On a two-machine echo benchmark
  (Linux 6.12, 512 connections, 256-byte messages, 8 workers, 4 interleaved
  runs per arm) server CPU per operation fell from 21.11 to 19.10 µs in closed
  loop, and closed-loop throughput rose from 577-597k to 653-678k operations
  per second. At 200k and 400k operations per second offered, CPU per operation
  did not fall (200k: 33.77 µs off, 34.47 µs on; 400k: 25.41 off, 25.66 on;
  overlapping ranges), and syscalls per operation at 200k rose from 0.81-0.85
  to 0.96-0.99.
- The `unstable-accept` feature, off by default and outside semver. It holds
  `AcceptMode`, `ConfigBuilder::accept_mode` and
  `Runtime::set_worker_accepting`. Without it every connection is accepted by
  the acceptor thread and these items do not exist, so a caller of any of them
  must enable the feature. Across 5 runs per cell on Linux 6.12, merged mode
  did not reach the 10% connect-rate win the default would need: +0.8% without
  TLS, -5.9% with TLS (`docs/listeners-and-accept-design.md`, "Connect
  rate").
- `Signal::WorkerExited`: `Runtime::wait_on_signal` returns it, and shuts the
  runtime down, when a worker stops on a panic in the runtime or an error from
  its ring or poll. Before, nothing woke `wait_on_signal` for a stopped worker,
  under either `TaskPanicPolicy`.
- `ringline::join_all` polls any number of futures concurrently and returns
  their outputs in order, and `join_all_limited` runs at most a given number at
  a time (#532).
- The `ringline/pool` counter `standalone_tasks_exhausted` counts spawns refused
  because the standalone task slab was full. Before, a full slab showed only as
  an error from `spawn`, which is how a slot leak stayed hidden in #478. The
  error message names `standalone_task_capacity` (#481).
- `ringline::close_nvme_device` and `direct_io::close`. Before, only
  `DriverCtx` could close these handles. A close with commands in flight
  makes the handle stale at once, and on io_uring the last completion
  closes the file, so a queued operation cannot land in the next file
  opened in that slot. Until then the slot stays taken, so an open on a full
  table can fail.
- New crate `ringline-tls-config`, holding `TlsConfig`, `TlsClientConfig`,
  their builders and the `TlsVersion` and `CipherSuite` enums. ringline
  re-exports the types at their old paths and the crate as
  `ringline::tls_config`. `TlsConfig::builder()` takes a certificate chain
  and key, ALPN, `max_fragment_size` and the TLS versions;
  `TlsClientConfig::builder()` takes root certificates or trust anchors
  (for example `webpki_roots::TLS_SERVER_ROOTS`), ALPN, `max_fragment_size`
  and the TLS versions. Both select their crypto provider explicitly:
  aws-lc-rs with `X25519MLKEM768` preferred.
  `from_rustls`, `rustls_config` and `ringline::tls_config::rustls` wrap or
  expose a rustls config for what the builders do not cover, such as a
  custom verifier or client certificates. Design:
  `docs/rustls-quinn-forks-design.md`.
- `forward_to_conn` on `Connection` and `RecvHalf` forwards the
  next `len` received bytes to another connection on the same worker, on
  both backends. On io_uring it sends from the source's accumulator through
  the sink's send queue; on mio it copies the bytes into sends queued on the
  sink. A TLS sink is refused with `EPROTOTYPE`. On mio the source stops
  reading while the sink has `forward_hold_cap` sends queued. It resolves
  `Ok(n)` when `len` bytes are forwarded or the source's read half ends
  cleanly (a FIN, a TLS close_notify, or a close the handler requested), and
  `Err(ForwardError)` when the source fails, the sink fails, or the call
  is refused. A forward into a sink, or a bounded send waiting for send-pool
  capacity on it, fails as after `shutdown_write` when the runtime shuts the
  sink's write half after a failed send or receive.
  `ForwardError::forwarded()` is the count of bytes forwarded before the
  error and `error()` the `io::Error`; `From<ForwardError> for io::Error`
  lets `?` work in a function that returns `io::Result`.
- `metrics::conn::SHUTDOWN_FAILED` (5, `op=shutdown_failed` on
  `ringline/connections`): a `shutdown_write` whose `shutdown(SHUT_WR)` the
  socket refused, usually `ENOTCONN` on a socket already in `TCP_CLOSE`
  after a reset or a retransmission timeout.
- `yield_now()` wakes the calling task and returns `Pending` once, so a task
  that makes many `send` calls without awaiting anything lets the
  worker poll its other queued tasks and process I/O between batches. Callers
  had each written this future themselves. Tasks woken by I/O or timers
  processed during the yield are polled after the yielding task resumes, and
  the task can resume within the same loop iteration on both backends.
  `tests/ready_queue_fairness.rs` uses it.
- io_uring: a plaintext connection, accepted or from `connect` or
  `connect_unix`, receives into its own accumulator instead of the shared
  provided buffer ring: a one-shot `RECV` into the accumulator's free space,
  armed when a read parks. There is no option to turn it off; a TLS
  connection receives directly too (see Changed). `with_data`, `with_bytes`,
  `with_data_result` and `recv_ready` read it unchanged, without the copy
  from a provided buffer. An idle connection holds a buffer of
  `ConfigBuilder::recv_direct_region` bytes (default 32 KiB), or of
  `recv_accumulator_capacity` if that is larger and at most twice the
  region; a larger message borrows a buffer from a per-worker pool of up to
  `ConfigBuilder::recv_direct_pool_max` free bytes (default 16 MiB) and gives
  it back when nothing is buffered and no `Bytes` read from it is alive. A
  `ConnStream` read arms the receive the same way. `forward_to_conn` from
  such a connection sends each
  received chunk from the accumulator through the sink's send queue,
  zero-copy at or above `send_zc_threshold`. Counters in
  `ringline/recv_direct`. `Connection::is_recv_direct` (also on `ConnStream`
  and `RecvHalf`) tells whether a connection receives this way.
  - As a client, against Valkey and memcached with 1,000 connections (63 per
    worker), client CPU at a fixed rate was 1.8 to 6.8% lower than the ring
    at 4 KiB pipelined and larger values, and within 1% at 64 B and 4 KiB
    unpipelined. Against memcached with 16,000 connections (1,000 per
    worker) and no rate limit, client CPU per GET was 11% lower at 4 KiB
    depth 16 (two runs) and 12% lower at 64 KiB depth 1 (one run), and 2 to
    4% higher at 64 B depth 1.
  - As a RESP server with 8 workers and no rate limit, GET throughput and
    server CPU per request matched the ring within the run-to-run spread,
    and SET throughput was 6 to 13% higher. At 8,000 connections, GET p99 at
    depth 16 was higher (86 to 94 ms against 68 to 75 ms at 64 B) and
    resident memory was 0.3 to 0.6 GiB higher.
  - These runs were taken on builds without the `POLLRDHUP` poll each
    plaintext connection now arms; its cost is not measured. The server
    runs also predate the single-`sendmsg` multi-slot send. Both ringline
    arms send through the same path, so it is expected to affect them alike;
    this is not measured.
  - See `docs/recv-direct-design.md`.
- `direct_io::fsync` returns a future for an fsync of a direct I/O file.
  The fsync that `DriverCtx::direct_io_fsync` submitted had no future, so a
  task could not wait for it.
- `direct_io::DirectIoOpenOptions`, with `dsync`, passed to
  `direct_io::open_with`, and `fs::OpenFlags::DSYNC`. Both open with
  `O_DSYNC`, so each write completes only once its data is on stable storage
  (on Linux). On a Linux block device, a direct I/O file opened with `dsync`
  under io_uring has each write sent with FUA, and on a device without FUA
  the kernel flushes the device's cache after it. The mio backend's
  `pwrite(2)` is also followed by a cache flush through Linux 7.3, and from
  7.4 only on a device without FUA. Every write to an fs file opened with
  `DSYNC` is followed by a cache flush on both backends.
- `ringline-redis`, `ringline-memcache`: `Client::recv_ready` (and
  `BinaryClient::recv_ready`) sends buffered `fire_*` requests and returns a
  future that resolves when bytes of the next reply have arrived or the
  connection has finished receiving. The future does not borrow the client,
  so a caller can fire more requests while it waits, and call `recv` once it
  resolves. Returns `Error::NoPending` with nothing in flight. See
  `docs/send-while-receiving-design.md`, Option A.
- `Connection::recv_arrival` and `RecvHalf::recv_arrival` return a
  `RecvArrival`: when the first and the last byte consumed by the connection's
  most recent reader call arrived, as `first_ns()` and `last_ns()`:
  nanoseconds on the clock `std::time::Instant` reads (`CLOCK_MONOTONIC` on
  Linux and Hermit, `CLOCK_UPTIME_RAW` on macOS), as plain `u64`s that cannot
  be converted to an `Instant`. `ringline::monotonic_ns()` reads the same
  clock, so a duration from a start stamped with it is one subtraction. The
  reader calls are `with_data`, `with_data_result`, `with_bytes` and
  `try_with_data`. An arrival time is the time of the batch in which the
  worker handled the receive that delivered the byte: one pass over the reaped
  completions on io_uring, or over the readable sockets on mio. Each TCP
  connection keeps a log of arrival times against stream offsets, of at most
  1024 entries of 16 bytes. The `ringline/recv_arrival` metric group counts
  lookups outside the log and merges at the cap. The log is always on, at an
  estimated 1–3% of server CPU per request: in an A/B of a 64-byte echo server
  with an earlier version of the lookup, the median paired rise in server CPU
  per request was 1.3% to 3.0% in three of four closed-loop cells, at 4,096
  connections through lower throughput at about the same server CPU time. In
  the open-loop 4,096-connection cell, where that difference would have read
  as about +2%, it measured +0.2%. With the current lookup, paired runs at one
  cell gave a median of +0.4%, too spread to exclude 2.5%, and a profile
  attributes 0.3–0.4% of the server's samples to the log's own functions. On a
  generator-limited memcache client that reads every reply's times, recording
  arrivals in the log costs about 2.7% of the client's user instructions per
  response and 0.5% to 2.1% of its throughput in two runs. See
  `docs/recv-arrival-times-design.md`.
- `ringline-redis`, `ringline-memcache`, `ringline-ping`:
  `CommandResult::ttlb_ns`, the time from the operation's start to the
  arrival of the response's last byte.
- Two connection counters (`ringline/connections`, `op` label) count two ways
  an accepted connection can be closed before it reaches a handler:
  `accept_table_full` (the worker's connection table was full) and
  `accept_register_failed` (the worker could not register the socket). On
  Linux, a client that has already sent data sees these closes as a connection
  reset (#598). A third, `accept_queue_full`, counts the acceptor thread
  finding every worker's accept queue full and waiting for room (#658).

- `ConfigBuilder::iowq_max_workers` caps the threads in each worker's
  bounded io-wq pool. The kernel sizes that pool at
  `min(sq_entries, 4 × online CPUs)` per worker, and it runs the `shutdown`
  sent ahead of every io_uring connection close (#581) as well as
  regular-file I/O that would block. The default, 0, leaves the kernel's
  limit; a cap only lowers it. A cap at or below a worker's concurrent
  blocking file I/O delays its connection closes (#584).

- `TaskPanicPolicy` and `ConfigBuilder::task_panic_policy` choose what a task
  panic does. `Contain` (the default) catches it, drops the task and keeps the
  worker running, as before. `Shutdown` also shuts the runtime down as
  `Runtime::shutdown` does: the listeners stop accepting, every worker drains and
  exits, `Runtime::wait_on_signal` returns `Signal::TaskPanic`, and each
  worker that saw a panic returns the new `Error::TaskPanicked`. The policy
  covers connection tasks, standalone tasks, the `on_start` and `on_udp_bind`
  futures and the calls that build them, building the `on_accept` future,
  `on_tick`, `on_notify` and `spawn_blocking` closures; not
  `create_for_worker` (whose panic fails `launch()`) or a future's `Drop`
  during the shutdown drain. A task panic while `launch()` is still setting up
  its listeners fails `launch()` with `Error::TaskPanicked`. `JoinError` says
  whether a task panicked or was cancelled and carries the panic payload, so
  a caller can re-raise it; it converts into `io::Error` (#547).

- `Runtime::bound_udp_addr` / `bound_udp_addrs` report the address each UDP
  bind is bound to, with a zero port resolved, as `bound_addr` /
  `bound_addrs` already do for TCP listeners. `bound_udp_addrs` returns
  `Vec<Option<SocketAddr>>`: a connected zero-port bind gives each worker its
  own port and reports `None`.

- `RinglineBuilder::defer_listen` binds a listener without listening on it, and
  `begin_listening` / `begin_listening_all` start it from code on a worker;
  `ListenHandle` (from `Runtime::listen_handle`) does the same from any
  thread; it is `Clone`, and dropping it does not shut the runtime down. The first call opens the listener for every worker. The port is
  reserved while the gate is closed, against sockets that do not set
  `SO_REUSEADDR`, but the kernel does not complete
  handshakes, so a TCP readiness probe fails while the server is warming up
  instead of passing against a socket nothing will service. On Linux the peer is
  refused with `ECONNREFUSED`; on macOS and the BSDs the SYN is dropped and the
  peer times out. The gate is per listener, keyed by `ListenerId`, so a health
  port can serve while a data port is held back (#534).

  ```rust
  RinglineBuilder::new(config)
      .bind(health_addr)          // serving when launch returns
      .bind(data_addr)
      .defer_listen()             // held until begin_listening
      .launch::<Handler>()?;
  ```

  With `unstable-accept`, not supported with `AcceptMode::Merged` on the io_uring
  backend, where
  `launch()` refuses the combination. On the mio backend `Merged` already runs
  as `Pool`, so the deferral applies there.

- `ListenerId::from_index` is public. Ids follow `bind()` call order, so a
  listener can be named before any connection has arrived.
- `metrics::recv_ring::BYTES_COPIED` counts bytes copied into receive
  storage (the accumulator and queued TLS plaintext) on both backends.
- `metrics::CQE_BY_TAG`: completions processed, split by `OpTag`, with
  `metrics::cqe_tag::COUNT` sizing the group. The slot index is the tag's
  discriminant, and `CQE_BY_TAG` plus `ring::CQE_UNKNOWN_TAG` partition
  `ring::CQE_PROCESSED` exactly, so the split is arithmetic rather than a
  sample. `ring/cqe_processed` on its own is a single total, and questions
  about per-operation cost reduce to *which* completions: a 64-byte echo
  costs ~0.81 completions per operation at 4 workers and ~1.70 at 8, against
  a ceiling of one recv plus one send, and that total is equally consistent
  with recv batching, send coalescing, or both. The split answers it — both
  halves move together, because the forward path returns each received
  buffer as one send, so a buffer holding *k* pipelined requests costs one
  recv completion and one send completion. A slot whose discriminant no tag
  uses is never registered; a metrics dump reports it as `idxN` at zero
  rather than omitting it (#486).
- `Connection::with_data_result`: like `with_data`, but resolves to
  `io::Result<usize>` so a handler can tell a clean peer close (`Ok(0)`)
  from a transport failure (`Err(e)`, e.g. `ConnectionReset` after an RST).
  Buffered bytes are delivered before the error, and the error is reported
  once. `with_data` is unchanged and still reports `0` for both. First PR of
  the series that lands #318 (design:
  `docs/backpressured-sends-series-design.md`).
- `SendHalf::send_backpressured` and `BackpressuredSend`: a send that waits
  for send-pool capacity instead of failing when the pool is full. Under
  `SendAdmissionOrder::Strict` admission is first come first served per
  worker, so a large message cannot be starved by a stream of small ones.
  Nothing is submitted until the future is polled, so dropping one you never
  awaited does nothing; dropping a parked one hands the queue to the next
  waiter. `send` is unchanged and still fails fast — use it when a full pool
  means you would rather shed the message than wait. On a TLS connection
  admission is sized by the *ciphertext* bound. Final PR of the series that
  lands #318.

  A bounded send (`send_backpressured`, `send_admitted`) whose send-pool
  cost is more than the pool's slots, or more than both a quarter of them
  and 32 slots, is admitted in pieces of at most a sixteenth of the pool's
  slots, and at least one slot, each taking a new place at the back of the
  worker's admission queue. A message larger than the whole pool is sent
  this way. While such a send is between pieces, a non-waiting send on its
  connection (`send`, `send_parts`, `forward_recv_buf`, `ConnStream`
  writes, `forward_to_conn` into it) is refused with `ErrorKind::Other`, a
  guard-only `send_parts` included, and a second bounded send or
  `submit_batch_admitted` waits behind the rest of the pieces. On a
  plaintext io_uring connection a guard-only `submit_batch_admitted`
  waiting there waits for one slot if it is below `send_zc_threshold` and
  fits a slot, since it is gathered into that slot once admitted. If the
  send stops between pieces (its future dropped, or a piece failed or
  refused), the connection's write half is shut: the pieces already queued
  go out, then a FIN. A close between pieces (`close`, or dropping the
  connection's last half) does the same, and on TLS sends no close_notify,
  so the peer sees the message truncated. Every later send on the
  connection then fails with `BrokenPipe` and the message `write half
  shut: a split send stopped after N of M bytes`, on both backends, except
  after an explicit `close()` or the connection task's return, where it
  fails with `NotConnected` (RINGLINE-223, RINGLINE-226).
  `shutdown_write` or `abort` between pieces makes later sends fail with
  `EPIPE` or `ConnectionAborted`, as at any other time. `send_admitted`
  resolves once the last piece is queued. A timeout or `select!` that
  drops a split send between pieces shuts the write half; check for such a
  drop if the connection is reused afterwards.

### Performance

- A wake from a thread other than its worker's no longer reads a global
  `RwLock<HashMap>` or clones an `Arc` to find the worker's inbox: inboxes
  sit in a table indexed by worker id, found with two atomic loads. An inbox
  is under 100 bytes, kept for the life of the process after its worker
  exits, because a waker can outlive its worker; the worker's wake handle
  is still released when it exits. A wake for an exited worker is still
  dropped. Measured on an 8-core AMD Threadripper 3970X guest over 8 runs
  a side: with threads waking one worker in a tight loop, where most wakes
  find one already pending, the mean time per wake fell from 152 to 48 ns
  with one thread and from 1094 to 503 ns with four. When each wake waits
  for the task to be polled, the mean wake call fell from 843 to 789 ns
  with one thread and from 770 to 628 ns with four; the p99 of the wake
  call and of the round trip did not change by more than run-to-run
  noise, and the mean round trip fell from 2.19 to 1.81 µs with one thread
  and rose from 2.70 to 2.96 µs with four, two of them on another L3 cache
  from the worker (`experiments/ringline-153-wake-slab-ab.toml`).

- On io_uring, connects with a timeout waiting to be pushed again (a full
  Unix listener backlog, or a push the ring refused) no longer cost the
  worker time in proportion to their number. Each `EAGAIN`, each wait and
  each loop iteration used to scan all of them: with 4,096 such connects on
  one worker, a round of their `EAGAIN` completions took about 2–3 ms of
  CPU, and with 16,384 more than the 10 ms between retries. A connect whose
  `ConnectFuture` is dropped while it waits for its next push now closes
  when that push is due, at most 10 ms later, instead of on the next loop
  iteration; one dropped after a retry was submitted closes when the
  connect completes or times out, as a connect that needed no retry does.
- `Runtime::register_region` with `ConfigBuilder::fixed_buffer_sends` on
  (the default) no longer reads all of `/proc/self/smaps` for every region.
  The kernel builds that file by walking the page tables of every mapping
  (about 13.5 ms per GiB mapped), so registering one large mapping in pieces
  took time quadratic in its size: 31.5 s for 50 GiB in 1 GiB regions, against
  0.91 s with the setting off. The read is now kept, and a region is decided
  from it when each mapping that holds the region already holds a region
  registered since the last `unregister_region` and `/proc/self/maps` shows
  the mapping unchanged, the kernel shows each such mapping with the same
  `MADV_NOHUGEPAGE` advice as the read did (`madvise(MADV_COLLAPSE)` over one
  page, which collapses nothing), and a `PAGEMAP_SCAN` (about 1 ms per GiB)
  agrees with the read: no huge page in the region's part of a mapping the
  read showed without any, or still one in a mapping it showed with some. A
  region is
  decided from the kept read as in base pages only if that scan finds no
  huge page; huge pages put since the read into another part of its mapping
  are not checked. smaps is read again after `MADV_HUGEPAGE` or
  `MADV_NOHUGEPAGE` over the whole of a mapping part of which is
  registered, and where a check cannot be
  made (a kernel without `MADV_COLLAPSE` or `PAGEMAP_SCAN`,
  `PR_SET_THP_DISABLE`, a mapping holding no whole PMD-aligned block). Each
  runtime keeps its own read. A layout that registers many separate mappings
  still reads smaps in full for each mapping's first
  region. The fixed-buffer send probe reads smaps once instead of twice.

- io_uring (and the portable driver in a `ringline_uring_backend` build):
  every zero-copy send asks the kernel to report whether it sent from the
  send's pages (`IORING_SEND_ZC_REPORT_USAGE`). On loopback the kernel copies
  the data, and the send still pins pages and costs a notification. Once a
  send on a connection that sent bytes gets a notification reporting a copy
  (`IORING_NOTIF_USAGE_ZC_COPIED`), that connection's guarded sends that fit
  one send-pool slot are copied into a slot as if they were below
  `send_zc_threshold`, whatever the threshold, for the rest of the
  connection. A send wider than a slot, or one that finds the pool empty,
  still goes out zero-copy. The connection's TLS ciphertext runs go out as
  copying `sendmsg`s. A submission that sent nothing (`-EAGAIN`) also reports
  a copy, and is not counted. The new `ringline/pool` counter
  `send_zc_copied` counts connections that fell back;
  `ConfigBuilder::zero_copy_copied_fallback(false)` turns the fallback off
  (see Added). On loopback, one worker
  sending guard sends with 16 in flight sent 5.1–5.2× the bytes per second
  at 4 KiB, 2.7× at 16 KiB and 1.7–1.8× at 64 KiB, all with
  `send_pool(256, 65536)` (at the default 16448-byte slot a 64 KiB send
  does not fit and stays zero-copy). The
  worker was saturated in both arms (6 interleaved rounds on each of Linux
  6.12 and 7.3; the two zero-copy arms of a round differed by at most 6.4%;
  `experiments/zc-loopback-ab.toml`, #842). That comparison did not cover
  sends across a NIC.

- On Linux, a TCP listener the runtime creates (`bind`, `bind_tls`, and
  merged accept mode's sockets) has `TCP_NODELAY` set once, before
  `listen(2)`, when `ConfigBuilder::tcp_nodelay` is on (the default), and
  accepted connections take it from the listener. The acceptor thread and
  merged accept no longer call `setsockopt(TCP_NODELAY)` for each accepted
  connection, and the portable driver no longer sets it a second time when it
  registers one. Accepted connections have the same `TCP_NODELAY` value as
  before. Each connection accepted from a `bind_fd` socket still has the
  option set, and so does each one on macOS and Hermit when `tcp_nodelay` is
  on. The effect on connect rate has not been measured.

- mio (the portable driver, including the `ringline_uring_backend` build):
  a completed send operation's queued sends are settled in one pass, and a
  send of one queued entry is held without the entry and iovec vectors. In
  the opt-in portable-driver build on io_uring, the send-pool slots of a
  completed send are released in the same pass; a plaintext send no longer
  looks up the connection's peer address and `AF_UNIX` flag, which only the TLS
  zero-copy path reads; a plaintext send that fits one send-pool slot is copied
  without a reservation; and the backend sends a copying one-slice send without
  its per-send state unless the send does not write all its bytes at once,
  resets that state in place when a send has used it, and finishes a receive
  that read bytes or a send that wrote all of its bytes without the general
  completion dispatch. Behaviour is unchanged; instructions per operation were
  not measured.

- mio (the portable driver, including the `ringline_uring_backend` build):
  the driver reuses the entry and iovec vectors of completed send operations,
  so an operation of up to 64 queued sends normally allocates neither; a
  larger one still allocates both. In the opt-in portable-driver build on
  io_uring (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), the
  backend also reuses the state it keeps for each send operation, so a
  single-buffer plaintext `send` there, which made four heap allocations,
  makes none in steady state. On `MioBackend`, receive and send completions
  no longer go through a temporary `Vec` per readiness pass, and a plaintext
  `send` still copies its bytes into a `Vec` the connection's queue owns.
  Throughput and latency were not measured.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), a worker submits
  queued sends and flushes the ring partway through a pass over its ready
  tasks: before polling the next task, each time the tasks polled since the
  pass began or since the last such submit have sealed 64 KiB of TLS records
  into send-pool slots, instead of waiting for the next `wait` after the pass.
  `ringline/ring` `op=submit_mid_pass` counts these submits, matching the
  io_uring driver.

- io_uring: a worker submits the ring partway through a pass over its ready
  tasks: before polling the next task, each time the tasks polled since the
  pass began or since the last such submit have sealed 64 KiB of TLS
  records, instead of only after the last task. `ringline/ring`
  `op=submit_mid_pass` counts these submits.
  Measured on a cache server with TLS replies, 4 workers and 128 connections:
  5.7% fewer cycles per request at 64 KiB replies (requests per second
  +5.3%, within run-to-run spread), and 1.5% fewer cycles per request and
  1.3% more requests per second at 1 MiB. No change at 256 B or 4 KiB.

- mio: a TLS connection's ciphertext is received by the mio backend directly
  into the TLS engine's buffer, through the same receive operations as a
  plaintext connection, instead of being read into an 8 KiB per-worker
  buffer and copied from there. With the default unbuffered engine a
  received byte is copied once instead of twice; with `tls-buffered`, three
  times, as before. A read takes up to `recv_direct_region` (32 KiB by
  default) of ciphertext where it took 8 KiB. A TLS connection still reads
  what arrives whether or not a task reads it.

- io_uring: after a direct receive on a TCP connection returns bytes and
  leaves the socket empty (no `IORING_CQE_F_SOCK_NONEMPTY`), the next
  receive is armed with `IORING_RECVSEND_POLL_FIRST`, which skips a receive
  attempt that would find the socket empty (#840). In a one-worker echo at
  depth 1 over loopback on Linux 6.12, server CPU per byte fell 1.9% at
  64-byte messages and 1.2% at 16 KiB. `ringline/recv_direct` `op=poll_first`
  counts these receives.

- `ringline-memcache`: `memcache-proto` 0.0.6 finds the end of each ASCII
  response line with `memchr` for the first `\n` instead of
  `memchr::memmem::find`, which builds a searcher for each buffer of 64 bytes
  or more. Finding each line end while walking a pipelined buffer of GET hits
  and STORED replies took 4.05 ns per line instead of 16.4 on an AMD Ryzen 7
  7840HS (Zen 4) and 9.86 instead of 12.06 on AWS Graviton4.

- `ringline-redis`: on mio, the GET reply drain behind `Client::recv_meta`
  reads the accumulator through `with_data` instead of `with_bytes`, which
  detached the accumulator as a `Bytes` and cloned and dropped it, several
  atomic refcount operations per GET reply. No mio run has measured it.

### Changed

- io_uring rings, on the io_uring driver and on the portable driver in a
  `ringline_uring_backend` build, are set up with `IORING_SETUP_SUBMIT_ALL`.
  Without it the kernel stopped a submit at a request that failed while it
  was submitted, such as an `fs` operation on an empty path or one longer
  than `PATH_MAX`, and the requests queued behind it (sends, receive arms,
  close chains, file I/O) waited for the next enter, which the worker
  counted as a refused submit (`ringline/ring/push_retries_pending`,
  `op=push_retry_waits`). Each such request still completes with its error; the requests behind it are
  now submitted in the same enter (RINGLINE-196).

- bench-server `--registered-region` now leaves the copied-report fallback
  on by default (`--zc-copied-fallback auto`), as the library does; it used
  to turn it off. Over loopback, where the kernel reports copying every
  zero-copy send, region-mode echo throughput is therefore not comparable
  with earlier runs: it now measures the fallback's copy sends. The
  RINGLINE-148 A/B of region-mode loopback echo measured the fallback at
  +28.9% ops/s at 16 KiB messages and +7.6% at 64 KiB. Pass
  `--zc-copied-fallback off` to measure the zero-copy path as before.

- On x86_64 Hermit with the `ringkern` feature, `ConfigBuilder::pin_to_core`
  moves each worker to its core with Ringkern's `sys_sched_setaffinity`.
  Before, it did nothing there. An application that leaves `pin_to_core` at
  its default now pins: worker 0 with `core_offset` 0 goes to CPU 0, which
  runs Ringkern's network task, and `core_offset` + workers beyond the
  guest's CPUs is a startup error. `pin_to_core(false)` keeps the kernel's
  placement. An x86_64 Hermit application that calls `launch` with the
  `ringkern` or `ringkern-backend` feature needs a Ringkern kernel at or
  after commit `fd8746355ccffff587c078470efcb4e220a1e268` to link, whatever
  `pin_to_core` is set to. aarch64 and riscv64 are unchanged.
- On mio (the portable driver, including the `ringline_uring_backend`
  build), `RecvHalf::forward_to_conn` resolves once the sends that carry its
  bytes to the sink have completed, and `ForwardError::forwarded` counts the
  bytes whose sends completed, as on io_uring. Before, the forward resolved
  as soon as its last chunk was queued on the sink, and `forwarded` counted
  queued bytes. A send on the sink that fails now resolves the forward with
  that send's error (`ECONNRESET`, for example), or `EPIPE` when the sink's
  slot has been released, as on io_uring; before, it resolved `EPIPE`. That
  holds for the forward's own sends: a sink that fails or closes while none
  of the forward's sends is pending still resolves the forward with `EPIPE`,
  at once. A split bounded send on the sink that is dropped between pieces
  shuts the sink's write half, and the forward then resolves, when it next
  takes bytes, with the `BrokenPipe` error later sends on that sink get. A
  task that awaits a forward from A to B and then one from B to A now waits
  for the first forward's sends to complete, so it can deadlock with a peer
  that writes its reply before it reads what it was sent, as on io_uring;
  running both directions at once avoids it.

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"`), a TCP or Unix-domain
  connection no longer holds a process file descriptor: the worker keeps the
  socket only in its ring's fixed file table, as the io_uring backend does.
  Launch now requires an `RLIMIT_NOFILE` of `max_connections` once, plus
  `close_drain_cap` once when TLS is configured, instead of each per worker;
  UDP sockets and open files still count per worker. With the defaults
  (16,000 connections, 64 fs files) four workers need 16,384 rather than
  64,352; the 16,384 includes 8 descriptors per worker that the worker opens
  for a moment to read or set a socket option or shut a connection down.
  Each worker's fixed file table is no larger than the soft limit, which the
  kernel requires. A connection the table has no free entry for is refused:
  `connect` resolves with `EMFILE`, and an accepted connection is closed and
  counted in the `accept_register_failed` metric. Socket
  options, `shutdown(SHUT_WR)`, the reset of an abort and the hangup check
  go through the ring on these connections.

- **Breaking:** mio: `AsyncEventHandler::on_notify` runs in the loop
  iteration after the worker is woken from another thread, as on io_uring,
  and not on every loop iteration; an idle worker never runs it. This holds
  for the portable driver, the `ringline_uring_backend` build included. The
  wake sources include `WakeHandle::wake`, a connection from the acceptor, a
  resolver, spawner or `spawn_blocking` response, a `Waker` woken on another
  thread, `Runtime::shutdown`, a region registration, and a disk-I/O pool
  completion; a call does not say which one it was. A handler that used
  `on_notify` as a per-iteration callback on mio should use `on_tick`. On
  the Ringkern build it still runs on every iteration, since that backend's
  wait does not report a wake.

- The crypto provider of `TlsConfig::builder()` and
  `TlsClientConfig::builder()` (ringline-tls-config, re-exported as
  `ringline::tls_config`) is aws-lc-rs instead of *ring*, on every target.
  rustls 0.23.48 deprecates its *ring* provider ("no support
  for post-quantum algorithms"), and *ring* has no ML-KEM.
  - Key exchange: the builders offer the post-quantum hybrid group
    `X25519MLKEM768` first (rustls's `prefer-post-quantum`), then `X25519`,
    P-256 and P-384. A client's first flight carries an `X25519MLKEM768` key
    share (1216 bytes, 1184 of them the ML-KEM-768 encapsulation key) next
    to an `X25519` one, so its ClientHello grows by about 1.2 KB: 1473 bytes
    against 253 in ringline-tls-config's test configuration. That no longer
    fits one 1460-byte TCP segment, and a peer or middlebox that expects the
    ClientHello in one segment can fail the handshake. A builder server
    negotiates `X25519MLKEM768` with any client that lists it ahead of the
    other groups the server supports, since rustls follows the client's
    group order, and replies with a 1120-byte share in place of 32 bytes;
    the handshake CPU cost was not measured. A peer without
    `X25519MLKEM768` agrees on `X25519` from the client's `X25519` share,
    with no extra round trip.
  - The builders have no option to turn ML-KEM off. Build a config whose
    provider's `kx_groups` omit `X25519MLKEM768` and pass it to
    `TlsClientConfig::from_rustls`, or to `TlsConfig::from_rustls` for a
    server.
  - Copies: on the unbuffered engine (the default), a TLS 1.3 application-data
    record on an AES-GCM suite is sealed from the caller's buffer into the
    send slot, and its plaintext is no longer copied (0 copies, from 1). Two
    builder peers negotiate `TLS13_AES_256_GCM_SHA384`. ChaCha20-Poly1305 still
    costs 1 copy, and TLS 1.2 2.
  - Hermit builds use aws-lc-rs too; building and linking them has
    requirements of its own (see the Hermit entry under Added).
  - Building ringline now compiles aws-lc-sys (C, with the `cc` crate; no
    cmake or nasm on Linux x86_64 or macOS aarch64) in place of *ring*.
  - ringline-quic's QUIC stack uses ringline-quic-proto's
    `rustls-aws-lc-rs`.
  - A configuration passed to `TlsConfig::from_rustls` or
    `TlsClientConfig::from_rustls` keeps the provider it was built with.

- **Breaking:** `bind_unix` and `connect_unix` refuse a path containing a
  NUL byte at any position, with `InvalidInput`, as std's
  `UnixListener::bind` does. Before, a path such as `foo\0bar` bound or
  connected at `foo`, and on Linux a path with a leading NUL bound or
  connected to an abstract name, with a trailing NUL added to the name
  that std's `SocketAddr::from_abstract_name` does not add. Use
  `bind_unix_abstract` and `connect_unix_abstract` (see Added) for
  abstract names. Both also refuse an empty path with `InvalidInput`;
  before, on Linux, it bound or connected to the abstract name of zero
  bytes. `connect_unix` on mio resolves `InvalidInput` for such a path, and
  for one too long. To keep reaching a peer that runs an
  earlier ringline and names an abstract socket with a leading NUL, pass
  the name with a trailing NUL, e.g. `bind_unix_abstract(b"foo\0")` for
  the earlier `bind_unix("\0foo")`.

- **Breaking:** On io_uring, a UDP socket bound with `udp_bind_connected`
  now reserves 144 bytes of each `udp_recv_buffer` buffer for the receive
  header and address (176 with `udp_gro`), as an unconnected socket does. A
  datagram longer than `buffer_size` minus that, up to `buffer_size`, which
  0.6 delivered, is now dropped, and no metric counts the drop; raise
  `buffer_size` if a connected socket receives datagrams that long.
  `recv_from` on such a socket reports the datagram's source address, as on
  mio, instead of the address passed to `udp_bind_connected`. The two differ
  when that address is unspecified.

- **Breaking:** `UdpSocket::recv_batch` and `recv_batch_timed` with
  `udp_gro` on: `max` now counts datagrams, so a GRO receive holding several
  datagrams runs the callback at most `max` times and leaves the rest queued
  for the next call, and the return value is the number of callbacks. In
  0.6 `max` counted kernel receives, so the callback could run more than
  `max` times and the return value was smaller than the number of
  callbacks.

- **Breaking:** after `shutdown_write`, every send (`send`, `send_parts`,
  `send_admitted`, `send_backpressured`, `submit_batch_admitted`,
  `forward_recv_buf`, `forward_to_conn` with the connection as the sink,
  `ConnStream::poll_write`) fails with `EPIPE` (`BrokenPipe`) before
  anything is queued, on both backends, and the connection stays open.
  `send`, `send_parts` (`build`, `submit_batch`), `forward_recv_buf` and
  `ConnStream::poll_write` return the error from the call;
  `send_admitted`, `send_backpressured`, `submit_batch_admitted` and
  `forward_to_conn` resolve to it on their first poll. A send queued before `shutdown_write`
  is not affected and goes out ahead of the FIN. Before, a send made while
  earlier sends were still queued was delivered ahead of the FIN. With
  nothing queued, a later send on io_uring raced the Shutdown and could be
  delivered (it was in 5 of 5 runs) or fail at the socket with `EPIPE`, and
  on mio it failed at the socket with `EPIPE`; a failure at the socket
  closed the connection.

- **Breaking:** `ConnStream` reports a failed receive. With nothing
  buffered, `poll_read` and `poll_fill_buf` return the recorded error (a
  reset reads `Err(ConnectionReset)`) once, where they returned `Ok(0)` or
  an empty slice; a FIN still reads `Ok(0)`. This holds for a stream polled
  after its connection was torn down too, unless a later connection on the
  same slot has recorded an error, which replaces it. `poll_flush` can now
  return `Pending`: it waits until the stream's last write has been sent,
  and returns that send's error, where it returned `Ready(Ok(()))` at once.
  The module doc states the behaviour.

- An established TLS connection now receives only while a read is parked or
  a forward from it runs, as a plaintext connection does, until the peer's
  FIN or a reset arrives; from then on it reads to the end with no reader
  (a connection held at `forward_hold_cap` does so once the hold is
  released). This holds on both backends; before, mio decrypted whatever arrived. A
  task parked away from a TLS connection no longer lets its peer fill the
  accumulator to `recv_accumulator_max` and close it with `QuotaExceeded`,
  until the peer's FIN.
  Behaviour a task can see on mio: a close_notify without a FIN, a KeyUpdate
  reply and session-ticket storage wait for the next read, as they already
  did on io_uring. A clean TLS close (close_notify, then FIN) still turns
  `peer_closed()` true on an idle connection, so the pools in ringline-redis,
  ringline-memcache, ringline-http and ringline-ping still replace a TLS
  connection the server closed while it sat idle. Under mio's poll selector
  (Hermit without `ringkern-backend`) that holds only when no unread bytes
  are queued ahead of the FIN.

- The graceful close of an established TLS connection whose read half is
  open first reads and discards up to 16 KiB that the peer left queued, so a
  task that returns without reading the peer's last records still ends with
  a FIN, not the RST Linux sends for unread data, which discards any of the
  task's reply not yet transmitted. On io_uring that receive takes only what
  is already queued; on mio it waits at most 10 ms, so when the peer has
  sent nothing more and not closed, the FIN reaches the peer up to 10 ms
  later than before. A client that waits for TCP EOF, such as an HTTP/1
  client after `Connection: close`, sees that delay. On mio each worker
  holds at most 256 (or `max_connections`, if smaller) such descriptors at
  once, and closes beyond that skip the receive; launch adds that many
  descriptors per worker to the RLIMIT_NOFILE it requires when TLS is
  configured.

- **Breaking:** `Backend` is now `#[non_exhaustive]`. An exhaustive `match`
  on it outside ringline must add a wildcard arm. No variant was added.

- **Breaking:** on io_uring, a UDP send that fails in the kernel is now
  reported to the caller. `send_to` returns when the send is submitted, so
  the error comes from a later call and is not tied to a datagram: the
  socket keeps the first such error since the last report, and its next
  `send_to` or `send_to_gso` returns it as `UdpSendError::Io` without
  sending its own datagram, or `take_error` returns it. Either clears it.
  Before, the error only moved `ringline/udp` `op=send_errors`. A
  connected send that is resent after an `ECONNREFUSED` (#1063) reports
  only the resend's failure. On mio `send_to` still returns its own send's
  error, or an ICMP error the kernel has queued on a connected socket (a
  send to the connected peer is sent again once after an `ECONNREFUSED`).
  A caller that stops on any `send_to` error now also stops on an earlier
  datagram's.

- Documentation: the `UdpSendHalf::send_to` rustdoc's "Ordering" section
  now says that `udp_send_slots(1)` keeps a socket's sends in call order on
  io_uring, at a measured cost of 14% to 158% more sender time with no
  qdisc on the interface and 18% to 36% lower receive rate when the send
  buffer is full and the sender and receiver share one CPU (loopback,
  against 256 slots). Behaviour is unchanged.

- On io_uring, `ringline/udp` `op=datagrams_sent` counts a UDP send when it
  completes without error; it counted every send at submission, including
  ones that then failed. On mio it still counts at the call, for a send
  that succeeded.

- **Breaking:** on io_uring, `send_to` and `send_to_gso` refuse a payload
  longer than a UDP datagram can carry (65,507 bytes to an IPv4 or
  IPv4-mapped IPv6 peer, 65,527 to another IPv6 peer) with
  `UdpSendError::Io` of `EMSGSIZE`. Before, such a payload was refused
  with `InvalidInput` when it was larger than the `send_pool` slot size, and
  otherwise submitted and failed in the kernel.

- **Breaking:** `bind_unix` no longer replaces the socket of a live server.
  It connects to an existing socket file first, removes the file only when
  the connection is refused (a stale file), and otherwise fails the launch
  with `AddrInUse`, including on Linux when the listener's backlog is
  full. A listener that refuses connections still counts as stale: on
  macOS one whose backlog is full, and one bound with `defer_listen` that
  has not been opened. The runtime now removes the socket file it created
  when the listener's acceptor exits (at `Runtime::shutdown`,
  `Runtime::stop_accepting`, or when every worker has exited), if the path
  still names the file it bound. To replace a running server's socket as
  before, remove the file before `launch`; the old runtime then leaves the
  new file in place. (#1040)

- On io_uring, `connect_unix(path).timeout(d)` to a listener whose backlog
  is full retries the connect until `d` runs out, with waits from 50 µs
  doubling to 10 ms, and then resolves `TimedOut`. It can succeed once the
  listener accepts; retries run at most 10 ms apart, and a slot another
  client takes first is not reserved for it. Before, it resolved
  `WouldBlock` (`EAGAIN`) at once: a caller that set a timeout and retried
  `WouldBlock` itself now waits up to `d` and gets `TimedOut`. Without a
  timeout it still resolves `WouldBlock` at once. TCP connects are
  unchanged. (#1041)

- On io_uring, a connect whose SQE the submission queue refuses (for
  example `io_uring_enter` returns `EAGAIN` or `EBUSY` under ring
  backpressure; any push error counts as a refusal) is handled like a full
  Unix backlog, for `connect`, `connect(..).tls(..)` and `connect_unix`.
  With `.timeout(d)` the connect keeps its slot and the push is retried,
  with waits from 50 µs doubling to 10 ms, until the ring takes it (the
  connect then proceeds) or `d` runs out (`TimedOut`). Without a timeout
  it resolves `WouldBlock` at once, with no `raw_os_error()`. Before,
  either case resolved at once with kind `Other`. (#1046)

- **Breaking:** On Linux, the default worker count, `physical_core_count()`
  and worker pinning count only the CPUs in the process's affinity mask (the
  main thread's), which `taskset <command>`, a cpuset cgroup
  (`docker run --cpuset-cpus`) and `isolcpus` restrict. `core_offset`
  indexes the allowed cores: under `taskset -c 8-15` on a machine without
  SMT, `core_offset(0)` pins worker 0 to CPU 8. `launch` fails with
  `InvalidInput` when `core_offset` plus the worker count exceeds the
  allowed CPUs, where before a worker could be pinned beside another or
  outside the mask. Before, the count and the pins came from every online
  CPU: in a container limited to some CPUs, `launch` started a worker per
  host core and failed when it pinned one outside the cpuset (`EINVAL`), and
  under `isolcpus` it pinned workers to the isolated CPUs. A process whose
  mask allows every online CPU gets the same workers and pins as before. A
  configuration that set `core_offset` to an absolute core number while
  running under a restricted mask now pins elsewhere. An application that
  pins its main thread to fewer CPUs before `launch` now starts fewer
  workers by default, and with `pin_to_core` on, `launch` refuses more
  workers than the CPUs in that thread's mask; such an application can call
  `launch` before pinning the main thread (#976).
- On Linux, the blocking pool's threads (`spawn_blocking`) run at
  `SCHED_BATCH` instead of `SCHED_IDLE`. On a host whose CPUs are busy,
  `SCHED_IDLE` closures got almost no CPU, and a process could take seconds
  to exit when a pool thread was its last thread to exit, because that
  thread unmaps the address space and closes the files. `SCHED_BATCH`
  threads get the same CPU share as other threads at the same nice value,
  and a pool thread that wakes does not preempt the thread running on its
  CPU. CPU-bound closures now take CPU time from the workers on a busy
  host. Threads and processes started from a closure inherit `SCHED_BATCH`
  where they inherited `SCHED_IDLE`.

- **Breaking:** mio: a TLS send made after `close()`, or after the handler
  returned, fails with `NotConnected`, as on io_uring. Before, it was
  accepted and went out ahead of the close_notify alert. The close queues the
  alert behind the sends made before it. A bounded send (`send_admitted`,
  `send_backpressured`, `submit_batch_admitted`) still waiting for send-pool
  capacity at the close also fails with `NotConnected`.
- **Breaking:** mio: a TLS connection closed before its handshake completed,
  or after a TLS encrypt error, whose sends are not all written within 5 s
  is closed without them, and they fail with `ConnectionAborted`. The peer
  reads a reset, or a FIN if a close_notify was queued. Before, the worker
  made one more non-blocking write of them and closed with a FIN.
- mio: a TLS connection's close waits for its close_notify alert to be
  written, with no time limit, as it does for queued sends. A peer that stops
  reading holds the connection until it reads or resets; `abort` closes
  without waiting. Before, the worker wrote the alert once without waiting,
  and a socket without room dropped it.
- mio: a TLS connection sends no close_notify when its `on_accept` task
  panics, when the runtime closes it after a receive error, or after
  `shutdown_write`, `abort` or a failed send. After a panic or a receive
  error the peer reads the stream as truncated. Before, every close attempted
  the alert.
- mio: at worker exit, the queued sends the sockets have room for are
  written before the connections close.
- **Breaking:** mio: `ConfigBuilder::tick_timeout_us` takes effect. A
  worker's wait for I/O lasts at most the tick, or, with
  `tick_timeout_us(0)`, until a completion, a cross-thread wake or its
  earliest timer, TLS handshake, connect or close deadline, as on io_uring.
  Before, the wait was at most 10 ms whatever the setting, so `on_tick` ran
  at least every 10 ms on an idle worker; with the default (10 ms) nothing
  changes. A connect timeout and a close deadline now end the wait at their
  own time, where they waited for the next 10 ms tick.
- mio: an error `connect(2)` returns at once for `ringline::connect` (for
  example `ENETUNREACH`) resolves the connect future with that error's kind.
  Before, it was wrapped in an error of kind `Other`.
- mio: a worker is woken from other threads through its poller's waker
  (`mio::Waker`: an eventfd on epoll, a `kevent` user event on kqueue)
  instead of a pipe, so each worker holds two descriptors fewer (the pipe's
  ends), and the worker makes no `read()` per wake on epoll or kqueue.
  `Runtime::worker_wake_handle` is unchanged.
- mio: a UDP socket reads one datagram per pass of the worker's loop, where
  it read every waiting datagram on each readable event. Datagrams beyond
  `udp_recv_queue_capacity` are still dropped and counted. Because the
  worker reads one datagram per socket per pass, a burst larger than the
  socket's kernel receive buffer that arrives while the worker is busy is
  more likely to be dropped by the kernel, and those drops are not counted.
  The receive
  buffer is 64 KiB per socket, allocated at launch, instead of on the stack.
  After a receive error that is not a one-shot ICMP error or `EINTR`, and
  at the next error after 16 one-shot ICMP errors or `EINTR`s in a row, the
  socket's next receive waits 10 ms, where the socket was read again at its
  next readable event. A socket's failed receives are logged at most once a
  second.
- mio: `SendHalf::send_buffer_size` resolves in the worker's next pass,
  where it resolved on its first poll; the value is still read from the
  socket when the future is first polled.

- **Breaking:** mio: a plaintext TCP or Unix connection reads only while a
  read is parked (`with_data`, `with_bytes`, `recv_ready`, a `ConnStream`
  read) or a `forward_to_conn` from it runs, as on io_uring.
  - Bytes that arrive while nothing reads stay in the socket, so a peer that
    sends to a task that does not read stops when the socket's buffer fills.
    Before, the worker read every readable socket into its accumulator, up to
    `recv_accumulator_max`.
  - `try_with_data` no longer sees bytes that arrived while no read was
    parked.
  - A receive goes directly into the accumulator's free space, and
    `is_recv_direct` returns `true` for these connections.
  - An idle connection's buffer is sized by `recv_direct_region` (32 KiB by
    default) from its first read, where `recv_accumulator_capacity` (4 KiB
    by default) sized it from its first byte. A longer message borrows a
    buffer from the worker (`recv_direct_pool_max`), sized to the rest of the
    message when the parser returns `NeedAtLeast`.
  - While nothing reads, the peer's FIN or reset is still seen and recorded,
    unless bytes are waiting in the socket ahead of it; then it is seen when
    a read reaches it. On Hermit, the check that sees it reads up to 8 KiB of
    waiting bytes into a buffer the connection holds until the next read
    takes them.
  - `recv_arrival` gives bytes that waited in the socket the time they were
    read.
  - On an idle Linux TCP connection a request and its response cost one more
    `recv` call, which returns `EAGAIN`: the read that parks makes it before
    the request arrives. Elsewhere, and on Unix sockets, the count is
    unchanged.
  - TLS connections read as before.
- **Breaking:** ringline writes its messages through the `log` crate instead
  of to stderr, so nothing appears unless the application installs a logger
  (for example `env_logger`). Of the messages 0.6 printed, a worker that could
  not be pinned to its CPU is now at `error`, and its launch error carries the
  same text and no longer the OS error code; the `loop_diag` lines are at
  `info`; and ringline's line for a task panic is at `error`. The panic hook
  still prints the panic itself.

- **Breaking:** `SendGuard::as_ptr_len(&self) -> (*const u8, u32)` is
  replaced by `SendGuard::as_bytes(&self) -> &[u8]`, and
  `GuardBox::as_ptr_len` by `GuardBox::as_bytes`. A guard over a `Vec`,
  `Bytes` or `Arc<[u8]>` returns `&self.0`; a guard over memory Rust does not
  track builds the slice with `slice::from_raw_parts` in its own `unsafe`
  block. With the raw pointer, a safe implementation could hand the runtime
  memory it did not own: the mio backend and TLS connections copy a guard's
  bytes in Rust, and on io_uring a zero-copy send read the pointer before
  moving the guard into its send slab entry, so a guard whose bytes are inside
  the guard value was sent from where the guard used to be. The runtime now
  reads a zero-copy guard's bytes after the guard is stored in its slab entry,
  where it stays until the send's notification arrives, and a worker that
  exits before the notification leaks the entry with the guard. A guard's
  bytes must not be written while the guard is alive, as for any `&[u8]`. A
  send, a `send_parts` batch or a guard longer than `u32::MAX` bytes is
  refused with `InvalidInput`; before, the length was truncated. `GuardBox`,
  and so `SendPart`, are no longer `Sync`, since `SendGuard` does not require
  `Sync` and safe code could call a guard's `&self` methods from two threads
  at once. Found by the send-recv paradigms audit
  (`docs/journal/2026-11-send-recv-paradigms-audit.md`, F4 and L10).

- Bounded sends (`send_admitted`, `send_backpressured`) are admitted under
  `SendAdmissionOrder::Budget { slots: 32 }` by default, so one can be
  admitted ahead of an older waiter on another connection when the older one
  does not fit the send pool; before, admission was strictly first come first
  served per worker. Sends on one connection keep their order. Set
  `ConfigBuilder::send_admission_order(SendAdmissionOrder::Strict)` to keep
  strict order across connections.
- Waiting bounded sends queue per connection. When one is admitted, the next
  waiting on the same connection takes its place in the worker's admission
  order, ahead of sends on other connections that started waiting after the
  first.
- A plain send (`send`, `send_parts().build`, `submit_batch`,
  `forward_recv_buf`) made while a bounded send waits for send-pool slots on
  the same connection is refused with `Other` ("a send waits on this
  connection"), on both backends; before, it went out ahead of the waiting
  send. Nothing is queued, so the same buffer can be sent once the waiting
  send is admitted. On io_uring a plaintext send of guards only at or above
  `send_zc_threshold` (a batch, a `forward_recv_buf` that detaches the
  accumulator, or a `forward_to_conn` chunk sent zero-copy) takes no
  send-pool slot, is not refused, and goes out ahead of the waiting send. On io_uring a
  `forward_to_conn` chunk below `send_zc_threshold`, or copied at
  `zero_copy_hold_cap`, is refused the same way: the forward resolves `Other`
  and the chunk stays on the source. On mio `forward_to_conn` is not refused
  and can go out ahead of a waiting send.
- `close()` fails every bounded send still waiting for send-pool slots on the
  connection with `NotConnected` ("connection is closing"). Before, it stayed
  queued: it was sent ahead of the close once it won capacity, or failed when
  the connection was released.
- On io_uring, TLS output produced while receiving (handshake flights,
  session tickets, alerts) and an outbound connection's first flight wait for
  send-pool slots when the pool has none. Before, the connection failed
  ("send pool exhausted during TLS output flush", or "send pool exhausted
  during TLS flush" for an outbound connection's first flight). While such
  output waits, a plain send on the connection is refused as it is behind a
  waiting bounded send, a bounded send on it waits behind the output, a
  `shutdown_write` is deferred until it has been sent, and the connection is
  not moved to another worker. Output still fails the connection when it
  would need more slots than the pool has, put more than 64 KiB (or one
  slot, if larger) waiting on the connection, or put more than the pool's
  total bytes waiting on the worker.
- `Runtime::shutdown` (and dropping the `Runtime`) returns once every
  pool-mode acceptor thread has exited, so a pool-mode listener's port is
  free when it returns. It may block for up to 10 ms while an acceptor
  finishes.
- **Breaking:** `forward_recv_buf` on `Connection` and `SendHalf` (on
  `ConnCtx` in 0.6) returns `io::Result<SendCompletion>`, resolving with
  `data.len()`, instead of `io::Result<()>`. `send_parts().build(f)`
  (`send_parts` on `ConnCtx` in 0.6) returns `io::Result<SendCompletion>`,
  resolving with the total length of the parts; `f` still ends with
  `submit()`. `submit_batch_await` is renamed `submit_batch` and returns
  `io::Result<(usize, SendCompletion)>` (`SendFuture` in 0.6). Drop the
  completion where the caller does not wait for the send; dropping it does not
  cancel the send. A `build` whose parts carry no bytes is refused with
  `InvalidInput`; in 0.6 on an io_uring plaintext connection one with at least
  one part took a pool slot and broke the queue (see Fixed); one with no
  parts, one on TLS, and any on mio sent nothing and returned `Ok`. So is a
  `build` closure that returns `Ok` without a successful `submit`, including
  one that discards `submit`'s error; mio used to send the parts of one that
  never called `submit`.
- **Breaking:** the direct I/O API is the `direct_io` module, with the same
  shapes as `fs` (#845): `direct_io::open(path)` and
  `open_with(path, options)` return an `OpenFuture` that resolves to a
  `DirectIoFile`; then `read_into`, `write_from`, `fsync` and `close`.
  `read_into` and `write_from` take the buffer by value and accept only a
  buffer that implements `buf::IoBufAligned`, such as `AlignedBuf` or the
  `AlignedBytes` that `AlignedBuf::freeze` returns; a `Vec<u8>`, a
  `BytesMut` or a `Bytes` does not compile. A write's data starts at
  the buffer's start, so a write from memory aligned to 512 bytes but not
  to 4096 cannot be expressed. They replace the free functions
  `open_direct_io_file`, `direct_io_read` and `direct_io_write` (the last
  two took a raw pointer) and the `DriverCtx` methods `open_direct_io_file`,
  `direct_io_read`, `direct_io_write`, `direct_io_fsync` and
  `close_direct_io_file`. As before, the open is `O_RDWR` and does not
  create the file. The open no longer blocks the worker:
  `open_direct_io_file` ran `open(2)` on it, and on io_uring a synchronous
  fixed-file registration; `direct_io::open` submits `IORING_OP_OPENAT` into
  a fixed slot on io_uring and runs on the disk-I/O pool on mio, and holds a
  command slot until it completes. Because it returns a future, open from a
  task; from `on_tick` or `on_notify`, `spawn` one. Open errors such as
  `EINVAL` from a filesystem without `O_DIRECT` arrive at the `.await`.
  Dropping the open's future before it resolves closes the file. A close on
  io_uring is an `IORING_OP_CLOSE`. A NUL byte in the path fails with `path
  contains null byte`; it was `invalid file path`. Direct I/O files keep
  their own table and bounds, `DirectIoConfig`'s `max_files` and
  `max_commands_in_flight`, apart from fs's, and direct I/O works with fs
  off. On io_uring each direct I/O command slot carries a 256-byte statx
  buffer, as fs's do (64 KiB per worker at the default of 256).
- **Breaking:** `AlignedBuf` aligns its start to at least 4096 bytes
  (`buf::DIRECT_IO_ALIGN`), whatever `align` it is given, so that it
  implements `IoBufAligned`; `alignment()` reports the alignment it has. A
  multiple of 4096 is a multiple of every smaller power of two, so an
  existing caller's requirement still holds; a small buffer created with a
  small `align` takes a 4096-aligned allocation.
- **Breaking:** `fs::Metadata`'s fields are private, read through accessors
  (#894): `len()` (was `size`), `is_empty()`, `mode()`, `uid()`, `gid()`,
  `is_file()`, `is_dir()`, `is_symlink()`, and `accessed()`, `modified()`
  and `status_changed()` (were `atime`, `mtime` and `ctime`), which return a
  `SystemTime` instead of a `Duration` since the epoch. A time before 1970
  is now represented: its negative seconds were cast to `u64` and wrapped,
  so -1 s read as about 584 billion years after the epoch, on both
  backends. A time `SystemTime` cannot represent reads as the epoch.
- io_uring: `fs::close` and `close_nvme_device` close the fixed-file slot
  with an `IORING_OP_CLOSE` submission instead of a synchronous
  `IORING_REGISTER_FILES_UPDATE` call on the worker (#845). The handle is
  stale when the call returns, as before; the slot in the file or device
  table is free when the close completes, so an open right after a close on
  a full table can fail until then. A close the ring refuses is queued and
  pushed again, as other disk commands are. The `file_close` value of the
  `op` label on `ringline/cqe_by_tag` counts them.
- **Breaking:** the io_uring backend needs Linux 6.8 or later, up from 6.1.
  `build.rs` builds it only when the build host's kernel is 6.8 or later, or
  cannot be read (as when cross-compiling from macOS). A build on an older
  Linux host, including a container or CI runner on one, gets the mio backend
  without an error, and no feature forces io_uring. An io_uring build run on a
  kernel older than 6.8 fails at launch with `Error::RingSetup`, naming the
  running kernel; on 6.1 to 6.7 it used to start, and below 6.1 it failed at
  ring setup with `EINVAL`. Every kernel the backend now runs on has
  io_uring's setsockopt command (6.7), so worker exit resets a connection
  whose zero-copy send a non-reading peer holds (#607), and
  `IORING_OP_FIXED_FD_INSTALL` (6.8), which `send_buffer_size` uses. Debian 12 (6.1) and
  Amazon Linux 2023's 6.1 kernel are below the floor; Ubuntu 24.04's 6.8
  kernel is not.
- **Breaking:** `ConfigBuilder::sq_entries` must be at least 4, up from 1: a
  connection's close pushes a shutdown or a cancel linked to its `Close`
  (#581, #586), and `abort` pushes a chain of three linked operations, which a
  smaller submission queue cannot take. A config with 1 or 2 fails validation
  with `Error::RingSetup` on both backends. The default, 4096, and the sizes
  launch fits to `RLIMIT_MEMLOCK` (at least 64) are above the minimum.
- On io_uring a bounded send (`send_admitted`, `send_backpressured`) on a
  connection whose `Close` is committed fails with `NotConnected` before it
  joins the send-capacity FIFO, as it already did on a TLS connection whose
  close_notify was queued. Before, it joined the FIFO and was refused when it
  won capacity, and on a connection whose write half was also shut down it
  failed with `BrokenPipe`.
- `fs::fsync` and `direct_io::fsync` wait for every write submitted before
  them through the same handle (#905). Before, an fsync submitted while a
  write to the file was still in flight ran alongside it and could complete
  first, so `write_from`, `fsync` submitted without awaiting the write might
  not make the write durable. The fsync is now held in ringline until those
  writes complete, successfully or not, and then submitted, on both
  backends; it is not linked to them, so a failed write cancels nothing. A
  write submitted after an fsync does not wait for it, and reads and writes
  stay unordered with respect to each other.
- **Breaking:** the raw-pointer disk reads and writes are replaced by
  owned-buffer ones (#825). A raw-pointer operation kept using its memory
  after its future was dropped, as a `select` loser, at a `timeout` or with
  its task, and the caller could not learn when it had finished, so the only
  sound use after a drop was to leak the buffer.
  - `fs::read_into(file, offset, buf)` and `fs::write_from(file, offset,
    buf)` take any `IoBufMut` and `IoBuf` (a `BytesMut` still works).
  - `direct_io::read_into(file, offset, buf)` and
    `direct_io::write_from(file, offset, buf)` take the buffer by value, and
    accept only an `IoBufAligned` buffer such as `AlignedBuf` (see the direct
    I/O entry). `nvme_read(device, lba, num_blocks, buf)` and
    `nvme_write(device, lba, num_blocks, buf)` take the buffer by value; use
    `AlignedBuf` for NVMe's alignment.
  - All six return the future directly, `ReadFuture<B>` or `WriteFuture<B>`,
    instead of an `io::Result` of one, and the future resolves to
    `(io::Result<usize>, buf)`. An operation that cannot be submitted (a
    full command slab or in-flight bound, a stale handle, a buffer of the
    wrong size) resolves at once to its error with the buffer, so a caller
    can retry with the same buffer. A full command slab or in-flight bound
    is an error of kind `WouldBlock`, for this and every other fs, direct
    I/O and NVMe call; it was `Other`.
  - A read's length is the buffer's spare capacity. To read fewer bytes,
    pass a buffer with that much spare capacity (`AlignedBuf`'s capacity is
    exact). None is `unsafe` any more. A future dropped before its operation
    completes keeps the buffer until the operation completes, then drops it.
  - An NVMe command transfers `num_blocks` times the namespace's logical
    block size: a read needs that much spare capacity, a write exactly that
    many initialized bytes, or it resolves to `InvalidInput`. On success it
    resolves to `Ok(bytes transferred)` instead of `Ok(0)`. A namespace
    whose LBA format carries metadata is refused.
  - If Identify Namespace fails at open, the device still opens, and
    `nvme_read`, `nvme_write` and `nvme_lba_size` return its error. Older
    kernels require `CAP_SYS_ADMIN` for it, as for every NVMe passthrough
    command; newer ones do not.
- io_uring: the default `tick_timeout_us` is 10,000 (10 ms) instead of
  1,000. Timers and TLS handshake and close deadlines have their own
  wake-ups since #838. The tick still sets how often an idle worker calls
  `on_tick`, how often a worker publishes its connection count for merged
  accept mode's placement, and, on an idle worker, how long a
  retry after a full submission queue or a full peer channel waits: one
  tick for most, and four for a Close or `shutdown`.
  An idle worker used 3.5% of a core at 1 ms and 0.5% at 10 ms (one pinned
  worker, Linux 6.12 VM, 5 runs). A handler that uses `on_tick` as a 1 ms
  periodic callback on io_uring sets `tick_timeout_us(1000)`. mio honours
  the setting too (below).
- io_uring: the connect timeout and the send backstop no longer use the ring
  either (#838), so the worker submits no timeout of any kind. A connect
  timeout is a deadline in a per-worker heap that bounds the wait for I/O,
  as a timer's does; when it passes, the worker cancels the connect and it
  resolves `TimedOut`, as before. A connect that completes before its
  deadline pushes nothing, where it pushed an `ASYNC_CANCEL` of its Timeout
  SQE. A connect with a timeout whose Connect is cancelled by something
  other than the timeout now resolves `ECANCELED`; before, that completion
  was ignored. The send backstop's next run, one second after a send starts
  waiting for room and every second while one waits, is a deadline that
  bounds the wait too. A connect cancel the submission queue has no room for
  is retried on the next iteration.
- io_uring: timers and the loop tick no longer use the ring (#838). A
  `sleep`, `timeout` or related timer records its deadline in a per-worker
  min-heap, the one the mio backend already used, and the worker passes the
  earliest of the next tick, the earliest timer and the earliest TLS
  handshake or close deadline to `io_uring_enter` as its wait timeout
  (`IORING_ENTER_EXT_ARG`, Linux 5.11). A timer costs no SQE and no CQE, and a
  `timeout` whose future wins pushes no `ASYNC_CANCEL`. That cancel was the
  expensive part: the kernel finds a timeout to cancel by walking its list of
  pending timeouts. With one pinned worker on a Linux 6.12 VM (5 runs a
  side, interleaved with the build before this change, medians), a
  `timeout(60 s, yield_now())` took 1.44 µs of CPU before and 306 ns after
  with no other timer pending, 6.43 µs and 332 ns with 1,000, 105 µs and
  355 ns with 16,000, and 386 µs and 361 ns with 60,000. 64 tasks looping
  `sleep(100 µs)` take 627 ns of CPU per sleep instead of 980, and complete
  467,000 sleeps a second instead of 429,000. An idle worker uses the same
  CPU as before at a 1 ms, 10 ms and 100 ms tick. One task looping
  `sleep(100 µs)` at the 1 ms tick completes 7,349 sleeps a second instead
  of 7,795 (136 µs per sleep instead of 128), and uses 36.5 µs of CPU per
  sleep instead of 27.6. The cause is not known. That difference depends on
  the tick: with no tick, the two builds complete the same number of 100 µs
  sleeps (7,287 and 7,278 a second, 5 interleaved runs a side) with the same
  median overshoot of 34 µs; with a 100 ms tick the build before this change
  was 3 µs per sleep faster at 100 µs; at 200 µs and 500 µs the run ranges
  overlap. This build takes about the same time per sleep at every tick. A
  timer fires at its own deadline whatever `tick_timeout_us` is, including
  0, and the kernel applies no timer slack to the wait. A wait passed to the
  kernel is at most an hour long: the kernel adds it to the current time
  without saturating, so a wait longer than about 292 years would wrap;
  capping at an hour keeps it in range. `on_tick` still runs on every loop
  iteration, and an idle worker still wakes every `tick_timeout_us`. The
  deadline heap drops the entries of released timers once it holds twice the
  entries it kept at its last compaction, so a loop of `timeout`s whose
  futures win no longer grows it on either backend. The worker's exit drain
  waits with the same timed wait.

- io_uring: the CQ is sized by the new `ConfigBuilder::cq_entries`, default
  65536, the largest Linux allows, instead of 4 × `sq_entries`; and the
  default `sq_entries` is 4096 instead of 256. A large CQ keeps completions
  out of the kernel's overflow list, where an allocation failure drops them
  (#831). The default rings take about 2.5 MiB per worker, against about
  70 KiB before. On Linux 6.14 to 7.2, except 7.2.y from 7.2.11 and 6.18.y from
  6.18.58, the kernel charges that to `RLIMIT_MEMLOCK`, summed over every
  process of the user: four workers' defaults exceed an 8 MiB hard limit, such
  as systemd's default, and launch then fails with `Error::ResourceLimit`
  naming the `ulimit` to run (it raises the soft limit when the hard limit
  allows). Before Linux 6.10 the CQ and its header are one physically
  contiguous 4 MiB block per worker, which can fail with `ENOMEM` on
  fragmented memory; 32768 entries fit in 2 MiB. Lower `cq_entries`, raise the
  limit, or run with `CAP_IPC_LOCK`. With the larger SQ, the io-wq pool's bound,
  `min(sq_entries, 4 × online CPUs)`, is 4 × the CPU count on hosts with more
  than 64 CPUs, where it was 256. On Linux 7.0 and 7.1 a setup at 65536 entries
  was also measured to fail now and then with `ENOMEM` while the page cache held
  most of memory, with `RLIMIT_MEMLOCK` unlimited. Launch retries a ring setup
  that fails with `ENOMEM` after 10, 20, 40 and 80 ms (at most 150 ms per ring);
  one that keeps failing returns `Error::RingSetup`, and the message gives the
  number of attempts (#1091).
- Thread names are short enough that Linux keeps them whole: `rl-work-N`
  (worker), `rl-acpt-N` (acceptor, numbered by listener), `rl-rslv-N`
  (resolver), `rl-spwn-N` (process spawner), `rl-blok-N` (blocking pool) and,
  on mio, `rl-disk-W-T` (disk I/O thread T of worker W). Linux keeps 15 bytes
  of a thread name, so `ps`, `top` and `/proc/*/task/*/comm` showed the old
  names as `ringline-worker`, `ringline-accept`, `ringline-resolv`,
  `ringline-spawne`, `ringline-blocki` and `ringline-disk-i`, with no index.
  Tooling that matches on those prefixes needs the new ones.
- mio: a burst of disk-I/O completions wakes the worker once instead of
  once per completion, and the event loop reuses one events
  `Vec` instead of allocating one per iteration. A serial `fs::read_into`
  makes one allocation per operation instead of two. Finding P1 of
  `docs/journal/2026-11-file-io-audit.md` (#875).
- On io_uring `fs::stat` no longer allocates a `libc::statx` per call: the
  buffer lives in the command slab entry, which costs each worker 256 bytes
  per `max_commands_in_flight` slot (64 KiB at the default of 256). On both
  backends the executor keeps one table of disk-I/O operations, indexed by
  key, in place of five hash maps. Finding P2 of
  `docs/journal/2026-11-file-io-audit.md` (#876, #906).
- **Breaking:** a peer's FIN or close_notify finishes the read half and
  closes nothing. Before, every read EOF requested a close, deferred behind
  queued sends and one poll of the task, and the task was then dropped
  wherever it was parked: a handler awaiting an upstream reply or a timer
  when its client half-closed lost the request. Now the connection stays
  open while the task holds it, the task may keep sending, and the
  connection closes when the task returns, drops its last half or calls
  `close`, or on a reset or read error seen while the read half was open, a
  write error or a TLS failure. After the peer's FIN the runtime arms no
  receive for the socket, and a reset that arrives then is reported by the
  next send, which
  closes the connection. Readers
  still resolve `0` at the end, after the buffered bytes; a task that loops
  on `0` spins instead of being dropped. `is_alive` no longer turns false at
  the peer's end; the new `Connection::peer_closed` and
  `RecvHalf::peer_closed` (and `SendHalf::peer_closed`) report it, and a
  client reusing a connection
  checks both. The client crates' `is_alive` (ringline-redis,
  ringline-memcache, ringline-ping, ringline-http) include that check, so
  their pools reconnect a slot whose server closed, as before. On TLS, a
  send after the peer's close_notify is encrypted and sent, including one
  whose encrypt deframes the alert; the task's return then sends this side's
  close_notify and the FIN. A FIN before the TLS handshake completes still
  closes the connection, because no task holds it yet, and an outbound
  `connect(..).tls(..)` then resolves `UnexpectedEof` (#849). Connection-close
  audit L1, #809 (`docs/half-close-design.md`,
  `docs/journal/2026-11-connection-close-audit.md`).

- A TLS connection closed before its handshake completes (by the peer's FIN,
  a TLS error or `tls_handshake_timeout`) waits at most 5 s for its queued
  sends, the rest of the handshake flight and any alert, and is then closed
  without them. Before, the wait had no bound, so a peer that sent a
  ClientHello and stopped reading held the slot, on both backends, whenever
  the server's flight was larger than the peer's receive window and the
  server's send buffer together; on loopback a 2 MB flight did, a 0.5 MB one
  did not. A peer that reads the flight within the 5 s still receives it and
  the alert. On io_uring the earliest close deadline bounds the worker's
  wait for I/O, so it is checked on time even when nothing else wakes the
  worker (#838). Send and recv paradigms audit PL10
  (`docs/journal/2026-11-send-recv-paradigms-audit.md`).

- `with_data_result` reports a TLS record the engine cannot process (a bad
  record, a failed decrypt) as `Err(InvalidData)`, with rustls' error as the
  source, and a TLS message that runs past `recv_accumulator_max` as
  `Err(QuotaExceeded)`, as on a plaintext connection. Both resolved `Ok(0)`,
  indistinguishable from the peer's close_notify. `with_data` and
  `with_bytes` still resolve `0`. A TLS handshake that fails on an outbound
  `connect` still reports `ConnectionReset`. Connection-close audit L7
  (`docs/journal/2026-11-connection-close-audit.md`).

- **Breaking:** `AcceptMode`, `ConfigBuilder::accept_mode` and
  `Runtime::set_worker_accepting` need the `unstable-accept`
  feature. No released version has them, so this affects only callers tracking
  `main`: enable the feature, or remove the calls.
- **Breaking:** `TaskId` is no longer `Send`. It is a slot in the task slab of
  the worker that spawned the task, and `TaskId::cancel` called on another
  worker cancelled the task in that slot on the calling worker. Cancel a task from the worker
  that spawned it.
- **Breaking:** `AsyncEventHandler` no longer requires `Send`. Each worker creates its
  handler on its own thread with `create_for_worker` and never moves it, so a
  handler can now keep `!Send` values in its fields: an `Rc`, a `SendHalf`, a
  `UdpSocket` half, a `fs::File`. Code that relied on
  `H: AsyncEventHandler` implying `H: Send` must add the bound itself.
- **Breaking:** `fs::File`, `direct_io::DirectIoFile` and `nvme::NvmeDevice`
  are no longer `Send`. Each handle is a slot in the table of the
  worker that opened it. Used on another worker it named that worker's slot:
  a write through a `File` opened on worker 0 and used on worker 1 succeeded
  and landed in worker 1's file. Use a handle on the worker that opened it, or
  open the file on each worker that needs it. A handler can still keep a
  handle in a field, since `AsyncEventHandler` no longer requires `Send`.
- **Breaking:** `SendFuture` is renamed `SendCompletion` and is no longer
  `Send`. It holds a connection index, a generation and a completion-table
  entry id, which name slots on the worker that created it, and a poll or
  drop on another worker acted on that worker's slots. Await it on the worker
  that created it. The old name has no alias; `mpsc::SendFuture` keeps its
  name. `AsyncSendBuilder` is no longer `Send` for the same reason: one made
  on worker 0 and used on worker 1 sent on worker 1's connection, to a
  different client. `BackpressuredSend` (renamed from
  `BackpressuredSendFuture`) and `ForwardFuture` are no longer `Send`: a
  `send_backpressured` future made on worker 0 and awaited on worker 1 sent
  its bytes to worker 1's client and resolved `Ok`. No released version has
  those two, so that part affects only callers tracking `main`. Design:
  `docs/send-admission-design.md`, section 1.
- mio: on Linux TCP, a drain no longer ends with a read that returns `EAGAIN`, which
  takes an echo from 2 reads per operation to 1, as tokio does. A read that leaves
  its buffer unfilled ends the drain, unless the event reports the read side closed
  or urgent data. TLS, Unix sockets and other platforms still read to `EAGAIN`
  (#395).
- `connect_all` on the pools and sharded clients of `ringline-redis`,
  `ringline-memcache`, `ringline-ping` and `ringline-http`, and `ClusterClient`'s
  topology refresh, run up to 16 connects at a time, where they ran one. A failed
  connect no longer ends `connect_all`: it waits for the others, so a server that
  accepts and does not answer AUTH or a TLS handshake holds the call until the
  caller's own timeout. On a pool, a slot being connected counts as checked out,
  so `client()` during `connect_all` can return `PoolExhausted` (#532).
- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- **Breaking:** dropping the last half of a connection closes it, gracefully, as
  `close` does. Before, a dropped outbound `Connection`, or a client built on one,
  left the socket open and its slot taken. On a plaintext io_uring connection
  with bytes unread, a peer close did not end it either. A handler that names its
  parameter `_conn` and returns a future with a real body now closes the
  connection before the task first polls, because `async move` does not capture
  the parameter; bind it inside the block with `let _conn = conn;`. A connection
  task that drops its `Connection` ends when the close completes. An accepted
  connection still closes when its `on_accept` task ends, even if a half moved to
  a spawned task.
- **Breaking:** `UdpCtx` is now `UdpSocket`, delivered to `on_udp_bind`. It is
  not `Copy` or `Clone`, and it is `!Send`, as a `Connection` is. `recv_from`,
  `with_datagram`, `recv_batch`, `recv_batch_timed` and `send_ready` take
  `&mut self`, and their futures take a lifetime and hold that borrow, so a second
  waiter on a socket is a compile error. `send_to` and `send_to_gso` take `&self`.
  `split()` gives a `UdpSendHalf` and a `UdpRecvHalf`, for a send from inside a
  `with_datagram` closure. Several tasks on a worker can send through an
  `Rc<UdpSendHalf>`, because `send_to` and `send_to_gso` take `&self`. `send_ready`
  takes `&mut self`, so a task that needs it owns the half, and other tasks
  forward to that task through a channel. All the UDP futures are exported.
- **Breaking:** `ConnToken` is now `ConnId`, and `token()` is `id()` on
  `Connection`, `SendHalf`, `RecvHalf` and the protocol clients. `ConnId`
  implements `Hash`. `index()` on `Connection` and `SendHalf` is gone; use
  `id().index()`.
- **Breaking:** `WithDataFuture`, `WithDataResultFuture` and `WithBytesFuture`
  take a lifetime and hold the borrow of the `RecvHalf` or `Connection` they
  came from, so a second read while one is held is a compile error. On a
  `Connection` the borrow covers the send side too, so sending while a read
  future is held needs `split()`. A read future is no longer `'static`: to spawn
  or box one with `'static`, move the half into an `async move` block that makes
  the call. Other `RecvHalf` methods, such as `is_alive`, cannot be called while
  one is held. They are `!Send`, as is `RecvReadyFuture`, which still does not borrow, so a client can
  fire while it is pending.
- **Breaking:** `ConnStream::new` takes and owns a `Connection`, and
  `conn_ctx()` is replaced by `send_half()`, `eof_truncated()` and
  `is_recv_direct()`. `mark_disconnected` on the redis, memcache and ping pools
  takes a `ConnId`.
- `AsyncSendBuilder` is exported on mio as well as io_uring.
- When a `with_data` parser stops at an incomplete message, or `with_data`
  parks with nothing buffered, an accumulator that grows through `append`
  (every connection on mio, TLS connections on io_uring) moves the buffered
  start of the message, at most a quarter of the capacity it has grown to,
  to the front of its allocation. Before, a message that started near the
  end of the allocation was moved once most of it had arrived. Over TLS,
  bytes moved per plaintext byte fall from 0.75 to about 0.01 on both
  backends for 64 KiB messages answered one at a time, and from 1.0 to
  0.25-0.5 for pipelined 64 KiB frames on io_uring. In unit tests with
  pipelined commands, in steady state, they fall from 0.87 to 0.13 for
  64 KiB commands in 16 KiB appends, from 0.75 to 0.25 in 32 KiB appends,
  and from 0.98 to 0.04 for 256 KiB. Commands the size of an append (4-64 KiB
  tested) move 0.04-0.07 more per value byte. On mio, pipelined frames gain
  in some runs and not others. `with_bytes` readers are unchanged.
- ringline requires `ringline-tls` 0.1.2. On the unbuffered engine (the
  default), a TLS 1.3 send through `send` or
  `send_backpressured` costs 1 copy instead of 2 with the ring provider, and
  with aws-lc-rs on ChaCha20-Poly1305 or in FIPS mode: rustls seals the
  record in the send-pool slot (io_uring) or the queued buffer (mio). With
  aws-lc-rs on an AES-GCM suite outside FIPS mode it costs no copy: rustls
  seals from the plaintext slice into the destination. `send_parts`
  gathers its parts first and costs one more copy in each case. The builders
  use aws-lc-rs (see Changed), so their TLS 1.3 AES-GCM sends cost no copy.
  On receive, rustls lends each decrypted record from ringline's ciphertext
  buffer instead of copying it out, on either TLS version and with any
  provider. TLS 1.2, or TLS 1.3 with another provider, still costs 2 copies
  through `send` and 3 through `send_parts`. The buffered engine is
  unchanged.
- **Breaking:** TLS and QUIC use ringline's forks of rustls and quinn-proto:
  `ringline-tls` 0.1 (ringline-rs/rustls, a fork of rustls 0.23.46) and
  `ringline-quic-proto` 0.1 (ringline-rs/quinn, quinn-proto 0.11.19 on
  ringline-tls). See `docs/rustls-quinn-forks-design.md`.
  - The builders, `TlsInfo`, `QuicConfig::builder()` and the ringline-quic
    types are unchanged.
  - The escape hatches now name the forks' types:
    `ringline::tls_config::rustls` (and `ringline_tls_config::rustls`) is
    `ringline_tls`, and `ringline_quic::proto` is `ringline_quic_proto`.
    `TlsConfig::from_rustls`, `TlsClientConfig::from_rustls` and
    `QuicConfig::from_proto` take configs built from those. A config built
    with upstream rustls or quinn-proto, or with a crate that implements
    upstream rustls's traits such as `rustls-platform-verifier`, does not
    fit; build it from the re-exported crate instead. `rustls_config()`
    and `quic_resumption()` return `ringline_tls` types, which crates that
    take upstream rustls types (tokio-rustls, quinn) do not accept.
    `TlsVersion::from_rustls` and `CipherSuite::from_rustls` take
    `ringline_tls` values.
  - ringline-quic-proto has no `platform-verifier` feature.
  - ringline, ringline-tls-config and ringline-quic no longer depend on
    `rustls-webpki` directly: ringline-tls 0.1.0 requires 0.103.16 or later
    (RUSTSEC-2026-0382) itself.
- **Breaking:** `ringline-quic`'s public API names no quinn-proto type
  outside `QuicConfig::from_proto` and the `proto` re-export.
  - `QuicConfig::builder()` takes a `TlsConfig` (`server`), a
    `TlsClientConfig` (`client`) or both, the types ringline uses for TCP.
    It sets QUIC's ALPN list (`alpn`), 0-RTT (`zero_rtt`) and the transport
    settings `max_concurrent_bidi_streams`, `max_concurrent_uni_streams`,
    `stream_receive_window`, `receive_window`, `max_idle_timeout`,
    `initial_rtt` and `migration`. ALPN and 0-RTT go on a copy of the TLS
    config. A server accepts 0-RTT by default, as quinn-proto's
    `ServerConfig::with_single_cert` does; a client sends none unless
    `zero_rtt(true)`.
  - `build()` returns `ConfigError` for a TLS config without TLS 1.3 or
    without a cipher suite for QUIC Initial packets. quinn-proto accepts a
    TLS 1.2-only config and panics on the first connection.
  - A client built with `TlsClientConfig::builder()` gets a QUIC session
    store separate from TCP's (`TlsClientConfig::quic_resumption`). rustls
    keys tickets by server name only, so a shared store let TCP and QUIC
    connections to one host take each other's tickets. A `from_rustls`
    config uses its rustls `resumption` for TCP and QUIC alike.
  - `QuicConfig::server`, `client`, `endpoint_config`, `server_config` and
    `client_config` are replaced by the builder and by
    `QuicConfig::from_proto(endpoint, server, client)`, which takes complete
    quinn-proto configs through the new `ringline_quic::proto` re-export.
  - `StreamId`, `VarInt`, `Dir`, `Side`, `ConnectError`,
    `ConnectionError`, `ReadError`, `ReadableError`, `WriteError`,
    `ConnectionStats`, `UdpStats`, `FrameStats` and `PathStats` are
    ringline-quic types. `Error`, `QuicEvent` and the `QuicEndpoint` stream
    methods use them. The stats types hold every field of quinn-proto's,
    read through accessors (`stats.path().rtt()`, `stats.udp_tx().bytes()`)
    in place of public fields. `ringline-h3` uses ringline-quic's
    `StreamId`.
  - `QuicEndpoint::close_connection` takes its code as a `VarInt`, as
    `reset_stream` and `stop_sending` do, in place of a `u32`.
  - `QuicEndpoint::connect` on an endpoint without a client config returns
    `Error::Connect(ConnectError::NoClientConfig)`; before, it returned
    `Error::ConnectionClosed`.
- **Breaking:** `TlsConfig::new(Arc<rustls::ServerConfig>)` and
  `TlsClientConfig::new(Arc<rustls::ClientConfig>)` are replaced by
  `TlsConfig::builder()` and `TlsClientConfig::builder()`, or by
  `from_rustls` with the same argument. `TlsInfo::protocol_version` returns
  `Option<TlsVersion>` and `TlsInfo::cipher_suite` returns
  `Option<CipherSuite>`; a suite the enum does not name is
  `CipherSuite::Unknown` with its IANA code (`CipherSuite::iana_code`).
- TLS 1.2 is enabled. `ringline-tls-config` enables rustls's `tls12`
  feature and the builders accept TLS 1.2 and 1.3 by default; before, a
  build negotiated TLS 1.2 only when another crate enabled the feature.
  `versions(&[TlsVersion::Tls13])` restricts a config to TLS 1.3. TLS 1.2 is
  also enabled in a config built with rustls's `ServerConfig::builder()` or
  `ClientConfig::builder()` and passed to `from_rustls`, because the `tls12`
  feature is enabled for the whole build; restrict it with
  `builder_with_protocol_versions(&[&rustls::version::TLS13])`. A TLS 1.2
  connection with an AES-GCM suite is closed after 2^24 records, because
  TLS 1.2 cannot change its keys.
- io_uring: a TLS connection receives ciphertext directly, with a one-shot
  `RECV` of up to `recv_direct_region` bytes, instead of through the
  provided-buffer ring. With the default (unbuffered) engine the receive
  writes into the buffer rustls processes records in, which removes one copy
  per received byte; with `ringline-tls` 0.1.1 a TLS receive costs 1 copy
  per received byte, from that buffer into the recv accumulator, plus
  `CiphertextBuf::compact`'s move of partial records. With
  `tls-buffered` it writes into a worker buffer that `read_tls` copies from,
  as from a provided buffer before. `ringline/recv_direct` counts TLS
  receives and their bytes. With `tls-buffered`, each TLS receive in flight
  holds a pooled buffer of `recv_direct_region` bytes; the unbuffered engine
  receives into its existing ciphertext buffer. A TLS receive that cannot be submitted
  closes the connection, as a plaintext one does; before, it was retried.
- **Breaking:** the unbuffered TLS engine (rustls' unbuffered API) is the
  default on both backends. The new `tls-buffered` feature selects the
  buffered engine; `tls-unbuffered` has no effect and is kept so builds that
  name it still resolve. The unbuffered engine now reports the SNI hostname
  (`TlsInfo::sni_hostname`): ringline clones each server config and wraps
  its certificate resolver to record the name the ClientHello carries, so a
  `ServerConfig` passed in is not the one the connection uses. On the
  unbuffered engine a TLS record cannot span send-pool slots, so a
  `send_copy_slot_size` smaller than one whole record for a configured
  rustls config is rejected: by `ConfigBuilder::build` for the server and
  client configs, and by `launch()` for a `bind_tls` listener's. One whole
  record is `F + 29` bytes, where `F` is the config's `max_fragment_size`
  minus its 5-byte header: 16413 bytes at the default fragment size, so a
  TLS config with a 16384-byte slot no longer builds. Below that size the
  engine cannot bound in advance how many slots a send uses. The default
  slot (16448 bytes) holds one whole record.
  With the `tls-buffered` feature any slot size works. On io_uring,
  handshake output pays one more copy than on the buffered engine.
- io_uring: a TLS connection's receive is armed when a read parks once
  its handshake is done, as a plaintext connection's direct receive is, so a
  task that does not read stops its peer instead of buffering up to
  `recv_accumulator_max` (1 GiB by default). During the handshake and after
  the peer closes, the receive is re-armed after each completion. A loop that polls
  `try_with_data` without ever parking a read no longer sees new bytes, as
  on a plaintext connection. A TLS connection now arms the `POLLRDHUP`
  hangup poll, so a peer FIN or reset is seen, and `is_alive` returns
  `false`, while nothing reads. The poll does not fire on a close_notify the
  peer sends without closing TCP: that alert is read when a receive next
  completes; on mio it is read when it arrives. `forward_to_conn` from
  a TLS source takes the bytes from the accumulator and sends them through
  the sink's send queue, as from a plaintext source: ordered with other
  sends on the sink, with one chunk buffered, and below `send_zc_threshold`
  copied into a pool slot. A zero-copy send of such a forward to a sink that
  does not read holds worker exit for up to its bound, as any guarded send
  does.
- **Breaking:** on io_uring, every plaintext connection, accepted or from
  `connect` or `connect_unix`, receives directly into its accumulator (see
  Added), and no option gives it the provided-buffer ring. On such a
  connection `try_with_data` returns `None` while a receive is in flight.
  Such a
  connection has a receive armed only when a read parks, and a `POLLRDHUP`
  poll armed when it opens. A FIN or reset from the peer closes a connection
  that nothing reads, and `is_alive` returns `false`. If bytes the peer sent
  before it are queued or buffered, the connection stays open until they
  have been read, and a reset is then reported to the read as an error. A
  poll that cannot be submitted is submitted again before the worker next
  waits for completions; a peek, once
  nothing is buffered or in flight. A FIN closes the connection even when
  the task only sends.
- ringline-http's HTTP/2 connection reads with `with_data` on every backend,
  which a plaintext connection (`H2AsyncConn::from_conn` over `connect`)
  needs. Over TLS it copies as many bytes as before and allocates less.
- On io_uring, a copy send wider than one send-pool slot (`send`,
  `send_backpressured`), and TLS ciphertext from one send
  that fills two or more slots, go to the kernel as one `sendmsg` over up to
  32 of their slots when nothing else is in flight on the connection; with
  the send slab full, the first slot goes alone, as before. Before, the
  first slot always went out as a `send` of its own and the rest followed as
  one `sendmsg` after its completion.
- **Breaking:** `ringline-redis` `ShardedConfig` and `ClusterConfig` and
  `ringline-memcache` `ShardedConfig` have private fields. Build them with
  `ShardedConfig::new(servers)` or `ClusterConfig::new(seeds)` and builder
  methods: `pool_size` (sharded configs), `connect_timeout_ms` and
  `tls_server_name`. ringline-redis also has `password`
  and `username`. An `Option` field becomes a call made only when it is
  `Some`. `new` sets what a struct literal with `pool_size: 1`,
  `connect_timeout_ms: 0` and `None` options did: one connection per
  server, no connect timeout, plain TCP, no AUTH. A `pool_size` of 0 is
  still treated as 1. Adding an option to them is no longer a breaking
  change, as for `PoolConfig`.
- **Breaking:** the public config structs of `ringline`, `ringline-quic`,
  `ringline-h2` and `ringline-h3` have private fields and builder methods,
  as `Config` and `PoolConfig` do:
  - `ringline` `NvmeConfig`, `FsConfig` and `DirectIoConfig`: start from
    `Default::default()` and set `max_devices` (NVMe) or `max_files`, and
    `max_commands_in_flight`.
  - `ringline-quic` `QuicConfig`: built with `QuicConfig::builder()` (see
    the entry for the ringline-quic types above) or `QuicConfig::from_proto`,
    then `send_queue_capacity`, `max_transmit_datagrams`, `allow_mtud` and
    `rng_seed`. The builder refuses a configuration with neither a server
    nor a client TLS config, which could neither accept nor connect.
  - `ringline-h2` `Settings` and `ringline-h3` `Settings`, which decoded
    SETTINGS frames also return: each value has a getter of the field's name
    and a `with_` setter (`with_max_field_section_size`, which the h3 docs
    already named, now exists).
- `ringline` takes `bytes` from the workspace, so it requires 1.11.1 or
  later, as the other crates do. On io_uring a provided-buffer ring's
  buffers are an anonymous mapping instead of a heap `Vec`.
- **Breaking (`ringline-redis`, `ringline-memcache`, `ringline-ping`):**
  `CommandResult` is `#[non_exhaustive]`. Code outside the crates reads it
  in an `on_result` callback and can no longer construct it.
- **Breaking, behaviour (`ringline-redis`, `ringline-memcache`,
  `ringline-ping`):** `CommandResult::ttfb_ns` is `Some` for every
  instrumented operation that read a byte: the time from the operation's
  start to the arrival of the response's first byte, from `RecvArrival`. In
  0.6 it was `None` unless the removed kernel timestamp mode was on. Values
  are not comparable with ones recorded under that mode.
- **Breaking:** every worker has 65536 timer slots, and
  `ConfigBuilder::timer_slots` is removed. The pool defaulted to 256 and could
  be raised to 65535, one fewer than the 16-bit slot field in a timer's
  io_uring completion can name. At 65536 it takes about 1.7 MiB per worker.
  `ringline::TIMER_SLOTS` is the size. Remove `.timer_slots(n)` calls;
  `try_sleep` and `try_timeout` still report a full pool.
- On io_uring, consecutive queued copy sends on one connection, plaintext
  or TLS ciphertext, go out as one `sendmsg` even when they belong to
  different `send` calls (#628); before, each call took its own operation.
  Each awaited send still resolves with its own length, and one whose bytes
  are all sent resolves before the rest of the operation completes. A send
  error on a run that includes TLS ciphertext closes the connection, as a
  failed TLS chunk did before. `ringline/bytes` `sent` now counts TLS
  ciphertext sent in a coalesced run, which it did not count for
  intermediate TLS chunks. With 16-byte responses each sent by
  `send_nowait`, a client pipelining 32 requests per write cost 32 send
  operations per round before this change and 2 after; at depth 1 both
  cost 1.

- On mio, the event loop no longer waits out its idle poll timeout (10 ms
  by default) while a writable connection has sends queued. A task that
  queued a send after the loop's flush, such as one awaiting each send in
  turn, waited for that timeout before its send went out.

- An awaited send resolves with the length its caller passed. Under TLS
  that is the plaintext length: `send().await` used to report the ciphertext
  of the send's last record on io_uring and of all its records on mio, and
  `send_backpressured` the ciphertext on mio. A copy or zero-copy send
  whose completion reports zero bytes now resolves with a
  `WriteZero` error instead of `Ok(0)`, as `send_backpressured` already did.
  A `SendCompletion` polled again after it resolved panics; it used to return
  `Pending` (#617).

- The per-operation completion counters (`op` label) for io_uring remove
  `send_msg_coalesced_poll_out` and `send_recv_bufs_coalesced_poll_out`, and add
  `send_msg_zc_drain` and `send_backstop`.

- A stream send on io_uring carries `MSG_DONTWAIT` rather than `MSG_WAITALL` and
  waits for room in the event loop, so a send to a slow or half-closed peer holds
  no `iou-wrk` thread. Before, 16 stalled sends to half-closed peers held 16
  threads, which `iowq_max_workers` does not cap. A send that fills its socket
  costs more ring enters, and the `ringline/pool` counter `send_eagain` now counts
  ordinary backpressure (#605).

- **Breaking (`ringline-quic`):** the `QuicEndpoint` methods that read the
  clock now take `now: Instant` as their first argument, as `flush`,
  `handle_datagram` and `drive_timers` already did: `stream_recv`,
  `stream_recv_into`, `stream_finish`, `stop_sending`, `reset_stream`,
  `close_connection` and `send_datagram`. `batch(now)` also takes it, and the
  outermost guard flushes at that time when dropped; `BatchGuard::set_now`
  updates it for a batch held across an `.await`. The endpoint no longer
  calls `Instant::now()`, so a caller can read the clock once per event-loop
  iteration and a test can drive it on a simulated clock (#572).

- **Breaking (`ringline-h3`):** the `H3Connection` methods that can finish
  a stream, read from one or close the connection take `now: Instant` after
  the endpoint: `send_request`, `handle_quic_event`, `send_response`,
  `send_data`, `send_data_bytes` and `send_trailers` (#572).

- **Breaking:** `JoinHandle` (from `spawn_with_handle`) and
  `BlockingJoinHandle` (from `spawn_blocking`) resolve to
  `Result<T, JoinError>` instead of `T`. Add `?` (in a function returning
  `io::Result`) or `.expect(..)` to existing awaits. `Err` means the task
  panicked or, for `JoinHandle`, was cancelled (#547).

- **Breaking:** `signal::Signal` is `#[non_exhaustive]` and gains
  `Signal::TaskPanic`, which `Runtime::wait_on_signal` returns when a task
  panic shuts the runtime down under `TaskPanicPolicy::Shutdown` (#547).

- An unconnected port-0 UDP bind on more than one worker now shares one
  port across the workers. A multi-worker UDP client on such a
  bind receives each reply on whichever worker the kernel delivers it to, not
  necessarily the worker that sent the request. A client with one peer per
  bind can use `bind_udp_connected`, which gives each worker its own port
  when the local port is zero. A client that talks to several peers from one
  unconnected bind has no way to get a port per worker.

- **Breaking:** `ShutdownHandle` is renamed `Runtime`, with no alias. It
  controls shutdown, listener addresses, deferred listeners
  and registered regions, and dropping it shuts the workers down. Replace the
  type name; its methods are unchanged.

- `AsyncEventHandler::on_start`'s documentation no longer says the future runs
  before accepting begins. It runs concurrently with accepting; the doc now
  says so and points to `defer_listen` for a readiness gate. No behaviour
  change (#534).

- **Breaking:** `connect` and `connect_unix` return builders that resolve to an
  owned `Connection`. `connect_with_timeout`, `connect_tls`,
  `connect_tls_with_timeout`, and the `connect*` methods on `ConnCtx`,
  `Connection` and `SendHalf` are removed. TLS and the timeout are set on the
  builder, and `connect_unix` accepts a timeout for the first time. `UnixConnect`
  has no `tls` method, so TLS over a Unix socket does not compile (#528).

  ```rust
  let conn = connect(addr).await?;
  let conn = connect(addr).tls("example.com").timeout(d).await?;
  let conn = connect_unix(path).timeout(d).await?;
  ```

  `timeout` takes a `Duration`. `Duration::ZERO` arms a timeout that fires
  immediately, so callers that passed `0` to mean "no timeout" must omit the
  call instead. On a TLS connection the window covers the TCP connect, not the
  handshake.

- **Breaking, behaviour:** a connect builder submits on its first poll rather
  than when it is created. Two builders created and then awaited one after the
  other connect serially; pass both to `join` to connect concurrently. This
  matches `sleep` and `send_backpressured`, which also submit on first poll.

- **Breaking:** `join`, `join3`, `select` and `select3` accept `IntoFuture`
  rather than `Future`, so a builder can be passed directly. Every `Future` is
  `IntoFuture`, so existing callers are unaffected.

- **Breaking:** `ringline_redis::Client::{new, builder(..).build()}`,
  `ringline_memcache::Client::{new, build, build_binary}`,
  `ringline_ping::Client::{new, build}` and `H2Conn::from_conn` take a
  `Connection` instead of a `ConnCtx` and no longer return `Result`. Claiming
  the halves was their only fallible step.

- **Breaking:** `Pool::client` returns a `PooledClient` guard instead of an
  owned `Client`. The guard derefs to `Client`, and returns the client to its
  slot when dropped — or marks the slot disconnected if the connection is no
  longer alive, so a poisoned connection is not handed out again. Each slot owns
  its client, so a connection is split once, when it is opened, rather than on
  every checkout. Several clients can be checked out at the same time, as
  before. `client`, `connect_all`, `mark_disconnected` and `close_all` now take
  `&self`, and `lent_count` reports how many connections are checked out. `client`
  returns the new `Error::PoolExhausted` when every slot is checked out, which is
  distinct from `AllConnectionsFailed`; `connect_all` connects only the slots that
  are disconnected, so it can be called again or while clients are out (#528).

- Accept-time placement now hands a connection to an **idle** worker as soon as
  the accepting worker holds one, instead of waiting for a gap of two. The flat
  margin meant a worker first shed on its *third* connection, so when a pooled
  client opened about as many connections as there are workers the placement
  never ran at all — measured on the rack as 2 of 8 workers left idle in 3 of 3
  reps, now 0 in 9 of 9. The margin of two still applies between two non-empty
  workers. Merged accept mode only, so `unstable-accept` only (#457).

- With `unstable-accept`, `Runtime::set_worker_accepting()` takes a worker out of
  the accept
  rotation, or puts it back, for listeners in `AcceptMode::Merged`. It re-steers
  the `SO_REUSEPORT` group with an unprivileged classic-BPF program rather than
  closing the worker's socket, because closing one resets whatever is already
  queued on it. It does **not** drain: connections already queued on that
  worker are still accepted, and live connections stay where they are. Tier 2
  of `docs/listeners-and-accept-design.md` (#443).

- With `unstable-accept`, merged accept mode now places a connection at accept
  time instead of taking
  the kernel's 4-tuple hash: a worker that accepts while ahead of the quietest
  peer hands the raw fd over before the connection has any state. This is what
  makes `AcceptMode::Merged` viable for a pooled client, whose connections
  otherwise land by hash. Tier 1 of `docs/listeners-and-accept-design.md`
  (#443).

- With `unstable-accept`, `ConfigBuilder::accept_mode(AcceptMode::Merged)` gives
  each worker its own
  `SO_REUSEPORT` listener and a multishot accept on its own ring, removing the
  acceptor thread, the per-connection channel hop and the wake fd. Default
  stays `AcceptMode::Pool`, whose explicit round-robin placement the kernel's
  4-tuple hash does not match for a pooled client — at N connections over N
  workers roughly 1/e of workers get none. io_uring only, TCP listeners only
  (`SO_REUSEPORT` does not apply to Unix sockets, which keep their acceptor
  thread). Step 3 of `docs/listeners-and-accept-design.md` (#443).

- `RinglineBuilder::bind_tls(addr, TlsConfig)` terminates TLS on one listener
  with its own configuration, so a process can serve plaintext on one port and
  TLS on another, or two ports with different certificates. Previously
  `ConfigBuilder::tls()` was process-wide: every listener had to agree, which
  made the combination unexpressible once `bind()` could be called more than
  once. A listener bound with plain `bind()` still falls back to the
  process-wide config, so existing single-listener TLS setups are unchanged.
  Step 1b of `docs/listeners-and-accept-design.md` (#443).

- **Breaking:** `RinglineBuilder::bind()` and `bind_unix()` now **accumulate**
  listeners instead of overwriting each other, so a runtime can serve any mix of
  TCP and Unix listeners. Previously `bind_addr` was a single `Option`, calling
  both silently discarded the first, and per-connection settings were therefore
  process-global — `tcp_nodelay(true)` was accepted, documented, and then
  suppressed at run time for Unix binds. Each listener now answers for itself.

  Connections carry the [`ListenerId`] of the listener that accepted them,
  exposed as `listener()` on `Connection` and `SendHalf` (`None` for
  outbound), so one `on_accept` can dispatch across listeners. Ids follow
  `bind()` call order. `Runtime` gains `bound_addr_of()`, `bound_addrs()`
  and `listener_count()`; `bound_addr()` still returns the first TCP listener's
  address, so single-listener callers are unaffected at the call site.

  Per-listener TLS is not included — `TlsTable` holds one server config and both
  accept paths gate on it, so keying it by listener is a separate change.
  Step 1 of `docs/listeners-and-accept-design.md` (#443).

- mio: the connection lifecycle now follows io_uring's model. A peer FIN or
  a read error requests teardown immediately (`close_connection`), and
  teardown finalizes once queued sends have drained — a response sent after
  the peer's FIN is delivered in full — after which the connection task is
  dropped. Previously a mio task could keep running indefinitely after
  EOF. `Lifecycle::Closing` is entered only through `close_connection` and
  the `DriverCtx` close on both backends. The deferral is unbounded on mio. Design: `docs/mio-close-lifecycle-design.md`.

- Internal: connection lifecycle state is now explicit fields on
  `ConnectionState` (`read`, `lifecycle` and `write`; a `recv_arm` field was
  removed with the TCP provided-buffer ring, #716) instead of `RecvMode`
  doing triple duty; readers use `recv_finished()` and
  `close_requested()`. No observable change. Design:
  `docs/connection-state-model-design.md`.

- Internal: the write half is explicit state on both backends
  (`ConnectionState::write`: `Open` / `ShutdownPending` / `Shutdown`),
  replacing the `shutdown_pending` flag on the send state. The policy for a
  send after `shutdown_write` is the **Breaking:** entry above. Design:
  `docs/write-half-design.md`.

### Removed

- **Breaking:** park and adopt, which moved an established connection to
  another worker in merged accept mode: `offer_for_park` on `Connection`, `SendHalf` and
  `RecvHalf`, `AsyncEventHandler::on_adopt`, `ParkState`, the
  `ringline/park_abandoned`, `ringline/park_diag` and `ringline/park_drain_us`
  metrics (`metrics::park_abandon`, `park_diag`, `park_drain_us`), and the
  `park_started`, `park_completed` and `adopted` ops of
  `ringline/connections`. No release shipped them: they were added during 0.7
  development, and no `v*` tag, 0.6.12 included, has any of them, so nothing
  changes for a 0.6 user. A caller
  tracking `main` removes its `offer_for_park` calls and its `on_adopt`
  implementation. The `connections` ops added since 0.6.12 have new slot
  numbers: `accept_table_full` 2, `accept_register_failed` 3,
  `accept_queue_full` 4, `shutdown_failed` 5, `accept_error_backoff` 6,
  `acceptor_stopped` 7, `tls_handshake_timeout` 8. Merged accept mode, tier 1
  placement and `Runtime::set_worker_accepting` stay
  (`docs/park-abandonment-design.md`).
- **Breaking:** io_uring: `send_chain` on `Connection` and `SendHalf`
  (`send_chain` and `send_chain_nowait` on `ConnCtx` in 0.6), its builders
  `SendChainBuilder` and `ChainPartsBuilder`, and
  `ConfigBuilder::max_chain_length`. Sends on a connection go out in the
  order they are made, and a send that fails closes the connection and fails
  the sends queued behind it, as a failed chain did. Replace a chain with
  `send` calls one after another and await the last `SendCompletion`. Parts
  that fit one `send_parts(..).submit_batch(..)` can go as one batch with one
  completion: at most 32 parts and 8 guard parts, and on a plaintext
  connection the copy parts must fit one send-pool slot. A chain that found
  the pool short sent none of its parts; successive `send` calls can send
  the first parts before a later one is refused. A chain part's
  `MSG_WAITALL` send held an io-wq thread while it waited on a half-closed
  peer; no send does that now.

- **Breaking:** `fs::read` and `fs::write`, which took a raw pointer
  (#825). Use `fs::read_into` and `fs::write_from` (see Changed).

- The `timer`, `tick_timeout`, `deadline`, `timeout` and `send_backstop`
  values of the `op` label on `ringline/cqe_by_tag`: those completions no
  longer exist (#838).

- **Breaking:** `DirectIoCompletion`, `NvmeCompletion` and `DirectIoOp` are
  no longer public. Nothing constructed the two completion types, and their
  docs described a completion handler that never existed; the results they
  were to carry reach callers through the futures of `direct_io::read_into`,
  `direct_io::write_from`, `direct_io::fsync`, `nvme_read`, `nvme_write` and
  `nvme_flush`, and a failed NVMe command's status word through `NvmeStatus`
  (#871).
- **Breaking:** `DriverCtx` is no longer public, and `on_tick` and `on_notify`
  take no argument. The free functions work inside them:
  `ringline::request_shutdown`, `open_nvme_device` and `spawn`; a direct I/O
  file is opened from a task (see the direct I/O entry under Changed). A disk read,
  write or fsync goes in a spawned task, because `DriverCtx`'s versions
  returned a key that nothing could consume. Token-based sends, closes,
  cancels and queries from `on_tick` have no replacement: the task that holds
  the `Connection` does them, and other code reaches it through `mpsc` or a
  `CancellationToken`. Design: `docs/public-context-types-design.md`.
- **Breaking:** `UdpToken`, which no public API returned.
- **Breaking:** `ConfigBuilder::close_notify_timeout_ms`. It applied only to
  `DriverCtx::close`, and it was inert on mio. A TLS close after a fatal encrypt
  error keeps a fixed 5 s bound. `Connection::close` and a handler return stay
  unbounded, as they were.
- **Breaking:** `ConnCtx` is no longer public, and `as_conn` is gone from
  `Connection` and `SendHalf`. Applications hold a `Connection` or its halves;
  `ConnCtx::split`, `take_send` and `take_recv` have no replacement, because
  `Connection::split` is the only split and a dropped half cannot be taken
  again. A task that closes a connection it does not otherwise own needs the
  `SendHalf`. `peer_addr`, `tls_info`, `listener`, `is_outbound` and
  `is_recv_direct` have to be read from the `Connection` before it goes to a
  protocol client.
  Design:
  `docs/public-context-types-design.md`.
- **Breaking:** `Connection::cancel` and `ConnCtx::cancel`. Neither had a
  caller, and mio returned `Unsupported`. `select` on a `CancellationToken`
  interrupts a parked read.
- **Breaking:** `request_shutdown` on `Connection` and `SendHalf`; use
  `ringline::request_shutdown`.
- **Breaking:** the `ForwardToFuture` and `ForwardToConnFuture` exports.
  `forward_to_conn` returns `ForwardFuture<'_>` on both backends, and it holds
  the source half's borrow on mio as it does on io_uring, so a second forward
  from one source is a compile error on mio too.
- **Breaking:** `DriverCtx::connect`, `connect_unix`, `connect_with_timeout`,
  `connect_tls` and `connect_tls_with_timeout`. No task owned a connection
  opened this way, so the runtime closed it once it was established. On the
  mio backend in 0.6.x `connect`, `connect_tls` and their timeout forms left
  the connection open, so code that relied on that must change; `connect_unix`
  returned an error on mio. Call
  `ringline::connect` (or `connect_unix`) from a task instead; `ringline::spawn`
  starts one from `on_tick` or `on_notify` (#579).
- **Breaking:** on io_uring, the TCP provided-buffer ring: TCP and Unix
  connections receive directly (see Changed and Added), and only UDP receives
  through a provided ring. A worker no longer allocates the TCP ring's buffers
  (4 MiB by default) or registers the ring, whose entry array (one page by
  default) a kernel that charges rings charged to `RLIMIT_MEMLOCK`. With it go
  `ConfigBuilder::recv_buffer` and `recv_buffer_bgid`; remove those calls. On
  io_uring, `recv_direct_region` (32 KiB by default) sets the buffer an idle
  plaintext connection receives into and the most ciphertext a TLS connection
  receives at a time; a message larger than that buffer borrows a larger one
  (`recv_direct_pool_max`). On mio, accumulators now start at
  `recv_accumulator_capacity` (4 KiB by default) instead of the `recv_buffer`
  size (16 KiB by default); `recv_accumulator_capacity(16384)` restores 0.6's
  starting size. `recv_accumulator_max` must be at least 1 instead of at least
  that size. `pool::BUFFER_RING_EMPTY` counts only the UDP ring. Also removed:
  the fallback receive for messages larger than the ring, and the receive
  throttle for connections whose `forward_recv_buf` sends held ring buffers.
  `udp_recv_buffer_bgid(0)` with UDP configured, which 0.6 refused because it
  equalled the TCP ring's default group id, is accepted.
- **Breaking:** the `ringline/pool` counters `recv_parked`, `recv_fallback`
  and `forward_throttled` (`metrics::pool::RECV_PARKED`, `RECV_FALLBACK`,
  `FORWARD_THROTTLED`), and the `fallback_received` counter of
  `ringline/bytes` (`metrics::bytes::FALLBACK_RECEIVED`), which counted the
  TCP ring. The `[ringline diag]` line of `loop_diag` loses its `parks=` and
  `fallbacks=` fields.

- **Breaking:** `ConnCtx::forward_to` and `SinkFd` (io_uring only), which
  wrote a connection's received bytes to a socket or a buffered file, and
  `ConfigBuilder::recv_segment_reserve`, which in 0.6 applied to `forward_to`
  sources and to the segment readers removed below. Nothing replaces
  `forward_to` for a sink that is not a ringline connection: read with
  `with_bytes` and write the bytes. For a connection sink use
  `forward_to_conn` (see Added). `forward_hold_cap` now has no effect on
  io_uring.
- **Breaking:** the segment readers `segments`, `recv_owned_segment`,
  `with_segments` and `end_segments` (on `ConnCtx` in 0.6, io_uring only),
  and the types only they used: `SegmentReader`, `RecvSegment`,
  `RecvOwnedSegment`, `SegChain`, `SegConsumed` and `WithSegmentsFuture`.
  They read held buffers of the provided-buffer ring, which on io_uring only
  a TLS connection receives through. Parse with `with_bytes`, whose parser
  gets the buffered bytes as one `Bytes` it can slice without copying, or
  with `with_data`.
- **Breaking:** `metrics::pool::SEGMENT_STRANDED_ADOPTED`, the
  `segment_stranded_adopted` op of `ringline/pool`, which counted bytes a
  segment reader found in the accumulator.
- **Breaking:** `enable_recv_forward`, `forward_held`, `run_direct_echo`
  (io_uring only, with `DirectEchoFuture`), `set_recv_sink` and
  `take_recv_sink`, wherever `ConnCtx`, `Connection` or `RecvHalf` had them,
  on both backends. On io_uring they read from the provided-buffer ring,
  which no connection receives through any more except a TLS one, where they
  did nothing. On mio `forward_held` worked on every connection and
  `set_recv_sink` on every plaintext one (`enable_recv_forward` did nothing),
  and code that used them there no longer compiles. Echo or forward with
  `with_data` and `send` or `forward_recv_buf`, or with
  `forward_to_conn`. A recv sink is replaced by copying out of `with_data`
  into the caller's buffer, which on mio is one copy more than the sink.
  On io_uring every replacement for `run_direct_echo` wakes a task per
  receive.
- **Breaking:** the client methods that read a value from provided-buffer
  segments, which a plaintext connection no longer has:
  ringline-redis `Client::get_stream` and `Pool::get_stream` (and
  `ValueStream`),
  `Client::recv_get_discard`, `Client::recv_get_segments` and `GetMeta`, and
  ringline-memcache `Client::get_stream` (and `StreamValue`),
  `Client::get_cas` (and `CasStreamValue`). Use `get`, or `recv_meta` in
  ringline-redis to read a GET reply without keeping the value; for a CAS
  token, ringline-memcache `gets`. ringline-redis `recv_meta` drains a GET
  reply through `with_data` on every connection. No remaining method hands
  a caller a value's bytes in pieces as they arrive; `get` and `gets`
  return the whole value.
- **Breaking:** the TCP kernel receive-timestamp mode is removed: the
  `timestamps` cargo features of `ringline`, `ringline-memcache`,
  `ringline-redis` and `ringline-ping`, `ConfigBuilder::timestamps`,
  `Connection::recv_timestamp` and `RecvHalf::recv_timestamp`
  (`ConnCtx::recv_timestamp` in 0.6), and `ClientBuilder::kernel_timestamps`
  in the three client crates. A connection held
  one timestamp, which each receive completion overwrote, so with pipelining
  or a task that ran late a response was timed against a later completion's
  timestamp. The send side of each measurement was a user-space
  `CLOCK_REALTIME` read. The mode also replaced the receive path under
  measurement with a separate multishot `recvmsg` handler. That handler
  copied every byte out of the provided buffer (into the accumulator, or a
  recv sink when one was set), lent no buffers, ran only on plain rings, and
  had no TLS or segmented-receive handling. A TLS connection appended
  ciphertext to its accumulator, a `forward_to` longer than the bytes
  already buffered did not complete until the peer closed and then returned
  short, and bytes held for a segment reader could be delivered after newer
  ones. UDP `recv_batch_timed` is unchanged. Client latency is timed with
  `Instant`. Remove `.timestamps(..)` and `.kernel_timestamps(..)` calls and
  the `timestamps` feature from `Cargo.toml`.
- **Breaking:** `send_nowait` and `send_chain_nowait` on `Connection` and
  `SendHalf` (on `ConnCtx` in 0.6), and the `AsyncSendBuilder::submit_batch`
  that returned no completion. Replace `send_nowait(data)` with `send(data)`
  and drop the `SendCompletion` it returns: dropping it does not cancel the
  send, and `send` returns the same errors at the call. Drop it at once: a
  `SendCompletion` kept alive, in a `let _sent =` binding or a `match` arm
  `Ok(_)`, wakes its task when the send completes. `Ok(())` patterns become
  `Ok(_)`. `send_chain_nowait` is removed with `send_chain` (see the
  `send_chain` entry above).
  `submit_batch_await` is now `submit_batch` (see Changed): drop its
  completion where the caller does not wait for the send. A batch that carries
  no bytes is refused with `InvalidInput`. The old `submit_batch` returned
  `Ok(0)` for one with no parts; in 0.6 on an io_uring plaintext connection
  one with at least one part took a pool slot and broke the queue (see Fixed),
  and on TLS or mio it sent nothing.

### Fixed

- `close()` (`SendHalf::close`, `Connection::close`) took effect only once
  every other task stopped sending on the connection, on io_uring, mio and
  the `ringline_uring_backend` build. A task holding a `SendHalf` shared
  through `Rc<RefCell<_>>` and looping on awaited sends was never refused:
  each send's completion woke it, and its next send was queued before the
  queue drained, so the peer saw the end only when the writer stopped (3.7 to
  3.9 s after the close, at the writer's own 4 s limit, in the new test). TLS
  connections already refused such sends behind the close_notify. Every send
  the application starts after `close()` is now refused with `NotConnected`:
  `send`, `send_parts` (`build`, `submit_batch`, `submit_batch_admitted`),
  `send_admitted`, `send_backpressured` and `forward_recv_buf` (once the
  connection has been released, the three that wait for pool capacity fail
  with `ConnectionAborted`, as before). That includes a send after a `close()`
  made between the pieces of a split bounded send, which failed with
  `BrokenPipe`. A `forward_to_conn` into the closed connection fails with
  `EPIPE` (on io_uring it was accepted on plaintext). Sends accepted before
  the close are still written to the socket, in order, ahead of the end. Sends the runtime makes itself (a TLS
  close_notify or KeyUpdate reply, a partial-send resubmit, a parked retry)
  are not refused. A dropped last handle leaves no handle to send with, and
  is unchanged; a connection task's return is the next entry (RINGLINE-223).

- A connection task's return took effect only once a task it spawned
  stopped sending on the connection, on io_uring, mio and the
  `ringline_uring_backend` build. A writer holding the connection's
  `SendHalf` and looping on awaited `send`s or `send_backpressured`s was
  never refused: each completion woke it, and its next send was queued
  before the queue drained, so the peer saw the end only when the writer
  stopped (3.80 s after the return, at the writer's own 4 s limit, in the new
  test `task_return_refuses_sends`, on each build). TLS connections already
  refused such sends behind the close_notify the return queues. Every send
  the application starts after the return is now refused with
  `NotConnected`, as after `close()`: `send`, `send_parts` (`build`,
  `submit_batch`, `submit_batch_admitted`), `send_admitted`,
  `send_backpressured` and `forward_recv_buf` (once the connection has been
  released, the three that wait for pool capacity fail with
  `ConnectionAborted`). A `forward_to_conn` into the connection fails with
  `EPIPE` (before, on plaintext it was accepted on io_uring only, mio and
  the `ringline_uring_backend` build already refusing it, and into a TLS
  sink it failed with `EPROTOTYPE`); on io_uring one already running stops
  at its next chunk with `EPIPE`, as on the portable driver. Sends accepted
  before the return are still written to the socket, in order, ahead of
  the end; as before, the peer can lose the tail when this end closes with
  unread input. A bounded send already waiting for send-pool capacity at
  the return keeps its place and is sent only if capacity comes before the
  close is finalized; otherwise it fails with `ConnectionAborted`. The
  close does not wait for it, as before. If a split send has queued some
  of its pieces and not all, it and every bounded send waiting behind it
  fail with `BrokenPipe`, and the peer sees the message truncated. On TLS a
  waiting send fails with `NotConnected`, since it would follow the
  close_notify.

  What users can notice: a handler that spawns a task owning the send half
  and returns at once used to get that task's first sends out on
  plaintext; they are now refused with `NotConnected`. `on_accept` already
  documented that its return closes the connection. Keep the handler
  running until the other task is done. A panic, `close()`, `abort`,
  `shutdown_write` and a peer's FIN are unchanged (RINGLINE-226).

- io_uring, `AcceptMode::Merged` (`unstable-accept`): a connection whose
  handshake was still in progress when a worker stopped, failed or on its own
  `request_shutdown()` while the runtime ran on, and that finished after the
  worker's drain, stayed open and silent until the runtime shut down: its SYN
  had chosen the stopped worker's `SO_REUSEPORT` socket before the steering
  changed, and nothing accepted on that socket any more. A thread (`rl-reap`),
  started when the first such worker's drain ends, now accepts and closes
  whatever reaches a stopped worker's merged sockets until the runtime shuts
  down or stops accepting, so the client sees its connection end. An
  `accept` error such as `EMFILE` makes it wait 10 ms, counted in
  `accept_error_backoff` as the acceptors count it, and keep the socket; it
  gives a socket up only when `accept` reports it cannot accept (`EBADF`,
  `ENOTSOCK`, `EINVAL`) or the poll reports a hangup or an error. If the
  thread cannot be started, or its `poll` fails with an error other than
  `EINTR` or `ENOMEM`, a warning is logged and the next worker's drain starts
  it again. Measured
  with 40 clients connecting at once over an 80 ms round trip (netem), worker
  0 of two stopping, ten rounds of each kind: before, up to 17 of the 40 were
  left open and silent in a round (in 8 of 10 rounds) for a requested stop,
  and up to 21 (in 9 of 10) for a failed worker; after, none in any round,
  each client served or closed within 2 s (RINGLINE-214).

- io_uring, `AcceptMode::Merged` (`unstable-accept`): a worker that stops
  because its handler called `request_shutdown()`, while the runtime and its
  other workers run on, now leaves the `SO_REUSEPORT` rotation as a failed
  worker does. Before, its socket stayed listening with nobody accepting, so
  connections queued on it, and a share of every later one, stayed open and
  silent until the runtime shut down. The connections already queued on it
  are closed, and later ones reach the workers still running; the stop is not
  reported as a worker exit (no `Signal::WorkerExited`). When the last worker
  stops itself the merged listeners are shut down, so a connect is refused.
  A connection whose handshake finishes after the worker's drain is closed
  too (RINGLINE-214, above).
  A stop during a whole-runtime shutdown is unchanged. The portable driver
  runs `AcceptMode::Merged` as the pool and was not affected (RINGLINE-210).

- On the mio backend, a send that fails with `EPIPE` after the backend's
  hangup check has read the socket's error now reports that error
  (`ECONNRESET` for a peer's reset, `ETIMEDOUT` when the kernel times the
  connection out), and so does a read made after it. Both reported `EPIPE`
  before. On io_uring both already reported the socket's error. On either
  backend a send can still fail with `EPIPE` when a read that was already
  waiting took the error.
- bench-client's closed-loop `ops/s`, `total_ops` and latency samples now
  count exactly the operations that complete in the measured window
  (RINGLINE-158). Each connection task added its count to the total in
  multiples of 256 and the rest only when it returned, so up to 255
  operations per connection were wrong: warmup operations were counted as
  measured ones, and a task still waiting for a response when the run
  stopped added nothing of its rest. Warmup operations' latency samples were
  in the histogram too. The error grows with the connection count and
  shrinks with the operations each connection completes: over loopback,
  1,000 connections at 22 to 30 operations each in a 5 s window were
  reported 54% high to 74% low, and 10,000 connections at 22 to 24 each
  69% to 83% low. A figure from a closed-loop run before this fix is off by
  up to `255 x connections` operations over its window. The open loop's
  samples also stop at the end of the window, and a task still waiting
  then keeps its samples.

- A plaintext connection holding received bytes its task had not read was
  closed, and its task dropped with those bytes unread, when the runtime saw
  the peer reset the connection, through a failed send or a failed receive,
  while the task waited on something other than a read (a timer, for
  example). The connection now stays open: `is_alive()` returns `false`, the
  task reads the bytes and then the end, and the connection closes when the
  task drops it. Its write half is shut, so later sends fail with
  `BrokenPipe`. A connection with nothing left unread still closes. A task
  that relied on being dropped when a send failed now runs on, and holds its
  connection slot until it returns.

- On io_uring, a bounded TLS send (`send_admitted`, `send_backpressured`,
  `submit_batch_admitted`) waiting for send-pool capacity in another task
  now fails with `NotConnected` when the connection's own task returns.
  Before, it waited in the worker's capacity queue, delaying bounded sends
  on other connections, until the pool freed room (and the send was then
  refused) or the connection was torn down. A plaintext send in that state
  still waits; `close()` fails both. The next entry covers a connection with
  a send between two of its pieces.

- On both backends, when the connection's own task returns while a bounded
  send in another task is between two of its pieces, that send and every
  other bounded send waiting on the connection now fail with `BrokenPipe`
  and the message `write half shut: a split send stopped after N of M
  bytes`, on plaintext and TLS connections. Before, they waited in the
  worker's capacity queue until the peer read enough to free room (and were
  then refused) or the connection was torn down.

- On both backends, when a connection's `on_accept` task panics, every
  bounded send (`send_admitted`, `send_backpressured`,
  `submit_batch_admitted`) that another task has waiting for send-pool
  capacity on the connection now fails at once, on plaintext and TLS: with
  `BrokenPipe` and the message `write half shut: a split send stopped after
  N of M bytes` if a send on the connection is between two of its pieces,
  and otherwise with `NotConnected`. Before, it waited until the pool freed
  room or the connection was torn down.

- On both backends, a bounded send between two of its pieces in another task
  also fails at once with that `BrokenPipe` when the connection's task
  returns and drops both halves of the connection as it does. Before, it
  failed at once only if another task held a half.

- On io_uring, a close that sends no close_notify (after a handler's panic or
  a connection error) now shuts the write half when a bounded send is between
  two of its pieces, as the portable driver does, so no later send follows
  the part of the message already queued.

- On the portable driver (mio, and the opt-in `ringline_uring_backend` build on
  io_uring), a send error on an established plaintext connection whose read
  half is open now drains bytes already queued in the socket (cancelling any
  in-flight receive or hangup poll first and reading without waiting up to the
  1 MiB abort-drain budget) before ending the read half with the send error,
  matching the io_uring driver. A `forward_to_conn` from that connection sends
  the drained bytes to its sink, and counts them, before it resolves, unless
  the sink refuses them. On a plaintext receive or hangup error while unread
  bytes remain in the connection's accumulator, the portable driver now
  records the error on the read half and leaves the connection open until the
  reader consumes the buffered bytes and closes it (matching the TLS receive
  error path).

- In the opt-in portable-driver build on io_uring
  (`RUSTFLAGS="--cfg ringline_uring_backend"` on Linux 6.8+), worker setup now
  returns `Error::RingSetup` and `Error::BufferRegistration` directly instead
  of flattening them into `Error::Io`, workers no longer spawn idle `rl-disk-*`
  threads (all filesystem and direct I/O operations run on the ring, capping
  single-call read/write lengths at `0x7fff_f000` bytes as Linux does, and
  `ConfigBuilder::disk_io_threads(0)` is accepted with `fs` or `direct_io`
  enabled). On the portable driver generally, `ringline/recv_direct` counters
  (`armed`, `known_length`, `bytes`, `hangup`, `stale`, plus `poll_first` on
  `ringline_uring_backend`) are now incremented, and a connection closed by the
  orphan drain with `tick_timeout_us(0)` no longer blocks in `wait_for_io`
  before its close is finalized.

- A `max_registered_regions` above 16384, the most slots io_uring's
  registered-buffer table has, is refused by `build()` on every backend,
  instead of failing every worker's ring setup on io_uring with `EINVAL`.
  A mio build that set a larger value now fails at `build()`.

- On both backends, a reset (`ECONNRESET`) that arrived on a TLS connection
  whose task had not yet read all the decrypted plaintext closed the
  connection with that plaintext unread. Now the read half ends with the error and the
  connection stays open, so the task reads the plaintext and then gets
  `ECONNRESET`. The reset also shuts the write half: every later send fails
  at once with `EPIPE` (`BrokenPipe`), a send already queued fails on the
  socket without closing the connection, and `is_alive()` is false from the
  reset on. The connection closes when the task drops it. A reset that arrives after the
  runtime has read the peer's end (its FIN, or a close_notify) is not seen
  by a receive; the next send reports it, shuts the write half the same way,
  and leaves the connection open, so `is_alive()` turns false and the task
  reads the plaintext and then `0`, the end it had before the reset. Under
  mio's poll selector (Hermit without `ringkern-backend`) a reset behind TLS
  records nothing has read is seen only when a read or a send reaches it,
  and a send that reaches it first closes the connection with those records
  never decrypted.

- On io_uring, a UDP socket bound with `udp_bind_connected` received with a
  plain `recv`: with `udp_gro` on, a coalesced GRO receive was delivered as
  one datagram with its segments joined, and a datagram longer than a
  `udp_recv_buffer` buffer was delivered cut short. It now receives with
  `recvmsg` as an unconnected socket does: GRO segments are delivered one
  datagram each, and a datagram too long for the buffer is dropped. In
  0.6.12 and earlier.

- With `udp_gro` on, `recv_batch` and `recv_batch_timed` delivered again the
  segments of a GRO receive that `recv_from` or `with_datagram` had already
  returned. Both backends; affects 0.6.

- On io_uring, worker exit did not wait for UDP sends in the kernel or
  cancel a UDP socket's multishot receive: it could free the send copy
  pool, the send slots' `msghdr`s and the receive's provided buffer ring
  while the kernel could still use them. Exit now cancels every request on
  each UDP socket and waits for their completions, within the existing
  10 s shutdown bound, after which what is still in flight is leaked
  instead of freed.

- On io_uring, a failed `setsockopt(SO_REUSEPORT)` on a UDP socket bound to
  a fixed port was ignored, so a second worker's bind of the port failed
  with `EADDRINUSE` instead of the first error. Setup now returns the
  error, as on mio.

- On io_uring, `UdpSocket::send_ready` resolved while the send copy pool had
  no free slot, so the `send_to` that followed returned `PoolExhausted`. It
  now waits for a pool slot as well as a socket send slot, and a slot
  returned to the pool wakes it. In 0.1.1 to 0.6.12. (#1049)

- `recv_ready` resolved on bytes that an in-flight receive held, which a
  read cannot take until that receive completes. It now counts only the
  bytes in the connection's accumulator. No release is affected: the held
  bytes were introduced on io_uring after 0.6.12, and on mio by #1026.
  (#1049)

- An outbound TLS connect whose send failed before the handshake completed
  (for example the ClientHello's write meeting a reset from the peer)
  resolved its `ConnectFuture` `ConnectionAborted`, on both backends,
  instead of the send's error; it now resolves with the send's error. In
  0.4.0 to 0.6.12. On mio, a send error on a connection that was already
  closing was also reported to its reader; it no longer is (not in any
  release). (#1050)

- A parse closure that returned `Consumed(n)` for more bytes than it was
  shown made `with_data`, `with_bytes` and `try_with_data` return `n`, and
  the empty call at end of stream returned the closure's `n` as well; in a
  debug build `with_data` and `try_with_data` panicked on a
  `debug_assert!`. In 0.1.0 to 0.6.12. `with_data_result`, which is not in
  a release, did the same. Every reader now treats such an `n` as the
  length shown, and the end-of-stream call returns 0. (#1051)

- A `with_bytes` callback that panicked lost the connection's buffered
  bytes: a task that caught the panic, or another holder of the connection,
  read again with nothing buffered and waited for more. The bytes are now
  put back before the panic continues. In 0.1.0 to 0.6.12. On io_uring, a
  `with_data` or `try_with_data` callback that passed the whole buffer to
  `forward_recv_buf` and then panicked made the next read deliver its bytes
  twice; that path is not in a release. (#1051)

- The direct-receive buffer pool could hold more memory than
  `recv_direct_pool_max`: a connection that closed after reading a message
  in a borrowed buffer gave the pool the unused tail of that buffer, which
  the pool counted at the tail's size while it kept the whole allocation
  (4 MiB counted as 1 MiB under a 2 MiB cap). The pool now counts the whole
  allocation, and keeps nothing while a slice of it is held. Not in a
  release. (#1051)

- On io_uring, a connection with no read parked could miss its peer's FIN
  or reset when the socket's error queue held a message (`IP_RECVERR`, TX
  timestamps): when its hangup poll fired and the peek that followed found
  nothing to read (`-EAGAIN`), nothing was armed again. The poll is now
  armed again, at once the first time and after 1 s when the next peek
  also finds nothing. Not in a release. (#1052)

- On io_uring, when the ring refused the push of a connection's hangup poll,
  the worker retried it at its next tick (10 ms by default). With
  `tick_timeout_us(0)` it retried only after some other event woke it, so a
  peer's FIN or reset on that connection could go unseen while nothing else
  happened. The owed push now bounds the worker's wait under the same backoff
  as the other refused pushes. Not in a release. (#1055)

- On io_uring, a UDP socket whose multishot receive ended with an error
  that repeats on every re-arm (`EINVAL`, `EFAULT`, `EBADF`, an LSM's
  `EACCES` or `EPERM`) re-armed at once each time, so the worker spun at
  full CPU. A receive that ends with an error now re-arms at once only
  after an ICMP error or `EINTR`, as the mio backend's receive does. After
  any other error, or at the 17th end in a row with no datagram between
  them, it re-arms after 10 ms. One `warn` line per second per socket reports the delay, and
  `ringline/udp` `op=recv_delayed` counts it. The socket is never stopped.
  In 0.1.1 to 0.6.12. (#1056)

- On io_uring, a UDP socket bound with `bind_udp_connected` dropped every
  zero-length datagram from its peer: `recv_from` never returned it and
  `ringline/udp` `op=datagrams_received` did not count it. The mio backend
  and unconnected io_uring sockets delivered it. It is now delivered as an
  empty datagram. In 0.2.0 to 0.6.12. (#1058)

- On io_uring, a datagram sent to the peer of a UDP socket bound with
  `bind_udp_connected`, while the socket held a pending ICMP error from an
  earlier datagram (the peer's port was unreachable), was dropped:
  `send_to` had already returned `Ok`, and the send completed with the
  earlier datagram's `ECONNREFUSED`, counted in `ringline/udp`
  `op=send_errors`. Such a send is now made once more, as the mio backend
  retries it, and counts as a send error only if that also fails. A send
  to another address on the same socket is not retried, on either
  backend. The resent datagram can follow sends made after it. In 0.2.0
  to 0.6.12. (#1063)

- On Linux with the mio backend (a `force-mio` build, or one made on a
  host with a kernel older than 6.8), a send waiting for room on a
  Unix-domain connection whose peer called `shutdown(SHUT_RD)` waited until
  the peer closed: every write fails with `EPIPE`, and no readiness event
  reports it. The mio backend now retries a send waiting for room once a
  second, as io_uring's send backstop does, so the send fails with `EPIPE`
  within about a second. On macOS a write after a Unix peer's `SHUT_RD`
  returns `EAGAIN` until the peer closes, so there the send still waits
  for the close. In 0.1.0 to 0.6.12. (#1062)

- A connect whose setup failed with an operating-system error resolved to
  an `io::Error` of kind `Other` wrapping a `ringline::Error::Io`. It now
  resolves to that error, with its own kind: `socket(2)` failing (for
  example `EMFILE`); on io_uring, a fixed-file registration error or, on
  `connect_unix`, a path too long for `sun_path` (`InvalidInput`); on mio,
  a backend registration error. Other setup failures, such as a full
  connection table, are still kind `Other`; for a connect the io_uring
  submission queue refuses, see the entry under Changed. A caller that
  downcast `get_ref()` to `ringline::Error::Io` to recognise a setup
  failure no longer finds one.
  Every release wrapped these errors as kind `Other`: 0.1.x with a message
  only, 0.2.0 to 0.6.12 with the inner `ringline::Error`. (#1043)

- A Unix peer address whose path is not valid UTF-8 was reported as
  `PeerAddr::Unix` with an empty path, the same as an unnamed peer. The
  path now keeps its bytes. In 0.1.0 to 0.6.12. (#1044)

- mio: the receive loop of a connected UDP bind stopped at the first receive
  error other than `WouldBlock` and `ECONNREFUSED`. Readiness is
  edge-triggered, so the datagrams queued behind a one-shot ICMP error
  (host or network unreachable, protocol unreachable, fragmentation needed,
  IPv6 administratively prohibited, as a firewall's reject sends) waited
  until another datagram arrived. The next receive is now armed at once
  after each errno Linux reports for a hard ICMP error and after `EINTR`;
  after any other error, or the 17th such error in a row, it waits 10 ms
  (see Changed). Connected binds have been connected
  on mio since #573, which is not released, so no release is affected.
  (#1039)

- A `Drop` that used a connection while its worker was exiting panicked
  with "called outside executor". A worker drops its remaining tasks after
  its driver is gone, so a value held by a connection's task whose `Drop`
  called `send`, `send_parts().build`, `submit_batch`, `forward_recv_buf`,
  `forward_to_conn`, `shutdown_write`, `eof_truncated`, `tls_info`,
  `peer_addr`, `listener`, `is_outbound`, `try_with_data`,
  `zero_copy_capped` or `send_pool_held` panicked there: the rest of the
  `Drop` did not run, and under `TaskPanicPolicy::Shutdown` the worker's
  join returned an error. With no worker running, the sends now return
  `NotConnected` ("ringline worker has exited"), the future from
  `forward_to_conn` resolves to `EPIPE`, `shutdown_write` does nothing,
  `send_pool_held` returns 0, and the others return `false` or `None`. Both
  backends (`zero_copy_capped` on io_uring only); not checked against
  releases. (#1038)

- `bind_unix` deleted whatever file was at its path before binding, a
  regular file included. It now removes only a socket; with a file of any
  other type at the path, a symbolic link included (even one to a stale
  socket), `launch` fails with `EADDRINUSE` and the file is left in place.
  In 0.1.0 to 0.6.12. (#1036)

- A Unix socket path longer than `sun_path` allows (103 bytes on macOS, 107
  on Linux) was cut short without an error: `bind_unix` bound a socket at
  the shortened path and `launch` returned `Ok`, and on io_uring
  `connect_unix` connected to the shortened path. `launch` now fails with an
  `InvalidInput` error and removes nothing at the path first; `connect_unix`
  resolves to an error of kind `Other` wrapping that `InvalidInput` error. In
  0.1.0 to 0.6.12. (#1036)

- A `with_bytes` callback that closed its own connection
  (`SendHalf::close` or `Connection::close`) and returned `NeedMore`,
  `NeedAtLeast` or `Consumed(0)` parked the read instead of resolving it to
  `0`, as `with_data` does. In an `on_accept` task
  the close then released the connection and dropped the task without the
  read returning. `with_bytes` now checks the receive state after its
  callback. Both backends, in 0.3.0 to 0.6.12. (#1035)

- io_uring: a launch with UDP sockets, NVMe devices, fs or direct I/O
  configured could fail with EMFILE ("io_uring refused N entries") whenever
  the `RLIMIT_NOFILE` soft limit ended up below `max_connections` plus those
  subsystems' slots, for example after the check raised it from the usual
  1024 to `max_connections` plus overhead. Each worker's fixed file table also
  holds one slot per UDP socket, NVMe device, fs file and direct I/O file. With one worker, the default
  `max_connections` and fs on, more than 8 UDP sockets was enough. The check
  now counts those slots. On mio it counts the descriptors they hold in each
  worker, which raises the requirement by 64 per worker with the default fs
  config. (#1031)

- mio on Linux built with `--cfg mio_unsupported_force_poll_poll` (mio's
  poll(2) selector, which Hermit uses): a TCP connection stopped reading
  after its first read (from #396 and #756, not released). A connection
  whose peer reset it could stay open with its tasks never woken, when
  poll(2) reported only the error (not checked against releases). A UDP
  socket with `udp_gro` stopped receiving after its first batch (releases
  from 0.2.0). A connected UDP socket stopped receiving after an ICMP error
  (from #573, not released). On Hermit, and under that cfg, a `writable`
  future that found the socket full with no send queued was not woken when
  the socket drained (from #969 and #999, not released). Under that cfg on
  macOS a connection still stops receiving events once its peer
  half-closes: macOS poll(2) reports `POLLHUP` then, and mio's poll
  selector drops the descriptor.
- mio: a send on a connection whose write side was shut down raised SIGPIPE,
  which kills a process that has not set SIGPIPE to ignored (a binary that
  restores the default disposition, or a C program embedding ringline; Rust
  binaries ignore it by default). The send now fails with `BrokenPipe`.
  Releases from 0.1.0 have this. On Linux and Android the flush wrote with
  `writev`, which cannot carry `MSG_NOSIGNAL`, and now uses `sendmsg` with
  it (Android is not tested). On macOS the flush still uses `writev`;
  accepted connections did not have `SO_NOSIGPIPE`, and now do, and
  outbound connections already had it.
- Linux: `physical_core_count()`, and so the default worker count, counted
  only the cores below the lowest-numbered offline CPU (#974). Releases from
  0.2.0 have this. On a host booted with `nosmt` that numbers SMT siblings
  adjacently, every odd CPU is offline and the count was 1. On such a host
  `launch()` failed when two or more workers with `pin_to_core` on (the
  default) pinned a worker to an offline CPU. Before 0.2.0 the default
  worker count was the online CPU count, `launch()` succeeded, and each
  worker pinned to an offline CPU exited, so the connections assigned to it
  were closed. When `core_offset` plus the worker count exceeds the physical
  cores, this can still happen, because those workers pin raw logical ids.
- io_uring: an `ENOMEM` from registering memory that fits within the
  `RLIMIT_MEMLOCK` soft limit by itself, a buffer added through
  `Runtime::register_region` or a ring's regions at setup, no longer says the
  limit is too low for that memory and suggests `ulimit -l` with its size, a
  limit the process already has. It now says that if the limit is the cause,
  memory already charged used the rest of it, including the regions
  registered on the process's other rings (for a worker's ring at setup, the
  same regions on the other workers' rings). An `ENOMEM` from
  `Runtime::register_region` also gives the regions already registered and
  the total the rings need with the new one, and names what that total
  leaves out, including the fixed-buffer send probe's buffers and ring.
  0.6.3 to 0.6.12 gave advice sized to that memory alone: registering a
  32 GiB arena in 1 GiB regions with 8 workers under a 31 GiB limit failed
  at the fourth region with "Raise it with `ulimit -l 1048576`".
- io_uring: the `ringline/bytes` counter with `op=sent` now counts every
  TLS record a connection sends, handshake and alert records and every
  ciphertext chunk of an application send (#846). Every 0.6 release counted
  only the last chunk of each TLS application send there, and no handshake
  or alert bytes. The mio backend counts the same records, except the
  close_notify it writes as a connection closes.
- Linux, transparent huge pages `always`: the send copy pool no longer
  becomes resident in 2 MiB huge pages around the slots small sends write
  (#936). In every 0.6 release a send's first write to a slot could fault
  in the whole 2 MiB range around it. Writing the first page of 512 slots
  of a 2048 × 64 KiB pool made 32 MiB resident, and 2 MiB under THP
  `never` (Linux 6.12); the cost is per worker. A pool that
  `prefault_buffers` does not prefault is now advised `MADV_NOHUGEPAGE`. A
  prefaulted pool, resident in full either way, keeps huge pages. On Unix the
  pool is an anonymous mapping of its own, so the advice covers no other
  memory, and a pool that is not prefaulted has no resident page until a
  send writes it (#1059). Every 0.6 release allocated the pool with
  `vec![0; n]`. Once glibc has freed a mapped allocation of at most 32 MiB,
  it serves smaller ones from its heap, and `calloc` then writes the recycled memory,
  so the default 16 MiB pool could be resident at creation.
- A connection slot no longer holds a recv accumulator allocation while no
  connection uses it (#935). Every 0.6 release allocated an accumulator for
  every slot at startup, `recv_accumulator_capacity` bytes on io_uring and
  the `recv_buffer` size (16 KiB by default) on mio, so a worker held
  `max_connections` of them however few connections it served. On io_uring
  at 28 workers, `max_connections(4096)` and a capacity of 1 MiB, that was
  about 113 GiB of address space and, with transparent huge pages off,
  450 MiB of RSS. At 8 workers, RSS grew 1.6 MiB/s, khugepaged's scan rate,
  for a whole 300 s run. The accumulator is now allocated at the
  connection's first data, and dropped when the connection closes. On
  io_uring a plaintext connection is allocated its buffer when its first
  read arms a receive, at the size `recv_direct_region` documents.
- io_uring, with `unstable-accept` in `AcceptMode::Merged`: a worker whose
  multishot accept ended with `EMFILE`, `ENFILE`, `ENOBUFS` or `ENOMEM`
  re-armed it at once, each re-arm failed at once, and the worker ran at
  full CPU until a file descriptor freed. It now re-arms after 10 ms, as the
  pool acceptor does, and counts `accept_error_backoff` (#826). With
  several merged listeners, an accept ending on one listener re-armed every
  listener, adding a duplicate accept on each of the others (#827). A
  re-arm that could not be pushed to a full submission queue was not
  retried until the worker's eventfd fired, so the worker could stop
  accepting on that listener (#915); it is now retried on the next loop
  iteration.
- io_uring: a submission queue that stays full no longer closes connections
  or fails sends (#830). A partial-send resubmit the ring refused on two
  retries was failed with `max retries during send resubmit` (or `...
  coalesced send resubmit`, `... zc send resubmit`) in every 0.6 release,
  and from 0.6.6 a queued send was failed the same way with `max retries
  during send submit`; its connection was closed. The send now stays
  queued, in order, and is pushed again until the ring takes it. A
  receive the ring refused closed the connection; the receive is now armed
  again after the next wait, and the read stays pending. While either is
  owed the worker retries after every wait and bounds the wait by the next
  retry: zero for the first refusal of a run if it was made while tasks
  ran, otherwise 50 µs, doubling on each refused retry up to 10 ms. The
  same backoff covers a submit the kernel refuses with `EAGAIN`, after
  which the worker now waits instead of returning at once, and a refused
  UDP re-arm or merged accept arm, which kept the worker from blocking at
  all. The gauge `ringline/ring/push_retries_pending` shows how many are
  owed, `ringline/ring` `op=push_retry_waits` counts the
  waits, and after 1 s of refusals the worker logs one line at `warn`.
- io_uring: an fs, direct I/O or NVMe call no longer fails when the ring
  refuses its submission (#877). A call that found the submission queue full
  and whose inline submit failed with `Interrupted`, `EBUSY` or `EAGAIN`
  returned that error in every 0.6 release. The operation is now queued and
  pushed again after the worker's next wait, retried with waits of 50 µs
  doubling to 10 ms while the kernel keeps refusing, and counts in
  `ringline/ring/push_retries_pending`.
- Timers (#836, items 1 and 2):
  - A sleep or deadline too far out for the clock is never reached instead
    of failing. On io_uring, a `Duration` with more than `i64::MAX` seconds
    made a negative `tv_sec`, which the kernel refused with `EINVAL`, and the
    sleep stayed pending without an error. On mio, `sleep(Duration::MAX)`
    panicked adding it to an `Instant`, and `Deadline::after(Duration::MAX)`
    overflowed on both backends.
  - io_uring: a timeout that completed with an error instead of expiring
    (`-ETIME`) or being cancelled (`-ECANCELED`) was taken as a cancel and
    the sleep waited forever; and a sleep dropped while its timeout was in
    flight, whose cancel could not be pushed, freed its slot at once, so
    once the slot's 16-bit generation had wrapped the old timeout could wake
    the slot's new occupant early. Timers no longer use timeout SQEs (#838),
    so neither can happen.
- io_uring: dropping a `Child::wait` future before the child exits cancels
  its pidfd poll. Before, the poll stayed armed until the child exited, so a
  loop that raced `wait` against a timer added one armed poll per iteration,
  each holding the pidfd's file. `Child::wait` also registers its waiter only
  after the poll is pushed; a failed push left the entry behind (#833).
- `ConfigBuilder::build` refuses queue sizes Linux refuses: `sq_entries`
  above 32768, `cq_entries` above 65536, and `cq_entries` below
  `sq_entries`. Before, the CQ was 4 × `sq_entries`, so `sq_entries(32768)`
  passed validation and then failed every worker's `io_uring_setup` with
  `EINVAL`, reported as a kernel too old for ringline's setup flags. The
  check applies on the mio backend too, which does not use the queue sizes,
  so a `force-mio` build that set larger values is now refused (#835, #831).
- io_uring: an `io_uring_enter` that returns `EBADR` no longer ends the
  worker and every connection on it. `EBADR` is the kernel's report that it
  dropped completions it could not queue in its overflow list. The worker
  carries on and counts it; the operations whose completions were dropped
  never complete (#831).
- io_uring: a full submission queue no longer makes a `sleep`, `sleep_until`,
  `try_sleep` or `try_sleep_until` fail. Before, `sleep` and `sleep_until`
  panicked with `timer SQE submission failed` when the timeout SQE could not
  be pushed, and `try_sleep` and `try_sleep_until` freed the slot and left
  the first poll to allocate and push again, which panicked on an exhausted
  pool or a second failed push. The same held for `timeout`, `timeout_at`,
  `try_timeout` and `try_timeout_at` (#832). Timers no longer push an SQE
  (#838).
- io_uring: a connection's `Close` SQE carries the connection's generation,
  and `handle_close` acts on its CQE only when that matches the slot's, before
  touching any of the slot's state. The check added in #892 compared the
  generation with a payload of 0 and ran after the waiting send, TLS state and
  counters were already released, so a connection on a slot that had been
  used before was never torn down: its task was not dropped, the slot stayed
  taken, and the timer slots and pidfds its futures held were not freed.
- mio with the `tls-buffered` feature: one rustls `write_tls` call writes at
  most 64 records, and the mio paths called it once where more could be
  pending; the rest stayed in rustls until the next receive or send. A flush
  of TLS output after a handshake flight of more records than that (about
  1 MB) delivered only part of it to a reading peer, and not the alert a TLS
  error queued behind it. A send with records small enough that one rustls
  write made more than 64 (`max_fragment_size` below about 1 KiB) returned
  part of its ciphertext, and the peer waited for the rest. Both now drain
  rustls' output, as the io_uring paths do. Found by
  `tls_close_before_handshake.rs` (#886).
- mio: `ConfigBuilder::build` refuses `disk_io_threads(0)` while `fs` (on
  by default) or `direct_io` is set, naming `no_fs()` (fs) or `direct_io`
  (direct I/O). Before, the config built and every file operation failed at
  its first call with an `Other` error naming the pool, where the
  `disk_io_threads` doc said `Unsupported`; `open_direct_io_file` succeeded
  and its operations failed. On io_uring the value is accepted and unused,
  as before. Finding F6 of
  `docs/journal/2026-11-file-io-audit.md` (#870).
- io_uring NVMe: a command the device fails resolves to an `io::Error` of
  kind `Other` whose inner error (`get_ref()`, `into_inner()`) is the new
  `NvmeStatus`, the completion's status word (`word()`, `code_type()`,
  `code()`). Before, every status word became `EIO`, so a media error and an
  invalid field read the same. A transport failure still resolves to the
  errno's `io::Error`. Finding F7 of `docs/journal/2026-11-file-io-audit.md`
  (#871).
- Docs: the file I/O docs state the current behaviour: the futures say what a drop off the
  owning worker leaks; `DiskIoFuture` says what it resolves to per operation;
  the fs module doc says operations on one file are independent and what
  `fsync` covers; the direct I/O and NVMe docs cover the mio backend; the
  NVMe docs cover the open that runs on the worker thread;
  `ConfigBuilder::fs`, `direct_io` and `nvme` say what each reserves per
  worker; and the `NvmeUringCmd` builders
  document their panic. Findings F9 and F10 of
  `docs/journal/2026-11-file-io-audit.md` (#873, #874), and the documentation
  part of P3 (#877).
- `fs::OpenFlags` documents each flag and that `READ | WRITE` is `WRITE`
  (the access modes are the `open(2)` values, not bits), with a doctest;
  the type is now `PartialEq` and `Eq`. `fs::open` documents its `mode`.
  Finding F8 of `docs/journal/2026-11-file-io-audit.md` (#872).
- `open_nvme_device` and the direct I/O open with a path containing a NUL
  byte return their error without holding a slot of the table. Before, each
  such call left a slot allocated until the worker exited, so later opens
  failed with `direct I/O file table full` or `NVMe device table full`
  (#861).
- The slot generation of `fs::File`, `DirectIoFile` and `NvmeDevice` handles
  is 32 bits, up from 16, and the handles grow from 4 to 8 bytes. A handle
  kept after its close matched the slot's new file again after 65,536 releases
  of the slot (a close, an open that failed, or an open whose future was
  dropped; 32,768 on io_uring when each close waited for an operation in
  flight), and an operation or close through it acted on that file. That now
  takes 2^32 releases (#862).
- mio: `FsConfig::max_commands_in_flight` and
  `DirectIoConfig::max_commands_in_flight` bound the operations a worker has
  in its disk-I/O pool, as they bound the command slabs on io_uring. An
  operation submitted at the bound fails with the io_uring backend's error,
  `filesystem command slab exhausted` or `direct I/O command slab
  exhausted`, until one completes. Before, mio queued
  every operation on an unbounded channel. A path operation of `fs` (`stat`,
  `symlink_metadata`, `rename`, `remove`, `mkdir`) on a runtime with fs off
  (`ConfigBuilder::no_fs`) now fails with `filesystem I/O not configured`, as
  on io_uring; before, it failed with `disk I/O pool not configured`, or ran
  when `ConfigBuilder::direct_io` was set. The pool's threads are now named
  with their worker's index (see the thread-name entry under Changed), and
  `ConfigBuilder::disk_io_threads` says the count is per worker; each worker
  always had its own pool (#864).
- io_uring: `fs::close` with a read, write or fsync on the file still in
  flight leaves the file registered until the last of them completes. Before,
  it unregistered the file at once, and an operation issued earlier in the
  same task poll, not yet submitted to the kernel, failed with `EBADF`: a
  write did not reach the file. The handle is refused as soon as `close`
  returns, as before, but its file-table slot is free only once those
  operations complete, so an `open` right after `close` on a full table
  fails until then (#859).
- mio: worker exit waits, within 10 s, for the reads and writes
  (`fs::read_into`/`fs::write_from` and their `direct_io` counterparts) its
  disk-I/O pool is running. Before, the
  worker dropped its tasks while a pool thread could still read or write a
  task's buffer, and requests still queued for the pool ran after the worker
  had gone. At worker exit, requests the pool has not started are now answered
  `ECANCELED` without running. A worker whose pool is still running such a
  read or write when the 10 s run out leaks its event loop and tasks, as on
  io_uring, closes its sockets and accept queue, and logs a line at `warn`
  (#856).
- io_uring: a guard part of a send on a Unix-domain connection is sent with a
  plain `sendmsg`. Before, it went out as `SENDMSG_ZC`, which the kernel refuses
  on a Unix socket with `EOPNOTSUPP`, and the send failed and closed the
  connection. That covered a `send_parts` part with a guard, when the send
  totalled at least `send_zc_threshold` bytes or a smaller one could not be
  gathered into a pool slot. The kernel copies the guard's bytes into the
  socket, so the guard is released when the send completes, with no notification
  to wait for (#829).
- The acceptor thread no longer exits on an `accept` error that ends one
  pending connection or clears when an fd or memory frees: `ENOBUFS`,
  `ENOMEM`, the errors Linux's `accept4` passes through from the new socket
  (`EPROTO`, `ENETDOWN`, `ENETUNREACH`, `EHOSTDOWN`, `EHOSTUNREACH`,
  `ENONET`, `EOPNOTSUPP`, `ENOPROTOOPT`) and `ETIMEDOUT`.
  Before, any of these ended the thread with nothing logged, and its listener
  accepted nothing while the workers ran. It now stops only on `EBADF`,
  `ENOTSOCK` or `EINVAL` outside shutdown, logging the error at `error` and
  counting `acceptor_stopped`; `EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM` and
  any errno it does not classify wait 10 ms, are counted as
  `accept_error_backoff`, and accept again (#828).
- io_uring: worker exit cancels file, direct I/O and NVMe operations in
  flight and waits for them to end, within the same 10 s bound it gives
  connections. Before, the drain ended once connections and sends were done,
  and the worker then freed its tasks and driver while such an operation
  could still be running: a read, a `statx` or an NVMe command could write
  into memory the allocator had handed out again, and a write could send
  freed memory to disk. An operation a cancel does not end, such as one
  already running on io-wq, is waited for; a worker with one still running
  when the bound runs out leaks its event loop and its tasks instead of
  dropping them, and logs a line at `warn` (#824). A worker that leaks its
  event loop, here or after a panic in its exit drain, releases its
  references to the blocking, resolver and spawner pools, so their threads
  still exit.
- On io_uring, `forward_recv_buf` (on `Connection` or `SendHalf`) could free
  the bytes it was given while the calling `with_data`, `with_data_result` or
  `try_with_data` closure still held the slice. It happened when the receive
  buffer was a remainder left by an earlier `with_bytes` call, the slice was
  the whole buffer, and the send copied it: a plaintext send below
  `send_zc_threshold`, or any send on a TLS connection. A closure that read
  the slice after the call read freed memory. The runtime now keeps the bytes
  allocated until the closure returns. The zero-copy forward of the receive
  buffer is in no release (#850). On io_uring the zero-copy forward is taken
  only inside the connection's own `with_data`, `with_data_result` or
  `try_with_data` closure; elsewhere `forward_recv_buf` copies. Found by the
  send-recv paradigms audit
  (`docs/journal/2026-11-send-recv-paradigms-audit.md`, F27 and F28).
- io_uring: a worker that stops on an error or a panic, and whose exit drain
  then panics, closes the fds its multishot accept
  delivered but it never handled. They are ordinary descriptors the kernel
  installed when the operation completed, which closing the ring leaves
  open, so the peer saw neither a reply nor a close. Seen as `Hung` in
  `connections_arriving_as_a_worker_stops_do_not_hang`, 4 of 900 runs on
  Linux 6.12, each hung connection's server side an open fd of the test
  process (#780).
- The channels that hand an accepted or parked connection to a worker are
  `std::sync::mpsc` channels. A worker that stopped drained its channel and
  dropped the receiver; a connection a peer queued between the two stayed in
  the crossbeam channel, its fd open, until the sending thread exited, and
  its client saw neither a reply nor a close. A `std` receiver drops what is
  queued with itself (#780). The acceptor, while every worker's queue is
  full, retries the queues every millisecond instead of waiting in a select.
- mio, TLS: `finish_close` sends no close_notify once a write shutdown has
  been requested, as the io_uring close paths do. The alert was encrypted
  and written to a socket whose write side was shut, where `EPIPE` discarded
  it.

- io_uring, TLS: the close the runtime makes after an encryption failure
  (`DriverCtx::close`) queues no close_notify once a write shutdown has been
  requested, as the application's close does. After a shutdown whose FIN had
  been issued the alert followed the FIN and failed with `EPIPE`; after one
  still waiting behind queued sends it went out ahead of the FIN, which the
  application's close does not do. Send-path audit L8
  (`docs/journal/2026-11-send-path-audit.md`).

- io_uring: a zero-copy send refused with `EAGAIN` or `ENOMEM` after the
  connection's Close was submitted settles its awaiter `ECANCELED`, as the
  plain, coalesced and TLS send handlers settle a send they would otherwise
  have retried; it settled `WouldBlock` or `OutOfMemory`. The case needs a
  forced close past an in-flight zero-copy send, which no path takes today.
  Send-path audit L3
  (`docs/journal/2026-11-send-path-audit.md`).

- A `shutdown_write` whose `shutdown(SHUT_WR)` the socket refuses is now
  counted, in `connections{op="shutdown_failed"}`, on both backends. On
  io_uring the Shutdown CQE's result was dropped at dispatch; on mio the
  call's result was discarded. Nothing else changes: the socket is already
  closed. Audit finding F12 of
  `docs/journal/2026-11-connection-close-audit.md`.

- io_uring, TLS: a forced close now runs once. When the close_notify
  deadline fires while a `Shutdown` is still in the kernel,
  `force_finalize_close` abandons the queue and `try_finalize_close` waits
  for the Shutdown CQE; the deadline stayed armed, so the force ran again on
  every tick until then, each run reporting send capacity it had not
  released. The force now disarms the deadline, and the Shutdown CQE commits
  the Close. `fail_send_ids` reports released send capacity only when the
  queue it drained had entries, so reactivating a slot with an empty queue
  reports none. Audit finding F11 of
  `docs/journal/2026-11-connection-close-audit.md`.

- A `SendCompletion` handed to another task resolves with the send's own result
  however late that task first polls it. The creating connection task's
  return, and its connection's release, treated every completion-table
  entry the task owned as dead with the task, so an entry whose future was
  alive in another task was abandoned or freed; if the send completed
  before that task's first poll, the completion freed the entry and the
  poll found nothing, resolving `ConnectionAborted` for bytes the peer
  received, or parking forever when it ran before the slot's release. An
  entry now leaves the table only through its future's drop: a connection
  task is dropped with the driver state installed at its connection's
  release too (`with_driver_state`), so its own futures cancel their
  entries, and an entry the dead task still owns is kept, without an owner
  until the next poll records one. The shape is `let fut = tx.send(..)?;
  spawn(async move { other.await; fut.await })` from `on_accept`, then
  returning, on either backend. Found by the send-path audit
  (`docs/journal/2026-11-send-path-audit.md`, L10).
- io_uring: a send that fails (`EPIPE`, `ECONNRESET`, a resubmit the ring
  refused twice) closes the connection and reports the error to a reader
  parked on `with_data_result`, as mio does for an established connection.
  A plaintext send, a zero-copy send and a plaintext coalesced run left
  the connection open after draining the queue behind the failed send, so
  a later send reached the peer after a gap; a TLS chunk and a TLS run
  closed it without recording why. Whichever of a send and a receive on a
  reset socket the kernel runs first takes the socket's error and the other reports a plain
  end of stream, so a reader whose connection's send took the error
  resolved `Ok(0)`, documented as a clean peer close. Found by the
  connection-close audit (`docs/journal/2026-11-connection-close-audit.md`,
  F13). On a plaintext connection the socket is read before the reader gets
  the error: a receive in flight is cancelled, the bytes of one that
  completes are kept, and `MSG_DONTWAIT` receives then read what is queued,
  stopping after 1 MiB. So bytes the peer sent before it reset reach the
  reader first. Found by the send-recv paradigms audit
  (`docs/journal/2026-11-send-recv-paradigms-audit.md`, F3).

- TLS, unbuffered engine (the default): a receive error now sends the fatal
  alert rustls generated for it before the connection closes, on both
  backends. rustls queues the alert while reporting the error and hands it
  back only on the next call into its state machine; the engine returned on
  the error without that call, so the peer read a bare FIN where the buffered
  engine sent the alert. Found by the send-path audit
  (`docs/journal/2026-11-send-path-audit.md`, F11).

- TLS, unbuffered engine: a close no longer drops a record rustls had queued
  before it. On TLS 1.2 traffic-key exhaustion rustls queues the close_notify
  itself, so the close path found that alert waiting as `EncodeTlsData` and
  dropped it with an error; the peer read the stream as truncated. The close
  path now encodes a queued record before queueing the alert, records the
  alert as sent when the queued record was the alert (including when the
  peer's own close_notify is processed in the same call), and sends the
  queued handshake flight ahead of the FIN for a connection closed before
  its handshake finished. A connection whose receive failed in rustls makes
  no further call into its state machine, so the close that follows does
  not deframe the failed record again. Both backends. Found by the send-path
  audit (F6).

- io_uring: a `shutdown_write` whose Shutdown SQE the ring refused is
  retried. The refusal set the write half back to `Open` and relied on the
  application calling `shutdown_write` again, which nothing does, so the FIN
  the public doc promises was dropped under submission-queue pressure; every
  other refused SQE on the send path is retried, and `shutdown_write`
  returns nothing. The write half
  now reads `Shutdown` from the request on, the Close waits for the FIN's
  completion as it does for an accepted one, and the SQE is pushed again
  from the event loop on the close-retry backoff. Found by the send-path
  audit (`docs/journal/2026-11-send-path-audit.md`, F10).

- A worker that exits counts the connections it closes on its way out:
  `CONNECTIONS_ACTIVE` falls to the connections the other workers hold, and
  each one counts in `conn::CLOSED`. Before, the gauge kept them; under
  `TaskPanicPolicy::Contain` it over-reported for the rest of the run by the
  connections of every worker that had exited. On mio, a connection open at
  exit is closed by dropping its socket: sends still queued are not written
  and no close_notify is sent. On io_uring the worker's shutdown closes each
  connection through the ring, as before.

- io_uring: a forced close (the TLS close_notify deadline) of a connection
  whose `Shutdown` is in the kernel no longer records the write half as
  open, so a repeat `shutdown_write` in that window submits no second
  `Shutdown`. Before, the first one's CQE committed the Close while the
  second was still in the kernel. `shutdown_write` on a connection whose
  close is requested submits nothing, as on mio.

- io_uring: a Connect CQE is matched to the connection it was submitted
  for. The Connect SQE carried no generation, so after a connect timeout
  closed the slot, the cancelled Connect's CQE could run against the slot's
  next occupant: opened or closed it, or woke a different connect's waiter.
  The Connect SQE now carries the connection's generation, which its
  handler checks first. The cancel of the connect timeout after a connect
  completes names the user_data the timeout carries; it named payload 0,
  which matched only a slot's first occupant, so for every later one the
  timeout stayed armed for its full duration and was then rejected by its
  handler.

- io_uring: a plain `Close` the ring refuses at worker exit is retried. The
  exit path retried a refused cancel and a refused close of a connection
  holding send-slab entries, but discarded the error for every other
  connection's `Close`, so that connection never counted as closed and exit
  waited out its whole 10 s bound before the ring's drop closed the socket.
  Found by the send-path audit (`docs/journal/2026-11-send-path-audit.md`,
  F8).

- Docs: `SendHalf::send` names the `NotConnected` errors and both backends' pool
  behaviour; `send_parts` states the 32-part and 8-guard limits, the small-guard
  fold, the send-slab error and the TLS path; `ConfigBuilder::send_slab_slots`
  says coalesced copy runs hold an entry too; `WriteHalf::Shutdown` says
  `send_backpressured` refuses in that state. The four backpressured-sends
  design docs say the TLS ciphertext bound gates plain TLS sends on io_uring,
  the series design docs carry a note pointing at the renames since, and the
  2026-09 journal entries list their closed follow-ups as closed. The dead
  `ConnSendState::close_send_count` field is removed. Found by the send-path
  audit (`docs/journal/2026-11-send-path-audit.md`, F9, F12, F14).

- io_uring: on a plaintext connection, a copy-only `send_parts` batch whose copy
  data is wider than one send-pool slot is rejected with `InvalidInput`, as the
  same data beside a guard part already was. It was reported as `Other("send
  copy pool exhausted")`, the error a caller following the `send` contract
  retries, for a batch that can never fit. A TLS batch is encrypted into as many
  slots as it needs and is unaffected. `SendHalf::send_parts` and
  `AsyncSendBuilder::submit_batch` document the one-slot limit. Found by the
  send-path audit (`docs/journal/2026-11-send-path-audit.md`, F13).

- io_uring: a `send_parts` batch whose parts carry no bytes is refused with
  `InvalidInput` (see Changed). On a plaintext connection, one with at least
  one part took a send-pool slot and pushed a zero-length Send SQE, whose
  result 0 the completion handler read as a failed send: every send queued
  behind it on the connection was discarded with `ConnectionAborted`, the
  connection stayed open, and later sends reached the peer after the gap. One
  with no parts sent nothing, and mio sent nothing for either already. No
  in-tree caller sends such a batch; `ringline-redis` sends an empty value as
  an empty part beside a non-empty prefix and suffix, which was unaffected.
  Found by the send-path audit (`docs/journal/2026-11-send-path-audit.md`,
  F7).

- io_uring: a TLS close that finds the send pool exhausted no longer drops
  its close_notify and records it as sent. The alert needs one pool slot;
  when the pool had none at the close, the connection closed behind a bare
  FIN, the peer read the stream as truncated, and `close_notify_sent` said
  the alert had gone out. The alert's ciphertext is now kept on the
  connection, behind any TLS output also waiting for slots, and queued from
  the close drain once the connection's own sends have drained and given
  their slots back, with the Close waiting behind it. If the pool is still
  exhausted then, or the close_notify deadline forces the close first, the
  alert is dropped, the new `ringline/pool` counter `close_notify_dropped`
  counts it, and the connection does not record it as sent. A retained
  alert is also dropped, uncounted, at worker exit. Found by the send-path
  audit (`docs/journal/2026-11-send-path-audit.md`, F5).

- mio: a TLS encryption failure in `send`, `send_nowait` or
  `send_backpressured` closes the connection, as it did on io_uring. The
  error was returned and the connection left open and receiving. A record
  rustls sealed before the failure has spent a sequence number with no
  ciphertext queued for it, so the next send would be rejected by the peer
  as `bad_record_mac`; the reachable failure is the traffic keys exhausted
  on TLS 1.2 AES-GCM (on by default) after 2^24 records, which TLS 1.2
  cannot rekey. `SendHalf::send` documents the rule. Found
  by the send-path audit (`docs/journal/2026-11-send-path-audit.md`, F4).

- A send awaited by one task on a connection whose own task returns while
  the send is queued resolves with the delivered count, not
  `ConnectionAborted`. The task-exit path tore the whole connection down at
  once, recording a provisional abort for every awaited send on it and
  waking the owners, who were polled before the flush that delivered the
  bytes, so the driver's result could never overwrite the abort. A returning
  or panicking connection task now drops only its own awaited sends
  (`Executor::remove_connection_task`); the sends other tasks await are
  settled by the driver as the queue drains ahead of the close, and
  `remove_connection` runs when the slot is released, as it did for a close
  from the driver, on both backends. The await now lasts as long as the
  drain: a peer that stops reading holds it until the write fails, as for a
  close from the driver. A task parked on a receive for the connection is
  woken once, at the release, instead of at the task's exit as well; its
  result is unchanged. The shape is a writer task holding the
  `SendHalf` that outlives the reader task on the same connection. Found by
  the send-path audit (`docs/journal/2026-11-send-path-audit.md`, F2).

- A `SendCompletion` created by one task and first polled by another after the
  creating connection task returned resolves. The creating task's return
  abandoned the send's completion-table entry, since its recorded owner was
  the dead task, and the poll from the task the future was handed to did not
  revive it, so the completion freed the entry and woke nobody: the new owner
  parked forever on a send the peer received. A poll now returns an
  abandoned entry to in flight, on both backends (`set_owner` in
  `runtime/send_completion.rs`). The shape is `let fut = tx.send(..)?;
  spawn(async move { fut.await })` from `on_accept`, then returning. Found by
  the send-path audit (`docs/journal/2026-11-send-path-audit.md`, F1).

- io_uring: a peer's FIN that lands in the same completion batch as the CQE
  of the send that held the connection's close open no longer commits the
  Close before the task woken by the FIN is polled. The send's completion
  handler committed the Close inside the completion drain, so a reply the
  task sent after reading the close was refused with `NotConnected`. A
  completion handler now registers the connection for the end-of-iteration
  finalize drain, as a close requested on an idle connection already was.
- Docs: `Runtime::shutdown` and `request_shutdown` did not say what happens to
  tasks. A worker that has seen the request polls no task again and drops
  every task's future, so a task woken after the worker's last poll pass (on
  io_uring by a completion; on both backends by a send result, released
  capacity, `on_tick` or another thread) does not resume from the `.await` it
  is suspended at. On io_uring the check comes between draining completions
  and polling tasks, and on mio it comes at the end of the iteration.

- io_uring with `sqpoll` and a UDP bind: returning a buffer to ring entry 0
  no longer writes 0 to the ring's tail, which shares those bytes, before
  the new tail is published. The kernel's SQ thread could read that tail as
  free buffers that had not been returned, and receive datagrams into
  buffers the application still held. Without `sqpoll` the kernel reads the tail only inside this
  thread's `io_uring_enter`, so the window was never seen.

- mio: a task woken by a close requested after the iteration's task poll is
  polled before that close finalizes. A connection with only unawaited sends
  queued (`send_nowait`, a forward, TLS handshake output) whose write failed
  in the flush — or whose peer's FIN or read error was seen by the
  forward-resume reads that follow it — had its task woken and then dropped
  by the same iteration's teardown, unpolled, so the code after the parked
  read never ran. In an iteration with a close pending, the finalize step
  now polls the ready tasks first. Awaited sends were not affected: their
  settled result already re-polled the task.

- `with_data_result` reports a connection the runtime aborted as an error,
  not as a clean close. A write that failed (mio: the write's error, `EPIPE`
  or `ECONNRESET`), a message on a plaintext connection that ran past
  `recv_accumulator_max` (`io::ErrorKind::QuotaExceeded`), and on io_uring a
  receive that could not be armed, all closed the connection with the read
  half still `Open` and no error recorded, so the parked reader resolved
  `Ok(0)` and could not tell "the peer hung up" from "ringline gave up". Each
  site now records the error first. A TLS record-layer error, which is how a
  TLS connection reports the cap overflow, still resolves `Ok(0)`, as
  documented.
- `CONNECTIONS_ACTIVE` counts outbound connections in. An outbound
  connection was decremented at close but never incremented when it became
  established: every outbound connection on io_uring, and every TLS outbound
  connection on mio, moved the gauge by −1 over its lifetime, so a client
  workload read a negative value. The increment now sits at each site that
  sets `established`. `conn::CLOSED` counts only established connections on
  mio, as it already did on io_uring, so a refused connect is not a close;
  both counters are documented in `metrics.rs`.

- A panic in a future's `Drop` no longer ends the worker, after the future
  returned `Ready`, after a panic in its poll, when its connection closed, or
  at worker exit. Nor does a panic in a `SendGuard`'s `Drop` on a worker's
  thread, or in the `Drop` of a `spawn_blocking` result whose future was
  dropped. Each is a task panic under `TaskPanicPolicy`. A panic in the `Drop` of
  a cancelled task is now reported as its own, not as a panic in the task that
  cancelled it.
- `EAGAIN` from `io_uring_enter`, when the kernel has no memory for a request,
  no longer ends the worker.
- A worker that stops closes its connections, on io_uring through
  `run_shutdown`, and stops receiving new ones. Before, it unwound past
  `run_shutdown`, and in merged accept mode (`unstable-accept`) its socket kept taking connections
  that were never served. `TaskPanicPolicy::Shutdown` now applies to it.
- A task that cancels itself with `TaskId::cancel` or `JoinHandle::abort` no longer
  corrupts the standalone task slab. The slot was freed while the task's future was
  out being polled, and the future was then parked in it, so the task ran on, its
  index could be handed out twice, and a task spawned into the slot was lost. Its
  future is now dropped when the poll returns, and a handle on it resolves then.
- io_uring: worker exit no longer waits out its bound for a zero-copy send on an
  open connection. The peer gets 1 s to take the data, then the
  connection closes with an RST, which discards the rest, so a peer reading too
  slowly loses it. Exit is now bounded by 10 s of time, not by passes of its loop,
  which ended in about 5 s or less and could leave connections unclosed. Guards
  still in flight at the bound, and the send pool's memory, are leaked, where they
  used to be freed while the kernel could read them (#607).
- Ringline's futures work inside combinators that poll a child only when the
  child's own waker fires, such as `FuturesUnordered` and `Shared`. They used to
  hang, because a completion woke the task by id and nothing polled the child
  again. A `FuturesUnordered` of N pending ringline futures costs N polls per
  completion in its task (#641).
- A blocked `mpsc` send no longer strands another sender when it takes a slot
  without its wake, or when a sibling send in its task is dropped (#641).
- `Child::wait`'s future and the file and disk-I/O futures (`fs::open`,
  `fs::create`, `fs::stat`, `fs::read_into`, `fs::write_from`,
  `fs::fsync`, `fs::rename`, `fs::remove`, `fs::mkdir`, NVMe and
  direct I/O) return
  pending when polled on a worker other than the one that
  created them, as the timer, blocking, resolve, spawn and connect futures
  do since #641. Before, such a poll used that worker's entry with the same
  key: it could replace the waiter of that worker's operation, so the
  operation's task was not woken when it completed, or take its result, so
  that task never received it.
- `forward_recv_buf` on a plaintext connection is throttled on io_uring. A
  connection holding `forward_hold_cap` send slab entries while the worker's slab
  is over half used stops receiving until that changes, so a peer that does not
  read is stopped by its own TCP window. Before, such peers could take the
  worker's 512 slab entries, after which every guarded send on the worker failed
  with `send slab exhausted`. A peer that writes more before reading than half
  the slab can queue, or more than the cap while other connections keep the slab
  over half used, now stalls until it reads or that changes. Five stuck peers on
  a worker can still fill the slab at the default cap, and further peers are then
  not held (#733).
- macOS: an acceptor thread exits at once at shutdown. It used to
  stay blocked in `accept` until a peer connected, and its listener kept the
  port until then (#560).
- The acceptor thread no longer closes a connection when every worker's accept
  queue is full. It holds the connection until a queue has room, so later
  connections wait in the kernel's listen queue. A burst of 10,000 connections
  against one worker had lost 1,955 of them this way, each seeing a successful
  connect and then EOF or a reset. A runtime whose workers stop taking
  connections no longer fails them: they connect and wait, and
  `accept_queue_full` rises every 100 ms. `ConfigBuilder::backlog` now defaults
  to 65535 instead of 1024, and the kernel still applies `net.core.somaxconn`
  (#658).
- io_uring: a UDP socket with no reader no longer stops the worker's other UDP
  sockets receiving, and no longer pins the worker at 100% CPU. 128 datagrams
  at an unread socket emptied the default ring, which all the worker's sockets
  shared. Every socket then stopped receiving, and the worker re-armed on
  `ENOBUFS` about 985,000 times per second. Each socket now has its own
  provided ring, and a socket out of buffers is re-armed when one returns.
  Until then its datagrams wait in the kernel receive buffer.
  `udp_recv_buffer` now sizes a ring per socket, so memory and, on a kernel
  that charges rings, `RLIMIT_MEMLOCK` use grow with the number of bound
  sockets, and buffer groups number up from `udp_recv_buffer_bgid`. A receive
  callback that panics now returns its buffer to the ring (#742).

- `ringline-http`: with the decompressed-size cap turned off
  (`set_max_decompressed_size(usize::MAX)` on `H1Conn` or `H2AsyncConn`), a
  gzip, zstd or brotli response body decoded as empty in release builds and
  panicked in debug builds on 64-bit targets: the decoder's limit,
  `max_size as u64 + 1`, overflowed. The limit now saturates, as in `ringline-grpc`. CI also runs the
  `ringline-http` and `ringline-grpc` tests with the `compression` feature.
- mio, unbuffered TLS engine (the default): a send reserves its buffer once,
  for its ciphertext plus 128 bytes, and the queued send keeps that buffer.
  Each record used to be encrypted into a 32 KiB destination, so every send's
  buffer grew to at least 32 KiB. A send of more than one record could grow
  it again after ciphertext was written, which can copy that ciphertext. The
  buffer ended at about twice the ciphertext for a send over 24 KiB, four
  times for one of 16 to 24 KiB, and 32 KiB for a smaller one.
- TLS: a close_notify that ringline receives in one read with the peer's
  last handshake flight was dropped. The handshake completion was reported
  and the close was not, so the connection stayed open: a peer that kept
  TCP open left the task waiting for data that never came, and on the
  buffered engine on io_uring a later FIN was reported as truncated. The
  close is now handled after the completion, on both backends and both
  engines: the task reads what arrived, then a clean EOF.
- io_uring: a TLS connection closed by `ConnCtx::close()`,
  `Connection::close()` or `SendHalf::close()`, or by its handler returning,
  sends a close_notify alert before the FIN. Only `DriverCtx::close` queued
  the alert, so those paths sent a bare FIN, which the peer cannot tell from
  a truncation. The alert is queued behind any queued sends. The queue
  drains however long the peer takes, as before and as for a plaintext
  connection. A close the runtime makes after a receive
  error, a reset, a send that could not be pushed, or the peer closing first
  sends no alert; neither does `ConnCtx::close()` or a handler return after
  `shutdown_write`, including one still waiting for queued sends to drain.
  A TLS send made after the alert is queued returns `NotConnected`, since
  the peer discards records that follow it; on mio such a send goes out
  ahead of the alert.
- `ringline-redis`, `ringline-memcache` and `ringline-ping` `Pool::client`
  reconnect a slot whose connection is no longer alive (`is_alive()` is
  `false`) instead of handing it out. A connection the server closed while
  it sat idle in the pool was handed out, and the first command on it
  failed. With the server down, a pool whose slots have all closed now
  returns `Error::AllConnectionsFailed` from `client()` instead of a client
  whose first command fails. A close the worker has not yet seen is still
  handed out, and so, on io_uring, is a plaintext connection whose FIN
  arrived while it had unread bytes. The reconnect runs inside `client()`,
  which waits for the connect (and AUTH on redis), bounded per slot by
  `connect_timeout_ms`; with the default of 0 there is no bound.
- `ringline-redis`, `ringline-memcache`, `ringline-ping`:
  `CommandResult::rx_bytes` is 0 for an operation that fails at send. It
  reported the previous operation's byte count. The guarded SET paths
  (`ringline-redis` `set_with_guard` and `set_ex_with_guard`,
  `ringline-memcache` `set_with_guard`) record a `CommandResult` when the
  send fails, the read fails, or the server replies with an error. They
  recorded none.
- `ringline-memcache`: a client built with `with_metrics()` and no
  `on_result` callback records the latency of `fire_*`/`recv` operations.
  It read the clock only when a callback was set, so those operations
  recorded `latency_ns = 0` in `ClientMetrics` and `CompletedOp`. Builds
  with the removed `timestamps` feature already timed them. Such a client
  now reads the clock when an operation is sent (once per batch when
  batching) and again when its response is parsed, as the sequential API
  already did. The same fix for `ringline-redis` shipped in ringline-redis
  0.7.1.
- A connection's receive accumulator gives its allocation back when the
  connection closes. An accumulator grows to the largest message its
  connection buffered, and `reset` keeps the allocation, so each slot kept
  that size until a new connection took it, and then for that connection's
  lifetime. After a 1 MiB forward echo at 512 connections on one io_uring
  worker with an incremental TCP receive ring, which no release shipped,
  RSS once every connection had closed was 791 and 874 MiB in two runs
  without this change and 276 and 336 MiB with it. Both backends.
- io_uring: the error text of a failed buffer registration names a failed
  page migration as a cause, and the `EFAULT` text names io_uring's 1 GiB
  per-buffer limit. A long-term pin migrates pages in `ZONE_MOVABLE` or in
  `MIGRATE_CMA` or `MIGRATE_ISOLATE` pageblocks before pinning them; in the
  mainline v7.0 source a failed migration returns `ENOMEM`, or a short pin
  that io_uring reports as `EFAULT`. A kernel booted with kexec handover
  (KHO) active has `MIGRATE_CMA` pageblocks even when `CmaTotal` is 0. On an
  AWS i4i running Ubuntu's 7.0 kernel, with KHO active by default and about
  8.5 GiB of such pageblocks, 6 registrations of mapped anonymous memory
  failed with `EFAULT` or `ENOMEM` in process restarts where
  `pgmigrate_fail` rose, and each succeeded when retried 1 s later. The one
  restart with no `pgmigrate_fail` increase had no failure. This is a
  correlation; no trace showed which migration failed or why. The `EFAULT`
  hint said only that the region was not mapped, and the `ENOMEM` hint
  blamed `RLIMIT_MEMLOCK` even when the limit was unlimited. Under an
  unlimited soft limit the `ENOMEM` hint now says the limit is not the
  cause.

- io_uring: a `Runtime::register_region` that the kernel refused on any worker
  left the slot unusable. Each worker recorded the region in its slot table
  before the kernel call and kept the entry when the call failed. Workers
  whose call succeeded kept the registration. The slot went back to the free
  list, so the next `register_region` got the same slot and failed on every
  worker with `InvalidInput`, and retrying a failed registration did not
  succeed. A worker whose kernel call fails now clears its table entry, and a
  failed `register_region` then releases the slot on every worker, a second
  round trip. The slot goes back to the free list only if every worker
  acknowledges the release. If a worker has exited, or its release fails, the
  slot is not returned and later registrations use other slots, so a runtime
  with an exited worker loses one slot per failed `register_region`.
  `register_region` and `unregister_region` now still reach the remaining
  workers when one worker has exited, and `unregister_region` then clears the
  slot on every running worker before returning the error.

- io_uring: a zero-copy send (`SendMsgZc`) that returned `-ENOMEM`, because
  the pages it pins did not fit under `RLIMIT_MEMLOCK`, was dropped together
  with every send queued behind it, after `send_parts` had returned `Ok`. The
  connection stayed open, so later bytes arrived with a gap. The send now goes
  out as plain `send`s from the guard's memory, and the new `ringline/pool`
  counter `send_zc_enomem` counts each fallback. From Linux 6.15 a zero-copy
  send is charged `len / page_size + 2` pages while in flight, and on a kernel
  that charges rings the rings are charged to the same limit, so at the common
  8 MiB limit a guard smaller than 8 MiB can reach it (#642).

- io_uring: `ConfigBuilder::sqpoll(true)` works. Ring setup set
  `IORING_SETUP_COOP_TASKRUN` together with `IORING_SETUP_SQPOLL`, which the
  kernel refuses with `EINVAL`, so every worker failed to launch with
  `Error::RingSetup`. Under SQPOLL the ring is now set up without
  `COOP_TASKRUN` and `DEFER_TASKRUN`. A push to a full SQ under SQPOLL now
  waits for the SQ thread to free entries (`IORING_ENTER_SQ_WAIT`); it
  failed before, closing the connection. A flush under SQPOLL enters the
  kernel only when SQEs are queued and either the SQ thread is idle or the
  CQ has overflowed (#630).

- io_uring: workers start on Ubuntu's 6.8 kernels (6.8.0-139 and later),
  which reject `IORING_REGISTER_PBUF_RING` with `EINVAL` unless a reserved
  word is set. Registration is tried in the standard form first. Only an
  `EINVAL` on a 6.8 kernel is retried with `resv[0] = 1`. The worker's later
  registrations use that form, and unregistration tries it first and falls
  back to the standard form (#626).

- On io_uring, an awaited send could resolve with another send's result. A
  connection had one send waiter, and any send completion on it woke the waiter:
  a `send().await` behind a `send_nowait`, a `forward_recv_buf` or a
  `send_backpressured` resolved with that send's byte count, and the awaited
  send's own completion then found no waiter. Two awaited sends in flight at
  once on one connection could hang; on mio they resolved with each other's
  lengths. Every send (`send`, `submit_batch`) owns an entry in the worker's
  send completion table, and only its own completion settles it, on both
  backends. Two awaited sends in flight at once each resolve with their own
  result (#617).

- An awaited `send` of no bytes resolves `Ok(0)`. With no other send in
  flight on the connection it used to hang (#617).

- On io_uring, a second `forward_recv_buf` (on `ConnCtx` or `SendHalf`)
  called while an earlier one's send was still in flight overwrote that
  send's progress. When the earlier send completed in full, it could be
  taken for a partial send and its buffer resent from past the end of its
  data, putting stale bytes on the wire; when the earlier send was larger
  and went out in part, the rest of it could be dropped. The progress is now
  recorded when each send is submitted to the kernel (#614).

- On io_uring, a receive buffer sent in part by `forward_recv_buf` (on
  `ConnCtx` or `SendHalf`) lost the rest of its bytes when the submission
  queue was full. The buffer went back to the ring and the next send went out,
  leaving a gap in the stream. The rest is now parked at the head of the send
  queue and retried. If it still cannot be submitted, the connection is closed
  (#613).

- On io_uring, a send that filled the socket of a peer that had half-closed
  (sent its FIN) and was not reading made the worker's event loop spin until
  the peer read or the connection closed, slowing every connection on that
  worker: about 26,000 iterations a second on a Linux 6.12 host. Once the
  peer has half-closed, the kernel returns `EAGAIN` from `sendmsg` and
  completes a `POLLOUT` poll at once with `POLLRDHUP` (6.12 and 7.1), so the
  loop's `sendmsg`, poll, `sendmsg` retry never waited. Coalesced copy
  sends now answer `EAGAIN` with a plain `send` of the first unsent bytes,
  which waits for room, and then resubmit the rest. A guard
  send (`SendMsgZc`) failed with `WouldBlock` in the
  same state; it now waits and delivers as well. A send waiting on a
  half-closed socket held an io-wq kernel thread until #605; see that entry
  (#603).

- On io_uring, a worker that shut down while a coalesced copy send was
  waiting for room took 10 s to exit: the shutdown
  closed connections without cancelling their requests, and released only
  zero-copy send entries. It now cancels each connection's requests ahead of
  its close and releases those entries, so the worker exits within
  milliseconds instead of after 10 s.

- On Linux 6.13 and later, an io_uring connection close cancels the
  connection's requests ahead of its `Close` instead of sending a
  `shutdown`. From 6.13 the kernel releases a socket removed from the
  fixed-file table once that socket's own requests complete, so cancelling
  them is enough for the `Close` to send the FIN. The cancel runs inline,
  where the shutdown ran on the bounded io-wq pool and waited behind
  blocking file I/O such as `fs::fsync`. Older kernels, and kernels whose
  version cannot be read, still send the shutdown (#586).

- A `spawn_blocking` handle or `resolve` future dropped before its result
  arrived left its pending entry in the worker until the worker exited, and
  a closure's result delivered into that entry was held until then too.
  This happened to any handle dropped early, for example a discarded
  handle, the losing branch of `select` or `timeout`, or a future owned by
  a connection's task at teardown. Each now removes its entry when dropped
  on its worker, and a result that arrives later is dropped on delivery. A
  `spawn_blocking` or `resolve` call that fails because its pool has shut
  down no longer leaves an entry either (#582).

- On io_uring with Linux 6.1–6.12, a closed connection sent no FIN while
  another connection had a request in flight. The kernel keeps a socket
  removed from the fixed-file table open until earlier requests that use a
  registered file or buffer complete, and another connection's multishot
  recv is such a request. A peer that half-closed an idle connection, or
  whose connection's task ended, saw no EOF until that request ended. The
  close now hard-links a `shutdown(SHUT_RDWR)` ahead of the `Close`. The
  kernel runs that shutdown on an io-wq thread, so a worker that closes many
  connections runs more io-wq threads. The connections a
  worker closes when it exits are closed without the shutdown (#581).

- A connection's task is dropped outside any task poll when the connection
  closes, and several futures it owned released nothing there:
  - a `sleep` or `timeout` kept its timer slot, so enough connections closed
    while waiting emptied the pool, after which `sleep` and `timeout` panic;
  - a `process::Command::spawn` future whose result arrived later kept the
    child's pidfd open;
  - a `oneshot` or `mpsc` sender, or an `mpsc` receiver or pending send,
    did not wake the task waiting on the other end, which saw the channel
    close only when something else polled it;
  - a `Child::wait` future left its waiter and result entries behind;
  - an outbound `connect` future left its connection established with no
    task to use it, until the peer closed it.

  They now queue their release, or the wake, and the event loop applies it
  before its next task-poll pass or before it waits for I/O. On mio, an
  outbound TCP or TLS connect that completes with no `ConnectFuture`
  waiting is now closed, as on io_uring. A child that exits after its `wait` future was
  dropped no longer leaves a result entry behind (#575).

- On io_uring, dropping a `fs::read_into` or `fs::write_from` future could
  free its buffer while the kernel was still using it, and another disk-I/O
  future could resolve with the wrong result or never resolve. A completion
  is matched to its operation by a key that repeats, and a result nothing had
  taken was taken by a later operation with the same key: one left by a
  dropped future, by an NVMe or direct-I/O operation submitted through
  `DriverCtx`, or by a future not yet polled. Each operation now has its own
  key, a slot and generation in a per-worker table, and a result is kept only
  while a future holds its key (#906). `DiskIoFuture`, `StatFuture`,
  `OpenFuture`, `ReadFuture` and `WriteFuture` now panic if polled after
  returning `Ready` (#574).

- A connection closed while its task awaited `fs::read_into` or
  `fs::write_from` leaked the operation's buffer for the life of the
  process. The task is dropped outside any task poll, and the buffer was
  forgotten there. The event loop now frees the buffer once the operation
  completes, as it does for a future dropped inside a task poll (#568).

- On mio, `RinglineBuilder::bind_udp_connected` /
  `ConfigBuilder::udp_bind_connected` bound the socket but never
  `connect(2)`ed it, so a datagram from any source reached the handler. The
  socket is now connected, as on io_uring, and receives only the peer's
  datagrams. As on io_uring, `launch` now fails if the connect fails (for
  example, a peer in a different address family). On macOS, `send_to` an
  address other than the peer now fails with `EISCONN` (#549).

- `SendHalf::forward_recv_buf` / `Connection::forward_recv_buf` on io_uring:
  a stale handle (its connection closed and the slot reused), called with
  the new connection's bytes, detached the new connection's accumulator and
  dropped those bytes when the send was refused. It now returns
  `NotConnected` first, as the copy path's send does. On a current handle, a
  whole-accumulator forward that the send refused (the connection closing,
  or the zero-copy send slab full) also dropped the accumulator's bytes;
  they are now put back, and once the connection's Close is submitted both
  zero-copy paths are skipped so the copy path's refusal applies.
  `SendHalf::forward_recv_buf` also gains the documentation it was missing.
  The pending-recv-buffer part of this fix shipped in 0.6.10 (#544).

- A `Waker` the runtime hands to a future only worked when woken on the
  worker thread that polled it. Woken from another thread (a plain thread or
  another worker), it pushed the task id onto that thread's own ready queue:
  that wake did not schedule the parked task, and the waking thread could
  poll an unrelated task of its own. `Waker` is `Send + Sync`, so a future
  that stores its waker and has it woken elsewhere (a channel, mutex or
  notify shared between workers) could hang. A waker now carries its
  worker's id; woken off that worker's thread, it delivers the task to the
  worker's inbox and wakes the worker. A same-thread wake takes one extra
  thread-local read. A cross-thread wake takes two locks (the registry read
  lock and the worker's inbox), and writes the worker's wake fd only if no
  other wake has since the worker last drained its inbox. A wake for a worker
  that has exited is dropped. ringline requires a 64-bit target; a const
  assert now states this at compile time (32-bit Linux builds already failed
  in `worker.rs` and io-uring) (#559).

- On io_uring with `tick_timeout_us(0)`, a worker could block forever
  instead of shutting down. `request_shutdown()` from a task always did this,
  because the loop did not check shutdown before blocking. `Runtime::shutdown`
  did it when it arrived while the worker was polling tasks: the drain after
  `flush()` reaped the shutdown wake, and the eventfd read is not re-armed
  once shutdown is set. The loop no longer blocks once shutdown is pending.

- Dropping a `ReadFuture` or `WriteFuture` (`fs::read_into`, `fs::write_from`)
  before its operation completes parks the buffer until the operation is
  done. When the worker exited first, the buffer was freed while the
  operation could still write into it: on mio a disk-I/O pool thread, on
  io_uring the kernel. Buffers still parked when the worker exits are now
  leaked instead of freed.

- On mio, `fs::close` (and the direct I/O close) closed the fd at
  once, while a read, write or fsync queued on the disk-I/O pool still held its
  number. If the number was reused first, the operation went to the wrong
  file: a queued write landed in a file opened after the close. The fd now
  closes once the operations queued on it have finished (#551).

- On mio, a file that was never closed stayed open after its worker exited.
  It now closes when the worker exits, or when the last operation queued on it
  finishes, if that is later (#551).

- An `OpenFuture` dropped before it resolved, including one owned by a
  connection's task when the connection closed, left its file open and its
  slot in the file table taken, on both backends, until the worker exited;
  enough of them filled the table. The file is now closed and the slot freed,
  unless the future is dropped on a thread other than the worker that
  created it, which leaves both until that worker exits (#551).

- On mio, files opened by `fs::open` and direct I/O files, and on io_uring,
  NVMe devices before they enter the fixed-file table, are now opened
  close-on-exec (#551).

- With `pin_to_core(true)`, a `core_offset` that put a worker on CPU 1024 or
  higher aborted the process: `libc::CPU_SET` panicked and the panic could
  not unwind. `launch()` now fails with an `InvalidInput` I/O error.

- On io_uring, each worker's UDP socket was created without close-on-exec,
  so a process spawned on another thread while the worker started could
  inherit it. It is now close-on-exec.

- Listener sockets were created without close-on-exec, so a process spawned
  while the runtime ran inherited them and kept the port bound after the
  runtime shut down. They are now close-on-exec.
  With `unstable-accept`, `Runtime::set_worker_accepting` called after `shutdown()` attached its
  steering program to a closed fd number, which another socket could have
  reused; it now acts only on sockets that are still open (#561).

- On Linux 6.14 to 7.2, except 7.2.y from 7.2.11 and 6.18.y from 6.18.58,
  io_uring charges each ring and each provided buffer ring to
  `RLIMIT_MEMLOCK`, in addition to registered buffers. The kernel adds the
  charge to what every process of the same user has charged. The launch
  preflight counted only `registered_regions`, and once rather than once per
  worker. A config the limit could not hold passed the preflight and failed
  when a worker started: in `io_uring_setup` with a bare `ENOMEM` on those
  kernels, or when registering its regions. The preflight now counts each
  worker's regions, and its ring and provided buffer rings on a kernel that
  charges them. When that count does not fit the hard limit, launch tests
  the running kernel by setting up a ring in a child process whose soft
  limit is 0, and leaves the rings out of the count where they are not
  charged (#940). The preflight skips a process with `CAP_IPC_LOCK` in the
  initial user namespace. When the soft limit is short and the hard limit
  covers the need, it raises the soft limit to the hard limit rather than to
  exactly the need, which left no room for anything else the user charges.
  An `ENOMEM` from `io_uring_setup` or a provided buffer ring registration on
  a kernel that charges rings now names the limit and the soft value, and
  says the kernel sums the charge over every process of the user (#426).

- A `spawn_blocking` closure that panicked killed its pool thread and left
  the awaiting task pending forever; a few panics could leave the pool with
  no threads. The pool thread now catches the panic and the handle resolves to
  a `JoinError`. A `spawn_with_handle` task that panicked also left its
  `JoinHandle` pending forever, and so did `JoinHandle::abort` and cancelling
  through `JoinHandle::id().cancel()`; all now resolve it to a `JoinError`.
  `JoinHandle::abort` after the task had finished cancelled whatever task
  had reused its slot; it now does nothing. On mio, a panic while building
  the `on_accept` future ended the worker thread; it is now caught, as on
  io_uring, and so are panics in the calls to `on_start` and `on_udp_bind`
  (#547).

- A port-0 unconnected UDP bind (`bind_udp("…:0")`) with more than one
  worker bound each worker's socket to a different ephemeral port, so the
  bind had no single address. `launch` now resolves the port once and every
  worker binds it. The socket `launch` binds to choose the port becomes one
  worker's socket, so no datagram can arrive on a socket nothing reads.
  Connected binds (`bind_udp_connected`) with a zero port keep one port per
  worker.

- A pool result that reached no worker leaked the fd it carried. An
  `fs::open` on mio's disk-I/O pool that completed after its worker had
  exited leaked the opened file, and a `spawn` result leaked the child's
  pidfd. Both results now own their fd, so a dropped result closes it. A
  spawned child whose result reaches no worker is still not reaped; it
  remains a zombie until the ringline process exits (#546).

- Connections accepted but still queued for a worker when the runtime shut
  down were never closed: the accept channel carried the socket as a raw fd,
  so the queued connections leaked when the worker exited without draining
  it. On mio every connection queued at shutdown leaked; on io_uring only
  those queued after the worker's last drain. Each queued connection now
  owns its socket, and a worker closes the connections still queued for it
  when it exits, including one that exits while the runtime keeps running
  (#545).

- A background thread that woke a worker after the `Runtime` had dropped
  wrote into whatever file then held the wake fd's number. Dropping the
  `Runtime` closed every worker's wake fd, but blocking-pool, resolver and
  spawner threads, mio's disk-I/O threads, the acceptor and the workers
  themselves carried the fd number without owning it. A `spawn_blocking` task
  still running at shutdown therefore wrote its wake (8 bytes on io_uring, 1
  on mio) into an unrelated fd once it finished. Each of those threads now
  holds the wake fds open while it runs, so they close when the last of those
  threads exits, or the last `WakeHandle` from `worker_wake_handle()` drops,
  rather than when the `Runtime` drops. Pool threads are detached, so the wake
  fds can still be open just after `launch()` returns an error or the worker
  handles have joined; they close once those threads see shutdown. A pool
  operation that never returns, such as a `spawn_blocking` task, keeps them
  open. References are taken when threads start, never per request.

- On mio, a wake that reached a worker after it had exited raised SIGPIPE.
  That kills a process whose SIGPIPE disposition is the default; Rust programs
  ignore SIGPIPE unless they reset it. Calling `shutdown()`, joining the
  workers and then dropping the `Runtime` was enough, because the worker
  closed its wake pipe's read end on exit. The `WakeHandle` now keeps the
  worker's wake mechanism open, and mio workers no longer wake through a pipe
  (see the `mio::Waker` entry under Changed).

- Docs: `send_backpressured`'s documented error set omitted
  `io::ErrorKind::NotConnected`, which is what a waiter actually gets when the
  connection's close is *committed* while it sits in the capacity-admission
  FIFO. A waiter there is neither in flight nor in the per-connection send
  queue, so it does not hold off `try_finalize_close`; winning capacity
  afterwards finds the Close already submitted and the send is refused. The
  documented `ConnectionAborted` covers only the teardown-first ordering, and
  which one a caller sees is a race. This is what made #518 read as a send
  resolving on a live connection (#518).


- io_uring: a TLS `send`, `send_nowait` or `send_parts` that ran out of
  send pool partway through encryption corrupted the connection. Slots were
  taken as records were sealed, so when the pool ran dry the records already
  sealed had spent their sequence numbers with no ciphertext on the wire:
  the call returned `Err`, the connection stayed open, and every later
  record failed `bad_record_mac` at the peer. These sends are now admitted
  against the same ciphertext bound `send_backpressured` uses, before
  anything is encrypted: `Err` while the pool is short (retryable, nothing
  committed) and `InvalidInput` for a message the whole pool could never
  hold, as on the plaintext path. On the unbuffered engine a
  `send_copy_slot_size` too small to hold one whole record is rejected at
  build or launch (see Changed), so every such send has a bound.

- Copied sends can no longer transmit a prefix and then fail. Pool slots for
  a multi-chunk copy send are reserved up front, so the send is admitted
  whole or not at all, and a submission queue that is still full after a
  submit parks the built SQE and re-pushes the same bytes rather than
  re-running the logical send. Under TLS the latter mattered most: re-running
  meant re-encrypting after rustls had already advanced its record sequence,
  which the peer sees as a gap and rejects with `bad_record_mac`.
- mio: a connection whose peer closed first, or whose read failed, was never
  torn down — the `TcpStream` stayed registered and the slot was never
  released, so every such connection permanently consumed one slot and one
  fd until `max_connections` was exhausted. `ConnCtx::close()` after EOF
  took the same early return. (#368)
- mio: while queued sends drained to a peer that had half-closed, the event
  loop re-registered READABLE interest on every iteration, which re-reported
  the peer's EOF and spun the worker at 100% CPU until the peer read.
  Interest is registered once, as READABLE|WRITABLE, and never modified
  (#395), and a closed receive side is no longer read. (found while fixing
  #368)
- io_uring: a response sent after the peer's FIN was never delivered when
  the send queue was empty at the FIN — `close_connection` committed the
  Close SQE synchronously, before the task was polled, so the task's send
  was refused or raced the Close. Every driver-requested close now
  finalizes from the event loop's end-of-iteration drain, where an explicit
  `close()` already did, giving the task its poll window and letting a send
  queued in it drain first. Both backends now give the same window. (#371)
- mio: `shutdown_write` with sends still queued wrote what fit, dropped the
  rest, and sent the FIN — a response larger than the socket buffer
  followed by a half-close was truncated. The FIN now goes out once the
  queue drains, as on io_uring.
- `launch()` now returns the error the failing worker actually reported
  (typed: `RingSetup`, `ResourceLimit`, `Io`) instead of whichever joined
  thread's error came first, and a panic during worker startup surfaces as
  an `Io` error naming the worker and the panic payload instead of the
  generic "worker setup failed".
- io_uring: a copied send wider than one send-pool slot is admitted
  transactionally — every slot is reserved before the first byte is copied,
  so a pool-exhaustion `Err` from `ConnCtx::send`/`send_nowait` means nothing
  was queued and the buffer may be resent (previously a prefix could already
  be on the wire, and a retry duplicated it). A send wider than the whole
  pool is refused up front with `InvalidInput`. Submission-queue pressure on
  a queued send now parks the entry and retries it on the next loop
  iteration instead of silently dropping the tail of the stream and hanging
  the awaiting `send`; persistent starvation fails the waiter and closes the
  connection, like a write error. Series PR 4 of #318 (design:
  `docs/copied-send-reservation-design.md`).

### Security

- `ringline-http` and `ringline-grpc` require `zstd` 0.13.4 or later (with
  the `zstd` or `compression` feature) for RUSTSEC-2026-0391 (data from an
  abandoned stream leaks into the next stream on a reused context). 0.13.4
  requires `zstd-safe` 7.4.0, which is past RUSTSEC-2026-0395 to
  RUSTSEC-2026-0406 (use-after-free, double free, heap buffer overflow,
  out-of-bounds reads and uninitialized memory in `zstd-safe`). The two
  crates also require `zstd-sys` 2.1.2 for RUSTSEC-2026-0410 (WebAssembly
  targets): `zstd-safe` 7.4.0 accepts 2.0.17, so they depend on `zstd-sys`
  directly to carry the floor to downstream resolvers. `zstd` 0.13.4,
  `zstd-safe` 7.4.0 and `zstd-sys` 2.1.2 are licensed BSD-3-Clause; the
  releases they replace were MIT or MIT/Apache-2.0.

## [0.6.12] - 2026-10-21

`ringline` 0.6.12 and `ringline-quic` 0.6.2 carry the `rustls-webpki` floor
below.

### Security

- `ringline` and `ringline-quic` require `rustls-webpki` 0.103.16 or later
  for RUSTSEC-2026-0382 (certificate verification may accept distrusted
  intermediates). rustls 0.23.46 accepts 0.103.14, so the two crates depend
  on rustls-webpki directly to carry the floor to downstream resolvers.
- The workspace takes `webpki-roots` 1.0.10 or later for RUSTSEC-2026-0381
  (bundled emSign ECC Root CA - G3 allows paths through distrusted emSign
  intermediates); 0.26.x has no fixed release. Only dev-dependencies and the
  unpublished ringline-benchmarks use it. Backport of #686 (#689).

## [ringline-redis 0.7.1] - 2026-10-17

Patch release of `ringline-redis` only, for ringline 0.6.

### Added

- `ringline-redis`: `ClientBuilder::get_command` and
  `ClientBuilder::set_command` set the command names a `Client` sends in
  place of `GET` and `SET`. They apply to `fire_get`, the `fire_set*`
  methods (zero-copy guard path included), the async `get` and `set*`
  methods, `Pipeline::get` and `Pipeline::set`, `set_stream` and, on
  io_uring, `get_stream`. Only the name changes: the TTL and condition forms
  send the same `EX`, `PX` or `NX` arguments under the configured name.
  Replies are parsed and counted as GET and SET replies. A client built
  without them sends the same bytes as before: resp-proto's encoders on the
  copy paths, and a hand-written prefix that produces the same bytes on the
  guard and streaming paths. `Pool`, `ShardedClient` and `ClusterClient`
  always send `GET` and `SET`.

### Fixed

- `ringline-redis`: a client built with `with_metrics()` and no
  `on_result` callback records the latency of `fire_*`/`recv` operations.
  Without the `timestamps` feature it read the clock only when a callback
  was set, so those operations recorded `latency_ns = 0` in `ClientMetrics`,
  `CompletedOp` and `RespMeta`. Such a client now reads the clock when an
  operation is sent (once per batch when batching) and again when its
  response is parsed, as the sequential API already did. Backport of #667
  (#668).

## [0.6.11] - 2026-10-14

`ringline` 0.6.11 and `ringline-quic` 0.6.1 carry both floors below.

### Security

- The `quinn-proto` floor is raised to 0.11.19 for RUSTSEC-2026-0338,
  RUSTSEC-2026-0339, RUSTSEC-2026-0340, RUSTSEC-2026-0341, RUSTSEC-2026-0342,
  RUSTSEC-2026-0343, GHSA-53rm-773f-4q8c and GHSA-wppq-2f6r-wfvm. Downstream
  resolvers respect the pin, so they cannot land on a vulnerable 0.11.x
  through ringline-quic or ringline-h3.
- The `rustls` floor is raised to 0.23.46 for RUSTSEC-2026-0346 (`Debug`
  output of client session values exposes TLS secrets), RUSTSEC-2026-0347
  (buffered application data sent to the outer server after ECH rejection),
  RUSTSEC-2026-0348 (Brotli certificate decompression can allocate up to
  1 GiB before authentication) and RUSTSEC-2026-0349 (an unauthenticated
  ServerHello can downgrade later connections to classical key exchange).
  The `ringline` crate now takes rustls from the workspace pin; its own
  requirement was `0.23`. Of the other published crates, only `ringline-quic`
  depends on rustls outside its dev-dependencies, and every `ringline-quic`
  release before 0.6.1 predates #399; 0.6.0 requires rustls 0.23.18. So the
  0.23.45 floor from #399 reached no user of the published crates.

## [0.6.10] - 2026-10-11

### Changed

- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- `metriken` 0.9 → 0.11.3 (`metriken-core` 0.2 → 0.3.3). The statics in
  `ringline::metrics` are `metriken` types, so they are now 0.11's
  `ShardedCounterGroup` and `Gauge`; their methods and the values they report
  are unchanged. `metriken-core` declares `links = "metriken-core"`, so a
  build holds one `metriken-core`: a dependent still on `metriken` 0.9 must
  move to 0.11 together with this release. Until it does, Cargo resolves it
  to the previous ringline release rather than failing. Backport of #649.

### Fixed

- io_uring: `ConnCtx::forward_recv_buf` took the slot's pending recv buffer
  before checking the handle's generation, so a stale handle (its
  connection closed and the slot reused), called with the new connection's
  bytes, sent the new connection's pending recv buffer to it. It now
  returns `NotConnected` first, as the copy path's send does. Once the
  connection's Close is submitted, the zero-copy branch is skipped, so the
  copy path's refusal applies and the pending buffer stays in place.
  Backport of #570 (#544).

- io_uring and mio: `ConnCtx::close` on a stale handle, one whose slot had
  been reused by a new connection, closed that new connection. It now does
  nothing on a stale handle. The same check now guards `set_recv_sink` (a
  stale handle installed its buffer as the new connection's recv sink, so
  that connection's bytes were written into it) and `take_recv_sink` (a
  stale handle removed the new connection's sink). On io_uring it also
  guards `recv_timestamp`, which returned the new connection's timestamp.
  Backport of #540 (#535).

## [0.6.9] - 2026-09-29

### Fixed

- io_uring: a `shutdown_write()` could half-close a **different, live**
  connection. `Shutdown` names its socket as the registered-file slot
  `Fixed(conn_index)`, not as an fd, and nothing pinned the slot for the
  operation's lifetime: a `Shutdown` is not a queued send, so
  `try_finalize_close` did not count it, and its completion was discarded
  (`OpTag::Shutdown => {}`). The `Close` that frees the slot could therefore be
  submitted and complete first, the next accept could register the slot, and the
  kernel could then run the FIN against that new connection — whose next send
  failed with `EPIPE` while its peer saw a clean, early end of stream. The close
  now waits on the `Shutdown` CQE, and the SQE carries its connection generation
  so a stale completion is rejected and counted as `ringline/ring`
  `shutdown_stale` rather than clearing the new occupant's state. Measured on a
  2-CPU guest at 46/400 rounds with 16 connections, 0/400 with the shutdown
  removed, and 0/400 with this fix. Backport of #523 (#518).

## [0.6.8] - 2026-09-29

### Fixed

- io_uring: a segmented reader (`segments()`, `recv_owned_segment()`)
  installed after data had arrived never saw that data: the bytes sat in
  the accumulator, which a segmented reader does not look at, and the
  reader parked forever. Entering the segmented domain now adopts them,
  and a stranded-bytes check at the top of each segmented poll recovers
  any left behind later (counted by the `segment_stranded_adopted` pool
  metric).
  Under TLS the handshake makes this race easy to lose; it is the
  intermittent `tls_echo` hang (#423, fixed by #425 on main).

- io_uring: `forward_to` skipped bytes that were already buffered when the
  forward started. The length a forward needs comes from a header read with
  `with_data`, so the body bytes that arrived with the header sat in the
  accumulator (or pinned as the zero-copy buffer), where a forward never
  reads: later bytes were forwarded as the body and the skipped ones
  surfaced after it, or the forward hung if nothing more arrived. Those
  bytes now open the forward, and the pinned buffer's bid goes back to the
  ring instead of leaking. Found on main in #415.
- io_uring: `forward_to` on a stale handle switched the slot's new
  connection into forwarding, stranding its bytes. It is now ignored.
- io_uring: five ways a forwarding connection could stop receiving for
  good, all fixed on main in #415: the throttle flag was cleared while its
  cancel was still in flight, so nothing re-armed the recv; a cancel that
  landed on a later multishot left the connection unarmed; an ECANCELED
  carrying `IORING_CQE_F_MORE` left it marked armed; the fallback recv could
  run on a segmented connection, and a late one appended to the accumulator
  a forward never reads; and a connection parked on a dry ring was only
  re-armed on a pass that had just returned buffers.

## [0.6.7] - 2026-09-29

### Fixed

- io_uring: a TLS `send`, `send_nowait` or `send_parts` that ran out of
  send pool partway through encryption left the connection open and
  corrupt. The records already sealed had spent their sequence numbers with
  no ciphertext on the wire, so every later record failed `bad_record_mac`
  at the peer. Such a send now closes the connection and returns `Err`, as
  the docs already told callers to do. With no free slot at all, the send
  is refused before encrypting and the connection is left alone; previously
  the buffered engine took the plaintext, returned `Err`, and sent it later
  anyway, so a retry duplicated it. (0.7 turns the partway case into a
  retryable refusal too, by admitting TLS sends against a ciphertext bound;
  that needs machinery this line does not have.)

## [0.6.6] - 2026-09-29

### Fixed

- io_uring: a send that could not be pushed because the submission queue
  was still full after a submit was thrown away. On an idle connection it
  was released and the caller got `Err` -- under TLS after rustls had
  already advanced its record sequence, so every later record failed
  `bad_record_mac` at the peer. From a queued tail it was worse: the head
  was popped before pushing, and on failure the head *and every queued send
  behind it* were released, `in_flight` cleared and nobody woken, so the
  prefix was on the wire, the rest silently lost, and the waiting send
  future hung. TLS handshake responses, alerts and `close_notify` ignored
  the error. The built send is now kept at the queue head and retried next
  iteration; after two failed retries the waiter fails and the connection
  closes (#376, parking half).

- io_uring: `ConnCtx::forward_held` pushed its recv-forward `sendmsg` straight
  to the ring without looking at the connection's send state, so echoed bytes
  could overtake a plain send that was queued, in flight or parked for retry,
  or an active send chain. **Behaviour change:** it now returns `WouldBlock`
  while any earlier send is outstanding, before allocating anything; the held
  buffers stay in the hold and the next call forwards them. Await the earlier
  send first. A handler that only forwards, awaiting each forward before the
  next, is unaffected.

- io_uring: plain sends and IO_LINK send chains could overtake each other on
  one connection, putting bytes on the wire out of order; parking widened the
  window. A plain send now queues behind an active chain. **Behaviour
  change:** a chain started while earlier sends are still in flight -- plain,
  or another chain -- is refused with `WouldBlock` instead of reordering, and
  releases what it built (#494).

## [0.6.5] - 2026-09-29

### Fixed

- io_uring: a copied send larger than one send-pool slot could transmit a
  prefix and then fail. Each chunk took its slot inside the send loop, so
  when the pool ran out at chunk k, chunks 1..k-1 were already queued or on
  the wire and the caller got `Err`; a retry sent that prefix twice. Every
  slot is now reserved before the first byte is copied, so the send is
  admitted whole or not at all, and a send needing more slots than the pool
  holds is `InvalidInput` (#376, the reservation half only; its SQ-pressure
  parking is a separate change).

- io_uring: a multishot recv completion carried no connection generation, so
  one for a closed connection could be attributed to the next connection to
  reuse its slot. A late error tore the new connection down for an error it
  never saw; a late `result > 0` appended the dead connection's bytes to the
  new one's data. This could happen when the multishot's cancel was dropped
  on a full submission queue and the kernel posted its terminal completion
  after the slot was reused. `RecvMulti`/`RecvMsgMultiTs` now carry the
  generation, and a completion for another occupant is discarded, returning
  its provided buffer (#382).

- io_uring: four recv entry points acted on a stale `ConnCtx` -- one whose
  slot had been closed and reused -- against whichever connection held the
  slot now. `try_with_data` could hand the caller another connection's bytes
  and advance that connection's buffer past them; it now returns `None`.
  `with_segments` switched the other connection into segmented delivery and
  stranded its reader; the switch now happens at first poll, behind the
  generation check. `end_segments` now returns `EPIPE`, and
  `enable_recv_forward` is a no-op on a stale handle (#437).

## [0.6.4] - 2026-09-29

A patch release from 0.6.3 carrying fixes from `main`. The breaking changes
on `main` since 0.6.3 are not included; they are for 0.7.0.

### Security

- The `rustls` floor is raised to 0.23.45 for RUSTSEC-2026-0285 (TLS 1.3
  handshake messages incorrectly accepted across encryption level
  boundaries). Downstream resolvers respect the pin, so they cannot land on
  a vulnerable 0.23.x through ringline (#399).

### Fixed

- A `SendMsgZc` send that completed with an error or a zero result released
  its send-slab entry at once, but the kernel still posts a notification for
  it: `IORING_CQE_F_MORE` is set on error (`io_sendrecv_fail`) and on a zero
  result (`io_sendmsg_zc`). If the next send reused the entry first, the late
  notification decremented the new send's count -- a "notification underflow"
  panic in debug, and in release an entry that wraps or is released while the
  kernel may still hold the new send's pages. Notifications are now expected
  exactly when the main CQE carries `IORING_CQE_F_MORE` (#487, #488).

- A standalone task that ran to completion leaked its task-slab slot, so
  after `standalone_task_capacity` completions `spawn()` returned `None` for
  the life of the worker, and callers fell back to running work inline on
  the event loop. A slot now reads as polling, not empty, while its future
  is out, so `remove()` frees a finished task's slot and stays idempotent
  for one that never had a task (#478).

## [0.6.3] - 2026-09-09

### Fixed

- `RLIMIT_MEMLOCK` too low for `registered_regions` used to surface as a bare
  `Cannot allocate memory` from the kernel (io_uring pins fixed buffers against
  the memlock limit unless the process holds `CAP_IPC_LOCK`; distros default it
  to 8 MiB or 64 MiB). `launch` now checks the limit before any worker starts,
  raises the soft limit when the hard limit allows, and otherwise returns
  `Error::ResourceLimit` naming the shortfall in KiB, the `ulimit -l` /
  `LimitMEMLOCK=` fix, and the capability exemption. A region added later via
  `ShutdownHandle::register_region` gets the same guidance as an `io::Error`.
  Every kernel registration in driver setup (fixed buffers, the fixed file
  table, provided buffer rings) now reports `Error::BufferRegistration` /
  `Error::ResourceLimit` with the cause instead of `Error::Io`; the
  `BufferRegistration` variant was previously never constructed. (#361)

- io_uring test binaries on a host that refuses io_uring (e.g. Rocky 10 with
  `kernel.io_uring_disabled=2`) reported the same `RingSetup` failure once per
  test after ten retries each. The test event-loop helper now retries only
  transient errors (`ENOMEM`/`EAGAIN`/`EMFILE`/`ENFILE`) and on a structural
  one prints the message once and exits the binary. (#359)

- A refused `io_uring_setup(2)` now surfaces as `Error::RingSetup` instead of
  a bare `Error::Io(PermissionDenied)`. The message names the errno and the
  cause: for `EPERM` it reads `kernel.io_uring_disabled` and says whether the
  sysctl (`2` refuses everyone including root; `1` refuses callers outside
  `kernel.io_uring_group` without `CAP_SYS_ADMIN`) or a seccomp profile is
  responsible, and gives the `sysctl` fix; `ENOSYS`/`EINVAL` point at the
  kernel. Every variant mentions the `force-mio` feature. The `RingSetup` doc
  comment and the crate-level platform notes no longer claim
  `--no-default-features` selects mio — the backend is chosen by `build.rs`
  and `force-mio` is the only opt-out (#355).

## [ringline-memcache 0.7.2] - 2026-09-09

No changes. Published alongside the v0.6.2 workspace release because the
crate's development version was already bumped past 0.7.1.

## [0.6.2] - 2026-09-09

### Added

- `ConfigBuilder::loop_diag(bool)` (default off): gates the per-worker
  `[ringline diag]` / `[ringline stall]` shutdown lines on the io_uring
  backend. Replaces the `RINGLINE_LOOP_DIAG` environment variable, and the
  `[ringline diag]` line is no longer printed unconditionally.

- `tls-unbuffered` cargo feature (default off): drives TLS through rustls'
  unbuffered record layer (`UnbufferedConnectionCommon` /
  `WriteTraffic::encrypt`) instead of the buffered `writer()`/`write_tls()`
  API, on both backends.

  **It does not change the copy count.** Application-data sends cost 2 copies
  on both engines. The copy this feature was built to remove — user bytes into
  rustls' `sendable_plaintext` — does not happen on an established connection:
  `CommonState::send_plain` buffers there only before the handshake completes
  and otherwise calls `send_plain_non_buffering`. Nor does the unbuffered API
  encrypt into the caller's destination: `write_fragments` seals each record in
  a fresh per-record buffer and then copies it into `outgoing_tls`. Verified
  against rustls 0.23.41 and confirmed by an allocation counter inside the
  measured call (263,976 bytes/op buffered vs 264,000 unbuffered at 256 KiB).

  What it does deliver, measured in isolation on Linux/io_uring: a small
  (~1–2%) send-side bookkeeping win at payloads ≥64 KiB, a 4–8% win on the
  recv path, and no throughput or latency regression. It is also the
  prerequisite for kTLS, since rustls' `dangerous_into_kernel_connection` is
  public only on `UnbufferedClientConnection`/`UnbufferedServerConnection`.

  Known costs and limitations: a payload that is an exact multiple of
  `send_copy_slot_size` costs one **extra TLS record**, because a whole record
  must fit inside one pool slot (a 16 KiB send is ~5.7% slower for this
  reason); the io_uring handshake path (ClientHello/certificates/Finished, not
  the steady-state application-data path) pays one copy more than the buffered
  engine, since `EncodeTlsData::encode` needs one contiguous output buffer that
  can exceed a pool slot; and `TlsInfo::sni_hostname()` is always `None` for
  server connections on this engine (rustls exposes no equivalent of
  `ServerConnection::server_name()` on `UnbufferedServerConnection` — would
  need a `ClientHello` callback on `ServerConfig`, tracked as follow-on work).
  TLS recv copy count is unchanged. See `docs/tls-unbuffered-design.md`.

### Changed

- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- Default `send_copy_slot_size` is 16448 (was 16384) so one maximum-size TLS
  1.3 record (16406 bytes) fits in a single send pool slot. Costs 0.4% more
  send pool memory at the default slot count. (#352)

## [ringline-memcache 0.7.1] - 2026-09-04

Documentation-only patch release. No change to code, tests, or behavior.

## [0.6.1] - 2026-09-04

Core-only patch release: **ringline 0.6.1**. No client crate changed since
0.6.0, so they stay at their published versions (`ringline-redis` /
`-memcache` 0.7.0; `-ping` / `-http` / `-grpc` / `-quic` / `-h2` / `-h3`
0.6.0) and pick this up through their `ringline = "0.6"` requirement.

Headline is the io_uring liveness fix below -- a worker reaped no completions
at all while any task stayed runnable, which could hang a worker outright.
`submit_batch_await` also returns.

Also carries TLS groundwork for the unbuffered send path: the `tls.rs` split
into `tls/mod.rs` + `tls/buffered.rs` with a crate-private `CiphertextBuf`
(#338, no behavior change), the design in #339, and the allocation change
under Changed below (#341).

### Added

- `AsyncSendBuilder::submit_batch_await` is back (both backends), returning a
  `SendFuture` alongside the submitted part count. 0.3.0 (#231) removed it as
  dead code along with `build_await`; it was not dead, just used out of tree
  (crucible's cache server), and nothing in the API replaces it. A caller that
  wants to know when a scatter-gather send has completed -- to pace itself
  against the wire rather than filling the per-connection send queue as fast
  as it can build responses -- has only `send()`, which copies the payload and
  so gives up the zero-copy guard path that motivates gather sends in the
  first place, or `send_chain()`, which is `#[cfg(has_io_uring)]` and so
  unavailable to anything that also builds on mio.

  This also restores the `nowait`/await symmetry the rest of the send API has
  (`send_nowait`/`send`, `send_chain_nowait`/`send_chain`); the gather path
  was the one place a caller could submit but not await.

  A batch that is empty or carries no bytes is now rejected with
  `InvalidInput` rather than returning a future that no completion could ever
  wake (the pre-0.3.0 version rejected only the empty-`Vec` case).
  `build_await` stays removed -- it really was unused.

### Changed

- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- `CiphertextBuf` no longer zero-fills (#341). It allocated with
  `vec![0u8; n]` and grew with `resize(n, 0)`, initializing memory the peer
  had not sent -- a per-connection `memset` and real resident memory at high
  connection counts, which also forfeits the property that large provided
  buffers are RSS-free because untouched pages stay demand-paged. Now
  `Vec::with_capacity` + `reserve_exact` for the allocation and
  `extend_from_slice` for writes, holding `buf.len() == end` as a strict
  invariant, with no `unsafe`. `capacity()` reports a tracked `reserved`
  field rather than `Vec::capacity()`, so the cap assertion pins this type's
  own arithmetic rather than allocator rounding. Crate-private type: no API
  change, and TLS connections get cheaper to set up and smaller in RSS.

### Fixed

- **io_uring: a worker starved of all completions while any task stayed
  runnable.** Two individually-sound optimizations composed into a liveness
  bug. The event loop declines to block when a task is ready
  (`min_complete = u32::from(ready_queue.is_empty())`), and the io-uring
  crate's `submit_and_wait(0)` does not set `IORING_ENTER_GETEVENTS`;
  separately, `flush()` skips its syscall when the SQ is empty, on the
  reasoning that "the next `submit_and_wait(1)`" would reap. Under
  `IORING_SETUP_DEFER_TASKRUN` (on for every non-SQPOLL ring) the kernel runs
  task_work only on a GETEVENTS enter — so a task that stays runnable without
  queueing SQEs left neither path setting the flag, and the worker reaped
  **zero** CQEs for as long as that task ran: no connections accepted, no recv
  or send completions dispatched, and so no send-pool slots recycled. A
  yield-style retry loop waiting on pool capacity would wait forever, since
  only a completion can free it.

  The loop now calls the new `Ring::submit_and_get_events()` on the
  non-blocking path, which enters with GETEVENTS in the same single syscall
  (delegating to the old behavior on SQPOLL rings, which cannot enable
  DEFER_TASKRUN and post completions eagerly). `flush()`'s shortcut is
  unchanged and now genuinely holds: every event-loop ring entry carries
  GETEVENTS.

  Caught by the new `tests/ready_queue_fairness.rs`, which fails on io_uring
  before this change and passes after; the mio backend was never affected.

- Documentation: `poll_ready_tasks` in both event loops claimed that entries
  appended to `ready_queue` mid-pass come from "wake_task() called from within
  a polled future, which pushes directly to executor.ready_queue". That is true
  only of the *internal* `wake_task` path. A `std::task::Waker` -- what a
  future gets from its `Context`, and so what any yield-style self-wake uses --
  pushes onto the thread-local queue in `runtime/waker.rs` instead, and reaches
  `executor.ready_queue` only via `collect_wakeups()` after the pass has ended.
  The comment read as though a self-woken task is re-polled within the same
  pass, monopolizing the worker; it is not, and that misreading sent the
  starvation diagnosis above down the wrong path at first.

## [0.6.0] - 2026-09-03

Coordinated breaking release carrying four batched API changes (see Changed)
and memcache binary protocol support. Crate versions: **ringline 0.6.0**;
**ringline-redis / -memcache 0.7.0**;
**ringline-ping / -http / -grpc / -quic / -h2 / -h3 0.6.0**.

### Added

- `ringline-memcache`: **binary protocol support**, via
  `ClientBuilder::build_binary()`, which returns a new `BinaryClient`.
  `fire_get`/`fire_set`/`fire_set_with_guard`/`fire_delete` frame requests
  with the memcache binary protocol and responses are parsed from the 24-byte
  binary header, mapped back into the existing response representation so
  `recv()`, timing, and callbacks stay protocol-agnostic. Request/response
  correlation is FIFO (opaque is always 0), matching the ASCII path, and the
  zero-copy guarded-SET path is supported. This makes binary-only servers
  reachable and benchmarkable.

  The binary protocol implements the fire/recv pipelining API only, and that
  boundary is enforced by the type system: `BinaryClient` exposes just that
  API, so the ASCII request/response methods (`get`, `set`, `gets`, `add`,
  `replace`, `incr`, `decr`, `append`, `prepend`, `cas`, `delete`,
  `flush_all`, `version`, `set_with_guard`, `set_stream`, `get_stream`,
  `get_cas`) are absent from it rather than failing at runtime. `Client` is
  unchanged and stays ASCII; `build()` still returns one.

### Changed

- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- **Breaking (batched for the next release):** `ConnCtx` is no longer `Send` or
  `Sync`. Ringline is thread-per-core: each worker owns its own driver and
  `ConnectionTable`, and a `ConnCtx` is an `(index, generation)` pair into
  *that* worker's table. Moving one to another worker did not fail loudly —
  the index is still in bounds there, so it resolved against a different
  table, and a matching generation meant I/O landed on an unrelated
  connection: a silent wrong-socket write. That is now a compile error. It
  also makes capturing a `ConnCtx` in a `spawn_blocking` closure a compile
  error, which is correct (its pool threads have no driver); `spawn` is
  unaffected, as it requires only `'static`, not `Send`. No runtime cost —
  the opt-out is a zero-sized `PhantomData<*const ()>` field, which is how a
  type declines these auto traits on stable Rust (`impl !Send` remains
  nightly-only, rust-lang/rust#68318). Code that legitimately needs to reach
  another worker should send the data, not the handle.

- **Breaking (batched for the next release):** `PoolConfig` in `ringline-ping`,
  `ringline-redis`, `ringline-memcache`, and `ringline-http` is now opaque:
  construct with `PoolConfig::new(...)` (required parameters) plus chained
  setters (`connect_timeout_ms`, `tls_server_name`, and for redis
  `password`/`username`) instead of struct literals. Aligns the client crates
  with the workspace's no-public-fields API principle; adding a pool option is
  no longer a breaking change.

- **Breaking (batched for the next release):** `ringline-h2`'s `H2Error` and
  `H2Event`, and `ringline-http`'s `HttpError`, `Protocol`, `Body`, and
  `StreamingResponse`, are now `#[non_exhaustive]`, matching the other
  protocol crates' error/event enums and grow-prone value enums — adding a
  variant is no longer a breaking change. External matches on these enums
  need a wildcard arm (construction is unaffected). `ErrorCode` and `Frame`
  stay deliberately exhaustive (RFC-fixed; unknown wire values fold to
  `InternalError` / `Frame::Unknown`), and `ringline-h2`'s wire-level value
  structs (`FrameHeader`, `Priority`, `Settings`, `HeaderField`) keep their
  public fields as a documented sans-IO stance.

- **`recv_accumulator_max` now defaults to 1 GiB (was unbounded).** A peer
  that streams data without ever completing a message now gets its connection
  closed at the cap instead of growing a worker's memory without limit. The
  default is deliberately above Redis's `proto-max-bulk-len` default
  (512 MiB) because the protocol clients (`ringline-redis`,
  `ringline-memcache`) parse whole replies from the accumulator — a reply
  larger than the cap (including a large aggregate like `MGET`/`LRANGE`)
  closes the connection. Raise the cap (or restore `usize::MAX`) via
  `ConfigBuilder::recv_accumulator_max` if you expect replies above 1 GiB;
  servers facing untrusted peers should set something much smaller. Values
  below `recv_buffer_size` are now rejected at config validation.

### Fixed

- `ringline-memcache`: binary mode skipped client-side key validation, so the
  documented `MAX_KEY_LEN` (250) / `Error::KeyTooLong` contract silently did
  not hold in binary mode. Binary framing writes the key length into a
  `u16` header field, so an over-long key wasted a round trip and a key of
  64 KiB or more wrapped that field while the full key still went on the wire
  — desyncing the connection permanently. All four binary request paths
  (`fire_get`, `fire_set`, `fire_delete`, and the guarded-SET prefix) now
  validate the key before appending any bytes, so a rejected request leaves no
  partial frame in the write buffer and registers no guard or pending op.

- `ringline-grpc`: `max_message_size = usize::MAX` (the "cap disabled" idiom)
  made the gzip/zstd decompression limit wrap to zero in release builds —
  every compressed message silently decoded as an empty payload (debug builds
  panicked on the overflow). The limit now saturates.

- io_uring: after a connection's Close SQE is submitted, no new send SQEs are
  pushed for it: late CQEs (partial resubmits, POLLOUT arms) release their
  resources and fail the waiter, and new sends/`shutdown_write` from handler
  callbacks are rejected with `NotConnected` instead of racing the in-flight
  Close. The `close_submitted` flag distinguishes this from half-close (peer
  FIN with legitimate sends still flowing), which is unaffected.
- io_uring: send-family CQEs are now validated against the connection
  *generation* before touching per-connection state, closing a
  misattribution window where a Send CQE that outlived its connection slot
  (a close racing an in-flight send) could be credited to whatever
  connection reused the index — worst case resubmitting the dead
  connection's bytes onto the new occupant's socket, or spuriously
  failing/draining its sends. Pool-slot ops (`Send`/`TlsSend`/`SendPollOut`)
  carry a truncated generation in the UserData payload; slab-backed ops
  (`SendMsgZc`, coalesced, recv-forward) record it in the slab entry.
  Per-connection send state is now also reset when a slot is reactivated:
  previously a reused slot could inherit `in_flight`/`close_pending` from
  its prior occupant's orphaned close — cleanup that had accidentally
  depended on the very misattribution these checks remove.
- io_uring: closed the two producers of such orphaned CQEs. `close_connection`
  no longer cancels an active `send_chain`'s accounting — the deferred Close
  now waits for the chain's in-kernel SQEs to drain. `DriverCtx::close` no
  longer forces `in_flight = false` and submits Close directly; it defers
  through the same `close_pending` path as `close_connection`, so queued and
  in-flight sends drain first (queued bytes now reach the wire instead of
  being dropped). TLS `close_notify` is serialized through the per-connection
  send queue instead of raw linked SQEs, and its timeout deadline —
  previously dead code — now force-closes a connection whose drain is stuck.
- mio backend: a plaintext connection that overflowed `recv_accumulator_max`
  dropped the overflowing bytes and kept the connection alive in a
  read-and-discard spin instead of closing it. Overflow now closes the
  connection, matching the io_uring backend and the mio TLS path. (Latent —
  unreachable with the previous unbounded default.)

## [0.5.5] - 2026-08-19

Coordinated client release picking up parser fixes from the protocol crates.
Core `ringline` has no functional change this cycle; it is bumped to carry the
release. `ringline-redis` 0.6.7, `ringline-memcache` 0.6.6, `ringline-ping`
0.5.3. Other crates unchanged (h2/h3/quic/http/grpc 0.5.2).

### Fixed

- `ringline-redis`: `resp-proto` 0.0.2 fixes RESP line framing. Both scanners
  inspected only the first `\r` in the buffer and gave up if it was not
  followed by `\n`, so a complete, CRLF-terminated line containing a stray `\r`
  reported `Incomplete` forever and stalled the connection. Reachable in
  practice: Redis keys are binary-safe and error replies echo user-supplied
  arguments. 0.0.2 also bounds protocol line length, so a peer that never sends
  a newline can no longer make the parser buffer without limit.
- `ringline-redis`, `ringline-memcache`: `ketama` 0.0.2 rejects ring
  configurations that previously misrouted or panicked -- more than `u16::MAX`
  nodes silently wrapped shard indices, and a ring whose nodes all had weight 0
  built successfully and then panicked inside `route`.
- `ringline-memcache`: `memcache-proto` 0.0.5 makes `ParseOptions::max_line_len`
  saturate instead of overflowing.
- `ringline-ping`: `ping-proto` 0.0.2 bounds response line length.

## [0.5.4] - 2026-08-19

Coordinated release covering a core startup-lifecycle fix, an HTTP/1.1 framing
overflow found by the new fuzz CI, and a memcache ASCII parser fix pulled in
from `memcache-proto` 0.0.4. Core `ringline` 0.5.4, `ringline-http` 0.5.3,
`ringline-memcache` 0.6.5. Other client crates unchanged (`ringline-redis`
0.6.6; ping/h2/h3/quic/grpc 0.5.2).

### Added

- Fuzzing: eight cargo-fuzz/libFuzzer targets covering the wire-facing parsers
  (h2 frame/HPACK/connection, h3 frame/QPACK, gRPC message/connection, HTTP/1.1
  response), in an excluded `fuzz/` workspace with committed seed corpora, plus
  a daily fuzz CI workflow with cross-run corpus persistence (#263, #303,
  #305, #307).
- `ringline-http`: off-by-default `fuzzing` feature exposing `#[doc(hidden)]`
  wrappers for the crate-private HTTP/1.1 parsers; no internal types are
  exported and there is no behavior change without the feature (#263).

### Fixed

- `ringline-memcache`: bumped `memcache-proto` to 0.0.4, which fixes an ASCII
  response framing bug on the `ResponseBytes` path this crate uses. A response
  line containing a bare `\r` was never framed -- `find_crlf` inspected only the
  first `\r` and gave up if it was not followed by `\n` -- so a complete,
  CRLF-terminated line reported `Incomplete` forever and stalled the connection.
  0.0.4 also bounds response line length, so a peer that never sends a newline
  can no longer make the parser buffer without limit.
- `ringline` (core): listener creation is delayed until every worker has
  completed its fallible backend preparation. A startup failure now rolls back
  partial workers and runtime descriptors before `launch()` returns, allowing a
  caller to retry safely without having exposed a listening socket. Listener
  errors consequently surface only after worker startup and teardown, so errors
  such as `AddrInUse` may take longer to return than before. Errors from a worker
  event loop after the listener becomes live remain observable through its join
  handle.
- `ringline-http`: chunked-decoding arithmetic overflow on a chunk-size line
  near `usize::MAX` (e.g. `FFFFFFFFFFFFFFFc\r\n`). Reachable when
  `set_max_chunk_size` is raised to disable the cap (the default 16 MiB cap
  rejects such sizes first): debug builds panicked on peer-controlled input;
  release builds silently wrapped the chunk length. The framing offsets now use
  checked arithmetic and reject the chunk as invalid. Found by the first
  persistent-corpus fuzz CI run (#308).

## [0.5.3] - 2026-07-23

Coordinated release of two `io_uring` correctness fixes surfaced by the cachecannon
valkey-search harness (cachecannon/cachecannon#116). Core `ringline` 0.5.3 fixes a
multi-chunk send-completion wake race; `ringline-redis` 0.6.6 lifts the recv-side
collection cap. Other client crates are unchanged (`ringline-memcache` stays 0.6.4;
`-ping` / `-h2` / `-h3` / `-quic` / `-http` / `-grpc` stay 0.5.2).

### Fixed

- `ringline` (core): send-completion wake race for a logical send larger than one
  send-copy pool slot (16 KiB). Such a send is split into several chunks serialized
  through the per-connection send queue, but a connection has a single send waiter;
  it was woken on the *first* chunk's completion (a short byte count) and consumed, so
  the remaining chunks' completions found no waiter and were dropped, hanging a caller
  awaiting the full logical send. Each logical send's final chunk now carries an
  `end_of_send` marker and the waiter is woken exactly once, on that completion, with
  the whole logical byte count — while independent pipelined sends on one connection
  still each wake with their own count. Timing/kernel-sensitive: deterministic on
  Linux 6.1 aarch64, masked on 6.12 x86. (#299)
- `ringline-redis`: `read_value` (behind `Client::cmd` and `Pipeline::execute`) no
  longer caps array replies at resp-proto's 1024-element default, which surfaced as a
  `CollectionTooLarge` protocol error that closed the connection on a large `LRANGE`,
  an `FT.SEARCH` with large `k`, or a `SCAN` batch that overshot `COUNT`. The
  collection caps are lifted to a bounded `1 << 20` — not `usize::MAX`, since array
  parsing pre-allocates `Vec::with_capacity(announced_len)`, so an uncapped limit
  would be an OOM vector on a hostile announced length. (#298)

## [ringline-redis 0.6.5] - 2026-07-22

Per-crate patch release (`ringline-redis` only; other crates unchanged). Adds
RESP3 null handling to the GET reply parser so a `HELLO 3` connection classifies
a GET miss correctly instead of erroring.

### Fixed

- `ringline-redis`: `parse_get_header` now treats the RESP3 null header (`_\r\n`)
  as a GET miss (`GetHeader::Nil`), matching the RESP2 `$-1\r\n` behavior.
  Previously a GET miss on a RESP3 (`HELLO 3`) connection hit the catch-all and
  surfaced as `UnexpectedResponse`, poisoning the connection on the borrow/segments
  path. Waiting for the CRLF means all three GET drain paths (io_uring state
  machine, mio drain, sequential borrow) consume the 3-byte frame exactly, so no
  call-site changes were needed. SET/DEL were already correct via `read_value`
  (RESP3 null decoded through resp-proto's `resp3` feature). (#294)

## [0.5.2] - 2026-07-21

Coordinated minor release (additive — no breaking API changes). Core `ringline` 0.5.2 lands segmented zero-copy recv (Modes A/B/C) + occupancy; `ringline-redis` and `-memcache` 0.6.4 add the streaming/borrow clients (`recv_meta`, `get_stream`/`set_stream`, `OpKind`/`RespMeta`, memcache `get_cas`). Other client crates unchanged since 0.5.1 (`ringline-ping` / `-h2` / `-h3` / `-quic` / `-http` / `-grpc` stay 0.5.2).

### Added

- `ringline-redis`: streaming GET — `Client::get_stream(key) -> Option<ValueStream>`
  (single-connection `Client` only). The value body is delivered over the
  runtime's segmented-recv API instead of being materialized: `ValueStream`
  exposes `len()`, `discard()` (consume without a gather copy), `next_segment()`
  (owned chunks), and `collect()` (the one materialization). Bounded to the
  parsed bulk length with an error on a short FIN; dropping a stream mid-value
  poisons (closes) the connection. io_uring only. Pooled/sharded/cluster `get`
  stay materialized. (`recv_streaming` fire/recv integration is deferred.)
- `ringline-memcache`: streaming GET — `Client::get_stream(key) -> Option<StreamValue>`
  (single-connection `Client` only). Mirrors the redis streaming API for the
  memcache wire format (`VALUE <key> <flags> <bytes>\r\n<data>\r\nEND\r\n`):
  the client parses the `VALUE` header, then streams the `<bytes>` value body
  over the runtime's segmented-recv API. `StreamValue` exposes `flags()`, `len()`,
  `discard()` (consume without a gather copy), `next_segment()` (owned chunks),
  and `collect()` (the one materialization). Bounded to the parsed length with an
  error on a short FIN; dropping a stream mid-value poisons (closes) the
  connection. A miss (bare `END\r\n`) returns `Ok(None)`. io_uring only. The
  multi-key `gets(keys)` stays eager; pooled/sharded `get` stay materialized.
- `ringline-memcache`: streaming get-with-CAS —
  `Client::get_cas(key) -> Option<CasStreamValue>` (single-connection `Client`
  only). The CAS-carrying mirror of `get_stream`: issues `gets <key>`, parses the
  5-token `VALUE <key> <flags> <bytes> <cas>\r\n` header (CAS exposed via
  `CasStreamValue::cas()`), then streams the value body exactly like `get_stream`
  (bounded to `<bytes>`, `\r\nEND\r\n` trailer, short-FIN error, undrained-drop
  poison). A miss (bare `END\r\n`) returns `Ok(None)`. io_uring only.
- `ringline-redis` / `ringline-memcache`: streaming SET — `Client::set_stream`
  writes a large value from a caller-provided `SegmentSource` (a synchronous
  chunk-yielding trait, blanket-implemented for `Iterator<Item = Bytes>`) without
  gathering it into one contiguous buffer. The command framing declares the value
  length up front; the client streams chunks, then reads the reply. `len` is the
  authoritative contract: if the source yields fewer or more bytes, the connection
  is closed and `Error::LengthMismatch` is returned (a partial frame is already on
  the wire — the same poison discipline as the read side). Single-connection
  `Client` only; works on both backends (v1 copies each chunk into the send pool —
  zero-copy guarded streaming is a later optimization).
- `ConnCtx::end_segments()` — end segmented-recv delivery and restore the default
  `with_data`/`with_bytes` read path (gathering any still-held segments into the
  accumulator). io_uring only.
- `ConfigBuilder::forward_hold_cap` (default 64, 2× `MAX_IOVECS`) — per-connection
  held-buffer cap for Mode A `forward_to`. When a forwarding connection's held
  buffers reach the cap (a slow/high-latency sink, or a very large object), its
  multishot recv is cancelled so its TCP receive window closes and the source
  stops sending; the recv is re-armed once writes drain the hold below the cap.
  This bounds one slow forward so it cannot deplete the shared per-worker recv
  ring and `ENOBUFS`-starve other connections. New `forward_throttled` pool metric
  counts throttle events. io_uring only.

## [0.5.1] - 2026-07-17

Coordinated patch release. The fix is in core `ringline`; all client
crates are rebuilt against it and republished (`ringline-redis` 0.6.3,
`ringline-memcache` 0.6.3, and `ringline-ping` / `-h2` / `-h3` /
`-quic` / `-http` / `-grpc` 0.5.2). No client-crate API changes.

### Fixed

- `RecvAccumulator`: receiving a large response streamed across many recv
  completions no longer re-copies the entire accumulated buffer on every
  chunk (O(N·K) for an N-byte value in K chunks). Two causes: (1)
  `put_back()` now drops the empty `buf`'s handle to the allocation it
  shared with the frozen remainder (left behind by `take_frozen()`'s
  `split_to`), so `unfreeze()`'s `try_into_mut()` can recover the
  allocation and append only the new bytes instead of falling back to a
  full-remainder copy; (2) hot-path emptiness checks (`dispatch_cqe`
  zero-copy fast path, `WithDataFuture`, wait-readable) use a new
  non-merging `AccumulatorTable::is_empty()` instead of
  `data().is_empty()`, which forced a merge per recv CQE. This also makes
  the in-place-recovery path that `NeedAtLeast` (0.5.0) added to
  `unfreeze` actually reachable — until now `try_into_mut` always failed,
  so the reserve-honoring merge branch never ran. Measured with
  ringline-redis GETs of 64 MiB values (c8gn.16xlarge pair, io_uring):
  69 GB memcpy'd to receive 4.8 GB, single-connection fetch 197 ms
  (2.7 Gbps) → after the fix 0 full-remainder copies, 56 ms (9.5 Gbps,
  the per-flow wire cap); 32 connections: 15.8 → 200 Gbps (NIC line
  rate). 128 KiB pipelined workloads are unaffected (within noise).

## [0.5.0] - 2026-07-17

Coordinated release. Core `ringline` takes a breaking `ParseResult`
change; all client crates are rebuilt against it and republished
(`ringline-redis` 0.6.2, `ringline-memcache` 0.6.2, and
`ringline-ping` / `-h2` / `-h3` / `-quic` / `-http` / `-grpc` 0.5.1).

### Changed (BREAKING)

- `ParseResult` gains a `NeedAtLeast(usize)` variant and is now
  `#[non_exhaustive]`. A length-prefixed parser that has seen its header
  can announce the remaining byte count; the runtime reserves the recv
  accumulator once at full size instead of doubling through a multi-MB
  message arriving in chunks (~2× the payload in avoided memcpy). Only
  code that exhaustively matches `ParseResult` is affected — closures
  that construct it are untouched.

### Added

- `RecvAccumulator::reserve` / `AccumulatorTable::reserve`: record a
  high-water size target honored by every growth site (`append` and the
  freeze-merge path), clamped to `max_size` and cleared when the
  contents drain.
- Graceful degradation for responses larger than the provided recv ring
  (io_uring backend). A connection whose multishot recv parks on
  `ENOBUFS` with a partial message already accumulated now degrades to
  one-shot fallback recvs into pool-owned memory instead of stalling
  until buffers recycle — a parked receiver stops draining the socket,
  so the TCP window closes and the sender stalls for the park's
  duration. Plaintext accumulator-path connections only (TLS, recv
  sinks, zero-copy forward, and direct echo keep the park-until-
  replenish behavior). New metrics: `pool/recv_fallback` submissions
  and `bytes/fallback_received`; the shutdown `[ringline diag]` line
  gains `fallbacks=`. Rig-validated (64KiB ring): 4MB GET 30→216 req/s,
  16MB 1→22 req/s.
- Starved connections holding an unconsumed zero-copy buffer
  (`pending_recv_bufs`) now have the hold flushed to the accumulator on
  the replenish pass, returning its bid to the ring instead of waiting
  for the task to consume it.
- `pool/recv_parked` metric (+ `parks=` in the shutdown diag line) and a
  fix for the `ringline/ring` counter group being undersized (the
  `cqe_unknown_tag` slot never counted).

### ringline-redis 0.6.2

- Incomplete bulk-string replies return `ParseResult::NeedAtLeast`
  computed from the RESP `$<len>\r\n` header, so multi-MB values reserve
  their accumulator once instead of regrowing per chunk.

### Other client crates

- `ringline-memcache` 0.6.2, `ringline-ping` / `ringline-h2` /
  `ringline-h3` / `ringline-quic` / `ringline-http` / `ringline-grpc`
  0.5.1: rebuilt against core 0.5.0. No API changes.

## [ringline-memcache 0.6.1] - 2026-07-16

### Fixed

- Values larger than 1 MiB are no longer rejected client-side. The
  `validate_value` / `validate_value_len` checks (and the
  `MAX_VALUE_LEN` constant) were removed from the encode path —
  memcached's `-I` item-size limit is a tunable server knob, so an
  oversized value now goes on the wire and the server replies with a
  clean `SERVER_ERROR object too large for cache` instead of the client
  second-guessing it. The 250-byte `MAX_KEY_LEN` check is retained (an
  oversized key corrupts the command frame).

### Removed

- `Error::ValueTooLong` variant and the `MAX_VALUE_LEN` constant.
  Non-breaking: `Error` is `#[non_exhaustive]` and the constant is a
  `pub const` downstream can redefine.

## [ringline-redis 0.6.1] - 2026-07-16

### Fixed

- Bulk-string responses larger than 1 MiB no longer fail. `read_value()`
  switched from resp-proto's default `Value::parse_bytes` (which caps bulk
  strings at `DEFAULT_MAX_BULK_STRING_LEN`, 1 MiB) to
  `Value::parse_bytes_with_options` with `max_bulk_string_len: usize::MAX`.
  Previously a larger value from a real Redis server (Redis 7's
  `proto-max-bulk-len` defaults to 512 MiB) hit `BulkStringTooLong` →
  `Error::Protocol` → a deliberate connection close. The runtime
  `RecvAccumulator` capacity remains the genuine backstop.

## [0.4.1] - 2026-07-16

### Security

- Bumped `crossbeam-epoch` 0.9.18 → 0.9.20 in the committed lockfile for
  RUSTSEC-2026-0204 (dev-dependency via criterion; does not affect
  downstream consumers of the published crates).

## [0.4.0] - 2026-07-06

Coordinated breaking release carrying the 2026-07 full correctness audit
(~35 fixes across 11 PRs), two performance phases, and a hardware-verified
NVMe passthrough path. Crate versions: **ringline 0.4.0**;
**ringline-redis / -memcache 0.6.0**;
**ringline-ping / -http / -grpc / -quic / -h2 / -h3 0.5.0**.

### Breaking

- **Breaking:** `nvme_read` / `nvme_write` are now `unsafe fn` — the caller
  must guarantee the buffer is valid, aligned, and outlives the returned
  future. The previous safe signatures allowed safe code to hand the kernel
  a dangling buffer.
- **Breaking:** `sleep` / `timeout` now panic on timer-pool exhaustion, as
  their documentation always stated; use `try_sleep` / `try_timeout` for
  fallible acquisition.

### Fixed

- NVMe passthrough was entirely non-functional: `NVME_URING_CMD_IO` was `0`
  instead of the kernel ioctl encoding (`0xC048_4E80`), so every command
  returned `ENOTTY`. Now hardware-verified (byte-exact LBA reads vs the
  block device) with a read-only smoke test in `examples/nvme_smoke.rs`.
- Executor: waking a parked task via a cloned `std::task::Waker` was fully
  broken (lost wakeups / self-wake deadlock); mpsc channel waiters are now
  FIFO with `Receiver` drop cleanup; cancelled futures deregister their
  waiters.
- TLS (io_uring): ciphertext is serialized through the per-connection send
  queue — concurrent sends could interleave TLS records on the wire
  (`bad_record_mac` at the peer); >64 KiB sends encrypt interleaved with
  draining instead of failing at rustls's buffer cap; `EAGAIN` arms POLLOUT
  instead of dropping records.
- TLS (mio): fixed the long-standing >16 KiB busy-spin; TLS output is
  queued through pending sends with correct close-path flushing.
- Connection lifecycle: deferred-close now finalizes ZC / recv-forward
  sends (fd leaks), retry backoff re-pushes instead of wedging, accept4 is
  woken at shutdown (prompt-relaunch `EADDRINUSE`), pidfd leaks on
  `Spawn` / `WaitFuture` drop are fixed, and NOFILE sizing accounts for all
  workers on mio.
- Disk / NVMe completions: CQE keys are sequence-tagged (stale-slot
  collisions), NVMe completions with positive status words are errors
  instead of silent success, fs `stat` results are keyed consistently.
- UDP: GRO-coalesced datagrams split correctly in `recv_from` /
  `with_datagram`; recv-buffer bids replenish on error CQEs; connect
  timeout CQEs check the connection generation.
- Protocol clients: responses could be misattributed after a direct send
  (`flushed_count`); cluster topology refresh continues past dead nodes;
  TTFB is stamped after the read; redis closes the connection on protocol
  errors.
- io_uring submit: `EINTR` retries, `EBUSY` treated as backpressure.

### Added

- `ConnCtx::eof_truncated()` — distinguishes a peer FIN mid-message from a
  clean close.
- `ConfigBuilder::no_fs()` and `close_notify_timeout_ms`.
- `examples/nvme_smoke.rs` — read-only NVMe passthrough hardware check.
- `docs/send-completion-design.md` — why CQE-skip is unsound for pool-backed
  sends, MSG_WAITALL rationale, and io_uring zero-copy-RX scoping.

### Performance

- Accumulator rewind: `with_bytes` put-back is O(1) via refcounted
  remainders (pipelined parse microbenchmarks −43% to −92%); "0-copy recv"
  now holds for pipelined parsing.
- Guard batching: `MAX_GUARDS` 4→8 and chained sub-threshold guard sends
  fold into copied sends — measured **−10% client CPU at NIC line rate** on
  guarded 8 KiB SET pipelines.
- TLS sends encrypt directly into send-pool slots (3 copies → 2).
- `MSG_WAITALL` on stream sends: short sends retry in-kernel (5.19+)
  instead of a CQE → resubmit → CQE round trip.
- Event-driven `ENOBUFS` re-arm ends recv-starvation spinning; buffer
  replenishment is flushed before blocking waits.
- mio backend: per-iteration O(n) scans (pending sends, completions, both
  timer scans) replaced with dirty-lists and a timer min-heap.
- Sharded / cluster clients reuse encode buffers and use `itoa` on hot
  paths.
- SMT-aware worker pinning: one worker per physical core regardless of
  sibling enumeration order.

### Changed

- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- On io_uring, `udp_recv_queue_capacity` is clamped to the recv ring size —
  queued datagrams pin ring buffers, so the excess depth was unusable
  (overload now surfaces as counted drops instead of a silent stall).
- `core_offset` indexes physical cores when `core_offset + workers` fits
  the machine's physical core count (raw logical ids otherwise).

## [0.3.0] - 2026-06-25

Coordinated breaking release. Crate versions:
**ringline 0.3.0**; **ringline-redis 0.5.0**, **ringline-memcache 0.5.0**;
**ringline-ping / -http / -grpc / -quic / -h2 / -h3 0.4.0**.
Headline: the public API surface is simplified and made opaque (see Breaking),
on top of the 0.2.1 performance-audit work.

### Breaking

- **Breaking:** removed the unused `AsyncSendBuilder::build_await` and
  `AsyncSendBuilder::submit_batch_await` methods (use `build` / `submit_batch`
  with an awaited `SendFuture` if needed), and unexported the internal
  `MAX_IOVECS` / `MAX_GUARDS` constants (they are no longer part of the public API).
- **Breaking:** `Config` fields are now private; construct and configure it via
  `ConfigBuilder` (e.g. `ConfigBuilder::new().workers(8).tcp_nodelay(true).build()?`).
  Direct struct construction / field mutation and `ConfigBuilder::config_mut()` are
  removed. This ensures `Config::validate()` always runs. `Config::default()` is unchanged.
- **Breaking:** `Error` and `UdpSendError` are now `#[non_exhaustive]` (match arms must include `_`).
- **Breaking:** `TlsInfo` fields are private; read them via accessor methods
  (`protocol_version()`, `cipher_suite()`, `alpn_protocol()`, `sni_hostname()`).
- **Breaking:** construct `TlsConfig` / `TlsClientConfig` via `::new(...)` instead of struct literals;
  their fields are now private.
- **Breaking:** `WorkerConfig` and `RecvBufferConfig` are no longer exported; configure workers and
  recv buffers via the `ConfigBuilder` setters (`workers`, `pin_to_core`, `core_offset`, `recv_buffer`).

## [0.2.1] - 2026-06-13

Coordinated release of the 2026-06 performance audit:
**ringline 0.2.1**, **ringline-redis 0.4.0**, **ringline-memcache 0.4.0**.

### Removed

- The `ringline-momento` client crate has been removed.

### Added

- The memcache client gained an opt-in write-coalescing layer (`ClientBuilder::max_batch_size`):
  multiple `fire_*` commands batch into a single send, matching the redis client. Defaults to 1
  (no coalescing) so existing behavior is unchanged.
- `Config::send_zc_threshold` (and `ConfigBuilder::send_zc_threshold`) — guard
  sends with total length below this threshold (default 4096 bytes, `0` =
  always zero-copy) are gathered into the send copy pool and submitted as a
  plain `Send` instead of `SendMsgZc`.
- The send copy pool now increments the `send_exhausted` pool metric when it has
  no free slot, giving visibility into send-side backpressure (previously the
  pool returned empty silently).

### Changed

- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- TLS recv decrypts directly from rustls into the connection accumulator via
  `BufRead::fill_buf`/`consume`, removing the per-worker 16 KiB scratch buffer and
  one copy of every received plaintext byte (was rustls -> scratch -> accumulator,
  now rustls -> accumulator).
- redis/memcache clients gained `ClientBuilder::zc_threshold` (default 4096): `fire_set_with_guard`
  values below the threshold are copied into the coalescing send buffer so they batch like plain
  SETs instead of taking the scatter-gather guard path (which flushed every few ops), recovering
  ~17% throughput on small pipelined SET workloads. Larger values keep the zero-copy guard path.
- The io_uring event loop skips the `io_uring_enter` syscall in `flush()` when no
  SQEs are queued; deferred task_work and completions are reaped by the next
  `submit_and_wait`, removing a redundant syscall on iterations that produce no sends.
- The mio-backend TLS send path encrypts directly into the owned send buffer
  instead of encrypting into shared scratch and cloning, removing one ciphertext
  copy per TLS send.
- ringline-redis and ringline-memcache encode paths no longer heap-allocate per
  request: commands encode into a reusable per-client buffer (or directly into
  the coalescing write buffer), guard-SET prefixes append in place, and integer
  formatting uses `itoa`. Wire format is byte-identical (golden-tested).
- Small guard sends no longer pay zero-copy bookkeeping (in-flight slab entry
  plus a ZC notification CQE per send). For small values the memcpy is cheaper
  than the two-completion lifecycle, removing a small-value `SET` throughput
  plateau observed in benchmarks. Sends at or above the threshold, sends that
  don't fit a send pool slot, and TLS sends are unchanged.
- Event-loop wall-clock stall instrumentation (the `[ringline stall]` shutdown
  report) is now opt-in via the `RINGLINE_LOOP_DIAG` environment variable. The
  per-iteration `Instant::now()`/`elapsed()` reads it required are skipped by
  default, removing ~4 clock reads per event-loop iteration on the hot path.
  The `[ringline diag]` iteration-mix counters remain always-on.
- `with_bytes` zero-copy parsing avoids a per-parse heap allocation when
  stashing the unconsumed remainder: `take_frozen()` detaches via `split_to`,
  so the prepended remainder reuses the allocation's tail capacity instead of
  allocating a fresh buffer. `WithBytesFuture` also drops two redundant
  connection-table lookups per poll.
- `CancellationToken` futures register as a waiter once instead of rescanning
  the waiter list on every poll (O(1) vs O(n)).
- io_uring event-loop memory traffic reductions on the hot path: the CQE drain
  batch no longer carries the unused 16-byte `big_cqe` extended payload per CQE;
  the six per-tick send-retry drains reuse a swap-buffer instead of heap-
  allocating a fresh `Vec` whenever retries are pending (SQ-full backpressure);
  and consumed provided recv buffers are now replenished to the kernel ring at
  the end of `drain_completions` (same iteration they were consumed) instead of
  at the top of the next tick, keeping the buffer ring fuller under burst.
- The executor de-duplicates ready-queue entries per poll batch, avoiding
  redundant task-poll passes when many completions target the same connection
  in one drain.

## [0.2.0] - 2026-06-08

### Breaking

- Worker thread count now defaults to **physical core count** (read from sysfs
  topology on Linux) rather than logical CPU count. On hyperthreaded systems
  this halves the default worker count, eliminating HT contention and
  significantly improving per-core throughput. Deployments that relied on the
  logical-CPU default should set `Config::workers(n)` explicitly to restore the
  previous count. `ringline::physical_core_count()` is exported as a public
  helper for callers that want to replicate the new default. (#202)

### Fixed

- `tick_timeout_armed` is now only set to `true` when `submit_tick_timeout`
  actually succeeds. Previously the flag was set unconditionally, so a full
  submission queue at arm time would silently leave the event loop without a
  periodic wakeup timer until the next real CQE arrived.

### Added

- Event-loop diagnostics now emit a `[ringline stall]` line at shutdown alongside
  the existing `[ringline diag]` line. It reports per-worker counts and worst-case
  durations for both the kernel-wait phase (`submit_and_wait`) and the userspace
  work phase (drain, task polling, `on_tick`), split into ≥1 ms / ≥5 ms / ≥10 ms
  buckets. Useful for diagnosing tail latency from OS scheduler preemption or SQ
  contention.

## [0.1.2] - 2026-04-26

### Added

- Safe `read_into` / `write_from` interface for fs io. (#126)

## [ringline-h3 0.2.1] - 2026-04-24

### Fixed

- `H3Connection::send_data` no longer drops body bytes when the peer's flow-control window is tight. Previously the `usize` returned by `QuicEndpoint::stream_send` was ignored, so any partial-write remainder went silently into the void; now it's queued and flushed on subsequent `QuicEvent::StreamWritable` events. `stream_finish` is deferred until the queue drains. (#119)

### Added

- `H3Connection::has_pending_writes(stream)` reports whether queued bytes are waiting for flow-control credit. (#119)
- `H3Connection::send_data_bytes(stream, data: Bytes, fin)` — end-to-end zero-copy send for callers that already hold a `Bytes`. The DATA frame header is the only fresh allocation on the wire path; partial writes and queue spills stay refcounted (no `extend_from_slice`). (#120)

### Changed

- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- Internal send queue is now `VecDeque<Bytes>`; queued bytes stay refcounted on backpressure (no memcpy on partial writes). All control-stream and request-stream sends route through the same chunks-based path. (#120)
- `ringline-quic` dependency bumped to `0.2.1` for `stream_send_chunks` and the `WriteError` re-export.

## [ringline-quic 0.2.1] - 2026-04-24

### Fixed

- `StreamReadable` is now emitted alongside `StreamOpened` when a stream opens with data in the first frame. quinn-proto's `on_stream_frame` suppresses the Readable event in that exact case; applications waiting on `StreamReadable` before reading would hang for short one-shot messages. (#117)

### Added

- `QuicEndpoint::flush()` drains pending transmits on all connections — call it after `stream_send` / `open_*` so frames don't sit buffered until the next inbound datagram. (#117)
- `QuicEndpoint::stream_send_chunks(conn, stream, &mut [Bytes])` wraps quinn-proto's `SendStream::write_chunks` for scatter-gather zero-copy sends; partial chunks are advanced in place via `Bytes::split_to`. (#120)
- Re-exports `quinn_proto::WriteError` so downstream crates can match on `WriteError::Blocked` without taking quinn-proto as a direct dependency. (#119)

### Changed

- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- `QuicConfig` now derives `Clone`. All inner state is `Arc`-backed, so cloning stays cheap and one config can drive multiple per-worker endpoints. (#115)

## [0.1.1] - 2026-04-24

### Added

- `UdpCtx::send_ready()` awaits a free UDP send slot. (#116)
- `Config::udp_send_slots` controls per-socket UDP send pipeline depth (default 64). (#115)
- `Config::udp_recv_buffer` configures the dedicated provided buffer ring for UDP multishot recv. (#118)

### Changed

- `spawn` and `spawn_with_handle` return `ErrorKind::WouldBlock` for a full
  standalone task slab, not `ErrorKind::Other`, so a caller can tell it from a
  call outside the executor (#481).
- UDP sends are now pipelined on the io_uring backend — up to `Config::udp_send_slots` datagrams in flight per socket. (#115)
- UDP recv now uses multishot `recvmsg` with a provided buffer ring on the io_uring backend, eliminating per-datagram SQE resubmission and the 65 KiB per-socket recv buffer. (#118)
- Upgraded `metriken` to 0.9 and switched to its built-in `ShardedCounterGroup`; the metrics module now exposes counter groups (e.g. `metrics::UDP.increment(udp::DATAGRAMS_SENT)`) instead of standalone counters. (#114)

### Fixed

- `shutdown_write` is deferred until the per-connection send queue drains, preventing FIN from racing pending sends. (#111)

### Removed

- **Breaking:** `UdpSendError::SendInFlight` variant. The slot ring made it unreachable; exhaustion now uniformly returns `UdpSendError::PoolExhausted`.

## [ringline-redis 0.2.1] - 2026-04-18

### Changed
- `max_batch_size` knob on `ClientBuilder` controls fire command coalescing. Default is 1 (each `fire_*` sends immediately, matching pre-v0.1 behavior). Set higher for pipelined workloads to coalesce multiple commands into a single send.

## [0.1.0] - 2026-04-18

### Added
- **Cross-platform mio backend** — ringline now compiles and runs on macOS and Linux without io_uring. The backend is selected automatically via `build.rs` (io_uring on Linux 6.0+, mio elsewhere). Use `--features force-mio` to opt into mio on Linux. The public API is identical across backends. (#94–#102)
- `ringline::backend()` returns `Backend::IoUring` or `Backend::Mio` for runtime detection (#95)
- `nvme_flush()` async free function for NVMe flush operations (#93)
- Per-command byte metrics (`tx_bytes`, `rx_bytes`), `latency` on `CompletedOp`, and TTFB tracking for redis, memcache, and momento clients (#91)

### Changed
- Backend selection is automatic — no feature flags needed. `io-uring` is a target-conditional dependency (Linux only). `futures-io` is always enabled. (#95)
- **ringline-redis**: `fire_*` commands are now coalesced into a single send per pipeline batch, reducing TCP segments from N to 1 under deep pipelining. Guard values remain zero-copy via scatter-gather I/O. (#104)
- CI now tests both io_uring and mio backends, including Redis, Memcache, and public server integration tests on mio (#96–#102)

### Fixed
- Correct `send_ts` for TTFB calculation in momento multiplexed recv (#92)
- Add retry with backoff for crates.io rate limits in CI (#90)

## [0.0.5] - 2026-04-09

### Fixed
- Skip Momento integration tests in CI when `MOMENTO_ENDPOINT` secret is not configured
- Pass secrets to reusable CI workflow in release pipeline (`secrets: inherit`)

## [0.0.4] - 2026-04-09

### Fixed
- Treat empty `MOMENTO_ENDPOINT` and `MOMENTO_REGION` env vars as unset in `Credential::from_env()`
- Update workspace dependency in `tag-release.yml` dev version bump

## [0.0.3] - 2026-04-09

### Added
- Async filesystem module with native io_uring file I/O
- Async process spawning with `Command` builder
- `spawn_blocking` for offloading blocking work to a thread pool
- `CancellationToken` for structured cancellation
- `ConnStream` with `AsyncRead`/`AsyncWrite`/`AsyncBufRead` traits
- `JoinHandle` for `spawn_with_handle`
- Async oneshot and mpsc channels
- Signal handling for graceful shutdown
- Dedicated DNS resolver pool
- Unix domain socket support
- Zero-copy recv/send paths and benchmark suite with standalone bench binaries
- HTTP compression support (gzip, zstd, brotli)
- gRPC per-message compression support (gzip, zstd)
- Fire/recv pipelining API for redis, memcache, and momento clients
- `send_request()` for client-side HTTP/3 on `H3Connection`
- `ringline-http` crate with HTTP/2 and HTTP/1.1 async client
- `ringline-grpc` sans-IO gRPC client framing layer
- `ringline-h2` sans-IO HTTP/2 client framing layer
- `ringline-momento` multiplexed Momento cache client
- `ringline-ping` client crate
- `ringline-bench` benchmark suite
- Kernel `SO_TIMESTAMPING` support behind `timestamps` feature
- `sqpoll_idle_ms` option in `ConfigBuilder`
- `PingAcknowledged` event on HTTP/2 PING ACK
- Streaming response support for `ringline-http`
- Extensive test coverage: property-based CQE dispatch tests, fault injection, buffer exhaustion stress tests, TLS end-to-end, connect timeout, parse error, and integration tests

### Changed
- TLS (rustls) is now always-on; removed feature flag
- Hardened `MemoryRegion`, `RegionId`, and `UserData` types
- Audited and cleaned up `#[allow(dead_code)]` annotations; gated test-only methods with `#[cfg(test)]`
- Reduced per-request allocations in `ringline-momento` (send 4→1 copies, recv 1→0 copies)
- Use `VecDeque` for gRPC event queue

### Fixed
- Chunk oversized data in copy send path
- Handle SQE submission failures instead of silently discarding
- Correct partial send offset and validate `buffer_size` in `SendRecvBuf`
- Conditional `inc_pending_notifs` in shutdown ZC handler
- Reset streams above `last_stream_id` on GOAWAY
- Add generation check to send retry resubmission
- Drop `DiskIoFuture` waiter entry on future drop
- Mark connection disconnected on send failure in redis/memcache
- Split DATA frames exceeding remote `MAX_FRAME_SIZE` in HTTP/2
- Clear pending on error and fix HPACK table size target in momento/h2
- Consume trailer section in chunked transfer encoding
- Prevent `num_blocks=0` underflow in NVMe read/write commands
- Wake send waiter on copy retry failure
- Replenish recv buffer on stale connection CQE
- Fix non-ZC and ZC chain send resource leaks
- Retry partial ZC send resubmission on next tick when SQ full
- Unregister provided buffer ring before munmap on shutdown
- Return errors from TLS connection creation instead of panicking
- Handle timer pool exhaustion gracefully instead of panicking
- Clear waiter flags when `SendFuture`/`ConnectFuture` are dropped
- Clear pending queue on `recv()` read error in redis/memcache
- Retry accept on `ECONNABORTED`/`ECONNRESET`/`EPERM`
- Retry eventfd re-arm on SQ-full failure
- Check both flow control windows before consuming either in HTTP/2
- Only increment ZC `pending_notifs` on successful send
- Set `recv_mode` to Multi for plaintext outbound connections
- Track UDP send errors and drain ZC slab on shutdown
- Use `read_unaligned` for cmsghdr and timespec parsing
- Drop projected `Pin<&mut F>` before overwriting `MaybeDone`
- Avoid Stacked Borrows violation in `poll_ready_tasks`
- Prevent duplicate error events on frame decode failure in HTTP/2
- Propagate pool exhaustion during TLS output flush
- Return parse error on malformed HTTP/1.1 response headers
- Close connection on intermediate TLS send failure
- Wake waiters before closing connection on TLS recv error
- Return `Consumed(len)` on fatal parse errors to prevent task hang

## [0.0.2] - 2026-02-21

### Added
- `ringline-redis` — Redis client with RESP protocol, sharded pools, and Redis Cluster support
- `ringline-memcache` — Memcache client with binary protocol and ketama-based sharded pools
- `ringline-quic` — QUIC transport layer
- `ringline-h3` — HTTP/3 framing layer (QPACK, Huffman, QUIC frame codec)
- Instrumented client wrappers for Redis and Memcache with per-request latency callbacks and optional histogram metrics
- Zero-copy SET operations via `SendGuard` for both Redis and Memcache clients
- `direct_io_write` and `nvme_write` async free functions

### Changed
- Replaced local `resp-proto`, `memcache-proto`, and `ketama` crates with published crates.io dependencies

### Fixed
- Added `workflow_call` trigger to CI for reusable workflow support
- Resolved clippy `type_complexity` warnings in instrumented clients

## [0.0.1] - 2026-02-21

### Added
- Initial release
- Thread-per-core io_uring runtime with CPU pinning
- `AsyncEventHandler` trait with RPITIT `on_accept` for one-task-per-connection
- `ConnCtx` async API: `send()`, `send_nowait()`, `with_data()`, `with_bytes()`
- `ParseResult` enum for recv closure return values
- Outbound TCP connections via `connect()` and `connect_with_timeout()`
- UDP support via `on_udp_bind()` and `UdpCtx`
- Timer primitives: `sleep()`, `timeout()`, `sleep_until()`, `timeout_at()` with fallible variants
- Standalone tasks via `spawn()`
- Zero-copy sends with `SendGuard` trait and `GuardBox` inline storage
- Scatter-gather sends via `send_parts()` builder
- `ConfigBuilder` with builder pattern and `build()` validation
- `RinglineBuilder` for launching workers with optional TCP listener
- TLS via rustls (always enabled)
- NVMe passthrough via io_uring
- Direct I/O (O_DIRECT) file reads via io_uring
- `select()` / `select3()` and `join()` / `join3()` combinators
