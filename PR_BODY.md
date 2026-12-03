## Summary

- `ensure_nofile_limit` (worker.rs) now counts the extra fixed-file-table slots
  the backend registers — UDP sockets, NVMe devices, fs files and direct I/O
  files — so the launch-time RLIMIT_NOFILE check covers the driver's fixed
  file table, not just the connection count. On io_uring, extra slots are
  per-ring table entries (`udp + nvme + fs + direct_io`); on mio they are real
  descriptors held in each worker (`extra * num_workers`), since mio has no
  fixed file table. NVMe is io_uring-only and is excluded under mio.
- Added `Config::extra_fixed_file_slots()`, the single shared slot-count
  function used both by `register_files_sparse` (uring driver) and
  `ensure_nofile_limit` (worker.rs), so the two cannot drift.
- Factored the arithmetic into a pure `required_nofile(conn_fds, extra_slots,
  num_workers)` and unit-tested it (tests named `*_nofile_*`): the issue's
  io_uring case (1 worker, 16000 connections, 64 fs files, 16 UDP sockets →
  required 16152 ≥ the 16080 slots the driver registers) and a mio multi-worker
  case (4 workers, 100 connections, 2 UDP, 3 fs, 3 direct I/O → 528).
- Version bumped 0.7.0-alpha.199 → 0.7.0-alpha.200 (main is at alpha.199);
  CHANGELOG entry under Unreleased > Fixed.

## Test plan

- `cargo nextest run -p ringline --features force-mio -E 'test(nofile)'` — 4 tests pass.
- Mutation check: removing `extra_slots` from `required_nofile` makes the
  io_uring-case test fail (`required 16072 must cover registering 16080 slots`).
- `cargo clippy --all-targets --features force-mio -- -D warnings` — clean.
- Full `cargo nextest run -p ringline --features force-mio` — 1225 passed, 1 skipped
  (one transient `disk_handle_generation` failure observed in one run, passed
  in isolation and on the rerun).

Refs #1031
