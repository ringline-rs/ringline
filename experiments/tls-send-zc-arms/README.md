# RINGLINE-62 cachebench arms

One `cachebench-ringline` binary for both ringline arms, built by bakeoff
be41bca's `rack/build-ringline-only.toml` on the pilot context
`01a23e97-0c6d-7088-8562-f507969fc5ec` (experiment
`01a25702-3080-716a-5ddc-d5ebcd9c56ae`, feature `submit-mid-pass`), staged
there as `bins-rl62a.tgz`. Source: bakeoff be41bca and its pins with
ringline at 64ce4238, plus `bakeoff-be41bca.patch`:

- `server.sh` passes `RINGLINE_EXP_TLS_ZC` from the new arm parameter
  `exp_tls_zc` and prints it; the rack tarball is `rack-rl62.tgz`.
- the server's once-a-second counter line also prints `tls_send_zc` and
  `send_zc_enomem`.
- `Cargo.lock` takes ringline's version at 64ce4238 (alpha.259).

The library code at 64ce4238 is the first attempt's: it has the
`RINGLINE_EXP_TLS_ZC` override, which later commits remove, and neither the
half-pool rule nor the one-`sendmsg` `-ENOMEM` path. Arms for the merged
code set the threshold with `bench-server --tls-send-zc-threshold`, or with
`ConfigBuilder::tls_send_zc_threshold` in the harness; the bakeoff patch
needs that change before it can build against a later commit.

- `arms.py` submits TLS memory-tier arms at 64 KiB, 1 MiB and 4 MiB:
  ringline control (`exp_tls_zc=0`; twice at 1 MiB, `ctl` and `ctl2`, for an
  A-vs-A floor), ringline zero-copy (`exp_tls_zc=65536`) and tokio, 4 reps,
  each shuffled (seed 62). `arms-rl62.json` is the list, `submitted-rl62.txt`
  the IDs.
- `submitted-rl62-prof.txt`: five profiled 1 MiB arms (`profile=1`), not
  counted in the cells.
- Read results with bakeoff's `rack/cells.py` on the pilot context.
