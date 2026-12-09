# RINGLINE-64 cachebench arms

Patches against brayniac/bakeoff a38a20b (apply with `git am`):

- 0001: cachebench-ringline features `tls-send-zc` (sets
  `ConfigBuilder::tls_send_zc_threshold` from `RINGLINE_EXP_TLS_ZC`; needs
  ringline 45687c75 or later, where the library no longer reads that
  variable) and `tls-send-zc-fixed` (also sets
  `ConfigBuilder::tls_send_zc_registered` from
  `RINGLINE_EXP_TLS_ZC_REGISTERED=1`, and logs `tls_send_zc_fixed` on the
  server's once-a-second counter line; needs this branch). Rack arm
  parameters `exp_tls_zc` and `exp_tls_zc_registered`; `rack/server.sh` and
  `rack/ec2-server.sh` pass both variables. `rack/ec2-arm.jsonnet` does not
  yet export `EXP_TLS_ZC_REGISTERED`. Pins ringline db27d695.
- 0002: pins ringline 45687c75 (merged main) for the baseline build.

`build-ringline-only.toml` builds only cachebench-ringline from a bundle
(`rack/bundle.sh`) and swaps it into `bins-rl62a.tgz`, on the RINGLINE-62
pilot context `01a23e97-0c6d-7088-8562-f507969fc5ec`:

- `rl64-src-db27.tgz` with `features=tls-send-zc-fixed`: one binary for zc
  fixed (`exp_tls_zc=65536 exp_tls_zc_registered=1`), zc unregistered
  (`exp_tls_zc=65536`) and zc off (`exp_tls_zc=0`).
- `rl64-src-main.tgz` with `features=tls-send-zc`: merged main.
