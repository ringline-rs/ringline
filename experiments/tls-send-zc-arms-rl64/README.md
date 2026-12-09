# RINGLINE-64 cachebench arms

## The cachebench change

bakeoff fa22fad (on brayniac/bakeoff) carries the registered-pool change:
cachebench-ringline features `tls-send-zc` (sets
`ConfigBuilder::tls_send_zc_threshold` from `RINGLINE_EXP_TLS_ZC`; needs
ringline 45687c75 or later, where the library no longer reads that variable)
and `tls-send-zc-fixed` (also sets `ConfigBuilder::tls_send_zc_registered`
from `RINGLINE_EXP_TLS_ZC_REGISTERED=1`, and logs `tls_send_zc_fixed` on the
server's once-a-second counter line). Arm parameters `exp_tls_zc` and
`exp_tls_zc_registered` in `rack/arm.toml` and `rack/ec2-arm.jsonnet`;
`rack/server.sh` and `rack/ec2-server.sh` pass both variables;
`rack/ec2-build.toml` takes a `features` parameter.

`0001-*.patch` applies on fa22fad (`git am`) and adds the huge-page pool:

- feature `tls-send-zc-huge` (implies `tls-send-zc-fixed`): sets
  `ConfigBuilder::tls_send_zc_pool_huge_pages` from
  `RINGLINE_EXP_TLS_ZC_POOL_PAGES=huge`, and installs a stderr logger for
  ringline's `info` and `warn` lines, so `server.log` has each worker's line
  about the registered pool (size, base_pages, AnonHugePages, whether runs
  name it) and launch's line when it turns the setting off;
- arm parameter `exp_tls_zc_pool_pages` (`base` | `huge`) in `rack/arm.toml`
  and `rack/ec2-arm.jsonnet`, passed by both server scripts;
- pins ringline 372a59e2.

## Rack arms on the RINGLINE-62 pilot context

Built by `build-ringline-only.toml` (only cachebench-ringline, swapped into
`bins-rl62a.tgz`) on context `01a23e97-0c6d-7088-8562-f507969fc5ec`, from
bundles of a bakeoff tree at a38a20b plus an earlier form of the change above
(the arm parameters and server.sh lines are the same):

- `bins-rl64a.tgz`: ringline db27d695, `features=tls-send-zc-fixed`; one
  binary for zc fixed (`exp_tls_zc=65536 exp_tls_zc_registered=1`), zc
  unregistered (`exp_tls_zc=65536`) and zc off (`exp_tls_zc=0`).
- `bins-rl64m.tgz`: merged main 45687c75, `features=tls-send-zc`.
- `rack-rl64.tgz`: the rack scripts.

`arms.py` submits the cells (`submitted-rl64.txt`) and, with `--profile`,
four profiled 1 MiB arms (`submitted-rl64-prof.txt`).
