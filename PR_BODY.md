Renames `ringline/src/backend/mio` to `backend/portable` and moves the mio adapter next to the driver that uses it. Moves and path edits only; no behaviour change.

## What moved

- `backend/mio/{driver,event_loop}.rs` -> `backend/portable/`; `backend/mod.rs` declares `portable` instead of `mio`.
- `backend/completion_backend/mio_backend.rs` -> `backend/portable/mio.rs`.
- `backend/completion_backend/kernel_ring.rs` -> `backend/portable/kernel_ring.rs` (only `MioBackend` uses it).
- The contract (`completion_backend/mod.rs`) and `test_backend.rs` stay. Type names (`MioBackend`, `KernelRing`) and item visibility are unchanged.
- References updated in code, `CLAUDE.md`, `docs/architecture.md`, the design docs that name the paths, and `tools/doc-diagrams/src/lib.rs`. `docs/journal/` and released CHANGELOG sections are untouched. `tls/backend_mio.rs` keeps its name. No CHANGELOG line: earlier internal refactors in this series only recorded user-visible changes, and this has none.

## Non-path edits (all forced by the move)

- `portable/mod.rs` is rewritten from two lines to include the `mod mio;` and `mod kernel_ring;` declarations (with their original comments and the Hermit/ringkern cfg), which moved out of `completion_backend/mod.rs`. `mod mio` needs no extra cfg: the whole `portable` module is already `cfg(not(has_io_uring))`.
- `portable/mio.rs` imported `Caps, Completion, ...` through `use super::{...}`; it now names `crate::backend::completion_backend::{...}`.
- `backend/mod.rs`: `completion_backend` gets `#[cfg_attr(test, macro_use)]`. `contract_tests!` is textually scoped, and `mio.rs`'s tests, which used it as a sibling of `contract`, are no longer inside `completion_backend`. Test builds only.
- Doc comments in `completion_backend/mod.rs`, `kernel_ring.rs` and `mio.rs` re-pointed at the new module paths (rewrapped by one line in two places).
- Version bump to 0.7.0-alpha.210 (root `Cargo.toml`, `ringline/Cargo.toml`, `Cargo.lock`).

## Evidence

`git grep -n 'backend/mio\|backend::mio\|completion_backend/mio_backend\|completion_backend/kernel_ring' -- ':!docs/journal' ':!CHANGELOG.md'` prints nothing (exit 1). At the start it found 75 lines with `kernel_ring` and `mio_backend` included.

`git diff -M --summary origin/main`:

```
rename ringline/src/backend/{mio => portable}/driver.rs (99%)
rename ringline/src/backend/{mio => portable}/event_loop.rs (99%)
rename ringline/src/backend/{completion_backend => portable}/kernel_ring.rs (98%)
rename ringline/src/backend/{completion_backend/mio_backend.rs => portable/mio.rs} (99%)
```

`mio/mod.rs` shows as a delete plus `portable/mod.rs` as an add, because the file is two lines.

On macOS (kqueue), all with `--locked` where it applies:

- `cargo clippy --all-targets -- -D warnings`, and with `--features force-mio`: clean.
- `cargo nextest run --workspace`: 1769 passed, 28 skipped.
- `RUSTFLAGS="--cfg mio_unsupported_force_poll_poll" cargo nextest run -p ringline --no-fail-fast`: 1283 passed, 1 failed: `a_stale_fs_handle_stays_stale_after_65536_reuses` timed out at 30 s, the known load flake.
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, also with `--all-features`: clean.
- `cargo run -p doc-diagrams -- --check`: exit 0.
- Hermit: `cargo +nightly-2026-11-12 check -p ringline --target x86_64-unknown-hermit -Zbuild-std=std,panic_abort` with and without `--features ringkern`, with CI's linkme-impl patch and CFLAGS: both finish. Not run locally: Linux epoll and io_uring, left to CI.
