# Vendored crates

`cache-core` and `segcache` are copies of the crates of the same names from
brayniac/crucible, licensed MIT OR Apache-2.0 like the rest of this repository
(`LICENSE-MIT`, `LICENSE-APACHE` at the root). They are vendored because
crucible is not public, so a git dependency cannot be fetched by a public clone,
and the crates are not published on crates.io.

Only `ringline-bench` uses them, through a path dependency on `segcache`, for
`bench-server --protocol segcache` (`ringline-bench/src/servers/segcache.rs`).

The root `Cargo.toml` lists both directories under `[workspace] exclude`, so
`--workspace` builds, tests and clippy runs skip them. They are compiled only as
dependencies of `ringline-bench`. Cargo prints their rustc warnings, but
`cargo clippy -- -D warnings` applies clippy and `-D warnings` only to
workspace members, so warnings in the vendored code do not fail those jobs; a
lint that is an error by default does. Their own tests do not run in CI.

The copies are unmodified from the June 2026 vendoring (ringline commit
`938a50a3` on the `bench/fair-throughput` branch, version `0.4.2-alpha.0`).
Edit them here only to keep `ringline-bench` building; a change to the cache
itself belongs upstream first.
