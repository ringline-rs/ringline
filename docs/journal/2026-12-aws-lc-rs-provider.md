# aws-lc-rs replaces ring as the TLS provider, except on Hermit

- **Status:** closed on the branch; the Hermit provider is open for the owner.
  Resolved 2026-12-22 (owner): Hermit builds use aws-lc-rs too.
- **Span:** Dec 2026 · RINGLINE-73 · branch `task/ringline-73-*` · SystemsLab
  contexts `01a25fc7-0784-7067-2fed-cdfcd654a94e` (validation),
  `01a23e97-0c6d-7088-8562-f507969fc5ec` (arms)

## Goal

Remove the *ring* crypto provider from every non-Hermit build and use
aws-lc-rs, keeping *ring* on Hermit behind `cfg(target_os = "hermit")`
(owner, 2026-12-10). Two reasons:

- rustls 0.23.48 deprecates `rustls::crypto::ring::default_provider()`
  with `#[deprecated(since = "0.23.48", note = "no support for post-quantum
  algorithms")]` (`src/crypto/ring/mod.rs` in the published crate). *ring*
  has no ML-KEM, so it cannot offer `X25519MLKEM768`. ringline-tls inherits
  the deprecation once its daily upstream merge takes 0.23.48.
- With aws-lc-rs on an AES-GCM suite outside FIPS mode, ringline-tls's
  `encrypt_into` seals from the caller's slice and copies no plaintext; with
  *ring* it copies each record's plaintext into the send slot first.

The long-term Hermit choice (ring on Hermit only, TLS compiled out on
Hermit, or a pure-Rust provider on Hermit) is the owner's; this entry
records the evidence and does not choose.

## What changed

- `ringline-tls-config` chooses ringline-tls's provider, in two places:
  target-specific dependencies in its `Cargo.toml` (`aws_lc_rs` and
  `prefer-post-quantum` off Hermit, `ring` on Hermit) and the
  `provider_impl` alias that `provider()` uses (`src/lib.rs`). ringline
  enables no provider feature of its own.
- `ringline-quic` enables ringline-quic-proto's `rustls-aws-lc-rs`, or
  `rustls-ring` on Hermit.
- Test peers and bench tools use upstream rustls, quinn-proto, quinn and
  tokio-rustls with aws-lc-rs. Two crates pulled *ring* in by their default
  features: rcgen (now `default-features = false`, `aws_lc_rs` and `pem`)
  and reqwest's `rustls-tls` (now `rustls-tls-webpki-roots-no-provider`;
  `ringline-benchmarks`'s `main` installs aws-lc-rs as the process default,
  which reqwest reads).
- `cargo tree -i ring --workspace --all-features` prints nothing for the
  host (aarch64-apple-darwin), x86_64-unknown-linux-gnu and
  aarch64-unknown-linux-gnu. For x86_64-unknown-hermit, `cargo tree -i ring
  -p ringline -e normal` shows *ring* through ringline-tls and
  rustls-webpki (its `ring` feature, enabled by ringline-tls's), and no
  aws-lc-sys.
- Key exchange: with `prefer-post-quantum` the builders' groups are
  `X25519MLKEM768`, `X25519`, P-256, P-384. Without the feature aws-lc-rs
  lists `X25519MLKEM768` last, the client sends only an `X25519` share, and
  a rustls server picks `X25519`; the feature is what makes the change a
  post-quantum default. `builders_prefer_x25519mlkem768` fails without it
  (checked by removing the feature: the ClientHello-length assertion fails).
  The client's first flight was 1473 bytes with the feature and 253 without
  it, in that test's configuration (SNI `localhost`, ALPN `http/1.1`, TLS
  1.3 only). `builder_client_falls_back_to_x25519` shows that a server
  without `X25519MLKEM768` agrees on `X25519` in as many client flights as
  one with it, while a server offering only P-256 takes one flight more
  (HelloRetryRequest), which shows the count detects a retry.

## Hermit evidence

RINGLINE-80 later built, linked and ran aws-lc-sys in a probe on upstream
Hermit, with Hermit's newlib toolchain and a prototype pthread shim; see
[2026-12-hermit-aws-lc.md](2026-12-hermit-aws-lc.md).
Without a C library for Hermit, which is what this section tried,
aws-lc-sys does not build for `x86_64-unknown-hermit`, with any of the
builder settings tried. SystemsLab run
`01a25fb4-7049-7111-8a7e-feb74bb045f8` (spec `experiments/hermit-aws-lc-check.toml`;
VM image `debian-13-6.12-20261209.1`, kernel 6.12.116, Debian clang 19.1.7,
cmake installed, `rustc 1.102.0-nightly (3ef0c22cd 2026-11-11)`, the CI
pin `nightly-2026-11-12`) checked e82ce406 with the linkme-impl patch from
CI's `check-hermit` job:

    cargo +nightly-2026-11-12 check -p ringline --target x86_64-unknown-hermit \
        -Zbuild-std=std,panic_abort [--features F] \
        --config "patch.crates-io.linkme-impl.path='$L'"

| Arm | Provider and environment | Result |
|---|---|---|
| control-ring | *ring*, CI env (`CC=clang`, `CFLAGS=-nostdlibinc -DRING_CORE_NOSTDLIBINC=1 -ffreestanding`) | rc 0 |
| awslc-ci-env-plain, -ringkern, -ringkern-backend, -ringkern-backend,contract-suite | aws-lc-rs, CI env, CI's four feature sets | rc 101 each: `Failed to compile jitterentropy` (`cc_builder.rs:738`), `fatal error: 'stdlib.h' file not found` (6), `'sys/types.h' file not found` (12) |
| awslc-default-cc | aws-lc-rs, `CC=clang`, no CFLAGS | rc 101: jitterentropy; `'bits/libc-header-start.h' file not found` (6), `'sys/types.h'` (12): the host's glibc headers, which do not fit the target |
| awslc-nojitter-noasm | CI env, `AWS_LC_SYS_NO_JITTER_ENTROPY=1 AWS_LC_SYS_NO_ASM=1` | rc 101 in the cmake builder (`cmake-0.1.58/src/lib.rs:1132`): `'stdlib.h'` (17), `'assert.h'` (1) |
| awslc-cmake-nojitter | `CC=clang`, `AWS_LC_SYS_CMAKE_BUILDER=1`, no jitter, no asm | rc 101: `'bits/libc-header-start.h'` (17), `'bits/wordsize.h'` (1) |

The arms switched the provider with sed, the same edit as 49743ffd (an
earlier attempt at this task): ringline's and ringline-tls-config's
ringline-tls features and ringline-tls-config's two `default_provider`
calls. The host `cargo check -p ringline` after that edit finished. A local
check on macOS in that attempt (same nightly) failed the same way.

The difference from *ring*: *ring* 0.17 has a no-libc mode
(`RING_CORE_NOSTDLIBINC`, which it uses for wasm32) and CI compiles it with
`-ffreestanding`; nothing is linked, so the objects only have to compile.
AWS-LC's C sources include `stdlib.h`, `sys/types.h` and `assert.h`, and its
jitterentropy source needs them too, so turning jitter entropy off does not
help. A Hermit build of aws-lc-sys would need a libc for Hermit (headers and,
to link, an implementation) or AWS-LC changes; I did not try either.

On this branch, Hermit keeps *ring*: the four CI invocations pass locally on
macOS (nightly-2026-11-12, CI env, linkme patch) at 1f8a9b20, and in the
validation VM (below).

Options for the owner's later decision, with what this evidence says about
each:

- *ring* on Hermit only (this branch). Builds today. Hermit has no
  post-quantum key exchange and stays on a provider rustls has deprecated,
  so it inherits whatever rustls does with *ring* next.
- TLS compiled out on Hermit. Not tried, and I did not size the change:
  ringline's TLS code is not behind a feature today.
- A pure-Rust provider on Hermit (for example a RustCrypto-based
  `CryptoProvider`). Not tried; whether one offers ML-KEM and builds for
  Hermit is unchecked.

## Build requirements, build time and licences

- aws-lc-sys 0.47.0 built with the `cc` crate on both hosts tried, with no
  cmake and no nasm: on Linux x86_64 (validation VM, Debian 13 image,
  gcc 14.2, nasm absent, cmake installed and unused; the build script
  printed `Building with: CC`) and on macOS aarch64 (hashed `.o` objects in
  `out/` and no cmake build directory, though cmake is installed). CI has no
  Linux aarch64 runner (`ci.yml` uses `ubuntu-latest` and `macos-latest`);
  aarch64 Linux is not tried.
- Cross-checking the io_uring path from macOS (`cargo check --target
  x86_64-unknown-linux-gnu`) still fails, now in aws-lc-sys's build script
  (`failed to find tool "x86_64-linux-gnu-gcc"`), as it did in *ring*'s.
- Clean debug `cargo build --locked --workspace` in one 16-vCPU validation
  VM, sccache off (`RUSTC_WRAPPER=`; per-unit times in cargo's timing report
  show real compiles), two runs of the order after, before, after
  (`experiments/aws-lc-build-time.toml`, runs
  `01a26033-bb05-71f1-f55e-e8f5a2dff9e3` and
  `01a26038-586c-71e6-6fd5-bdec7b4d695e`):

  | Build | Run 1 | Run 2 |
  |---|---|---|
  | after (aws-lc-rs), first | 18.1 s | 18.0 s |
  | before (*ring*) | 17.8 s | 17.0 s |
  | after (aws-lc-rs), second | 20.7 s | 25.2 s |

  The C build is the longest unit on both: aws-lc-sys's build script ran
  6.6 s and 13.5 s in run 2's two after builds, *ring*'s 6.2 s. The after
  builds differ from each other by more than the first after build differs
  from the before build, so these runs show aws-lc-rs adding 0-8 s to a
  clean build and do not pin the number down.
- Licences: aws-lc-rs 1.19.0 is `ISC AND (Apache-2.0 OR ISC)`; aws-lc-sys
  0.47.0 is `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND
  BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR
  MIT-0)`. The repository has no `deny.toml`, so nothing checks them.

## Rack A/B: ring against aws-lc-rs

Setup and prediction: `experiments/tls-provider-arms/PREDICTIONS.md`,
committed in f089ed2a before any arm was submitted. In short: RINGLINE-71's
cachebench arm and binary (`bins-rl71b`, ringline d674a7f0 with its
experiment knobs unset), TLS 1.3 memory tier, 4 workers, 128 connections,
one request in flight each, 90/10 GET/SET, TLS zero-copy runs from the
registered huge-page send pool, `ZeroCopyHeld`, run cap 32. cachebench pins
TLS13_AES_128_GCM_SHA256 and X25519 on both providers and switches the
provider at run time (`--tls-provider`), so the arms differ only in the
provider's code; they do not exercise `TlsConfig::builder()` or
`X25519MLKEM768`. Cells per value: `ring`, `ringb` (ring again, the A-vs-A
floor), `awslc`; 4 reps, each rep's 9 cells shuffled (seed 73). 36 arms,
ids in `submitted-rl73.txt`, per-arm rows and cell medians in
`cells-rl73.tsv` (`analyze.py`). Every arm's server log names the provider
it was asked for.

Medians of 4 runs; the floor is `ringb` against `ring`; [min-max] of the
aws-lc-rs runs where it matters.

| Value | | ring | floor | aws-lc-rs | change |
|---|---|---|---|---|---|
| 256 KiB | req/s | 16,820 | +0.5% | 18,040 [17,870-18,110] | +7.3% |
| | worker Mcycles/req | 0.867 | -0.1% | 0.812 | -6.4% |
| | worker user µs/req | 175.1 | +0.1% | 157.7 [156.8-158.5] | -17.4 µs (-9.9%) |
| | worker system µs/req | 62.4 | -2.3% | 64.2 | +1.8 µs (+2.9%) |
| | GET p99 | 14.6 ms | -2.0% | 16.3 ms | +11.5% |
| 1 MiB | req/s | 4,216 | +0.3% | 4,456 [4,362-4,473] | +5.7% |
| | worker Mcycles/req | 3.470 | -0.2% | 3.282 | -5.4% |
| | worker user µs/req | 742.2 | -0.3% | 673.6 [670.3-705.9] | -68.6 µs (-9.2%) |
| | worker system µs/req | 206.9 | -0.4% | 224.1 [221.2-252.7] | +17.2 µs (+8.3%) |
| | GET p99 | 43.8 ms | +22.5% | 75.0 ms | +71% |
| 4 MiB | req/s | 963 | +0.0% | 1,002 [982-1,008] | +4.0% |
| | worker Mcycles/req | 15.20 | +0.0% | 14.58 | -4.1% |
| | worker user µs/req | 3,203 | -0.2% | 2,979 [2,967-3,146] | -224 µs (-7.0%) |
| | worker system µs/req | 949.7 | +2.3% | 1,060 [996-1,112] | +110 µs (+11.6%) |
| | GET p99 | 270 ms | +9.9% | 264 ms | -2.1% |

Against the prediction:

- Worker user time per request fell at every size, and every aws-lc-rs run
  was below every ring and ringb run. The fall scales with the value: 77,
  76 and 62 µs per MiB of value per GET at 256 KiB, 1 MiB and 4 MiB. The
  prediction was 25-70 µs per MiB, so the two smaller sizes came in above
  its upper end; the direction and the dose-response held. That the saving
  is linear in the value is consistent with the removed plaintext copy; it
  does not separate the copy from a per-byte difference between the two
  AES-GCM implementations, which these arms cannot tell apart.
- Worker system time per request rose, which refutes the prediction that it
  would not move. At 1 MiB every aws-lc-rs run was above every ring run
  (+17 µs); at 4 MiB the ranges overlap partly (+110 µs at the median); at
  256 KiB they overlap (+1.8 µs). At 1 MiB copied (refused) zero-copy runs
  rose from 0.005 to 0.073 per request, but at 4 MiB they did not change
  (0.91 against 0.93) and at 256 KiB there are none, so refusals do not
  explain it. I do not know the cause; no profile was taken.
- Worker cycles per request fell 6.4%, 5.4% and 4.1%, and req/s rose 7.3%,
  5.7% and 4.0%, each far outside its floor and with no overlap between the
  aws-lc-rs and ring runs: the workers are saturated, so req/s rises with
  the cycles saved, as predicted.
- GET p99 is not resolved by 4 runs: the ranges overlap at every size. The
  1 MiB median rose 71% against a floor of +22%, so a p99 rise at 1 MiB is
  possible and needs more runs to settle.
- For comparison, BAKEOFF measured aws-lc-rs against ring on an earlier
  build without TLS zero-copy (bins-12) at -3.1% worker cycles per request
  at 1 MiB (bakeoff `cachebench/RESULTS.md`, "ringline: aws-lc-rs vs ring");
  here it is -5.4%.

## Validation

- Linux, validation VM (`experiments/aws-lc-validation.toml`, run
  `01a25fc8-69ce-71d8-b555-c4dfd28d5082`, Debian 13 image, kernel 6.12.116,
  16 vCPUs, rustc 1.100.1) on 2f11de89: the backend is io_uring; fmt;
  clippy `-D warnings` on io_uring, force-mio, `--exclude ringline-bench`
  and the stub engine; `cargo test --workspace`, `cargo test -p ringline`
  and doctests, 4,424 passed and 0 failed (the image has no
  cargo-nextest); CI's four Hermit `cargo check`s on *ring*, all rc 0.
  The same checks passed again on 5f0b8139 (run
  `01a26058-c8e9-7105-7751-d4930dda1ccb`).
- macOS (mio): fmt; clippy on the workspace, force-mio and
  `--exclude ringline-bench`; nextest workspace 1,892 passed, force-mio
  1,892, `-p ringline` 1,404; doctests 76; doc-diagrams 11; `cargo doc`
  with `-D warnings`.

## Outcome

**Shipped on the branch; Hermit choice open.** aws-lc-rs is the builders'
provider on every target except Hermit, with `X25519MLKEM768` preferred.
On a large-reply TLS cache workload on the rack it raised req/s 4.0-7.3%
and cut worker cycles per request 4.1-6.4% at 256 KiB to 4 MiB values,
with worker user time down 62-77 µs per MiB of value per GET and worker
system time up by an amount not explained here. Hermit keeps *ring*
because aws-lc-sys does not compile for it.

Open questions:

- Why worker system time rises with aws-lc-rs: partly explained at 1 MiB
  in `2026-12-aws-lc-rs-system-time.md` (RINGLINE-75). More runs refused
  by `ZeroCopyHeld` and sent copying account for about 3-6 of the
  13-17 µs/req; the rest, and the 4 MiB rise, are not explained.
- Whether GET p99 rises at 1 MiB (more runs).
- The long-term Hermit provider (owner).
- ringline-tls's daily upstream merge will bring rustls 0.23.48's
  deprecation of `crypto::ring::default_provider`. `provider()` allows
  `deprecated` on Hermit only, so the Hermit build does not warn; nothing on
  this branch tests that, since ringline-tls 0.1.2 has no deprecation yet.
