# aws-lc-rs replaces ring as the TLS provider, except on Hermit

- **Status:** open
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

PENDING

## Build requirements and licences

PENDING

## Rack A/B: ring against aws-lc-rs

PENDING (prediction in `experiments/tls-provider-arms/PREDICTIONS.md`,
committed in f089ed2a before any arm was submitted).

## Outcome

PENDING
