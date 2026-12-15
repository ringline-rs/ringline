# RINGLINE-73 predictions, written before any arm

Question: what does replacing the ring provider with aws-lc-rs change for a
TLS cache server sending large replies?

Setup: the rack cachebench arm (`arm-rl73.toml`, a copy of RINGLINE-71's
`arm-rl71b.toml`: a server guest on hv02, cachecannon in a hv01 guest),
TLS 1.3, memory tier, 4 workers, 128 connections, one request in flight
each, 90/10 GET/SET, 2048 send slots of 16448 bytes, TLS zero-copy
threshold 65536, the registered send pool on huge pages, the default
`ZeroCopyHeld` limit, the run cap at its default (32). One binary,
RINGLINE-71's `bins-rl71b` (ringline d674a7f0; its experiment knobs are
left unset). The provider comes from cachebench's `--tls-provider`
(arm parameter `tls_provider`): cachebench builds the server config with
`TlsConfig::from_rustls`, pinned to TLS13_AES_128_GCM_SHA256 and X25519 on
both providers, so the arms differ only in the provider's code. They do
not exercise `TlsConfig::builder()` or the X25519MLKEM768 default.

Cells per value (256 KiB, 1 MiB, 4 MiB): `ring`, `ringb` (ring again, the
A-vs-A floor), `awslc`. 4 reps; each rep's 9 cells shuffled on their own
(seed 73).

## Mechanism

With ring, `MessageEncrypter::encrypt_into` copies each record's plaintext
into the send-pool slot and seals it there. With aws-lc-rs on AES-GCM
outside FIPS mode it seals from the reply buffer into the slot, so the copy
is gone (ringline CLAUDE.md, send table). A GET reply is the value plus a
few bytes of framing, so 90% of requests lose one memcpy of the value.

## Prediction

- Worker user CPU per request falls, linearly in the value size, by
  25-70 µs per MiB of value per GET: 6-16 µs at 256 KiB, 20-60 µs at
  1 MiB, 90-250 µs at 4 MiB (0.9 GETs per request). Against RINGLINE-71's
  ring control (175, 741 and 3209 worker user µs per request) that is
  3-8% at each size. The range comes from a memcpy of 15-40 GB/s and the
  BAKEOFF profile in which about 37% of the removed copy samples
  reappeared in the AES-GCM seal (the seal now takes the first touch of
  cold reply data).
- Worker system time per request does not move (the kernel sends the same
  slots, zero-copy or copied).
- Worker cycles per request fall by about the user-time saving; req/s rises
  by about the same fraction where the worker CPUs are saturated (1 MiB and
  4 MiB in RINGLINE-71).
- GET p99 does not rise.
- Handshakes do not matter: 128 persistent connections per arm, so the
  provider's X25519, signing and HKDF run 128 times per arm.

## Refutation

- aws-lc-rs within the ring-vs-ring floor at all three sizes: the copy is
  not a measurable cost at these sizes.
- A change that does not scale with the value size (the same µs at
  256 KiB and 4 MiB): something other than the copy differs, such as a
  per-record cost difference between the two AES-GCM implementations.
- Worker user time per request rises with aws-lc-rs: its AES-GCM seal costs
  more than ring's plus the copy.
