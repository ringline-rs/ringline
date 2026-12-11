# Can aws-lc-sys build, link and run on x86_64-unknown-hermit?

- **Status:** Q3_STATUS
- **Span:** Dec 2026 · RINGLINE-80 · branch `task/ringline-80-*` ·
  experiment specs `experiments/hermit-aws-lc/` · SystemsLab context
  `01a2667b-c841-7081-5119-b6dbf0d80657`

## Goal

Hermit builds use the *ring* provider (`cfg(target_os = "hermit")` in
`ringline-tls-config`) because aws-lc-sys did not build for Hermit
(RINGLINE-73, [2026-12-aws-lc-rs-provider.md](2026-12-aws-lc-rs-provider.md),
"Hermit evidence"). With *ring*, Hermit has no `X25519MLKEM768` and pays one
plaintext copy per TLS 1.3 record that aws-lc-rs on AES-GCM avoids. The
owner chose on 2026-12-11 to find out first whether aws-lc-sys can work on
Hermit, before a pure-Rust ML-KEM group on *ring* or a *ring* fork. Four
questions, in order, stopping at the first that fails:

1. Does aws-lc-sys's C compile for `x86_64-unknown-hermit` given a C library
   for Hermit, and with which builder and settings?
2. What does the result leave undefined, what of that do Hermit's C library
   and kernel define, and does a Hermit image link?
3. Does that image complete a TLS 1.3 handshake negotiating `X25519MLKEM768`
   and `TLS13_AES_256_GCM_SHA384` against a Linux rustls/aws-lc-rs peer, and
   exchange data?
4. What would ringline carry, and what could go upstream?

This entry changes no provider selection.

## Method

Every build ran in a `debian-13-6.12` anvil-vm guest on delta (tag
`validation`), from `experiments/hermit-aws-lc/build.toml` and `build.sh`,
which print one `RESULT` line per arm and pack logs and images into the
`out.tgz` artifact. Rust: the CI pin `nightly-2026-11-12`
(`rustc 1.102.0-nightly (3ef0c22cd 2026-11-11)`) with `-Zbuild-std=std,panic_abort`.

- C library: Hermit's own toolchain image, `ghcr.io/hermit-os/hermit-gcc`
  tag `x86_64` (manifest `sha256:f4a0acaf…`, built 2026-09-14), pulled
  without docker by `fetch_image.py`. It holds `x86_64-hermit-gcc` 15.2.0,
  newlib (`libc.a`, headers), `libpthread.a` (pthreads-embedded), and a
  `libhermit.a` kernel, under `/opt/hermit`. The other tag, `latest`, was
  built 2025-03-28.
- Probe: `experiments/hermit-aws-lc/probe/`, rustls 0.23.46 with
  aws-lc-rs 1.19.0 (aws-lc-sys 0.47.0, the version ringline locks), the
  `hermit` crate from hermit-rs `571c2d29` (kernel `44f95684`, built by the
  hermit crate's build script with the kernel's own pin,
  `nightly-2026-11-18`). The image first runs an in-memory TLS 1.3 handshake
  in one process (`selftest`), then serves TLS on port 4433 for three
  connections, echoing a line on each, and exits. The same binary built for
  Linux is the client. Certificates are a P-256 CA and leaf made fresh in
  each build guest.
- Runs: build rounds 1-4 (experiments below) and the boot run (Q3).

| Round | Experiment | Bundle commit | What changed |
|---|---|---|---|
| 1 | `01a2667b-d8ea-717d-ca3e-d5a0663313e5` | 4278a2c9 | five compile arms, symbol inventory |
| 2 | `01a26681-8605-7155-e77a-3a4f10ed013b` | d4a27b59 | cc builder with AWS-LC's `OPENSSL_NO_SOCK`/`OPENSSL_NO_TTY`; link arms; Rust pthread shim |
| 3 | `01a26687-a3b8-719b-f6a6-c588330cc820` | aecd954a | clang with `-D__hermit__`; pointer-sized keys in the shim; client, CA, Q4 check |
| 4 | `01a26689-2e35-711c-2828-dc44940cedce` | 57a4273f | link the toolchain's `libpthread.a` instead of the shim |

## Q1: compile — yes, with Hermit's gcc and newlib

Measured (round 1, newlib headers from the toolchain):

| Arm | Builder, compiler, flags | Result |
|---|---|---|
| gcc-cmake | cmake builder (`AWS_LC_SYS_CMAKE_BUILDER=1`), `CC_x86_64_unknown_hermit=x86_64-hermit-gcc`, no flags | rc 0, 21 MB `libaws_lc_0_47_0_crypto.a` |
| gcc | cc builder, Hermit gcc | rc 101: `unknown type name 'in_port_t'`/`'in_addr_t'` in newlib's `netinet/in.h` (included through `crypto/bio`), implicit `sigaction` and `fileno` in `crypto/console/console.c` |
| clang | cc builder, clang, `-isystem <newlib include>` | rc 101: clang also searched the host's `/usr/include` (`bits/libc-header-start.h` not found) |
| clang-nojitter | as clang, `AWS_LC_SYS_NO_JITTER_ENTROPY=1` | rc 101, same |
| clang-cmake | cmake builder, clang | rc 101, same |

Every header AWS-LC includes exists in newlib for Hermit except
`sys/random.h`, which only the Linux and macOS entropy paths use. The cc
builder compiles with `-std=c11 -D__EXTENSIONS__`, and under strict C11
newlib does not declare `in_port_t`, `fileno` or `sigaction`; the cmake
builder's flags differ (its compile lines are not in the log, so which flag
makes the difference is not established).

Round 2: the cc builder with Hermit gcc compiles once the socket BIO and
console code are left out with AWS-LC's own switches,
`CFLAGS_x86_64_unknown_hermit="-DOPENSSL_NO_SOCK -DOPENSSL_NO_TTY"` (rc 0).
Neither is used by rustls. Clang with `-nostdlibinc -isystem <newlib include>`
still failed (rc 101): newlib's `pthread.h` declares `pthread_rwlock_t` and
`sched_yield` only under `__hermit__`, which gcc's `x86_64-hermit` target
predefines and clang 19's `x86_64-unknown-hermit` target does not (round 1,
`gcc-macros.txt`, `clang-macros.txt`: clang defines only `__ELF__`). Round 3
CLANG_ROUND3

Not needed: `AWS_LC_SYS_NO_ASM` or turning jitter entropy off. Both
successful arms built AWS-LC's x86-64 assembly and jitterentropy.

## Q2: link — yes, with newlib and a pthread library

Measured (round 1, `nm` of the gcc-cmake archive against newlib's `libc.a`
and the toolchain's `libhermit.a`): apart from what newlib defines, AWS-LC
leaves undefined

- 12 pthread functions: `pthread_once`, `pthread_rwlock_init`,
  `_destroy`, `_rdlock`, `_wrlock`, `_unlock`, `pthread_mutex_lock`,
  `_unlock`, `pthread_key_create`, `_delete`, `pthread_getspecific`,
  `_setspecific` (`crypto/thread_pthread.c`);
- weak hooks AWS-LC uses only when defined: `OPENSSL_memory_alloc`,
  `_free`, `_realloc`, `_get_size`, `sdallocx`;
- `__umodti3` (compiler-builtins provides it) and `_GLOBAL_OFFSET_TABLE_`
  (the linker).

What newlib supplies includes `malloc`/`free`, `open`/`read`, stdio,
`getentropy`, and the socket and termios calls the omitted code would use.
newlib's `libc.a` defines no pthread function and neither does the kernel.

Round 2 linked the probe for Hermit (gcc-cmake, the `hermit` crate's `libc`
feature, which links newlib's `libc.a`, and `-L` to its directory):

| Arm | Extra | Result |
|---|---|---|
| libc | none | rc 101; exactly 11 undefined symbols, all pthread (`pthread_key_delete` is not referenced from the objects the link pulls in) |
| shim-urandom | Rust pthread shim (`probe/src/pthread_shim.rs`, feature `shim-pthread`) | rc 0, 21 MB image |
| shim-getentropy | shim, `-DOPENSSL_WASM` | rc 0 |
| nothreads-getentropy | `-DOPENSSL_NO_THREADS_CORRUPT_MEMORY_AND_LEAK_SECRETS_IF_THREADED -DOPENSSL_WASM`, no pthreads | rc 0 |

So newlib plus the hermit-rs `571c2d29` kernel define every symbol AWS-LC
uses except the pthread functions.

Entropy. AWS-LC picks its OS entropy source by platform macro
(`crypto/rand_extra/internal.h`); Hermit matches none, so it falls to
`OPENSSL_RAND_URANDOM`, which opens `/dev/urandom`. `-DOPENSSL_WASM` selects
`OPENSSL_RAND_GETENTROPY` instead, and that macro has no other effect in
AWS-LC 0.47.0's C (`grep` of `crypto` and `include`). newlib's `getentropy`
calls the kernel's `sys_read_entropy` (both are in the images' symbol
tables).

Pthreads. The toolchain also ships `libpthread.a`, pthreads-embedded built
for Hermit. It defines all 12 functions, and its own undefined symbols are
kernel calls (`sys_sem_*`, `sys_recmutex_*`, `sys_clone`, `sys_getprio`,
`sys_setprio`, `sys_yield`, `sys_msleep` and five more; `llvm-nm` of the
archives, done locally on the image layer). Of those, `sys_clone`,
`sys_getprio` and `sys_setprio` are compiled only with the kernel's
`newlib` feature (read from the kernel source in ringkern's fork, not
measured). Round 4 PTE_ROUND4

## Q3: run

Q3_BODY

## Q4: cost

Q4_BODY

## Outcome

OUTCOME_BODY
