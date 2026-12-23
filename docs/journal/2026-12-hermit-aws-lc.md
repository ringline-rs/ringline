# Can aws-lc-sys build, link and run on x86_64-unknown-hermit?

- **Status:** Closed. GO on feasibility. aws-lc-sys 0.47.0 compiles and
  links for `x86_64-unknown-hermit` against Hermit's own newlib toolchain,
  and a Hermit image with rustls and aws-lc-rs completed TLS 1.3 handshakes
  negotiating `X25519MLKEM768` and `TLS13_AES_256_GCM_SHA384` and exchanged
  data. The prerequisites are newlib, the kernel's `mman` feature, and an
  implementation of 12 pthread functions (with the cmake builder), which
  neither newlib nor the kernel provides. The toolchain's own `libpthread.a` linked but hung at
  AWS-LC's first initialisation; a prototype Rust shim of about 150 lines worked (uncontended, one thread). Measured on
  upstream Hermit (hermit-rs `571c2d29`), not on Ringkern, and for the
  probe below, not for ringline: ringline's Hermit build with aws-lc-rs was
  only `cargo check`ed. The Hermit provider selection is unchanged here.
  Resolved 2026-12-22 (owner): Hermit builds use aws-lc-rs.
- **Span:** Dec 2026 · RINGLINE-80 · tag `ringline-80-hermit-aws-lc` on brayniac/ringline (the rounds' bundle commits in the
  Method table are its ancestors) ·
  specs and scripts `experiments/hermit-aws-lc/` · SystemsLab context
  `01a2667b-c841-7081-5119-b6dbf0d80657`

## Goal

Hermit builds use the *ring* provider (`cfg(target_os = "hermit")` in
`ringline-tls-config`) because aws-lc-sys did not build for Hermit
(RINGLINE-73, [2026-12-aws-lc-rs-provider.md](2026-12-aws-lc-rs-provider.md),
"Hermit evidence"). With *ring*, Hermit offers no `X25519MLKEM768`, and each
TLS 1.3 record costs one plaintext copy that aws-lc-rs on AES-GCM avoids.
The owner chose on 2026-12-11 to find out first whether aws-lc-sys can work
on Hermit, before a pure-Rust ML-KEM group on *ring* or a *ring* fork. Four
questions, in order, stopping at the first that fails:

1. Does aws-lc-sys's C compile for `x86_64-unknown-hermit` given a C library
   for Hermit, and with which builder and settings?
2. What does the result leave undefined, what of that do Hermit's C library
   and kernel define, and does a Hermit image link?
3. Does that image complete a TLS 1.3 handshake negotiating `X25519MLKEM768`
   and `TLS13_AES_256_GCM_SHA384` against a Linux rustls/aws-lc-rs peer, and
   exchange data?
4. What would ringline carry, and what could go upstream?

## Method

Builds ran in a `debian-13-6.12` anvil-vm guest on delta (tag `validation`)
from `experiments/hermit-aws-lc/build.toml` and `build.sh`. The script
prints one `RESULT` line per arm and packs logs, symbol lists and images
into the `out.tgz` artifact. Rust was the CI pin `nightly-2026-11-12`
(`rustc 1.102.0-nightly (3ef0c22cd 2026-11-11)`) with
`-Zbuild-std=std,panic_abort`. Boots ran on hv03 from `boot.toml`, staged
by `stage-boot.sh`. Each round's inputs are also on the SystemsLab context
as `rl80-bundle-<sha>.tgz`.

- C library: Hermit's toolchain image `ghcr.io/hermit-os/hermit-gcc`, tag
  `x86_64` (index digest `sha256:f4a0acaf…`, built 2026-09-14), pulled
  without docker by `fetch_image.py`. Under `/opt/hermit` it holds
  `x86_64-hermit-gcc` 15.2.0, newlib (`libc.a` and headers),
  `libpthread.a` (pthreads-embedded) and a prebuilt `libhermit.a`. The `latest`
  tag was built 2025-03-28.
- Probe: `experiments/hermit-aws-lc/probe/`. It uses rustls 0.23.46 with
  aws-lc-rs 1.19.0 and aws-lc-sys 0.47.0 (the aws-lc-sys version ringline
  locks), plus the `hermit` crate from hermit-rs `571c2d29`. That crate
  builds kernel `44f95684` with the kernel's own pin, `nightly-2026-11-18`.
  The image first runs a TLS 1.3 handshake between a client and a server
  inside the one process (`selftest`). It then serves TLS on port 4433 for
  three connections, echoes one line on each, and exits. The same crate
  built for Linux is the client. The certificates are a P-256 CA and leaf
  made fresh in each build guest.

| Round | Experiment | Bundle commit | What it ran |
|---|---|---|---|
| 1 | `01a2667b-d8ea-717d-ca3e-d5a0663313e5` | 4278a2c9 | five compile arms, symbol inventory |
| 2 | `01a26681-8605-7155-e77a-3a4f10ed013b` | d4a27b59 | cc builder with `OPENSSL_NO_SOCK`/`OPENSSL_NO_TTY`; link arms (against the wrong kernel, below) |
| 3 | `01a26687-a3b8-719b-f6a6-c588330cc820` | aecd954a | clang with `-D__hermit__`; the same link arms; client and CA |
| 4 | `01a26689-2e35-711c-2828-dc44940cedce` | 57a4273f | `libpthread.a` link arms (wrong kernel) |
| 5 | `01a266a3-18af-71d1-0967-5fbacf02f528` | 9e1effb7 | ringline's `check-hermit` with the Hermit arm on aws-lc-rs |
| 6 | `01a266ae-d929-718e-d9fc-8a3f745adf8c` | b84f9760 | link arms against the source-built kernel |
| 7 | `01a266c1-163e-7113-81e0-f3ce545dffd7` | 26bfc925 | link arms with the kernel's `mman` feature; the images booted below |

Rounds 2-4 passed `-L` to the toolchain's library directory for `libc.a`.
That directory also holds the prebuilt `libhermit.a`, so the linker took
that kernel instead of the one the `hermit` crate built. The boot of a
round 3 image (`01a266a2-49bc-71a2-414e-44358baf067b`) printed
`Welcome to Hermit 0.13.0 … Built on Mon, 14 Sep 2026` and rejected
`ip=`. It then panicked in `src/arch/x86_64/mm/paging.rs:189`
(`Could not map Page[4KiB](0x8000) … ParentEntryHugePage`) before the
application started. The two other round 3 boots
(`01a266a2-4c67-71d5-53b9-8c75bdd077ff`, `01a266a2-4ddf-71d7-df83-88bca5ada0e0`)
failed the same way. Those link results and boots say nothing about
AWS-LC. Rounds 6 and 7 link against a directory holding only `libc.a` and
`libpthread.a`.

## Q1: compile — yes, with Hermit's gcc and newlib

Measured in round 1, with the newlib headers from the toolchain:

| Arm | Builder, compiler, flags | Result |
|---|---|---|
| gcc-cmake | cmake builder (`AWS_LC_SYS_CMAKE_BUILDER=1`), `CC_x86_64_unknown_hermit=x86_64-hermit-gcc`, no flags | rc 0, 21 MB `libaws_lc_0_47_0_crypto.a` |
| gcc | cc builder, Hermit gcc | rc 101: `unknown type name 'in_port_t'`/`'in_addr_t'` in newlib's `netinet/in.h` (included through `crypto/bio`); implicit `sigaction` and `fileno` in `crypto/console/console.c` |
| clang | cc builder, clang 19, `-isystem <newlib include>` | rc 101: clang also searched the host's `/usr/include` (`bits/libc-header-start.h` not found) |
| clang-nojitter | as clang, `AWS_LC_SYS_NO_JITTER_ENTROPY=1` | rc 101, same |
| clang-cmake | cmake builder, clang | rc 101, same |

newlib for Hermit has every header AWS-LC includes except `sys/random.h`,
which only AWS-LC's Linux and macOS entropy code includes. The cc builder
compiles with `-std=c11 -D__EXTENSIONS__`, and under that newlib does not
declare `in_port_t`, `fileno` or `sigaction`. The cmake builder's compile
lines are not in the log, so I did not establish which of its flags makes
the difference.

Round 2 compiled the cc builder with Hermit gcc (rc 0) once AWS-LC's own
switches left out the socket BIO and console code:
`CFLAGS_x86_64_unknown_hermit="-DOPENSSL_NO_SOCK -DOPENSSL_NO_TTY"`. rustls
uses neither. Clang with `-nostdlibinc -isystem <newlib include>` still
failed (rc 101). newlib's `pthread.h` declares `pthread_rwlock_t`, and its
headers declare `sched_yield`, only under `__hermit__`. gcc's
`x86_64-hermit` target predefines that macro and clang 19's
`x86_64-unknown-hermit` target does not: of the probed macros, clang
predefines only `__ELF__` (round 1, `gcc-macros.txt`, `clang-macros.txt`).
With `-D__hermit__` added, the clang cc-builder arm compiled (rc 0, round
3).

Neither `AWS_LC_SYS_NO_ASM` nor turning jitter entropy off was needed. The
successful arms built AWS-LC's x86-64 assembly and jitterentropy.

## Q2: link — yes, with newlib, the kernel's `mman` feature and a pthread implementation

Round 1 ran `nm` on the gcc-cmake archive and compared it with newlib's
`libc.a`. Apart from symbols newlib defines, AWS-LC leaves these
undefined:

- 12 pthread functions (cmake builder; the cc builder's archive needs 13,
  below), called from `crypto/thread_pthread.c`:
  `pthread_once`, `pthread_rwlock_init`, `_destroy`, `_rdlock`, `_wrlock`
  and `_unlock`, `pthread_mutex_lock` and `_unlock`, `pthread_key_create`
  and `_delete`, `pthread_getspecific` and `_setspecific`;
- weak hooks that AWS-LC uses only when something defines them:
  `OPENSSL_memory_alloc`, `_free`, `_realloc`, `_get_size`, `sdallocx`;
- `__umodti3`, which compiler-builtins provides, and
  `_GLOBAL_OFFSET_TABLE_`, which the linker provides.

newlib supplies the rest, including `malloc`/`free`, `open`/`read`, stdio,
`getentropy`, and the socket and termios calls of the code that Q1's cc
arm left out. Neither newlib's `libc.a` nor the toolchain's `libhermit.a`
defines any of the 12 (`libc.a` defines only `pthread_sigmask`).

Round 6 linked the probe for Hermit against the source-built kernel. It
used the gcc-cmake build, the `hermit` crate's `libc` feature (which links
newlib's `libc.a`), and `-L` to a directory with only `libc.a` and
`libpthread.a`:

| Arm | Extra | Undefined at link |
|---|---|---|
| libc | none | 11 pthread functions (`pthread_key_delete` is not referenced from the members the link pulls in), `sys_mlock`, `sys_mlockall`, `sys_munlock`, `sys_munlockall` |
| shim, nothreads | pthread shim, or no threads | the four `sys_*lock*` only |
| pte | toolchain `libpthread.a` | the four, plus `sys_clone`, `sys_getprio`, `sys_setprio`, `sys_recmutex_init`, `_lock`, `_unlock` |
| pte + kernel `newlib` | `libpthread.a`, `hermit/newlib` | the four `sys_*lock*` only |

The four `sys_*lock*` are referenced by newlib and defined by the kernel's
`mman` module, which is compiled only with the `mman` feature. With
`hermit/mman` added, all four round 7 arms linked with nothing undefined,
each into a 25 MB image:

| Round 7 arm | `hermit` features | Threads | AWS-LC entropy |
|---|---|---|---|
| shim-urandom | `libc`, `mman` | Rust pthread shim (`probe/src/pthread_shim.rs`) | default (`/dev/urandom`) |
| shim-getentropy | `libc`, `mman` | Rust pthread shim | `-DOPENSSL_WASM` (`getentropy`) |
| pte-getentropy | `libc`, `mman`, `newlib` | toolchain `libpthread.a` | `-DOPENSSL_WASM` |
| nothreads-getentropy | `libc`, `mman` | `-DOPENSSL_NO_THREADS_CORRUPT_MEMORY_AND_LEAK_SECRETS_IF_THREADED`; not a production setting | `-DOPENSSL_WASM` |

Entropy. AWS-LC chooses its OS entropy source by platform macro
(`crypto/rand_extra/internal.h`). Hermit matches none of them, so AWS-LC
uses `OPENSSL_RAND_URANDOM`, which opens `/dev/urandom`. `-DOPENSSL_WASM`
selects `OPENSSL_RAND_GETENTROPY` instead. In AWS-LC 0.47.0's C that macro
has no other effect (`grep` of `crypto` and `include`). The kernel serves
`/dev/urandom` (`src/fs/dev_directory.rs` matches `"urandom" | "random"`, read in
hermit-os/kernel 44f95684, the kernel booted here). The default path worked (Q3), so neither the define nor
newlib's `getentropy` is needed.

The pthread shim is prototype code. It keys mutexes, rwlocks and
once-objects by address in a global table and spins with `yield_now`. Keys
are numbered from a counter (`NEXT_KEY`) and their values live in a
thread-local map; key destructors are not run. pthreads-embedded's types
make keys, mutexes and rwlocks pointers, with initialisers of -1 for
mutexes and rwlocks (round 2, `pthread-types.txt`). The shim does not read
the objects, so their layout does not matter to it.

## Q3: run — yes

Each boot ran one round 7 image under `anvil-boot` on hv03 (one `auto.c`
slot, 2 GiB, one virtio NIC on the data network, address from `ip=`,
hermit-os loader v0.5.8). Against the guest, the host ran the Linux probe
client (rustls 0.23.46, aws-lc-rs default provider), then
`openssl s_client -tls1_3 -groups X25519MLKEM768 -CAfile ca.pem
-verify_return_error` (OpenSSL 3.5.7), then the probe client again. Host
kernel 7.2.11+deb13-amd64.

| Boot | Image | Result |
|---|---|---|
| `01a266d8-c76b-7158-6b22-afd5822fc351` | shim-getentropy | PASS |
| `01a266d8-ccb7-71c6-da0c-9e7fd0a83580` | shim-urandom | PASS |
| `01a266d8-cfa4-7186-2274-6c5b84a6655c` | nothreads-getentropy | PASS |
| `01a266d8-caa4-710b-1048-acf1354e8948` | pte-getentropy | hung; anvil-boot timeout (rc 124) |

In each PASS boot:

- The guest console printed
  `probe: provider kx_groups=[X25519MLKEM768, X25519, secp256r1, secp384r1]`.
- Then `probe: selftest PASS`, after both sides of the in-process handshake
  reported `version=Some(TLSv1_3) suite=Some(TLS13_AES_256_GCM_SHA384)
  group=Some(X25519MLKEM768)`.
- For each of the three connections, the guest printed
  `probe: server conn=N … version=Some(TLSv1_3)
  suite=Some(TLS13_AES_256_GCM_SHA384) group=Some(X25519MLKEM768)` and the
  line it received, then `probe: server done`, and powered off (anvil-boot
  rc 0).
- The Linux client printed the same version, suite and group, and
  `got "echo hello from linux"`.
- openssl printed `Protocol version: TLSv1.3`,
  `Ciphersuite: TLS_AES_256_GCM_SHA384`,
  `Negotiated TLS1.3 group: X25519MLKEM768`, `Verification: OK`, and the
  guest logged its line.

The pte-getentropy guest printed the provider's group list and nothing
after it. Its next step is `aws_lc_rs::rand::fill`, the first call into
AWS-LC that initialises the library, which AWS-LC does through
`pthread_once`. I infer that pthreads-embedded's `pthread_once` (or
something under it) blocks on this kernel; I did not trace it. That arm
also needs the kernel's `newlib` feature, which changes scheduler and
synchronisation code (`cfg(feature = "newlib")` in `src/scheduler/mod.rs` and
`src/synch/mod.rs`, read in hermit-os/kernel 44f95684), and I did not separate
the two.

Not covered by Q3:

- One connection at a time on one thread, so the shim's locks were never
  contended.
- The upstream kernel only; Ringkern was not tried.
- ringline itself: the probe uses rustls over `std::net`, not ringline's
  TLS path.
- No performance measurement.

## Q4: cost

Measured in round 5. ringline's `check-hermit` invocation, with the
linkme-impl patch and CI's four feature sets, passed (rc 0 each) on
cdca28fa with the Hermit arm switched to aws-lc-rs. The switch was two
edits: the Hermit dependency in `ringline-tls-config/Cargo.toml` to
`features = ["std", "aws_lc_rs", "prefer-post-quantum", "tls12"]`, and
`use ringline_tls::crypto::aws_lc_rs as provider_impl` for Hermit in
`ringline-tls-config/src/lib.rs`. The environment was
`CC_x86_64_unknown_hermit=x86_64-hermit-gcc`,
`AR_x86_64_unknown_hermit=x86_64-hermit-gcc-ar` and
`AWS_LC_SYS_CMAKE_BUILDER=1`. *ring* was no longer compiled for Hermit
(no `Compiling ring` line in the four logs).

What a switch would cost, inferred from the measurements above:

- **CI (`check-hermit`)**: the hermit-gcc toolchain in the job, either as
  the job's container image (765 MB of layers) or as the `/opt/hermit`
  layer extracted (about 200 MB), plus cmake. The env becomes the three
  variables above. The *ring* CFLAGS go, since *ring* drops out of the
  Hermit build. The alternative is the cc builder with
  `CFLAGS_x86_64_unknown_hermit="-DOPENSSL_NO_SOCK -DOPENSSL_NO_TTY"`,
  which compiled in rounds 2 and 3 but was not run through ringline's
  check or linked. Its archive also references `pthread_rwlock_tryrdlock`
  (13 pthread functions, rounds 2 and 3), which the shim does not define.
  CI only checks, so nothing in it links.
- **Images (Ringkern and its applications)**: the `hermit` crate's `libc`
  feature, which needs the toolchain at build time to find `libc.a`; the
  kernel's `mman` feature; and a pthread implementation. For pthreads, the
  candidates are the 12 functions (13 with the cc builder) exported by the kernel with the C ABI
  (the kernel already has semaphores and recursive mutexes), a small shim
  crate built only for Hermit, or a fixed pthreads-embedded. The probe's
  shim shows the size of the second (about 150 lines) but is not
  production code: no contention testing, no key destructors, a global
  lock table. Ringkern vendors and tests ringline on Hermit, so most of
  this lands in the ringkern repository (private), not here.
- **Licences**: newlib's `libc.a` is linked into the image, and no Cargo-based
  licence check would see it. newlib's licence terms vary by source file; I did not
  review which apply to the members linked.
- **Upstream candidates**: aws-lc-sys could recognise `target_os =
  "hermit"` in the cc builder and add the two `OPENSSL_NO_*` defines (or
  the POSIX feature macro newlib needs). AWS-LC could treat `__hermit__` as
  a platform. Clang's Hermit target could predefine `__hermit__` as gcc's
  does. Hermit's toolchain could ship a `libpthread.a` that works with the
  current kernel. None of these is required for the result above.

## Outcome

GO on aws-lc-sys for Hermit, by the task's questions: it compiles (Hermit
gcc + newlib, cmake builder unmodified), links (newlib, kernel `mman`, a
pthread implementation), and runs a TLS 1.3 `X25519MLKEM768` /
`TLS13_AES_256_GCM_SHA384` handshake with data against rustls/aws-lc-rs and
OpenSSL 3.5 peers. Each of those three rests on one build or one boot per
arm, and on the upstream kernel.

Next, before changing the Hermit provider: build ringline's TLS path in a
Ringkern application (Ringkern's repository is private) with aws-lc-rs,
using a pthread implementation that is meant to ship, and run it with
several workers so the locks are contended. Also review newlib's licence
terms for the members linked.

Ruled out or not needed:

- Lack of a current C toolchain for Hermit: the `x86_64` image was built
  2026-09-14 with gcc 15.2.0. Its prebuilt kernel and its `libpthread.a` do
  not work with the current loader and kernel (below).
- `AWS_LC_SYS_NO_ASM` and disabling jitter entropy are not needed.
- An entropy change is not needed: `/dev/urandom` works.
- The toolchain's `libpthread.a` does not work as is: it hung at AWS-LC's
  first initialisation (boot `01a266d8-caa4-710b-1048-acf1354e8948`). Reopen
  it if a Hermit toolchain release changes pthreads-embedded or the
  kernel's `newlib` support.
- The toolchain's prebuilt `libhermit.a` (2026-09-14) panicked at boot
  under loader v0.5.8. Keep it off the link path.
