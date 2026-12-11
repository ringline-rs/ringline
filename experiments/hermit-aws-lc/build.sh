#!/bin/bash
# RINGLINE-80 build probe, run inside an anvil-vm guest (Debian 13) by
# build.toml. Answers, in order:
#   Q1 does aws-lc-sys compile for x86_64-unknown-hermit with newlib headers
#      from Hermit's C toolchain (ghcr.io/hermit-os/hermit-gcc)?
#   Q2 what does the compiled library leave undefined, which of those does
#      newlib's libc.a or the Hermit kernel define, and does a Hermit image
#      with rustls + aws-lc-rs link?
# and, for Q3, builds the Hermit image and a Linux client.
#
# Every result line starts with "RESULT" or "probe-build:". Output and logs go
# to $OUT, packed into /home/anvil/out.tgz.
set -uo pipefail
B=$(cd "$(dirname "$0")" && pwd)
OUT=/home/anvil/out
mkdir -p "$OUT"
NIGHTLY=nightly-2026-11-12
T=x86_64-unknown-hermit
TU=X86_64_UNKNOWN_HERMIT
Tl=x86_64_unknown_hermit
RINGLINE_COMMIT=${RINGLINE_COMMIT:-cdca28fa}
say() { echo "probe-build: $*"; }

# ---------------------------------------------------------------- S0 env
cat /etc/anvil-instance.json 2>/dev/null; echo
uname -srm
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq clang lld llvm cmake openssl python3 binutils curl >/dev/null
clang --version | head -1
rustup toolchain install $NIGHTLY --profile minimal --component rust-src >/dev/null 2>&1
rustup run $NIGHTLY rustc -V

# ---------------------------------------------------------------- S1 toolchain
# The journal's results were measured on this index digest, the x86_64 tag's
# on 2026-12-11. Fetched by digest; the check below guards against a registry
# that serves something else.
HGCC_DIGEST=sha256:f4a0acaff4aa8f707434959554149baf416c653ff0cf96addd0c9fd025622e9f
python3 -I -u "$B/fetch_image.py" hermit-os/hermit-gcc "$HGCC_DIGEST" /home/anvil/hgcc 2>&1 | tee "$OUT/fetch.txt"
if ! grep -q "fetch: manifest digest $HGCC_DIGEST" "$OUT/fetch.txt"; then
  say "hermit-gcc is not $HGCC_DIGEST:"; grep 'manifest digest' "$OUT/fetch.txt"; exit 3
fi
GCC=$(find /home/anvil/hgcc -path '*/bin/x86_64-hermit-gcc' | head -1)
say "gcc=$GCC"
if [ -z "$GCC" ]; then
  say "no x86_64-hermit-gcc in the image"; find /home/anvil/hgcc -maxdepth 3 | head -50
fi
H=$(dirname "$(dirname "$GCC")")
# The image sets LD_LIBRARY_PATH=/opt/hermit/lib for its gcc.
export LD_LIBRARY_PATH=$H/lib
ls "$H" "$H"/bin | head -60
# The image's gcc may need shared libraries the guest lacks.
CC1=$("$GCC" -print-prog-name=cc1 2>/dev/null)
ldd "$CC1" 2>&1 | tee "$OUT/cc1-ldd.txt"
if ldd "$CC1" | grep -q 'not found'; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libmpc3 libmpfr6 libgmp10 libisl23 libzstd1 >/dev/null 2>&1
  ldd "$CC1" | grep 'not found' && export LD_LIBRARY_PATH=$H/lib:/home/anvil/hgcc/usr/lib/x86_64-linux-gnu:/home/anvil/hgcc/lib/x86_64-linux-gnu
fi
"$GCC" --version | head -1
"$GCC" -dM -E - </dev/null | grep -i -E 'hermit|__linux|__unix|__ELF' | tee "$OUT/gcc-macros.txt"
echo | clang --target=$T -dM -E - | grep -i -E 'hermit|__linux|__unix|__ELF' | tee "$OUT/clang-macros.txt"
LIBC=$("$GCC" -print-file-name=libc.a)
INC=$(echo | "$GCC" -E -Wp,-v - 2>&1 | awk '/^ / && /x86_64-hermit\/include$/ {print $1}' | head -1)
[ -n "$INC" ] || INC=$H/x86_64-hermit/include
say "libc=$LIBC inc=$INC"
for h in stdlib.h string.h sys/types.h assert.h pthread.h sys/random.h unistd.h fcntl.h sys/socket.h sys/time.h stdatomic.h; do
  [ -e "$INC/$h" ] && say "header $h present" || say "header $h MISSING"
done
# What newlib's pthread.h declares for this target (AWS-LC uses pthread_once,
# rwlocks and thread-specific keys when OPENSSL_THREADS is on).
printf '#include <pthread.h>\n' | "$GCC" -E -P - 2>&1 | grep -E 'typedef.*pthread_(once|mutex|rwlock|key)_t|pthread_rwlock_rdlock|pthread_once ?\(' | tee "$OUT/pthread-types.txt"
printf '#include <pthread.h>\n' | "$GCC" -dM -E - 2>&1 | grep -E '_POSIX_THREADS|_POSIX_READER_WRITER_LOCKS|PTHREAD_(ONCE|MUTEX|RWLOCK)_INIT' | tee -a "$OUT/pthread-types.txt"
nm -g --defined-only "$LIBC" 2>/dev/null | awk 'NF==3 {print $3}' | sort -u > "$OUT/libc-defined.txt"
say "libc.a defines $(wc -l < "$OUT/libc-defined.txt") symbols"
for s in malloc free calloc realloc getentropy getrandom open read close pthread_once pthread_mutex_lock pthread_rwlock_rdlock pthread_key_create pthread_getspecific pthread_setspecific fprintf perror abort __errno errno sys_read_entropy; do
  grep -qx "$s" "$OUT/libc-defined.txt" && say "libc defines $s" || say "libc lacks $s"
done
nm -u "$LIBC" 2>/dev/null | awk 'NF==2 && $1=="U" {print $2}' | sort -u | comm -23 - "$OUT/libc-defined.txt" > "$OUT/libc-undef.txt"
say "libc.a leaves $(wc -l < "$OUT/libc-undef.txt") undefined (what the kernel must supply):"
tr '\n' ' ' < "$OUT/libc-undef.txt" | head -c 4000; echo
KLIB=$(find "$H" -name libhermit.a | head -1)
nm -g --defined-only "$KLIB" 2>/dev/null | awk 'NF==3 {print $3}' | sort -u > "$OUT/kernel-defined.txt"
say "image libhermit.a ($KLIB) defines $(wc -l < "$OUT/kernel-defined.txt") symbols"
say "libc.a undefined that the image kernel does not define: $(comm -23 "$OUT/libc-undef.txt" "$OUT/kernel-defined.txt" | tr '\n' ' ' | head -c 3000)"

# ---------------------------------------------------------------- probe source
gen() { "$B/gen_certs.sh" "$1/certs" >/dev/null 2>&1; }
cp -r "$B/probe" /home/anvil/probe
gen /home/anvil/probe
cd /home/anvil/probe
export CARGO_NET_GIT_FETCH_WITH_CLI=true
cargo +$NIGHTLY fetch 2>&1 | tail -2
K=$(dirname "$(find ~/.cargo/git/checkouts -path '*hermit-rs*/kernel/Cargo.toml' | head -1)")
say "hermit-rs checkout: $(git -C "$K/.." log --oneline -1 2>/dev/null) kernel: $(git -C "$K" log --oneline -1 2>/dev/null)"
cat "$K/rust-toolchain.toml" 2>/dev/null
( cd "$K" && rustup toolchain install 2>&1 | tail -2 )
export RUSTUP_AUTO_INSTALL=1

AR_CLANG=$(command -v llvm-ar)
GCCAR=$(dirname "$GCC")/x86_64-hermit-gcc-ar
[ -x "$GCCAR" ] || GCCAR=$(dirname "$GCC")/x86_64-hermit-ar

errs() { grep -o -E "fatal error: [^\"]*|Failed to compile [a-z_-]*|undefined symbol: [^ ]*|error: [^\"]{0,160}|panicked at [^ ]*" "$1" | sort | uniq -c | sort -rn | head -${2:-25}; }

# ---------------------------------------------------------------- Q1 compile
compile() { # arm, env...
  local arm=$1; shift
  say "=== compile $arm env: $*"
  env "$@" CARGO_TARGET_DIR=/home/anvil/t-$arm cargo +$NIGHTLY build --release -p aws-lc-sys --target $T -Zbuild-std=std,panic_abort > "$OUT/compile-$arm.log" 2>&1
  local rc=$?
  echo "RESULT q1 arm=$arm rc=$rc"
  errs "$OUT/compile-$arm.log"
  [ $rc -eq 0 ] || tail -15 "$OUT/compile-$arm.log"
  local a
  a=$(find /home/anvil/t-$arm -name 'libaws_lc_*_crypto.a' | head -1)
  if [ $rc -eq 0 ] && [ -n "$a" ]; then
    nm --defined-only "$a" 2>/dev/null | awk 'NF==3 {print $3}' | sort -u > "$OUT/awslc-defined-$arm.txt"
    nm -u "$a" 2>/dev/null | awk 'NF==2 && $1=="U" {print $2}' | sort -u | comm -23 - "$OUT/awslc-defined-$arm.txt" > "$OUT/awslc-undef-$arm.txt"
    say "$arm archive $(du -h "$a" | cut -f1); undefined: $(wc -l < "$OUT/awslc-undef-$arm.txt")"
    comm -12 "$OUT/awslc-undef-$arm.txt" "$OUT/libc-defined.txt" > "$OUT/awslc-undef-in-libc-$arm.txt"
    comm -23 "$OUT/awslc-undef-$arm.txt" "$OUT/libc-defined.txt" > "$OUT/awslc-undef-not-libc-$arm.txt"
    say "$arm undefined, defined by newlib libc.a: $(tr '\n' ' ' < "$OUT/awslc-undef-in-libc-$arm.txt")"
    say "$arm undefined, NOT in libc.a: $(tr '\n' ' ' < "$OUT/awslc-undef-not-libc-$arm.txt")"
    say "$arm undefined, in neither libc.a nor the image kernel: $(comm -23 "$OUT/awslc-undef-not-libc-$arm.txt" "$OUT/kernel-defined.txt" | tr '\n' ' ')"
  fi
  return $rc
}
OKARM=
STAGES=${PROBE_STAGES:-all}
say "stages: $STAGES"
case "$STAGES" in all|relink|q4) ;; *) say "unknown PROBE_STAGES '$STAGES' (all, relink or q4)"; exit 2 ;; esac
if [ "$STAGES" = all ]; then
# Round 1 (01a2667b-d8ea-717d-ca3e-d5a0663313e5): gcc failed on in_port_t /
# in_addr_t (newlib's socket headers, included by crypto/bio) and on
# sigaction / fileno (crypto/console/console.c); clang searched the host's
# /usr/include after newlib's. AWS-LC's own switches OPENSSL_NO_SOCK and
# OPENSSL_NO_TTY drop that code; -nostdlibinc keeps clang off /usr/include.
XDEF="-DOPENSSL_NO_SOCK -DOPENSSL_NO_TTY"
CLANGF="-nostdlibinc -isystem $INC $XDEF"
# Round 1 also found that the cmake builder with Hermit's gcc compiles with no
# extra flags (gcc-cmake rc 0), so the link arms use that.
compile gcc CC_$Tl="$GCC" AR_$Tl="$GCCAR" CFLAGS_$Tl="$XDEF"
# Round 2: clang still failed: newlib's headers declare the pthread types and
# sched_yield only under __hermit__, which gcc's x86_64-hermit target defines
# and clang's x86_64-unknown-hermit target does not.
compile clang CC_$Tl=clang AR_$Tl="$AR_CLANG" CFLAGS_$Tl="$CLANGF -D__hermit__"
compile gcc-cmake CC_$Tl="$GCC" AR_$Tl="$GCCAR" AWS_LC_SYS_CMAKE_BUILDER=1 && OKARM=gcc-cmake
else
  OKARM=gcc-cmake
fi
say "compile arm used for linking: ${OKARM:-none}"

# ---------------------------------------------------------------- Q2 link
# Only libc.a and libpthread.a: the toolchain's lib directory also holds a
# prebuilt libhermit.a (2026-09-14), which rounds 2-4 linked in place of the
# kernel the hermit crate builds (boot 01a266a2-49bc-71a2-414e-44358baf067b
# printed "Hermit 0.13.0 ... Built on Mon, 14 Sep 2026").
LIBDIR=/home/anvil/hlib
mkdir -p $LIBDIR
ln -sf "$LIBC" $LIBDIR/libc.a
ln -sf "$(dirname "$LIBC")/libpthread.a" $LIBDIR/libpthread.a
ls -la $LIBDIR
CENV=(CC_$Tl="$GCC" AR_$Tl="$GCCAR" AWS_LC_SYS_CMAKE_BUILDER=1)
link() { # arm, toolchain, features, extra cflags, extra rustflags
  local arm=$1 tc=$2 f=$3 xc=$4 xr=${5:-}
  say "=== link $arm toolchain $tc features ${f:-none} cflags ${xc:-none} rustflags ${xr:-none} env: ${CENV[*]}"
  env "${CENV[@]}" CFLAGS_$Tl="$xc" CARGO_TARGET_${TU}_RUSTFLAGS="-L native=$LIBDIR $xr" CARGO_TARGET_DIR=/home/anvil/l-$arm \
    cargo +$tc build --release --target $T -Zbuild-std=std,panic_abort ${f:+--features $f} > "$OUT/link-$arm.log" 2>&1
  local rc=$?
  echo "RESULT q2 arm=$arm rc=$rc"
  errs "$OUT/link-$arm.log" 60
  grep -o -E 'undefined symbol: [^ ]*' "$OUT/link-$arm.log" | sort -u | sed 's/undefined symbol: //' > "$OUT/link-undef-$arm.txt"
  say "$arm unique undefined: $(wc -l < "$OUT/link-undef-$arm.txt"): $(tr '\n' ' ' < "$OUT/link-undef-$arm.txt" | head -c 3000)"
  grep -o -E 'duplicate symbol: [^ ]*' "$OUT/link-$arm.log" | sort -u | head -20
  [ $rc -eq 0 ] || grep -E '^error|rust-lld: error' "$OUT/link-$arm.log" | head -5
  local img=/home/anvil/l-$arm/$T/release/awslc-hermit-probe
  if [ $rc -eq 0 ] && [ -f "$img" ]; then
    cp "$img" "$OUT/probe-$arm"
    say "$arm image $(du -h "$img" | cut -f1) sha256 $(sha256sum "$img" | cut -c1-16)"
    say "$arm aws_lc symbols in image: $(nm "$img" | grep -c 'aws_lc_0_')"
    say "$arm kernel strings: $(strings -n 6 "$img" | grep -m4 -E 'warn_prebuilt|Built on|Enabled features' | tr '\n' '|')"
    say "$arm pthread/getentropy/open refs: $(nm "$img" | grep -E ' (pthread_once|getentropy|open|sys_read_entropy)$' | tr '\n' ' ')"
  fi
  return $rc
}
# Round 6 (01a266ae-d929-718e-d9fc-8a3f745adf8c), with the source-built
# kernel: libc alone failed on the pthread functions and on sys_mlock,
# sys_mlockall, sys_munlock, sys_munlockall (newlib's mman wrappers; the
# kernel's `mman` feature); libpthread.a also needed sys_clone, sys_getprio,
# sys_setprio and sys_recmutex_* (the kernel's `newlib` feature).
if [ "$STAGES" = all ] || [ "$STAGES" = relink ]; then
  link shim-getentropy $NIGHTLY libc,mman,shim-pthread "-DOPENSSL_WASM"
  link pte-getentropy $NIGHTLY libc,mman,newlib "-DOPENSSL_WASM" "-C link-arg=-lpthread"
  link shim-urandom $NIGHTLY libc,mman,shim-pthread ""
  # Not a production setting: AWS-LC without locks.
  link nothreads-getentropy $NIGHTLY libc,mman "-DOPENSSL_WASM -DOPENSSL_NO_THREADS_CORRUPT_MEMORY_AND_LEAK_SECRETS_IF_THREADED"
fi

# ---------------------------------------------------------------- Q3 inputs
if [ "$STAGES" != q4 ]; then
cd /home/anvil/probe
cargo +$NIGHTLY build --release > "$OUT/linux-client.log" 2>&1
echo "RESULT linux-client rc=$?"
cp "${CARGO_TARGET_DIR:-/nonexistent}/release/awslc-hermit-probe" "$OUT/probe-linux" 2>/dev/null || cp target/release/awslc-hermit-probe "$OUT/probe-linux"
cp certs/ca.der certs/ca.pem "$OUT/"
"$OUT/probe-linux" selftest | tail -3
fi

# ---------------------------------------------------------------- Q4: ringline check-hermit with aws-lc-rs
if [ "$STAGES" = all ] || [ "$STAGES" = q4 ]; then
  cd /home/anvil
  git clone -q https://github.com/ringline-rs/ringline rl && git -C rl checkout -q "$RINGLINE_COMMIT" && cd rl && git log --oneline -1
  v=$(awk '/^name = "linkme-impl"$/ {f=1; next} f && /^version/ {gsub(/"/, "", $3); print $3; exit}' Cargo.lock)
  curl -sSfL -o /tmp/l.crate "https://static.crates.io/crates/linkme-impl/linkme-impl-$v.crate"
  tar -xzf /tmp/l.crate -C /tmp
  sed -i -e 's/target_os = "linux",/target_os = "linux", target_os = "hermit",/g' -e 's/target_os = "linux")/target_os = "linux", target_os = "hermit")/g' /tmp/linkme-impl-$v/src/declaration.rs
  L=/tmp/linkme-impl-$v
  # Main (cdca28fa) picks the provider by target: switch the Hermit arm to
  # aws-lc-rs (round 3 used RINGLINE-73's edits, which no longer apply).
  sed -i 's/^ringline-tls = { workspace = true, features = \["std", "ring", "tls12"\] }/ringline-tls = { workspace = true, features = ["std", "aws_lc_rs", "prefer-post-quantum", "tls12"] }/' ringline-tls-config/Cargo.toml
  sed -i 's/^use ringline_tls::crypto::ring as provider_impl;/use ringline_tls::crypto::aws_lc_rs as provider_impl;/' ringline-tls-config/src/lib.rs
  git diff --stat
  grep -c '^name = "ring"$' Cargo.lock | sed 's/^/probe-build: ring packages in Cargo.lock: /'
  for f in "" ringkern ringkern-backend ringkern-backend,contract-suite; do
    env "${CENV[@]}" cargo +$NIGHTLY check -p ringline --target $T -Zbuild-std=std,panic_abort ${f:+--features $f} \
      --config "patch.crates-io.linkme-impl.path='$L'" > "$OUT/ringline-check-${f:-plain}.log" 2>&1
    echo "RESULT q4 ringline-check features=${f:-none} rc=$?"
    errs "$OUT/ringline-check-${f:-plain}.log" 10
  done
fi

say DONE
