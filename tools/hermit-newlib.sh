#!/usr/bin/env bash
# Fetch newlib for x86_64-unknown-hermit (its headers and libc.a) into DIR and
# print the environment that builds aws-lc-sys for that target:
#
#     env=$(tools/hermit-newlib.sh DIR) && eval "$env"
#     tools/hermit-newlib.sh DIR --github-env >> "$GITHUB_ENV"
#
# newlib comes from Hermit's C toolchain image, ghcr.io/hermit-os/hermit-gcc.
# Only the one public layer that holds /opt/hermit is fetched, anonymously and
# by its digest, and checked against that digest. From it only
# opt/hermit/x86_64-hermit/include and opt/hermit/x86_64-hermit/lib/libc.a
# are extracted, into DIR/include and DIR/lib/libc.a. DIR/.layer records the
# digest; a DIR that already holds this digest's files is used as it is.
# Otherwise the script replaces what DIR holds, so DIR must be missing, empty
# or made by an earlier run, which leaves DIR/.hermit-newlib.
#
# It prints `export NAME='value'` lines for a shell, or NAME=value lines
# with --github-env:
# - CC_x86_64_unknown_hermit and AR_x86_64_unknown_hermit: clang and
#   llvm-ar, from HERMIT_CLANG and HERMIT_AR, else plain clang and llvm-ar on
#   PATH, else the highest versioned clang-N and llvm-ar-N on PATH.
# - CFLAGS_x86_64_unknown_hermit:
#   -nostdlibinc -isystem DIR/include compiles against newlib's headers and
#   not the host's; -D__hermit__ because clang's Hermit target does not
#   predefine it, and only under it newlib selects Hermit's pthread types
#   and declares pthread_rwlock_t at all;
#   -DOPENSSL_NO_SOCK and -DOPENSSL_NO_TTY leave out AWS-LC's socket BIO and
#   console code, which do not compile against newlib's headers;
#   -DAWSLC_PLATFORM_DOES_NOT_FORK tells AWS-LC the platform has no fork(),
#   without which it reseeds its random generator on every draw.
# Linking an image also needs `-L native=DIR/lib` for libc.a; the script does
# not print it, since CI only compiles.
set -euo pipefail

dir=${1:?usage: hermit-newlib.sh DIR [--github-env]}
format=shell
case ${2:-} in
"") ;;
--github-env) format=github ;;
*)
	echo "hermit-newlib.sh: unknown option $2" >&2
	exit 1
	;;
esac

pick() { # VAR NAME: $VAR, else NAME or the highest NAME-<version> on PATH
	local v=${!1:-}
	if [ -n "$v" ]; then
		echo "$v"
		return
	fi
	if command -v "$2" >/dev/null; then
		command -v "$2"
		return
	fi
	compgen -c "$2-" | grep -E "^$2-[0-9]+$" | sort -V | tail -1 || true
}
cc=$(pick HERMIT_CLANG clang)
ar=$(pick HERMIT_AR llvm-ar)
if [ -z "$cc" ] || [ -z "$ar" ]; then
	echo "hermit-newlib.sh: no clang or llvm-ar (set HERMIT_CLANG and HERMIT_AR)" >&2
	exit 1
fi

mkdir -p -- "$dir"
dir=$(CDPATH='' cd -- "$dir" && pwd)
case $dir in
*[[:space:]\'\"]*)
	echo "hermit-newlib.sh: the path $dir must not contain whitespace or quotes" >&2
	exit 1
	;;
esac
if [ ! -e "$dir/.hermit-newlib" ]; then
	held=$(ls -A "$dir")
	if [ -n "$held" ]; then
		echo "hermit-newlib.sh: $dir is not empty and was not made by this script" >&2
		exit 1
	fi
	touch "$dir/.hermit-newlib"
fi

repo=hermit-os/hermit-gcc
layer=sha256:eb8b240893cdfce41dd62a7b8414a4b0d86d01d2de9e13bb0c76098ebc8632af

if [ "$(cat "$dir/.layer" 2>/dev/null)" != "$layer" ] || [ ! -f "$dir/lib/libc.a" ] ||
	[ ! -f "$dir/include/pthread.h" ]; then
	rm -rf "$dir/tmp" "$dir/.layer"
	mkdir -p "$dir/lib" "$dir/tmp"
	token=$(curl -fsS --retry 3 --retry-all-errors --connect-timeout 20 --max-time 300 "https://ghcr.io/token?scope=repository:$repo:pull&service=ghcr.io" |
		python3 -I -c 'import json, sys; print(json.load(sys.stdin)["token"])')
	curl -fsSL --retry 3 --retry-all-errors --connect-timeout 20 --max-time 600 -H "Authorization: Bearer $token" -o "$dir/tmp/layer.tgz" \
		"https://ghcr.io/v2/$repo/blobs/$layer"
	got=sha256:$( (sha256sum "$dir/tmp/layer.tgz" 2>/dev/null || shasum -a 256 "$dir/tmp/layer.tgz") | cut -d' ' -f1)
	if [ "$got" != "$layer" ]; then
		echo "hermit-newlib.sh: the layer is $got, not $layer" >&2
		exit 1
	fi
	tar -xzf "$dir/tmp/layer.tgz" -C "$dir/tmp" \
		opt/hermit/x86_64-hermit/include opt/hermit/x86_64-hermit/lib/libc.a
	rm -rf "$dir/include"
	mv "$dir/tmp/opt/hermit/x86_64-hermit/include" "$dir/include"
	mv "$dir/tmp/opt/hermit/x86_64-hermit/lib/libc.a" "$dir/lib/libc.a"
	rm -rf "$dir/tmp"
	echo "$layer" >"$dir/.layer"
fi

put() { # NAME VALUE
	if [ "$format" = github ]; then
		echo "$1=$2"
	else
		echo "export $1='$2'"
	fi
}
put CC_x86_64_unknown_hermit "$cc"
put AR_x86_64_unknown_hermit "$ar"
put CFLAGS_x86_64_unknown_hermit "-nostdlibinc -isystem $dir/include -D__hermit__ -DOPENSSL_NO_SOCK -DOPENSSL_NO_TTY -DAWSLC_PLATFORM_DOES_NOT_FORK"
