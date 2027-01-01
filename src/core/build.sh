#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Compile the Rust core to assembly for Kbuild: build.sh <output.S> [x86|arm64]
#
# Going through assembly keeps the kernel build in charge of everything that
# depends on the kernel: module format, ORC tables, return thunks, signing. And
# a kernel update needs no Rust compiler, only the .S file. The kernel's own
# Rust support is neither needed nor used.
set -euo pipefail
OUT=$1
ARCH=${2:-$(uname -m)}
HERE=$(cd "$(dirname "$0")" && pwd)
RUSTC=${RUSTC:-rustc}

case $ARCH in
x86 | x86_64 | um) TARGET=x86_64-unknown-none ;;
arm64 | aarch64) TARGET=aarch64-unknown-none-softfloat ;;
*) echo "wg_tcp: no Rust target for architecture $ARCH" >&2; exit 1 ;;
esac

command -v "$RUSTC" >/dev/null || {
	if [ -s "$OUT" ]; then	# packaged sources bring it along
		touch "$OUT"
		exit 0
	fi
	echo "wg_tcp: rustc (1.88 or newer) is needed to build from source, see https://rustup.rs" >&2
	exit 1
}
"$RUSTC" --print target-libdir --target $TARGET | xargs test -d || {
	echo "wg_tcp: missing Rust target, run: rustup target add $TARGET" >&2
	exit 1
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
FLAGS=(-C opt-level=2 -C codegen-units=1 -C lto=fat -C panic=abort -C overflow-checks=off
	-C debug-assertions=off -C force-frame-pointers=yes -C llvm-args=--min-jump-table-entries=1000000
	-C relro-level=off
	--remap-path-prefix "$HERE=wg_tcp")	# same output wherever it is built
if [ $TARGET = x86_64-unknown-none ]; then
	FLAGS+=(-C no-redzone=yes -C relocation-model=pic)
else
	FLAGS+=(-C relocation-model=static)
fi
"$RUSTC" --edition 2021 --crate-name wgt_core --crate-type staticlib --target $TARGET \
	`# the archive itself is not needed, but without it there is no LTO` \
	--emit "asm=$TMP/core.s,link=$TMP/core.a" "${FLAGS[@]}" "$HERE/src/lib.rs"

python3 "$HERE/kasm.py" "$TMP/core.s" "$TMP/core.S" $TARGET
mv "$TMP/core.S" "$OUT"
