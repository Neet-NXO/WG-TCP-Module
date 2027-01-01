#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Out-of-tree build into build/<tag>: build.sh <tag> <kdir> [make args]
# Without arguments: the UML benchmark kernel.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
TAG=${1:-uml}
KDIR=${2:-${WGT_BENCH_HOME:-/opt/kbuild}/linux-${WGT_BENCH_KVER:-6.18.71}}
shift 2 2>/dev/null || shift $#
case $TAG in uml*) set -- ARCH=um "$@" ;; esac
B=$HERE/../build/$TAG
mkdir -p "$B"
rm -f "$B/Makefile"
make -s -C "$HERE/../src" core.S
for f in "$HERE"/../src/*.[chS] "$HERE"/../src/Kbuild; do
	cmp -s "$f" "$B/${f##*/}" || cp "$f" "$B/"
done
make -s -C "$KDIR" M="$(cd "$B" && pwd)" "$@" modules
