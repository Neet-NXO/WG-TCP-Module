#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Out-of-tree build into src/build-<tag>: build.sh <tag> <kdir> [make args]
# Without arguments: the UML benchmark kernel.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
TAG=${1:-uml}
KDIR=${2:-${WGT_BENCH_HOME:-/opt/kbuild}/linux-${WGT_BENCH_KVER:-6.18.71}}
shift 2 2>/dev/null || shift $#
case $TAG in uml*) set -- ARCH=um "$@" ;; esac
B=$HERE/../src/build-$TAG
mkdir -p "$B"
for f in "$HERE"/../src/*.[ch] "$HERE"/../src/Makefile; do
	cmp -s "$f" "$B/${f##*/}" || cp "$f" "$B/"
done
make -s -C "$KDIR" M="$(cd "$B" && pwd)" "$@" modules
