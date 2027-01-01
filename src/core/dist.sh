#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Make the archive that install.sh downloads: the sources plus the Rust part as
# assembly, so that users need no Rust compiler. Its checksum goes into
# install.sh, which makes it irrelevant where the archive comes from. The same
# sources and compiler always give the same archive.
set -euo pipefail
cd "$(dirname "$0")/../.."
VER=$(sed -n 's/^#define WGT_VERSION[[:space:]]*"\(.*\)"/\1/p' src/shim.h)
W=build/dist
mkdir -p $W/prebuilt dist
for a in x86_64 aarch64; do src/core/build.sh "$W/prebuilt/core-$a.S" $a; done

tar c --sort=name --mtime='2026-01-01 UTC' --owner=0 --group=0 --numeric-owner --mode=a+rX,u+w,go-w \
	--transform='s|^|wg-tcp/|' \
	LICENSE Makefile dkms.conf.in uninstall.sh src/Makefile src/Kbuild src/*.c src/*.h \
	src/core/Cargo.toml src/core/*.sh src/core/*.py src/core/src/*.rs \
	-C $W prebuilt/core-x86_64.S prebuilt/core-aarch64.S | gzip -9n >$W/archive.tar.gz

SUM=$(sha256sum <$W/archive.tar.gz | cut -d' ' -f1)
OUT=dist/wg-tcp-$VER-${SUM:0:8}.tar.gz
cp $W/archive.tar.gz "$OUT"
sed -i "0,/^VER=/s/^VER=.*/VER=$VER/; 0,/^SHA256=/s/^SHA256=.*/SHA256=$SUM/" install.sh
echo "$OUT $(stat -c %s "$OUT") bytes, checksum written to install.sh"
