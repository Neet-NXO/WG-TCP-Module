#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Two real machines (QEMU, no KVM needed) with stock distribution kernels, one
# WireGuard tunnel, wg_tcp loaded on both ends.
#
#   tests/vm.sh <kver-server> <kver-client> [loss%] [delay-ms] [module parameters]
#
# Kernels are looked up as $ROOT/boot/vmlinuz-<kver>, $ROOT/lib/modules/<kver>;
# the module as src/build-<kver without -generic>/wg_tcp.ko.
set -euo pipefail
KS=$1 KC=$2 LOSS=${3:-3} DELAY=${4:-20} OPTS=${5:-}
ROOT=${WGT_VM_ROOT:-/opt/kbuild/ubuntu}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WGT_VM_WORK:-$(mktemp -d)}
PORT=$((20000 + RANDOM % 20000))
mkdir -p "$WORK"

mkinitrd() {	# kver outfile
	local d=$WORK/root-$1 m
	rm -rf "$d"
	mkdir -p "$d"/{bin,sbin,proc,sys,dev,run,tmp,etc,lib,lib64,usr/lib,usr/bin,usr/sbin}
	cp /bin/busybox "$d/bin/busybox"
	for b in $(which ss ip wg iperf3 ping tc kmod nft ethtool); do
		b=$(readlink -f "$b")
		install -D "$b" "$d/$b"
		ldd "$b" 2>/dev/null | grep -oE '/[^ ]+' | while read -r l; do install -D "$(readlink -f "$l")" "$d/$l"; done
	done
	install -D "$(readlink -f "$(gcc -print-file-name=libgcc_s.so.1)")" "$d/lib/x86_64-linux-gnu/libgcc_s.so.1"
	for l in sh mount sleep cat grep echo date sed awk head tail wc seq poweroff mkdir dmesg sysctl kill nc; do ln -sf busybox "$d/bin/$l"; done
	ln -sf /usr/bin/kmod "$d/sbin/modprobe"; ln -sf /usr/bin/kmod "$d/sbin/insmod"; ln -sf /usr/bin/kmod "$d/sbin/rmmod"
	for m in virtio_net virtio_pci wireguard sch_netem veth nf_tables nft_ct nf_conntrack nft_counter; do
		modprobe -d "$ROOT" -S "$1" --show-depends "$m" 2>/dev/null | awk '/^insmod/{print $2}' || true
	done | sort -u | while read -r f; do
		install -D "$f" "$d/lib/modules/$1/${f#*"/lib/modules/$1/"}"
	done
	mkdir -p "$d/lib/modules/$1"
	cp "$ROOT/lib/modules/$1"/modules.{order,builtin,builtin.modinfo} "$d/lib/modules/$1/" 2>/dev/null || true
	depmod -b "$d" "$1"
	cp "$HERE/../src/build-${1%-generic}/wg_tcp.ko" "$d/wg_tcp.ko"
	cp "$HERE/vm-init.sh" "$d/init"
	chmod +x "$d/init"
	(cd "$d" && find . | cpio -o -H newc --quiet | gzip -1) >"$2"
}

boot() {	# role kver netdev
	local kernel=$ROOT/boot/vmlinuz-$2
	timeout "${WGT_VM_TIMEOUT:-420}" qemu-system-x86_64 -machine q35 -accel tcg,thread=multi -cpu max -smp "${WGT_VM_CPUS:-2}" -m 1024 \
		-nographic -no-reboot -kernel "$kernel" -initrd "$WORK/initrd-$2" \
		-append "console=ttyS0 quiet panic=-1 oops=panic role=$1 loss=$LOSS delay=$DELAY opts=${OPTS// /,} trace=${WGT_VM_TRACE:-} mitigations=off" \
		-netdev "$3" -device "virtio-net-pci,netdev=n0,mac=52:54:00:00:00:0$([ "$1" = server ] && echo 1 || echo 2)" \
		>"$WORK/$1.log" 2>&1 </dev/null
}

modprobe -d "$ROOT" -S "$KS" --show-depends wireguard >/dev/null 2>&1 || depmod -b "$ROOT" "$KS" || true
modprobe -d "$ROOT" -S "$KC" --show-depends wireguard >/dev/null 2>&1 || depmod -b "$ROOT" "$KC" || true
mkinitrd "$KS" "$WORK/initrd-$KS"
[ "$KS" = "$KC" ] || mkinitrd "$KC" "$WORK/initrd-$KC"
boot server "$KS" "socket,id=n0,listen=127.0.0.1:$PORT" &
sleep 1
boot client "$KC" "socket,id=n0,connect=127.0.0.1:$PORT" || true
kill %1 2>/dev/null || true
wait 2>/dev/null || true
grep -aE "^@" "$WORK/client.log" | sed 's/^@//'
grep -aE "BUG|WARNING:|Oops|RIP:|Call Trace|KASAN:|suspicious RCU|possible circular|inconsistent lock" "$WORK"/{client,server}.log && { echo "FAIL: kernel complaints, see $WORK"; exit 1; }
grep -qa "^@RESULT ok" "$WORK/client.log" || { echo "FAIL, logs in $WORK"; tail -30 "$WORK/client.log"; exit 1; }
