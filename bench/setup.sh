#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Prepare the benchmark environment: a User Mode Linux kernel (runs as an
# ordinary process, supports modules + netns + netem and, crucially, a virtual
# clock) and an iproute2 whose netem understands "seed" (reproducible loss).
set -euo pipefail

HOME_DIR=${WGT_BENCH_HOME:-/opt/kbuild}
KVER=${WGT_BENCH_KVER:-6.18.71}
IPR=${WGT_BENCH_IPROUTE2:-6.18.0}
HERE=$(cd "$(dirname "$0")" && pwd)
KMAJ=v${KVER%%.*}.x
JOBS=$(nproc)

if [ "${1:-}" = "--deps" ]; then
	apt-get update -q
	DEBIAN_FRONTEND=noninteractive apt-get install -y -q build-essential flex bison bc \
		libelf-dev libssl-dev curl xz-utils kmod iproute2 wireguard-tools iperf3 \
		iputils-ping tcpdump nftables python3 pkg-config libmnl-dev
fi

mkdir -p "$HOME_DIR"
cd "$HOME_DIR"
if [ ! -x "linux-$KVER/linux" ]; then
	[ -d "linux-$KVER" ] || {
		curl -fsSO "https://cdn.kernel.org/pub/linux/kernel/$KMAJ/linux-$KVER.tar.xz"
		curl -fsS "https://cdn.kernel.org/pub/linux/kernel/$KMAJ/sha256sums.asc" |
			grep " linux-$KVER.tar.xz\$" | sha256sum -c
		tar xf "linux-$KVER.tar.xz"
	}
	cd "linux-$KVER"
	# Let the emulated links wake up every 20 us, like a network card with
	# interrupt moderation, and not for every packet: 10 Gbit/s would take ages.
	grep -q WGT_BENCH net/sched/sch_api.c ||
		sed -i '/^void qdisc_watchdog_schedule_range_ns/,/^}/s|^\tif (hrtimer_is_queued(&wd->timer)) {|\texpires = roundup_u64(expires, 20000);	/* WGT_BENCH: like interrupt moderation */\n&|' \
			net/sched/sch_api.c
	grep -q WGT_BENCH net/sched/sch_api.c
	make -s ARCH=um defconfig
	./scripts/kconfig/merge_config.sh -m .config "$HERE/uml.config" >/dev/null
	make -s ARCH=um olddefconfig
	make -s ARCH=um -j"$JOBS" linux modules
	cd ..
fi
if [ ! -x "iproute2-$IPR/tc/tc" ]; then
	[ -d "iproute2-$IPR" ] || {
		curl -fsSO "https://cdn.kernel.org/pub/linux/utils/net/iproute2/iproute2-$IPR.tar.xz"
		tar xf "iproute2-$IPR.tar.xz"
	}
	(cd "iproute2-$IPR" && ./configure >/dev/null && make -s -j"$JOBS" >/dev/null)
fi
make -s -C "$HERE/tools"
echo "bench environment ready in $HOME_DIR (linux-$KVER UML, iproute2-$IPR)"
