#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# wg_tcp 一键安装：装依赖、编译、注册 DKMS、写配置、加载、设为开机自动加载。
#
#   bash install.sh [选项]
#   bash <(curl -fsSL https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/install.sh) [选项]
#
# 重复运行即为升级或修改配置。卸载用 uninstall.sh。
set -euo pipefail

REPO=https://github.com/Neet-NXO/WG-TCP-Module
CONF=/etc/modprobe.d/wg_tcp.conf
LOADCONF=/etc/modules-load.d/wg_tcp.conf

usage() {
	cat <<EOF
用法: bash install.sh [选项]

  --ports 端口[,端口]   用户态 WireGuard（wireguard-go 等）的端口；内核 WireGuard 自动识别，不需要
  --polite              与其他流量共用线路时礼让，不抢占带宽
  --set 参数=值         其他模块参数，可重复，见 README
  --no-load             只安装，不立即加载（重启后生效）
  --no-autoload         不设置开机自动加载
  --kernel 版本         为指定内核安装，默认为正在运行的 $(uname -r)
  --ref 分支或标签      在线安装时使用的版本，默认 main
  -h, --help            显示本说明
EOF
}

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m注意:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m错误:\033[0m %s\n' "$*" >&2; exit 1; }

KVER=$(uname -r) LOAD=1 AUTOLOAD=1 REF=main
OPTS=()
need() { [ $# -ge 2 ] && [ -n "$2" ] || die "$1 需要一个值"; }
while [ $# -gt 0 ]; do
	case $1 in
	--ports)
		need "$@"
		[[ $2 =~ ^[0-9]{1,5}(,[0-9]{1,5}){0,15}$ ]] || die "端口格式不对: $2（例: 51820,51821）"
		OPTS+=("ports=$2"); shift ;;
	--polite) OPTS+=("aggressive=0") ;;
	--set)
		need "$@"
		[[ $2 =~ ^[a-z_]+=[A-Za-z0-9,]+$ ]] || die "参数格式不对: $2（例: hold_ms=300）"
		OPTS+=("$2"); shift ;;
	--no-load) LOAD= ;;
	--no-autoload) AUTOLOAD= ;;
	--kernel) need "$@"; KVER=$2; shift ;;
	--ref) need "$@"; REF=$2; shift ;;
	-h | --help) usage; exit ;;
	*) usage >&2; die "不认识的选项: $1" ;;
	esac
	shift
done

# ---- 检查环境 ------------------------------------------------------------------

[ "$(id -u)" = 0 ] || die "请用 root 运行（sudo bash install.sh）"
case $(uname -m) in
x86_64) TARGET=x86_64-unknown-none ;;
aarch64) TARGET=aarch64-unknown-none-softfloat; warn "arm64 只验证过能生成代码，没有实际运行过" ;;
*) die "不支持的架构: $(uname -m)" ;;
esac
IFS=.- read -r MAJ MIN _ <<<"$KVER"
[ "$MAJ" -gt 5 ] || { [ "$MAJ" = 5 ] && [ "$MIN" -ge 15 ]; } || die "需要 5.15 或更新的内核，当前为 $KVER"
if [ -n "$LOAD" ] && command -v systemd-detect-virt >/dev/null && C=$(systemd-detect-virt -c) && [ "$C" != none ]; then
	die "这是 $C 容器，不能加载内核模块，请在宿主机上安装"
fi

TMP=$(mktemp -d)
trap 'rm -rf "${TMP:?}"' EXIT

# ---- 依赖 ------------------------------------------------------------------------

have_headers() { [ -e "/lib/modules/$KVER/build/Makefile" ]; }

say "安装编译依赖"
if command -v apt-get >/dev/null; then
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -q >/dev/null || warn "apt-get update 有错误，继续尝试"
	apt-get install -y -q build-essential dkms kmod python3 curl ca-certificates tar >/dev/null
	have_headers || apt-get install -y -q "linux-headers-$KVER" >/dev/null || true
	# 内核自动升级时头文件也要跟着升级，DKMS 才能重编
	for p in $(dpkg-query -W -f '${Package} ${db:Status-Status}\n' 'linux-image-*' 2>/dev/null |
		sed -n 's/^linux-image-\([a-z][a-z0-9.-]*\) installed$/linux-headers-\1/p' | grep -v dbg); do
		apt-get install -y -q "$p" >/dev/null 2>&1 || warn "没有装上 $p，内核升级后需要手动安装新内核的头文件"
	done
elif command -v dnf >/dev/null; then
	dnf install -y -q gcc make dkms kmod python3 curl tar elfutils-libelf-devel ||
		die "依赖安装失败。RHEL 系需要先启用 EPEL: dnf install epel-release"
	have_headers || dnf install -y -q "kernel-devel-$KVER" || true
elif command -v pacman >/dev/null; then
	pacman -S --needed --noconfirm base-devel dkms kmod python curl tar >/dev/null
else
	warn "不认识的发行版，请自行装好 gcc make dkms python3 curl 和内核头文件"
fi
have_headers || die "没有找到内核 $KVER 的头文件（/lib/modules/$KVER/build）。
    多半是内核升级后还没有重启，先重启再运行；否则请手动安装对应的 linux-headers / kernel-devel 包"
for c in make dkms python3 curl; do command -v $c >/dev/null || die "缺少 $c"; done

# ---- 源码 --------------------------------------------------------------------------

SRC=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo /nonexistent)
if [ ! -f "$SRC/src/shim.c" ]; then
	say "下载源码（$REF）"
	mkdir "$TMP/src"
	curl -fsSL "$REPO/archive/$REF.tar.gz" | tar xz -C "$TMP/src" --strip-components=1 || die "下载失败: $REPO"
	SRC=$TMP/src
fi
cd "$SRC"
VER=$(sed -n 's/^#define WGT_VERSION[[:space:]]*"\(.*\)"/\1/p' src/shim.h)
[ -n "$VER" ] || die "源码不完整: $SRC"

# ---- 编译器 --------------------------------------------------------------------------

# 只在编译这一次用到：没有合适的 rustc 就临时装一个，用完即删
usable() {
	local v
	v=$("$1" --version 2>/dev/null | sed -n 's/^rustc 1\.\([0-9]*\).*/\1/p') && [ -n "$v" ] && [ "$v" -ge 88 ] &&
		[ -d "$("$1" --print target-libdir --target $TARGET 2>/dev/null)" ]
}
export RUSTC=${RUSTC:-rustc}
if ! usable "$RUSTC"; then
	say "下载临时的 Rust 编译器（约 1 GB 磁盘，装完自动删除）"
	export RUSTUP_HOME=$TMP/rustup CARGO_HOME=$TMP/cargo
	curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs -o "$TMP/rustup.sh" || die "无法访问 rustup.rs"
	sh "$TMP/rustup.sh" -y -q --no-modify-path --profile minimal --default-toolchain stable -t $TARGET \
		>"$TMP/rustup.log" 2>&1 || { tail -5 "$TMP/rustup.log" >&2; die "Rust 安装失败"; }
	RUSTC=$("$CARGO_HOME/bin/rustup" which rustc)
	usable "$RUSTC" || die "下载的 Rust 编译器不可用"
fi

# ---- 编译安装 ---------------------------------------------------------------------------

say "编译并安装 wg_tcp $VER（内核 $KVER）"
# 先试编一次，失败时不影响已经装好的版本
if ! make -s module KVER="$KVER" >"$TMP/build.log" 2>&1; then
	tail -20 "$TMP/build.log" >&2
	die "编译失败，以上是日志结尾"
fi
for o in "${OPTS[@]}"; do
	modinfo -F parm src/wg_tcp.ko | grep -q "^${o%%=*}:" || die "模块没有参数 ${o%%=*}，可用的有:
$(modinfo -F parm src/wg_tcp.ko)"
done
# 换掉旧版本
for v in $(dkms status wg-tcp 2>/dev/null | sed -n 's|^wg-tcp[/,] *\([^,: ]*\).*|\1|p' | sort -u); do
	dkms remove -m wg-tcp -v "$v" --all >/dev/null 2>&1 || true
	[ "$v" = "$VER" ] || rm -rf "/usr/src/wg-tcp-${v:?}"
done
if ! make -s dkms-install KVER="$KVER" >"$TMP/build.log" 2>&1; then
	tail -20 "$TMP/build.log" >&2
	tail -20 "/var/lib/dkms/wg-tcp/$VER/build/make.log" 2>/dev/null >&2 || true
	die "安装失败，以上是日志结尾"
fi
modinfo -k "$KVER" wg_tcp >/dev/null 2>&1 || die "安装后找不到模块"

# ---- 配置 ----------------------------------------------------------------------------------

if [ ${#OPTS[@]} -gt 0 ]; then
	{ echo "# 由 install.sh 生成"; echo "options wg_tcp ${OPTS[*]}"; } >"$CONF"
elif [ -f "$CONF" ]; then
	say "沿用已有配置: $(grep ^options "$CONF" || echo 无)"
fi
if [ -n "$AUTOLOAD" ]; then
	mkdir -p "${LOADCONF%/*}"
	echo wg_tcp >"$LOADCONF"
fi

# ---- 加载 -----------------------------------------------------------------------------------

if command -v mokutil >/dev/null && mokutil --sb-state 2>/dev/null | grep -q enabled; then
	warn "已开启 Secure Boot：模块须由已登记的密钥签名。若加载失败，运行 mokutil --import /var/lib/dkms/mok.pub 并重启登记，或关闭 Secure Boot"
fi
if [ -n "$LOAD" ] && [ "$KVER" = "$(uname -r)" ]; then
	if grep -qs '^wg_tcp ' /proc/modules; then
		say "重新加载模块（隧道会中断一两秒）"
		rmmod wg_tcp
	fi
	modprobe wg_tcp || die "加载失败，查看 dmesg | tail"
	[ "$(cat /sys/module/wg_tcp/version)" = "$VER" ] || die "加载的不是刚安装的版本"
	say "已加载 wg_tcp $VER"
else
	say "已安装，尚未加载（重启进入 $KVER 后生效，或运行 modprobe wg_tcp）"
fi

cat <<EOF

完成。WireGuard 照常启动即可，例如: wg-quick up wg0

  - 另一端也要安装同一版本；先装服务端，再装客户端
  - 云安全组和上游防火墙要放行 WireGuard 端口的 TCP；本机防火墙不用改
  - 查看状态: cat /proc/net/wg_tcp    （established 表示已经在走 TCP）
  - 卸载: bash uninstall.sh，两端都要卸载
EOF
