#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# wg_tcp 一键安装：装依赖、编译、注册 DKMS、写配置、加载、设为开机自动加载。
#
#   海外: bash <(curl -fsSL https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/install.sh) [选项]
#   国内: bash <(curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/install.sh) --cn [选项]
#
# 重复运行即为升级或修改配置。卸载用 uninstall.sh。
{	# 整段读完才执行：下载不完整时什么都不做
set -euo pipefail

# 安装包含源码和已编成汇编的 Rust 部分，不需要 Rust 编译器。由 make dist 生成并填入校验值，
# 所以从哪里下载都一样：内容不对就不会用。
VER=0.2.0
SHA256=9c8a51a9ceb7657b607818254c25dd7dce466c20435a0b0ec71c669822bbb0e9
P=Neet-NXO/WG-TCP-Module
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
  --cn                  国内网络：只从加速站下载安装包。不加时先试 GitHub，不通再换加速站
  -h, --help            显示本说明
EOF
}

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m注意:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31m错误:\033[0m %s\n' "$*" >&2; exit 1; }

KVER=$(uname -r) LOAD=1 AUTOLOAD=1 CN=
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
	--cn) CN=1 ;;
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

# 软件源只留最新的几个内核，一段时间没升级的机器就装不上正在运行的内核的头文件。
# 这时装上最新的内核，模块也直接为它安装，重启一次即可。
REBOOT=
new_kernel() {
	local k f new
	# 内核的种类，例如 cloud-amd64、generic。只升级同一种；XanMod 等第三方内核没有这样的包，不会被换掉
	f=$(sed -E 's/^[0-9.]+(\+[^-]*)?-([0-9]+-)?//' <<<"$KVER")
	k=$(dpkg-query -W -f '${Package} ${db:Status-Status}\n' 'linux-image-*' 2>/dev/null |
		sed -n 's/^linux-image-\([a-z][a-z0-9.-]*\) installed$/\1/p' | grep -E "^$f(-hwe.*)?$" | head -1) || true
	k=${k:-$f}
	apt-cache show "linux-image-$k" "linux-headers-$k" >/dev/null 2>&1 || return 0
	say "软件源里已经没有当前内核 $KVER 的头文件，安装最新的内核和头文件"
	apt-get install -y -q "linux-image-$k" "linux-headers-$k" >"$TMP/kernel.log" 2>&1 ||
		{ tail -15 "$TMP/kernel.log" >&2; die "内核升级失败，以上是日志结尾"; }
	new=$(dpkg-query -W -f '${Depends}' "linux-image-$k" | grep -oE 'linux-image-[0-9][^ ,|]*' | head -1) || true
	new=${new#linux-image-}
	[ -n "$new" ] && [ -e "/boot/vmlinuz-$new" ] || die "新内核没有装好，请检查 apt-get install linux-image-$k"
	KVER=$new REBOOT=1
}

say "安装编译依赖"
if command -v apt-get >/dev/null; then
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -q >/dev/null || warn "apt-get update 有错误，继续尝试"
	apt-get install -y -q build-essential dkms kmod curl ca-certificates tar >/dev/null
	have_headers || apt-get install -y -q "linux-headers-$KVER" >/dev/null 2>&1 || true
	have_headers || [ "$KVER" != "$(uname -r)" ] || new_kernel
	# 内核自动升级时头文件也要跟着升级，DKMS 才能重编
	for p in $(dpkg-query -W -f '${Package} ${db:Status-Status}\n' 'linux-image-*' 2>/dev/null |
		sed -n 's/^linux-image-\([a-z][a-z0-9.-]*\) installed$/linux-headers-\1/p' | grep -v dbg); do
		apt-get install -y -q "$p" >/dev/null 2>&1 || warn "没有装上 $p，内核升级后需要手动安装新内核的头文件"
	done
elif command -v dnf >/dev/null; then
	dnf install -y -q gcc make dkms kmod curl tar elfutils-libelf-devel ||
		die "依赖安装失败。RHEL 系需要先启用 EPEL: dnf install epel-release"
	have_headers || dnf install -y -q "kernel-devel-$KVER" || true
elif command -v pacman >/dev/null; then
	pacman -S --needed --noconfirm base-devel dkms kmod curl tar >/dev/null
else
	warn "不认识的发行版，请自行装好 gcc make dkms curl 和内核头文件"
fi
have_headers || die "没有找到内核 $KVER 的头文件（/lib/modules/$KVER/build）。
    请手动安装对应的 linux-headers / kernel-devel 包；如果源里没有这个版本，先升级内核并重启，再运行本脚本"
for c in make dkms curl; do command -v $c >/dev/null || die "缺少 $c"; done

# 模块要用和内核同一种编译器。XanMod 等内核是用 clang 编译的
if grep -qs '^CONFIG_CC_IS_CLANG=y' "/lib/modules/$KVER/build/.config" "/lib/modules/$KVER/build/include/config/auto.conf"; then
	have_clang() {
		local c
		for c in clang ld.lld llvm-ar llvm-nm llvm-objcopy llvm-strip; do command -v $c >/dev/null || return 1; done
	}
	if ! have_clang; then
		say "内核 $KVER 是用 clang 编译的，安装 clang（下载约 80 MB）"
		if command -v apt-get >/dev/null; then
			apt-get install -y -q --no-install-recommends clang lld llvm >/dev/null || true
		elif command -v dnf >/dev/null; then
			dnf install -y -q clang lld llvm || true
		elif command -v pacman >/dev/null; then
			pacman -S --needed --noconfirm clang lld llvm >/dev/null || true
		fi
		have_clang || die "没有装上 clang，请手动安装 clang、lld、llvm 三个软件包"
	fi
fi

# ---- 取得源码 ------------------------------------------------------------------------

good() { [ "$(sha256sum <"$1" | cut -d' ' -f1)" = "$SHA256" ]; }

download() {	# 存到 $1
	local f=dist/wg-tcp-$VER-${SHA256:0:8}.tar.gz u
	local raw=https://raw.githubusercontent.com/$P/main/$f
	local urls=("https://gh-proxy.com/$raw" "https://ghproxy.net/$raw"
		"https://cdn.jsdmirror.com/gh/$P@main/$f" "https://fastly.jsdelivr.net/gh/$P@main/$f")
	[ -n "$CN" ] || urls=("$raw" "${urls[@]}")
	for u in "${urls[@]}"; do
		say "下载 wg_tcp $VER: $(cut -d/ -f3 <<<"$u")"
		# 国内连 GitHub 常常是连得上但没有数据，所以也限制最低速度
		curl -fsSL --connect-timeout 6 --speed-limit 5000 --speed-time 6 --max-time 90 "$u" -o "$1" 2>/dev/null ||
			{ warn "连不上或太慢，换下一个地址"; continue; }
		good "$1" && return
		warn "内容与校验值不符，已丢弃: $u"
	done
	return 1
}

rust_ok() {
	local v
	v=$("${RUSTC:-rustc}" --version 2>/dev/null | sed -n 's/^rustc 1\.\([0-9]*\).*/\1/p') && [ "${v:-0}" -ge 88 ] &&
		[ -d "$("${RUSTC:-rustc}" --print target-libdir --target $TARGET 2>/dev/null)" ]
}

SRC=$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo /nonexistent)
if [ -f "$SRC/src/shim.c" ] && rust_ok; then
	say "使用本地源码: $SRC"
else
	if [ -f "$SRC/dist/wg-tcp-$VER-${SHA256:0:8}.tar.gz" ]; then	# 克隆下来的仓库里就有
		cp "$SRC/dist/wg-tcp-$VER-${SHA256:0:8}.tar.gz" "$TMP/a.tar.gz"
		good "$TMP/a.tar.gz" || die "安装包已损坏，请重新下载"
		say "没有 Rust 编译器，使用仓库自带的安装包（不含对源码的本地修改）"
	else
		download "$TMP/a.tar.gz" || die "所有下载地址都连不上。可以在别的机器上下载整个仓库，传过来后运行其中的 install.sh"
	fi
	tar xzf "$TMP/a.tar.gz" -C "$TMP"
	SRC=$TMP/wg-tcp
	cp "$SRC/prebuilt/core-$(uname -m).S" "$SRC/src/core.S"
fi
cd "$SRC"
VER=$(sed -n 's/^#define WGT_VERSION[[:space:]]*"\(.*\)"/\1/p' src/shim.h)
[ -n "$VER" ] || die "源码不完整: $SRC"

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
elif [ -n "$REBOOT" ]; then
	say "已为新内核 $KVER 装好，重启后生效"
else
	say "已安装，尚未加载（重启进入 $KVER 后生效，或运行 modprobe wg_tcp）"
fi

cat <<EOF

完成。${REBOOT:+重启后 }WireGuard 照常启动即可，例如: wg-quick up wg0

  - 另一端也要安装同一版本；先装服务端，再装客户端
  - 云安全组和上游防火墙要放行 WireGuard 端口的 TCP；本机防火墙不用改
  - 查看状态: cat /proc/net/wg_tcp    （established 表示已经在走 TCP）
  - 卸载: bash /usr/src/wg-tcp-$VER/uninstall.sh，两端都要卸载
EOF
if [ -n "$REBOOT" ]; then
	echo
	A=
	[ ! -t 0 ] || read -rp "需要重启进入新内核 $KVER 才能生效，现在重启吗？服务器会断开一两分钟 [y/N] " A || true
	case $A in
	[yY]*) say "正在重启"; reboot ;;
	*) warn "还没有生效，方便时运行 reboot 重启。不用再运行本脚本" ;;
	esac
fi
exit
}
