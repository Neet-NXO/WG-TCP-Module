#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# wg_tcp 一键卸载：停用模块，删除 DKMS 注册、源码副本和 install.sh 写的配置。
# 不动 WireGuard 本身和它的配置，也不删除编译依赖（gcc、dkms 等）。
#
#   bash /usr/src/wg-tcp-*/uninstall.sh        安装时已存了一份，不需要联网
#   海外: bash <(curl -fsSL https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/uninstall.sh)
#   国内: bash <(curl -fsSL https://gh-proxy.com/https://raw.githubusercontent.com/Neet-NXO/WG-TCP-Module/main/uninstall.sh)
{	# 整段读完才执行：脚本自己也在要删除的目录里
set -euo pipefail

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m注意:\033[0m %s\n' "$*" >&2; }

[ "$(id -u)" = 0 ] || { echo "请用 root 运行（sudo bash uninstall.sh）" >&2; exit 1; }
[ $# = 0 ] || { echo "用法: bash uninstall.sh" >&2; exit 1; }

# 先取消自动加载，即使后面某一步失败，重启后也不会再加载
rm -f /etc/modules-load.d/wg_tcp.conf /etc/modprobe.d/wg_tcp.conf

LEFT=
if grep -qs '^wg_tcp ' /proc/modules; then
	say "停用模块，WireGuard 恢复为 UDP"
	rmmod wg_tcp || { LEFT=1; warn "模块正在使用，暂时无法停用，重启后失效"; }
fi

if command -v dkms >/dev/null; then
	for v in $(dkms status wg-tcp 2>/dev/null | sed -n 's|^wg-tcp[/,] *\([^,: ]*\).*|\1|p' | sort -u); do
		say "移除 wg_tcp $v"
		dkms remove -m wg-tcp -v "$v" --all >/dev/null || warn "dkms remove 报错: $v"
	done
fi
for d in /usr/src/wg-tcp-[0-9]*; do
	[ -f "$d/src/shim.h" ] || [ -f "$d/src/wg_tcp.h" ] || continue	# 只删自己的目录
	rm -rf "${d:?}"
done

# 用 make install（不经 DKMS）装过的
find /lib/modules -name 'wg_tcp.ko*' -path '*/updates/*' -delete 2>/dev/null || true
depmod -a 2>/dev/null || true

say "卸载完成${LEFT:+（重启后生效）}"
warn "另一端也要卸载：只有发起连接的一端装着模块时，新建的隧道连不上"
exit
}
