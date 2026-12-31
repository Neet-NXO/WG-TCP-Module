#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
# init of the test machines, see vm.sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
for a in $(cat /proc/cmdline); do case $a in role=*|loss=*|delay=*|opts=*|trace=*) eval "$a" ;; esac; done
opts=$(echo "$opts" | sed "s/,/ /g")
say() { echo "@$*"; }
for m in virtio_pci virtio_net wireguard sch_netem; do modprobe $m 2>/dev/null; done
for i in $(seq 20); do [ -e /sys/class/net/eth0 ] && break; sleep 0.5; done
SPRIV=GGH1cuFvbhYGOmBv4XZ1tTd4T5CtUKzqkQkwmyq0Q2E=
CPRIV=OB8L4Fxvg5zYSZlfHyQk1iVXgqGQrF8jVd5yQmF8PV8=
if [ $role = server ]; then me=1 ; priv=$SPRIV; peer=$(echo $CPRIV | wg pubkey); else me=2; priv=$CPRIV; peer=$(echo $SPRIV | wg pubkey); fi
/usr/bin/ip link set lo up
/usr/bin/ip addr add 192.168.7.$me/24 dev eth0; /usr/bin/ip link set eth0 up

insmod /wg_tcp.ko $opts || { say "RESULT insmod failed"; poweroff -f; }

# from here on: plain WireGuard configuration, nothing knows about the module
/usr/bin/ip link add wg0 type wireguard
echo $priv > /run/key
if [ $role = server ]; then
	wg set wg0 listen-port 51820 private-key /run/key peer $peer allowed-ips 10.9.0.2/32
else
	wg set wg0 private-key /run/key peer $peer allowed-ips 10.9.0.0/24 endpoint 192.168.7.1:51820 persistent-keepalive 25
fi
/usr/bin/ip addr add 10.9.0.$me/24 dev wg0; /usr/bin/ip link set wg0 mtu 1420 up
/usr/sbin/tc qdisc add dev eth0 root netem delay ${delay}ms loss ${loss}% limit 20000

if [ $role = server ]; then
	while true; do /usr/bin/iperf3 -s -1 2>&1 | tail -3; done
fi

say "client $(uname -r), $(grep -c ^processor /proc/cpuinfo) cpus, loss $loss% each way, rtt $((2 * delay)) ms"
sleep 3
ok=
for i in $(seq 60); do ping -c1 -W1 10.9.0.1 >/dev/null 2>&1 && { ok=1; break; }; done
[ $ok ] || { say "RESULT tunnel did not come up"; cat /proc/net/wg_tcp; dmesg | tail -20; poweroff -f; }
say "tunnel up after $i attempts"
say "ping: $(ping -c 200 -i 0.05 10.9.0.1 | tail -2 | tr '\n' ' ')"
for dir in "" -R; do
	[ "$trace" ] && (for i in $(seq 60); do echo "$(cut -d' ' -f1 /proc/uptime) $(grep path /proc/net/wg_tcp) $(grep tx: /proc/net/wg_tcp) $(ss -tinHO state established dport = :5201 | tail -1 | grep -oE "(rtt|cwnd|ssthresh|retrans|reordering|reord_seen|bytes_retrans|dsack_dups):[^ ]*" | tr '\n' ' ')" >> /run/trace; sleep 0.2; done) &
	/usr/bin/iperf3 -c 10.9.0.1 -t 12 -i 0 $dir >/run/out 2>&1; say "tcp ${dir:-up}: $(grep -E 'receiver|error' /run/out | tr '\n' ' ') (exit $?)"
	sleep 1
done
[ "$trace" ] && while read -r l; do say "T $l"; done < /run/trace
cat /proc/net/wg_tcp | while read -r l; do say "$l"; done
case $opts in *enabled=0*) say "RESULT ok"; poweroff -f ;; esac
grep -q established /proc/net/wg_tcp || { say "RESULT flow not established"; poweroff -f; }
# lifecycle: unload while running, tunnel falls back to UDP only if the peer unloads as well
rmmod wg_tcp && say "unload ok"
insmod /wg_tcp.ko $opts
ok=
for i in $(seq 30); do ping -c1 -W1 10.9.0.1 >/dev/null 2>&1 && { ok=1; break; }; done
[ $ok ] || { say "RESULT no recovery after reload"; cat /proc/net/wg_tcp; poweroff -f; }
say "reload ok, back after $i attempts"
# stress: many flows both ways while the module comes and goes
for round in 1 2 3; do
	/usr/bin/iperf3 -c 10.9.0.1 -t 20 -P 4 --bidir >/dev/null 2>&1 &
	sleep 6
	rmmod wg_tcp; sleep 0.$round; insmod /wg_tcp.ko $opts
	sleep 3
	kill %1 2>/dev/null; wait
	ok=
	for i in $(seq 30); do ping -c1 -W1 10.9.0.1 >/dev/null 2>&1 && { ok=1; break; }; done
	[ $ok ] || { say "RESULT no recovery in stress round $round"; cat /proc/net/wg_tcp; poweroff -f; }
	say "stress round $round: back after $i attempts"
done
dmesg | grep -E "BUG|WARNING:|Oops|KASAN|suspicious|possible (circular|recursive|irq)|inconsistent lock" | head | while read -r l; do say "KERNEL $l"; bad=1; done
dmesg | grep -qE "BUG|WARNING:|Oops|KASAN|suspicious RCU|possible (circular|recursive|irq)|inconsistent lock" && { say "RESULT kernel complained"; dmesg | tail -80; poweroff -f; }
dmesg | grep -iE "wg_tcp" | while read -r l; do say "$l"; done
say "RESULT ok"
poweroff -f
