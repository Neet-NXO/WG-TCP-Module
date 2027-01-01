#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# init(1) of the benchmark guest. wgt_case=<json> comes from the kernel cmdline.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C HOME=/root
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs tmpfs /run
mount -t debugfs none /sys/kernel/debug 2>/dev/null
for a in $(cat /proc/cmdline); do
	case $a in wgt_case=*) CASE=${a#wgt_case=} ;; wgt_dir=*) DIR=${a#wgt_dir=} ;;
	wgt_script=*) SCRIPT=${a#wgt_script=} ;; esac
done
python3 "${SCRIPT:-$DIR/guest.py}" "$CASE" >"${CASE%.json}.log" 2>&1
echo $? >"${CASE%.json}.rc"
dmesg >"${CASE%.json}.dmesg"
sync
echo o >/proc/sysrq-trigger
sleep 5
