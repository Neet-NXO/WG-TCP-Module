#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Run the functional tests in UML guests.

  tests/run.py [--debug | --smp] [--jobs N] [test ...]

--debug uses a kernel with KASAN, lockdep, debug objects and kmemleak
(linux-<version>-debug, see bench/uml-debug.config).
--smp runs an x86 kernel with KASAN, lockdep and preemption on 4 emulated CPUs in
QEMU ($WGT_BENCH_HOME/x86/linux-<version>, see bench/x86-debug.config).
"""
import argparse, concurrent.futures as cf, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.join(HERE, "..", "bench")
sys.path.insert(0, BENCH)
import bench  # noqa: E402


def run(names, a, work, idx):
    kdir = bench.HOME + "/x86/" + os.path.basename(bench.KDIR) if a.smp else bench.KDIR + ("-debug" if a.debug else "")
    mod = os.path.join(HERE, "..", "build", "smp" if a.smp else "dbg" if a.debug else "uml", "wg_tcp.ko")
    old = os.path.join(HERE, "..", "build", "uml-" + kdir.rsplit("linux-", 1)[1], "wg_tcp.ko")
    if os.path.exists(old):     # another kernel chosen with WGT_BENCH_KVER
        mod = old
    path = f"{work}/t{idx}.json"
    json.dump(dict(kdir=kdir, tc=bench.TC, module=os.path.abspath(mod), only=names, out=path + ".out",
                   probe=os.path.abspath(BENCH + "/tools/owdprobe")), open(path, "w"))
    args = ["rw", f"init={BENCH}/guest.sh", f"wgt_case={path}", f"wgt_dir={os.path.abspath(BENCH)}",
            f"wgt_script={HERE}/functional.py", "panic=-1", "panic_on_oops=1", "kasan_multi_shot"]
    uml = [kdir + "/linux", "mem=3000M" if a.debug else "mem=1500M", "root=/dev/root", "rootfstype=hostfs", "rootflags=/",
           *args, "con=null", "con0=null,fd:1", "quiet",
           *([] if "userspace_wireguard" in names else ["time-travel"] if a.debug else ["time-travel=inf-cpu"]), f"umid=wgt-test-{os.getpid()}-{idx}"]
    qemu = ["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg,thread=multi", "-cpu", "max", "-smp", "4",
            "-m", "3000", "-nographic", "-no-reboot", "-kernel", kdir + "/arch/x86/boot/bzImage",
            "-virtfs", "local,path=/,mount_tag=root,security_model=none",
            "-append", " ".join(["console=ttyS0", "root=root", "rootfstype=9p",
                                 "rootflags=trans=virtio,version=9p2000.L,msize=262144", "mitigations=off", *args])]
    cmd = qemu if a.smp else uml
    with open(f"{work}/t{idx}.con", "w") as con:
        try:
            subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=con, stderr=con, timeout=a.timeout,
                           env=dict(os.environ, TMPDIR="/dev/shm" if os.access("/dev/shm", os.W_OK) else "/tmp"))
        except subprocess.TimeoutExpired:
            pass
    log = open(f"{work}/t{idx}.log").read() if os.path.exists(f"{work}/t{idx}.log") else ""
    if not os.path.exists(path + ".out"):
        log += "FAIL guest died: " + open(f"{work}/t{idx}.con", errors="replace").read()[-3000:]
    return log


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--smp", action="store_true")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--timeout", type=int, default=1500)
    ap.add_argument("--work")
    ap.add_argument("tests", nargs="*")
    a = ap.parse_args()
    names = re.findall(r"^@test\ndef (\w+)", open(HERE + "/functional.py").read(), re.M)
    if a.tests:
        names = [n for n in names if n in a.tests]
    work = a.work or tempfile.mkdtemp(prefix="wgt-test-")
    os.makedirs(work, exist_ok=True)
    # Go's scheduler spins, which never ends on an infinitely fast CPU: give it a guest of its own
    spin = [n for n in names if n == "userspace_wireguard"]
    names = [n for n in names if n not in spin]
    jobs = min(a.jobs, len(names))
    groups = [names[i::jobs] for i in range(jobs)] + ([spin] if spin else [])
    fail = 0
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for log in ex.map(lambda i: run(groups[i], a, work, i), range(len(groups))):
            print(log, end="")
            fail += len(re.findall(r"^FAIL", log, re.M))
    print(f"{'FAILED: ' + str(fail) if fail else 'all passed'} (logs: {work})")
    sys.exit(bool(fail))


if __name__ == "__main__":
    main()
