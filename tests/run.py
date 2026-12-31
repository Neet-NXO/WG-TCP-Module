#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Run the functional tests in UML guests.

  tests/run.py [--debug] [--jobs N] [test ...]

--debug uses a kernel with KASAN, lockdep, debug objects and kmemleak
(linux-<version>-debug, see bench/uml-debug.config).
"""
import argparse, concurrent.futures as cf, json, os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.join(HERE, "..", "bench")
sys.path.insert(0, BENCH)
import bench  # noqa: E402


def run(names, a, work, idx):
    kdir = bench.KDIR + ("-debug" if a.debug else "")
    mod = os.path.join(HERE, "..", "src", "build-dbg" if a.debug else "build-uml", "wg_tcp.ko")
    path = f"{work}/t{idx}.json"
    json.dump(dict(kdir=kdir, tc=bench.TC, module=os.path.abspath(mod), only=names, out=path + ".out",
                   probe=os.path.abspath(BENCH + "/tools/owdprobe")), open(path, "w"))
    cmd = [kdir + "/linux", "mem=3000M" if a.debug else "mem=1500M", "root=/dev/root", "rootfstype=hostfs", "rootflags=/", "rw",
           f"init={BENCH}/guest.sh", f"wgt_case={path}", f"wgt_dir={os.path.abspath(BENCH)}",
           f"wgt_script={HERE}/functional.py", "con=null", "con0=null,fd:1", "quiet", "panic=-1", "panic_on_oops=1",
           "time-travel" if a.debug else "time-travel=inf-cpu", f"umid=wgt-test-{os.getpid()}-{idx}"]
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
    jobs = min(a.jobs, len(names))
    fail = 0
    with cf.ThreadPoolExecutor(jobs) as ex:
        for log in ex.map(lambda i: run(names[i::jobs], a, work, i), range(jobs)):
            print(log, end="")
            fail += len(re.findall(r"^FAIL", log, re.M))
    print(f"{'FAILED: ' + str(fail) if fail else 'all passed'} (logs: {work})")
    sys.exit(bool(fail))


if __name__ == "__main__":
    main()
