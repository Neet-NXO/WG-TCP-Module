#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Benchmark orchestrator: runs variant x scenario x seed, each in its own UML guest.

  bench.py run -v udp -v base:fec=0,arq=0 -v full -s loss5,burst -o results/x.json
  bench.py report results/x.json [results/y.json ...]

A variant is NAME[@module.ko][:param=value,...]; "udp" is plain WireGuard, "raw" no tunnel.
"""
import argparse, concurrent.futures as cf, json, os, signal, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from scenarios import SCENARIOS, QUICK, TENG, scenario  # noqa: E402

HOME = os.environ.get("WGT_BENCH_HOME", "/opt/kbuild")
KDIR = f"{HOME}/linux-{os.environ.get('WGT_BENCH_KVER', '6.18.71')}"
TC = f"{HOME}/iproute2-{os.environ.get('WGT_BENCH_IPROUTE2', '6.18.0')}/tc/tc"
MOD = os.path.join(HERE, "..", "build", "uml", "wg_tcp.ko")
if "WGT_BENCH_KVER" in os.environ:
    MOD = os.path.join(HERE, "..", "build", "uml-" + os.environ["WGT_BENCH_KVER"], "wg_tcp.ko")


def parse_variant(v):
    head, _, p = v.partition(":")
    name, _, mod = head.partition("@")
    params = dict(kv.split("=", 1) for kv in p.split(",") if kv)
    module = None if name in ("udp", "raw") else os.path.abspath(mod or MOD)
    return dict(variant=name, module=module, params=params)


def run_case(case, work, timeout):
    """A guest process that busy-waits freezes the infinitely fast virtual CPU: retry at real CPU speed."""
    if case["scenario"].get("realtime"):
        return run_guest(case, work, timeout, None)
    r = run_guest(case, work, timeout, "inf-cpu")
    if "error" in r and r["wall"] >= timeout:
        r = run_guest(case, work, timeout * 2, "")
        r["real_cpu"] = True
    return r


def run_guest(case, work, timeout, clock):
    tag = f"{case['variant']}-{case['name']}-{case['seed']}"
    path = os.path.join(work, tag + ".json")
    case = dict(case, out=os.path.join(work, tag + ".out"), kdir=KDIR, tc=TC)
    json.dump(case, open(path, "w"))
    if os.path.exists(case["out"]):
        os.unlink(case["out"])
    cmd = [KDIR + "/linux", f"mem={case.get('mem', 3000)}M", "root=/dev/root", "rootfstype=hostfs", "rootflags=/", "rw",
           f"init={HERE}/guest.sh", f"wgt_case={path}", f"wgt_dir={HERE}", "con=null", "con0=null,fd:1",
           "quiet", "panic=-1", "panic_on_oops=1", f"umid=wgt-{os.getpid()}-{tag}"]
    if clock is not None:
        cmd.append("time-travel" + (f"={clock}" if clock else ""))
    t = time.time()
    log = open(os.path.join(work, tag + ".con"), "w")
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
                         env=dict(os.environ, TMPDIR="/dev/shm" if os.access("/dev/shm", os.W_OK) else "/tmp"))
    try:
        p.wait(timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
    try:
        r = json.load(open(case["out"]))
    except (OSError, ValueError):
        r = {"error": "guest died/timeout: " + open(log.name).read()[-1500:],
             "case": {k: case[k] for k in ("variant", "name", "seed", "params")}, "scenario": case["scenario"]}
    r["wall"] = round(time.time() - t, 1)
    dm = path[:-5] + ".dmesg"
    if os.path.exists(dm):
        bad = [l for l in open(dm, errors="replace") if any(k in l for k in ("BUG", "WARNING:", "Oops", "Call Trace", "unreferenced", "suspicious", "new suspected"))]
        if bad:
            r["kernel_warnings"] = bad[:5]
    return r


def fmt(v, spec="{:.1f}"):
    return "–" if v is None else spec.format(v)


def g(r, *ks):
    for k in ks:
        r = r.get(k) if isinstance(r, dict) else None
    return r


COLS = [
    ("up s", lambda r: g(r, "conn", "secs"), "{:.2f}"),
    ("down Mb/s", lambda r: g(r, "down", "mbps"), "{:.1f}"),
    ("CoV", lambda r: g(r, "down", "cov"), "{:.2f}"),
    ("load p50/p99 ms", lambda r: (g(r, "down", "lat", "p50"), g(r, "down", "lat", "p99")), None),
    ("wire/good", lambda r: g(r, "down", "wire_ratio"), "{:.3f}"),
    ("up Mb/s", lambda r: g(r, "up", "mbps"), "{:.1f}"),
    ("4x Mb/s", lambda r: g(r, "down4", "mbps"), "{:.1f}"),
    ("1M s", lambda r: g(r, "fetch", "1M"), "{:.2f}"),
    ("20M s", lambda r: g(r, "fetch", "20M"), "{:.2f}"),
    ("pair Jain", lambda r: g(r, "pair", "jain"), "{:.2f}"),
    ("step use", lambda r: "/".join(f"{g(r, 'step', k):.2f}" for k in ("before", "during", "after")) if g(r, "step") else None, "{}"),
    ("share", lambda r: g(r, "share", "ratio"), "{:.2f}"),
    ("rr loss%", lambda r: g(r, "rr", "loss_pct"), "{:.2f}"),
    ("rr p50/p99 ms", lambda r: (g(r, "rr", "p50"), g(r, "rr", "p99")), None),
    ("cbr loss%", lambda r: g(r, "udp", "loss_pct"), "{:.2f}"),
    ("cbr p99 ms", lambda r: g(r, "udp", "p99"), "{:.0f}"),
]


def report_cpu(results):
    """Microseconds of CPU per full size packet, everything on one core (both ends, routing, crypto)."""
    out = ["| variant | Mbit/s | us per packet |", "|---|--:|--:|"]
    for v in dict.fromkeys(r["case"]["variant"] for r in results):
        m = [g(r, "down", "steady_mbps") for r in results if r["case"]["variant"] == v and g(r, "down", "steady_mbps")]
        if m:
            m = max(m)
            out.append(f"| {v} | {m:.0f} | {1368 * 8 / m:.2f} |")
    return "\n".join(out)


def report(results):
    order, table = [], {}
    for r in results:
        k = (r["case"]["name"], r["case"]["variant"])
        if k not in table:
            order.append(k)
        table.setdefault(k, []).append(r)
    names = list(dict.fromkeys(k[0] for k in order))
    out = ["| scenario | variant | " + " | ".join(c[0] for c in COLS) + " |", "|---|---|" + "--:|" * len(COLS)]
    for n in names:
        for k in [k for k in order if k[0] == n]:
            rs, cells = table[k], []
            for _, f, spec in COLS:
                vals = [f(r) for r in rs]
                if spec is None:
                    vals = [v for v in vals if None not in v]
                    cells.append("/".join(f"{sum(x) / len(x):.0f}" for x in zip(*vals)) if vals else "–")
                else:
                    vals = [v for v in vals if v is not None]
                    cells.append(vals[0] if vals and isinstance(vals[0], str) else fmt(sum(vals) / len(vals) if vals else None, spec))
            flag = "".join(" ⚠" + r.get("error", "kernel warning")[:60].replace("\n", " ") for r in rs
                           if r.get("error") or r.get("kernel_warnings"))
            if any(g(r, "conn", "up") is False for r in rs):
                flag += " (tunnel never came up)"
            out.append(f"| {n} | {k[1]}{flag} | " + " | ".join(cells) + " |")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("-v", "--variant", action="append", required=True)
    r.add_argument("-s", "--scenarios", default="quick", help="comma list, 'quick', '10g' or 'all'")
    r.add_argument("-w", "--workloads", default="rr,udp,fetch,down,up,down4")
    r.add_argument("-n", "--seeds", type=int, default=1)
    r.add_argument("-t", "--secs", type=int, default=15)
    r.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    r.add_argument("-o", "--out")
    r.add_argument("--work", help="keep guest logs here")
    r.add_argument("--pcap", help="capture the bottleneck link to this file (single case)")
    r.add_argument("--trace", action="store_true", help="sample inner TCP and path model every 100 ms into the guest log")
    r.add_argument("--verbose", action="store_true")
    r.add_argument("--timeout", type=int, default=900)
    p = sub.add_parser("report")
    p.add_argument("files", nargs="+")
    a = ap.parse_args()
    if a.cmd == "report":
        print(report([x for f in a.files for x in json.load(open(f))]))
        return
    names = {"quick": QUICK, "10g": TENG, "all": list(SCENARIOS)}.get(a.scenarios) or a.scenarios.split(",")
    work = a.work or tempfile.mkdtemp(prefix="wgt-bench-")
    os.makedirs(work, exist_ok=True)
    cases = [dict(parse_variant(v), name=s, scenario=scenario(s), seed=i + 1, workloads=[w for w in a.workloads.split(",") if w],
                  secs=a.secs, pcap=a.pcap and os.path.abspath(a.pcap), verbose=a.verbose, trace=a.trace)
             for s in names for v in a.variant for i in range(a.seeds)]
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        futs = [ex.submit(run_case, c, work, a.timeout) for c in cases]
        for c, f in zip(cases, futs):
            r = f.result()
            print(f"[{r['wall']:6.1f}s] {c['name']:9s} {c['variant']:12s} seed{c['seed']} "
                  f"{r.get('error', 'ok')[:300]}{' KERNEL-WARN' if r.get('kernel_warnings') else ''}", file=sys.stderr, flush=True)
    results = [f.result() for f in futs]
    if a.out:
        json.dump(results, open(a.out, "w"), indent=1)
    print(report_cpu(results) if names == ["cpu"] else report(results))
    print(f"logs: {work}", file=sys.stderr)


if __name__ == "__main__":
    main()
