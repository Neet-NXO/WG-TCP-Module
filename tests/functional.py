#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Functional tests, run inside a UML guest by tests/run.py.

    c ---- r ---- s          one kernel, three namespaces, module sysctl per namespace
"""
import hashlib, json, os, random, re, socket, struct, subprocess, sys, threading, time, traceback

case = json.load(open(sys.argv[1]))
KD, TC, MOD, PROBE = case["kdir"], case["tc"], case["module"], case["probe"]
DEBUG = "debug" in KD
TESTS = []


def test(fn):
    TESTS.append(fn)
    return fn


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}\n{r.stdout}")
    return r.stdout


def ns(n, cmd, **kw):
    return sh(f"ip netns exec {n} {cmd}", **kw)


def bg(n, cmd):
    return subprocess.Popen(f"exec ip netns exec {n} {cmd}", shell=True, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, universal_newlines=True)


def insmod(**params):
    sh(f"insmod {MOD} " + " ".join(f"{k}={v}" for k, v in params.items()))


class Net:
    def __init__(self, v6=False, enabled=(1, 1), mtu=1500, delay=10, loss=0, nat=False, listen_c=0):
        self.v6 = v6
        for n in "crs":
            sh(f"ip netns del {n}", check=False)
            sh(f"ip netns add {n}")
            ns(n, "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 "
                  "net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0")
            ns(n, "ip link set lo up")
        ns("r", "sysctl -qw net.wg_tcp.enabled=0")
        for a, net in (("c", 1), ("s", 3)):
            sh(f"ip link add {a}0 netns {a} type veth peer name r{a} netns r")
            for n, d, h in ((a, a + "0", 1), ("r", "r" + a, 2)):
                ns(n, f"ip addr add 10.{net}.0.{h}/24 dev {d}")
                ns(n, f"ip -6 addr add fd{net:02d}::{h}/64 dev {d} nodad")
                ns(n, f"ip link set {d} mtu {mtu if a == 's' else 1500} up")
            ns(a, f"ip route add default via 10.{net}.0.2")
            ns(a, f"ip -6 route add default via fd{net:02d}::2")
        self.netem(delay, loss)
        # what the "carrier" sees
        ns("r", "nft 'add table inet m; add chain inet m f { type filter hook forward priority -10; }; "
                "add rule inet m f meta l4proto udp counter name u; ' 2>/dev/null", check=False)
        ns("r", "nft 'add table inet m; add counter inet m u; add counter inet m t; "
                "add chain inet m f { type filter hook forward priority -10; }; "
                "add rule inet m f meta l4proto udp counter name u; add rule inet m f meta l4proto tcp counter name t'")
        if nat:
            ns("r", "nft 'add table ip n; add chain ip n p { type nat hook postrouting priority 100; }; "
                    "add rule ip n p oifname rs snat to 10.3.0.2'")
        self.enable("c", enabled[0])
        self.enable("s", enabled[1])
        keys = {n: sh("wg genkey").strip() for n in "cs"}
        pub = {n: sh(f"echo {k} | wg pubkey").strip() for n, k in keys.items()}
        self.pub, self.keys = pub, keys
        for n, me, peer, extra, port in (
                ("c", 1, "s", f"endpoint {'[fd03::1]' if v6 else '10.3.0.1'}:51820", listen_c),
                ("s", 2, "c", "", 51820)):
            open(f"/run/{n}.key", "w").write(keys[n])
            ns(n, "ip link add wg0 type wireguard")
            ns(n, f"wg set wg0 {f'listen-port {port}' if port else ''} private-key /run/{n}.key peer {pub[peer]} "
                  f"allowed-ips 10.9.0.0/24 {extra}")
            ns(n, f"ip addr add 10.9.0.{me}/24 dev wg0")
            ns(n, "ip link set wg0 mtu 1420 up")

    def netem(self, delay=10, loss=0, extra=""):
        for d in ("rc", "rs"):
            ns("r", f"{TC} qdisc replace dev {d} root netem delay {delay}ms loss {loss}% {extra} limit 100000")

    def enable(self, n, v):
        ns(n, f"sysctl -qw net.wg_tcp.enabled={v}")

    def up(self, timeout=8, src="c", dst="10.9.0.2"):
        t = time.monotonic()
        while time.monotonic() - t < timeout:
            if subprocess.run(f"ip netns exec {src} ping -c1 -W1 {dst}", shell=True,
                              stdout=subprocess.DEVNULL).returncode == 0:
                return time.monotonic() - t
        raise AssertionError(f"tunnel not up within {timeout}s\n" + self.proc())

    def ping(self, count, interval=0.05, src="c", dst="10.9.0.2"):
        o = ns(src, f"ping -c {count} -i {interval} -W 2 {dst}", check=False)
        m = re.search(r"(\d+) received", o)
        return count - int(m.group(1))

    def proc(self, n="cs"):
        return "\n".join(f"[{x}]\n" + ns(x, "cat /proc/net/wg_tcp", check=False) for x in n)

    def wire(self):
        o = ns("r", "nft list counters table inet m")
        return tuple(int(x) for x in re.findall(r"packets (\d+)", o))

    def expect_tcp(self):
        p = self.proc()
        assert p.count("established") == 2, p

    def transfer(self, mb=4, src="s", dst="c", port=9000, timeout=60):
        """Random data through the tunnel, verified by hash."""
        blob = os.urandom(1 << 20)
        want, ips = hashlib.sha256(), {"c": "10.9.0.1", "s": "10.9.0.2"}
        res = {}

        def serve():
            with NS(src):
                l = socket.socket()
                l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                l.bind((ips[src], port))
                l.listen(1)
                l.settimeout(timeout)
                res["ready"] = True
                k, _ = l.accept()
                for _ in range(mb):
                    want.update(blob)
                    k.sendall(blob)
                k.close()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        while "ready" not in res:
            time.sleep(0.01)
        got, n = hashlib.sha256(), 0
        t0 = time.monotonic()
        with NS(dst):
            k = socket.socket()
        k.settimeout(timeout)
        k.connect((ips[src], port))
        while True:
            d = k.recv(1 << 16)
            if not d:
                break
            got.update(d)
            n += len(d)
        t.join()
        assert n == mb << 20 and got.digest() == want.digest(), f"corrupt or short transfer: {n}"
        return time.monotonic() - t0


class NS:
    """Switch this thread into a namespace (sockets keep it afterwards)."""
    def __init__(self, n):
        self.n = n

    def __enter__(self):
        self.old = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
        fd = os.open(f"/run/netns/{self.n}", os.O_RDONLY)
        os.setns(fd, 0)
        os.close(fd)

    def __exit__(self, *a):
        os.setns(self.old, 0)
        os.close(self.old)


@test
def basic_v4():
    n = Net()
    n.up()
    assert n.ping(50) == 0
    n.transfer(8)
    n.expect_tcp()
    u, t = n.wire()
    assert u == 0 and t > 0, f"UDP leaked: {u}"
    assert ns("c", "cat /sys/class/net/wg0/mtu").strip() == "1420"


@test
def basic_v6():
    n = Net(v6=True)
    n.up()
    n.transfer(8)
    n.expect_tcp()
    assert n.wire()[0] == 0
    time.sleep(0.5)
    assert ns("c", "cat /sys/class/net/wg0/mtu").strip() == "1400", "MTU not adapted to IPv6"
    assert ns("s", "cat /sys/class/net/wg0/mtu").strip() == "1400"


@test
def simultaneous_open():
    """Both ends know each other and start at the same instant."""
    n = Net(listen_c=51820)
    ns("s", f"wg set wg0 peer {n.pub['c']} endpoint 10.1.0.1:51820")
    a, b = bg("c", "ping -c 3 -W1 10.9.0.2"), bg("s", "ping -c 3 -W1 10.9.0.1")
    a.wait(), b.wait()
    n.up()
    n.expect_tcp()
    n.transfer(4)


@test
def plain_peer_reaches_module_side():
    """A client without the module keeps working against a server that has it."""
    n = Net(enabled=(0, 1))
    n.up()
    assert n.ping(20) == 0
    assert " udp " in n.proc("s"), n.proc("s")
    n.transfer(2)


@test
def hot_load():
    """Module switched on under a live UDP session: no interruption, ends up on TCP."""
    n = Net(enabled=(0, 0))
    n.up()
    p = bg("c", "ping -c 200 -i 0.05 -W 2 10.9.0.2")
    time.sleep(2)
    n.enable("s", 1)
    time.sleep(3)
    n.enable("c", 1)
    out = p.communicate()[0]
    lost = 200 - int(re.search(r"(\d+) received", out).group(1))
    assert lost <= 2, f"{lost} lost"
    n.expect_tcp()


@test
def peer_restart():
    """One side loses all state without a goodbye."""
    for victim in "sc":
        n = Net()
        n.up()
        n.ping(10)
        ns("r", "nft 'add table inet x; add chain inet x f { type filter hook forward priority 0; }; "
                "add rule inet x f tcp flags rst drop'")
        n.enable(victim, 0)
        ns("r", "nft delete table inet x")
        n.enable(victim, 1)
        t = n.up(6)
        n.expect_tcp()
        print(f"   restart of {victim}: back after {t:.2f}s")
        n.transfer(2)


@test
def roaming():
    n = Net()
    n.up()
    n.ping(10)
    ns("c", "ip addr del 10.1.0.1/24 dev c0")
    ns("c", "ip addr add 10.1.0.77/24 dev c0")
    ns("c", "ip route replace default via 10.1.0.2")
    t = n.up(10)
    print(f"   new address: back after {t:.2f}s")
    assert "10.1.0.77" in n.proc("c")
    n.transfer(2)
    assert n.wire()[0] == 0, "UDP leaked while roaming"


@test
def nat_rebinding():
    n = Net(nat=True)
    n.up()
    n.ping(10)
    ns("r", "ip addr add 10.3.0.99/24 dev rs")
    ns("r", "nft 'flush chain ip n p; add rule ip n p oifname rs snat to 10.3.0.99'")
    ns("r", "nft 'delete table ip n; add table ip n; add chain ip n p { type nat hook postrouting priority 100; }; "
            "add rule ip n p oifname rs snat to 10.3.0.99'")
    # forget the old mapping
    sh("ip netns exec r sysctl -qw net.netfilter.nf_conntrack_tcp_timeout_established=1", check=False)
    time.sleep(3)
    t = n.up(15)
    print(f"   new mapping: back after {t:.2f}s")
    n.transfer(2)


@test
def blackout():
    for secs in (3, 12, 45):
        n = Net()
        n.up()
        n.ping(10)
        p = bg("c", f"ping -i 0.2 -w {secs + 30} 10.9.0.2")
        n.netem(loss=100)
        time.sleep(secs)
        n.netem(loss=0)
        t = n.up(10)
        print(f"   {secs}s outage: back after {t:.2f}s")
        assert t < 3, n.proc()
        p.kill()
        n.transfer(2)


@test
def strict_firewall():
    """Conntrack with sequence tracking must consider the stream a flawless TCP connection."""
    n = Net(loss=3)
    ns("r", "nft 'add table inet fw; add counter inet fw bad; "
            "add chain inet fw f { type filter hook forward priority 0; policy drop; }; "
            "add rule inet fw f ct state invalid counter name bad drop; "
            "add rule inet fw f ct state established,related accept; "
            "add rule inet fw f iifname rc tcp dport 51820 tcp flags & (fin|syn|rst|ack) == syn ct state new accept'")
    n.up(12)
    n.transfer(16)
    n.transfer(8, src="c", dst="s", port=9001)
    bad = int(re.search(r"packets (\d+)", ns("r", "nft list counter inet fw bad")).group(1))
    assert bad == 0, f"{bad} segments classified invalid"


@test
def integrity_on_a_terrible_link():
    n = Net(delay=15, loss=8)
    n.netem(15, 8, "duplicate 2% corrupt 0.5% reorder 10% 50% ")
    n.up(20)
    n.transfer(12)
    n.transfer(4, src="c", dst="s", port=9001)
    p = n.proc("c")
    assert int(re.search(r"fixed (\d+)", p).group(1)) > 0, p


@test
def small_mtu_path():
    """A narrower hop: outer packets get fragmented, both ends keep working."""
    n = Net(mtu=1500)
    ns("r", "ip link set rs mtu 1400")
    ns("s", "ip link set s0 mtu 1400")
    n.up()
    n.transfer(4)
    n.transfer(4, src="c", dst="s", port=9001)


@test
def mss_clamping_router():
    """PPPoE style MSS clamping tells us the real path size."""
    n = Net()
    ns("r", "nft 'add table inet k; add chain inet k f { type filter hook forward priority 0; }; "
            "add rule inet k f tcp flags syn tcp option maxseg size set 1340'")
    n.up()
    n.transfer(2)
    time.sleep(0.5)
    for x in "cs":
        assert ns(x, "cat /sys/class/net/wg0/mtu").strip() == "1300", x


@test
def merged_segments():
    """GRO hands us several segments glued together."""
    n = Net(delay=5)
    for x, d in (("c", "c0"), ("s", "s0"), ("r", "rc"), ("r", "rs")):
        # veth only runs GRO when the other end does not do TSO
        ns(x, f"ethtool -K {d} gro on tso off")
        ns(x, f"ethtool -K {d} tx-tcp-ecn-segmentation off tx-tcp-mangleid-segmentation off "
              f"tx-tcp6-segmentation off", check=False)
    n.up()
    n.transfer(16)
    n.transfer(16, src="c", dst="s", port=9001)
    gro = [int(x) for x in re.findall(r"gro (\d+)", n.proc())]
    assert len(gro) == 2 and min(gro) > 100, f"nothing was merged: {gro}"


@test
def other_tcp_untouched():
    """Ordinary TCP services on the same host, module idle and busy."""
    n = Net()
    for rnd in range(2):
        srv = bg("s", f"{PROBE} serve 80 3000000")
        time.sleep(0.2)
        out = ns("c", f"timeout 10 {PROBE} fetch 10.3.0.1 80").split()
        assert out and out[0] == "3000000", out
        srv.kill()
        # closed ports are still refused by the stack
        with NS("c"):
            k = socket.socket()
        k.settimeout(3)
        try:
            k.connect(("10.3.0.1", 81))
            raise AssertionError("connected to a closed port")
        except ConnectionRefusedError:
            pass
        n.up()


@test
def many_peers():
    n = Net()
    N = 20
    for i in range(N):
        k = sh("wg genkey").strip()
        p = sh(f"echo {k} | wg pubkey").strip()
        open("/run/x.key", "w").write(k)
        ns("s", f"wg set wg0 peer {p} allowed-ips 10.9.1.{i + 1}/32")
        ns("c", f"ip link add wgx{i} type wireguard")
        ns("c", f"wg set wgx{i} private-key /run/x.key peer {n.pub['s']} allowed-ips 10.9.0.2/32 "
                f"endpoint 10.3.0.1:51820")
        ns("c", f"ip addr add 10.9.1.{i + 1}/32 dev wgx{i}")
        ns("c", f"ip link set wgx{i} up")
    ns("s", "ip route add 10.9.1.0/24 dev wg0")
    n.up()
    ps = [bg("c", f"ping -c 5 -i 0.2 -W 3 -I wgx{i} 10.9.0.2") for i in range(N)]
    for i, p in enumerate(ps):
        assert " 0% packet loss" in p.communicate()[0], f"peer {i}"
    assert n.proc("s").count("established") == N + 1


def raw_tcp(src, dst, sport, dport, seq, ack, flags, payload=b"", doff=5):
    """IPv4 TCP segment with valid checksums."""
    def csum(b):
        if len(b) % 2:
            b += b"\0"
        s = sum(struct.unpack(f"!{len(b) // 2}H", b))
        s = (s >> 16) + (s & 0xffff)
        return ~(s + (s >> 16)) & 0xffff
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    t = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xffffffff, ack & 0xffffffff, doff << 4, flags, 65535, 0, 0) + payload
    c = csum(s + d + struct.pack("!BBH", 0, 6, len(t)) + t)
    t = t[:16] + struct.pack("!H", c) + t[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(t), random.getrandbits(16), 0, 64, 6, 0, s, d)
    return ip[:10] + struct.pack("!H", csum(ip)) + ip[12:] + t


def raw_socket(n):
    with NS(n):
        k = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    return k


@test
def userspace_wireguard():
    """wireguard-go has no kernel identity; the port has to be named. It also uses UDP GSO."""
    if not sh("which wireguard-go", check=False).strip():
        return print("   skipped, wireguard-go not installed")
    n = Net()
    for x in "crs":
        sh(f"ip netns del {x}")
    sh("rmmod wg_tcp")
    insmod(ports=51820)
    sh(f"insmod {KD}/drivers/net/tun.ko", check=False)
    sh("mkdir -p /dev/net; [ -e /dev/net/tun ] || mknod /dev/net/tun c 10 200", check=False)
    n = Net()
    for x, me, peer, extra in (("c", 1, "s", "endpoint 10.3.0.1:51820"), ("s", 2, "c", "listen")):
        ns(x, "ip link del wg0")
        bg(x, f"env WG_I_PREFER_BUGGY_USERSPACE_TO_POLISHED_KMOD=1 wireguard-go -f ug{x} >/dev/null")
        for _ in range(50):
            time.sleep(0.1)
            if "ug" + x in ns(x, "wg show interfaces", check=False):
                break
        ns(x, f"wg set ug{x} {'listen-port 51820' if x == 's' else ''} private-key /run/{x}.key peer {n.pub[peer]} "
              f"allowed-ips 10.9.0.0/24 {extra if x == 'c' else ''}")
        ns(x, f"ip addr add 10.9.0.{me}/24 dev ug{x}")
        ns(x, f"ip link set ug{x} mtu 1420 up")
    n.up()
    n.netem(10, 3)
    n.transfer(8)
    n.transfer(8, src="c", dst="s", port=9001)
    n.expect_tcp()
    assert n.wire()[0] == 0
    sh("pkill wireguard-go", check=False)
    for x in "crs":
        sh(f"ip netns del {x}", check=False)
    sh("rmmod wg_tcp")
    insmod()


@test
def syn_flood_keeps_no_state():
    n = Net()
    k = raw_socket("r")
    for i in range(3000):
        k.sendto(raw_tcp(f"10.1.{random.randrange(1, 250)}.{random.randrange(1, 250)}", "10.3.0.1",
                         random.randrange(1024, 65535), 51820, random.getrandbits(32), 0, 2), ("10.3.0.1", 0))
    time.sleep(0.5)
    p = n.proc("s")
    assert "->" not in p, p[:500]
    # guessing acks does not help either
    for i in range(2000):
        k.sendto(raw_tcp("10.1.0.9", "10.3.0.1", 5555, 51820, random.getrandbits(32), random.getrandbits(32), 0x18,
                         b"\xd1" + os.urandom(159)), ("10.3.0.1", 0))
    time.sleep(0.2)
    assert "->" not in n.proc("s")
    n.up()


@test
def fuzz():
    """In-window garbage from someone who can see the connection: must not crash or wedge anything."""
    n = Net(delay=2)
    cap = {}

    def sniff():
        with NS("r"):
            k = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
        k.settimeout(0.5)
        while not cap.get("stop"):
            try:
                p = k.recv(2048)
            except socket.timeout:
                continue
            if len(p) > 40 and p[9] == 6:
                key = (socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20]))
                sp, dp, seq, ack = struct.unpack("!HHII", p[20:32])
                cap[key] = (sp, dp, seq + len(p) - 40, ack, p[40:])

    t = threading.Thread(target=sniff, daemon=True)
    t.start()
    n.up()
    n.transfer(2)
    traffic = bg("c", "ping -i 0.01 10.9.0.2")
    k = raw_socket("r")
    kinds = [0xd1, 0xd2, 0xd3, 0xd4, 0xe0, 0xa0, 0xc0, 0xf0, 0x00, 0xff]
    rng = random.Random(1)
    for i in range(6000 if DEBUG else 20000):
        for key in list(cap):
            if key == "stop":
                continue
            sp, dp, seq, ack, last = cap[key]
            mode = rng.randrange(4)
            if mode == 0:       # random body
                pay = bytes([rng.choice(kinds)]) + rng.randbytes(rng.choice([0, 1, 5, 11, 12, 30, 200, 1400]))
            elif mode == 1:     # real segment with flipped bytes
                pay = bytearray(last or b"\0" * 12)
                for _ in range(rng.randrange(1, 5)):
                    pay[rng.randrange(min(len(pay), 48))] = rng.getrandbits(8)
                pay = bytes(pay)
            elif mode == 2:     # parity with plausible numbers
                pay = bytes([0xe0, rng.getrandbits(8)]) + last[2:8].ljust(6, b"\0") + rng.randbytes(4 + rng.randrange(1400))
            else:               # ack frame with wild ranges
                cnt = rng.randrange(0, 130)
                pay = bytes([0xa0]) + b"\0" * 11 + rng.randbytes(32) + struct.pack("!HH", 0, rng.choice([cnt, 65535])) + \
                    b"".join(struct.pack("!IH", rng.randrange(1 << 14), rng.choice([1, 100, 65535])) for _ in range(cnt))
            fl = rng.choice([0x10, 0x18, 0x18, 0x18, 0x02, 0x12, 0x04, 0x11]) if rng.random() < 0.2 else 0x18
            k.sendto(raw_tcp(key[0], key[1], sp, dp, seq + rng.randrange(-2000, 2000), ack, fl, pay), (key[1], 0))
        if i % 200 == 0:
            time.sleep(0.02)
    cap["stop"] = True
    t.join()
    traffic.kill()
    time.sleep(1)
    n.up(25)
    n.transfer(2)


@test
def unload_under_load():
    n = Net(loss=2)
    n.up()
    for i in range(3):
        tr = bg("s", "iperf3 -s -1")
        time.sleep(0.2)
        cl = bg("c", "iperf3 -c 10.9.0.2 -t 4 -R")
        time.sleep(1.5)
        sh("rmmod wg_tcp")
        cl.kill(), tr.kill()
        n.up(10)       # both sides back on UDP
        insmod()
        ns("r", "sysctl -qw net.wg_tcp.enabled=0")
        n.up(10)
    n.ping(40)
    n.expect_tcp()


@test
def ipv6_namespace_goes_away():
    """Routes that a flow holds must not keep a dying namespace's devices."""
    n = Net(v6=True)
    n.up()
    n.transfer(8)
    n.expect_tcp()
    time.sleep(0.5)
    for x in "crs":
        sh(f"ip netns del {x}")
    time.sleep(12)      # the kernel complains after 10 s


@test
def namespace_teardown():
    for i in range(5):
        n = Net(loss=5)
        n.up(12)
        p = bg("c", "ping -f -w 1 10.9.0.2")
        time.sleep(0.3)
        p.kill()
    for x in "crs":
        sh(f"ip netns del {x}")
    time.sleep(1)
    sh("rmmod wg_tcp")
    insmod()


def real(lines):
    """UML does not clean the KASAN shadow of unloaded modules: loading one to
    the same place trips over the old one's red zones while it is relocated,
    before its own exist. Everything else counts."""
    out, block = [], None
    for l in lines:
        if "=" * 40 in l:
            if block is None:
                block = []
                continue
            if not any("apply_relocate_add" in x for x in block):
                out += block
            block = None
        elif block is None:
            out.append(l)
        else:
            block.append(l)
    return out + (block or [])


def main():
    for i in range(3):
        for f in ("lib/crypto/libcryptoutils", "lib/crypto/libchacha", "lib/crypto/libpoly1305",
                  "lib/crypto/libchacha20poly1305", "lib/crypto/libcurve25519-generic", "lib/crypto/libcurve25519", "net/ipv4/udp_tunnel",
                  "net/ipv6/ip6_udp_tunnel", "drivers/net/wireguard/wireguard"):
            sh(f"insmod {KD}/{f}.ko", check=False)
    insmod(**case.get("params", {}))
    only, res = case.get("only"), {}
    for t in TESTS:
        if only and t.__name__ not in only:
            continue
        mark = len(sh("dmesg").splitlines())
        t0 = time.monotonic()
        try:
            t()
            err = None
        except Exception:  # noqa
            err = traceback.format_exc()
        kmsg = [l for l in real(sh("dmesg").splitlines()[mark:])
                if re.search(r"BUG|WARNING|Oops|KASAN|suspicious|refcount|unregister_netdevice|ODEBUG", l)]
        if kmsg:
            err = (err or "") + "kernel: " + "\n".join(kmsg[:6])
        res[t.__name__] = err or "ok"
        print(f"{'FAIL' if err else 'ok  '} {t.__name__} ({time.monotonic() - t0:.1f}s)", flush=True)
        if err:
            print("    " + err.replace("\n", "\n    "), flush=True)
    for x in "crs":
        sh(f"ip netns del {x}", check=False)
    time.sleep(1)
    sh("rmmod wg_tcp")
    if os.path.exists("/sys/kernel/debug/kmemleak"):
        for _ in range(3):
            time.sleep(6)
            open("/sys/kernel/debug/kmemleak", "w").write("scan")
        leaks = open("/sys/kernel/debug/kmemleak").read()
        ours = [b for b in leaks.split("unreferenced object") if "wgt_" in b or "wg_tcp" in b]
        res["kmemleak"] = "ok" if not ours else ours[0][:1500]
        print("ok   kmemleak" if not ours else "FAIL kmemleak\n" + ours[0][:1500])
    json.dump(res, open(case["out"], "w"), indent=1)


main()
