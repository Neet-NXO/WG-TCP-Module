# SPDX-License-Identifier: GPL-2.0
"""Network scenarios.

rate: Mbit/s (both directions unless rate_up), rtt: ms, loss: % or netem model,
buf_ms: bottleneck buffer in ms at line rate (default 1 RTT).
"""
SCENARIOS = {
    # -- healthy paths: the module must not cost anything here
    "lan1g":     dict(rate=1000, rtt=1, buf_ms=5),
    "wan":       dict(rate=200, rtt=50),
    # -- random loss
    "loss1":     dict(rate=100, rtt=50, loss=1),
    "loss3":     dict(rate=100, rtt=50, loss=3),
    "loss5":     dict(rate=100, rtt=50, loss=5),
    "loss10":    dict(rate=100, rtt=50, loss=10),
    "loss20":    dict(rate=50, rtt=80, loss=20),
    "lfn1":      dict(rate=200, rtt=200, loss=1),
    # -- burst loss: Gilbert-Elliott, ~2.4% average in bursts of ~5
    "burst":     dict(rate=100, rtt=50, loss="gemodel 0.5% 20%"),
    # -- jitter with reordering, mobile style
    "jitter":    dict(rate=50, rtt=60, loss=1, jitter=8, jcorr=25),
    "mobile":    dict(rate=20, rtt=80, loss=2, jitter=10, jcorr=50, buf_ms=200),
    # -- congestion, no random loss: must stay stable and not melt down
    "shallow":   dict(rate=50, rtt=40, buf_ms=10),
    "bloat":     dict(rate=20, rtt=40, buf_ms=500),
    # token bucket without a queue in front of a fast link: loss without delay
    "policer":   dict(rate=500, rtt=40, police=50),
    "policer1":  dict(rate=500, rtt=40, police=50, loss=1),
    # -- CPU cost: no link emulation, real clock; run with -j 1
    "cpu":       dict(rate=0, rtt=0, realtime=1),
    # -- carrier treatment of UDP
    "udpqos":    dict(rate=100, rtt=40, udp_police=10),
    "udpblock":  dict(rate=100, rtt=40, udp_block=1),
    "firewall":  dict(rate=100, rtt=40, ct_strict=1, nat=1),
    # -- variants
    "v6":        dict(rate=100, rtt=40, v6=1),
    "v6loss3":   dict(rate=100, rtt=50, loss=3, v6=1),
    "gw3":       dict(rate=100, rtt=50, loss=3, fwd=1),
    "gwclean":   dict(rate=100, rtt=50, fwd=1),
    "bbrclean":  dict(rate=100, rtt=50, cc="bbr"),
    "bbr10":     dict(rate=100, rtt=50, loss=10, cc="bbr"),
    "bbr3":      dict(rate=100, rtt=50, loss=3, cc="bbr"),
}
QUICK = ["wan", "loss1", "loss5", "burst", "jitter", "shallow", "bloat", "udpqos"]
