// SPDX-License-Identifier: GPL-2.0
//! Packet level network simulator for the congestion control: several senders
//! share one bottleneck. Fast enough to run 10 Gbit/s for seconds in a test.

use crate::cc::{Ack, Cc, Mode, Rec};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

pub const PKT: u32 = 1514;

#[derive(Clone)]
pub struct Path {
    /// (from time in s, bits per second)
    pub rate: Vec<(f64, f64)>,
    pub rtt_ms: f64,
    pub buf_ms: f64,
    pub loss: f64,
    /// Mean length of loss bursts in packets
    pub burst: f64,
    pub jitter_ms: f64,
    /// Token bucket (bits per second, bucket bytes) in front, drops without queueing
    pub police: Option<(f64, f64)>,
    /// Share with others instead of pushing them aside
    pub polite: bool,
}

impl Path {
    pub fn new(gbit: f64, rtt_ms: f64) -> Path {
        Path { rate: vec![(0.0, gbit * 1e9)], rtt_ms, buf_ms: rtt_ms, loss: 0.0, burst: 1.0, jitter_ms: 0.0, police: None, polite: false }
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    /// Our congestion control around an inner TCP that starts slowly and never sees loss
    Weir,
    /// Ordinary TCP with CUBIC
    Cubic,
    /// BBR version 1, the essentials: rate from the best delivery in ten round
    /// trips, probing with 5/4, never more than twice the pipe, deaf to loss
    Bbr,
    /// Weir locked into its competing mode
    WeirC,
    /// Weir, but the application only offers this many bits per second
    WeirApp(f64),
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Ev {
    Send(usize),
    /// flow, number, bytes, send time
    Arrive(usize, u32, u32, u64),
    Tick(usize),
    /// flow, highest number, packets, bytes, its arrival, final number and count
    Ack(usize, u32, u32, u32, u64, u32, u32),
    Lost(usize),
    Rto(usize),
}

struct Flow {
    kind: Kind,
    start: u64,
    cc: Cc,
    recs: Vec<Rec>,
    tn: u32,
    sent: u32,
    pace: u64,
    armed: bool,
    rto: bool,
    limited: u32,
    credit: f64,
    credit_at: u64,
    /// inner TCP: window, in flight
    iw: f64,
    acked_at: u64,
    /// receiver
    seen: Vec<bool>,
    /// (time, highest number)
    marks: std::collections::VecDeque<(u64, u32)>,
    fin_tn: u32,
    fin_pkts: u32,
    rx_bytes: u32,
    rx_max: u32,
    rx_at: u64,
    pending: u32,
    /// CUBIC
    w: f64,
    wmax: f64,
    epoch: u64,
    ss: bool,
    recover: u64,
    infl: i64,
    lost_total: u64,
    sent_total: u64,
    /// BBR: (round, rate), round and its end, gain cycle, startup, pacing rate
    b_bw: std::collections::VecDeque<(u32, f64)>,
    b_round: u32,
    b_end: u32,
    b_at: u64,
    b_phase: usize,
    b_full: (f64, u32),
    b_start: bool,
    b_rate: f64,
    b_acked: u32,
    /// delivered bytes per 10 ms
    got: Vec<u64>,
}

impl Flow {
    /// What is missing after the reordering delay counts as lost.
    fn settle(&mut self, now: u64, wait: u64) {
        self.marks.push_back((now, self.rx_max));
        while self.marks.front().is_some_and(|m| now - m.0 >= wait) {
            let to = self.marks.pop_front().unwrap().1;
            while (to.wrapping_sub(self.fin_tn) as i32) > 0 {
                self.fin_tn += 1;
                self.fin_pkts += std::mem::take(&mut self.seen[self.fin_tn as usize % RING]) as u32;
            }
        }
    }
}

pub struct Report {
    pub got: Vec<Vec<u64>>,
    pub qdelay: Vec<f64>,
    pub sent: Vec<u64>,
    pub lost: Vec<u64>,
    pub modes: Vec<Vec<(f64, Mode, u32, u32, u32)>>,
}

impl Report {
    /// Mean rate of a flow in Gbit/s between two points in time.
    pub fn gbit(&self, f: usize, a: f64, b: f64) -> f64 {
        let (a, b) = ((a * 100.0) as usize, (b * 100.0) as usize);
        let s: u64 = self.got[f].iter().take(b).skip(a).sum();
        s as f64 * 8.0 / ((b - a) as f64 * 0.01) / 1e9
    }

    /// Mean and 95th percentile of the queueing delay in ms.
    pub fn queue(&self, a: f64, b: f64) -> (f64, f64) {
        let mut v: Vec<f64> = self.qdelay[(a * 100.0) as usize..((b * 100.0) as usize).min(self.qdelay.len())].to_vec();
        v.sort_by(f64::total_cmp);
        (v.iter().sum::<f64>() / v.len() as f64, v[v.len() * 95 / 100])
    }

    pub fn loss(&self, f: usize) -> f64 {
        self.lost[f] as f64 / self.sent[f] as f64
    }
}

pub struct Rng(pub u64);

impl Rng {
    pub fn f(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

const RING: usize = 1 << 18;

pub fn run(path: &Path, flows: &[(Kind, f64)], secs: f64, seed: u64) -> Report {
    let mut rng = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15) | 1);
    let end = (secs * 1e9) as u64;
    let owd = (path.rtt_ms * 5e5) as u64;
    let slots = (secs * 100.0) as usize + 1;
    let mut fl: Vec<Flow> = flows
        .iter()
        .map(|(k, s)| Flow {
            kind: *k,
            start: (*s * 1e9) as u64,
            cc: Cc::new(),
            recs: vec![Rec { t_tx: 0, delivered: 0, dtime: 0, atx: 0, sent: 0, phase: Mode::Open, limited: false }; RING],
            tn: 1,
            sent: 0,
            pace: 0,
            armed: true,
            rto: false,
            limited: 0,
            credit: 0.0,
            credit_at: (*s * 1e9) as u64,
            iw: 10.0,
            acked_at: (*s * 1e9) as u64,
            seen: vec![false; RING],
            marks: Default::default(),
            fin_tn: 0,
            fin_pkts: 0,
            rx_bytes: 0,
            rx_max: 0,
            rx_at: 0,
            pending: 0,
            w: 10.0,
            wmax: 0.0,
            epoch: 0,
            ss: true,
            recover: 0,
            infl: 0,
            lost_total: 0,
            sent_total: 0,
            b_bw: Default::default(),
            b_round: 0,
            b_end: 0,
            b_at: 0,
            b_phase: 0,
            b_full: (0.0, 0),
            b_start: true,
            b_rate: 0.0,
            b_acked: 0,
            got: vec![0; slots],
        })
        .collect();
    /* tunnels of one host share, see tx.rs */
    let tunnels = fl.iter().filter(|f| f.kind == Kind::Weir).count();
    for f in &mut fl {
        f.cc.aggressive = tunnels < 2 && !path.polite;
    }
    for f in fl.iter_mut().filter(|f| f.kind == Kind::WeirC) {
        f.cc.force_compete();
    }
    let mut q: BinaryHeap<Reverse<(u64, u64, Ev)>> = BinaryHeap::new();
    let mut id = 0u64;
    let mut push = |q: &mut BinaryHeap<Reverse<(u64, u64, Ev)>>, t: u64, e: Ev| {
        id += 1;
        q.push(Reverse((t, id, e)));
    };
    for (i, f) in fl.iter().enumerate() {
        push(&mut q, f.start, Ev::Send(i));
    }
    let (mut busy, mut tokens, mut tok_at, mut bad) = (0f64, path.police.map_or(0.0, |p| p.1), 0u64, false);
    let mut qdelay = vec![0f64; slots];
    let mut modes = vec![Vec::new(); flows.len()];
    let us = |t: u64| (t / 1000) as u32;

    while let Some(Reverse((now, _, ev))) = q.pop() {
        if now > end {
            break;
        }
        let rate = path.rate.iter().rev().find(|r| r.0 * 1e9 <= now as f64).unwrap().1 / 8e9; /* bytes per ns */
        let mut try_send = None;
        match ev {
            Ev::Send(i) => {
                fl[i].armed = false;
                try_send = Some(i);
            }
            Ev::Rto(i) => {
                fl[i].rto = false;
                if fl[i].kind == Kind::Bbr && fl[i].iw == fl[i].b_acked as f64 {
                    fl[i].b_acked = fl[i].sent;
                }
                try_send = Some(i);
            }
            Ev::Lost(i) => {
                let f = &mut fl[i];
                f.infl -= 1;
                if now > f.recover {
                    f.recover = now + 2 * owd;
                    f.wmax = f.w;
                    f.w = (f.w * 0.7).max(2.0);
                    f.epoch = now;
                    f.ss = false;
                }
                try_send = Some(i);
            }
            Ev::Arrive(i, tn, len, _) => {
                let f = &mut fl[i];
                f.got[(now / 10_000_000) as usize] += len as u64;
                if (tn.wrapping_sub(f.fin_tn) as i32) <= 0 {
                    f.fin_pkts += 1;
                } else {
                    f.seen[tn as usize % RING] = true;
                }
                f.rx_bytes = f.rx_bytes.wrapping_add(len);
                if (tn.wrapping_sub(f.rx_max) as i32) > 0 {
                    f.rx_max = tn;
                    f.rx_at = now;
                }
                f.pending += 1;
                let every = if matches!(f.kind, Kind::Cubic | Kind::Bbr) { 2 } else { 64 };
                if f.pending == 1 && every > 2 {
                    push(&mut q, now + ((path.rtt_ms * 125_000.0) as u64).clamp(500_000, 10_000_000), Ev::Tick(i));
                }
                if f.pending >= every {
                    let n = f.pending;
                    f.pending = 0;
                    f.settle(now, (path.jitter_ms * 1e6) as u64);
                    push(&mut q, now + owd, Ev::Ack(i, f.rx_max, n, f.rx_bytes, f.rx_at, f.fin_tn, f.fin_pkts));
                }
            }
            Ev::Tick(i) => {
                let f = &mut fl[i];
                if f.pending > 0 {
                    let n = f.pending;
                    f.pending = 0;
                    f.settle(now, (path.jitter_ms * 1e6) as u64);
                    push(&mut q, now + owd, Ev::Ack(i, f.rx_max, n, f.rx_bytes, f.rx_at, f.fin_tn, f.fin_pkts));
                }
            }
            Ev::Ack(i, tn, n, bytes, rx_at, fin_tn, fin_pkts) => {
                let f = &mut fl[i];
                if f.kind == Kind::Cubic {
                    f.infl -= n as i64;
                    if f.ss {
                        f.w += n as f64;
                    } else {
                        let t = (now - f.epoch) as f64 / 1e9;
                        let k = (f.wmax * 0.75).cbrt();
                        let target = 0.4 * (t - k).powi(3) + f.wmax;
                        let est = f.wmax * 0.7 + 0.53 * t / (path.rtt_ms / 1e3);
                        let to = target.max(est);
                        if to > f.w {
                            f.w += ((to - f.w) / f.w * n as f64).min(n as f64 / 2.0);
                        }
                    }
                } else if f.kind == Kind::Bbr {
                    let rec = f.recs[tn as usize % RING];
                    f.b_acked = rec.sent;
                    f.cc.delivered = bytes;
                    f.cc.dtime = us(rx_at);
                    let dt = us(rx_at).wrapping_sub(rec.dtime) as f64;
                    let round = (tn.wrapping_sub(f.b_end) as i32) >= 0;
                    if round {
                        f.b_end = f.tn;
                        f.b_round += 1;
                    }
                    if rec.dtime != 0 && dt > path.rtt_ms * 500.0 {
                        let v = bytes.wrapping_sub(rec.delivered) as f64 / dt;
                        while f.b_bw.back().is_some_and(|b| b.1 <= v) {
                            f.b_bw.pop_back();
                        }
                        f.b_bw.push_back((f.b_round, v));
                    }
                    while f.b_bw.front().is_some_and(|b| b.0 + 10 < f.b_round) {
                        f.b_bw.pop_front();
                    }
                    let bw = f.b_bw.front().map_or(0.0, |b| b.1); /* bytes per us */
                    if f.b_start && round && bw > 0.0 {
                        if bw > f.b_full.0 * 1.25 {
                            f.b_full = (bw, 0);
                        } else {
                            f.b_full.1 += 1;
                            f.b_start = f.b_full.1 < 3;
                        }
                    }
                    let gain = if f.b_start {
                        2.89
                    } else {
                        if (now - f.b_at) as f64 > path.rtt_ms * 1e6 {
                            f.b_at = now;
                            f.b_phase = (f.b_phase + 1) % 8;
                        }
                        [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0][f.b_phase]
                    };
                    f.b_rate = bw * gain;
                    f.w = if bw > 0.0 { (bw * path.rtt_ms * 1e3 * if f.b_start { 2.89 } else { 2.0 } / PKT as f64).max(4.0) } else { f.w + n as f64 };
                } else {
                    f.iw = (f.iw + n as f64).min(4e5);
                    f.acked_at = now;
                    let rec = f.recs[tn as usize % RING];
                    f.cc.on_rtt(us(now).wrapping_sub(rec.t_tx), us(now));
                    if f.limited != 0 && (tn.wrapping_sub(f.limited) as i32) > 0 {
                        f.limited = 0;
                    }
                    if (tn.wrapping_sub(f.cc.tn_acked) as i32) >= 0 {
                        f.cc.on_ack(&Ack {
                            now: us(now),
                            tn,
                            bytes,
                            rx_us: us(rx_at).wrapping_add(123_456_789), /* unrelated clock */
                            rec,
                            inflight: f.sent.wrapping_sub(rec.sent),
                            next_tn: f.tn,
                            fin_tn,
                            fin_pkts,
                            fin: Some(f.recs[fin_tn as usize % RING]),
                        });
                    }
                    let c = &f.cc;
                    if modes[i].last().is_none_or(|m: &(f64, Mode, u32, u32, u32)| {
                        m.1 != c.mode || (f.kind == Kind::WeirC && now as f64 / 1e9 - m.0 > 0.1)
                    }) {
                        modes[i].push((now as f64 / 1e9, c.mode, c.bw(), c.cwnd / PKT, c.link_loss));
                    }
                }
                try_send = Some(i);
            }
        }
        let Some(i) = try_send else { continue };
        /* send what is allowed */
        loop {
            let f = &mut fl[i];
            if now < f.start {
                break;
            }
            match f.kind {
                Kind::Cubic => {
                    if f.infl as f64 >= f.w {
                        break;
                    }
                    f.infl += 1;
                }
                Kind::Bbr => {
                    if f.b_rate > 0.0 && now < f.pace {
                        if !f.armed {
                            f.armed = true;
                            push(&mut q, f.pace, Ev::Send(i));
                        }
                        break;
                    }
                    if f.sent.wrapping_sub(f.b_acked) as f64 / PKT as f64 >= f.w {
                        /* everything in flight got lost? */
                        if !f.rto {
                            f.rto = true;
                            push(&mut q, now + (path.rtt_ms * 4e6).max(2e8) as u64, Ev::Rto(i));
                            f.iw = f.b_acked as f64;
                        }
                        break;
                    }
                    if f.b_rate > 0.0 {
                        f.pace = f.pace.max(now.saturating_sub(1_000_000)) + (PKT as f64 * 1e3 / f.b_rate) as u64;
                    }
                    f.sent = f.sent.wrapping_add(PKT);
                    f.recs[f.tn as usize % RING] =
                        Rec { t_tx: us(now), delivered: f.cc.delivered, dtime: f.cc.dtime, atx: 0, sent: f.sent, phase: Mode::Open, limited: false };
                }
                _ => {
                    let inflight = f.sent.wrapping_sub(f.cc.sent_acked);
                    if let Kind::WeirApp(r) = f.kind {
                        f.credit = (f.credit + (now - f.credit_at) as f64 * r / 8e9).min(64.0 * PKT as f64);
                        f.credit_at = now;
                        if f.credit < PKT as f64 {
                            f.limited = f.tn - 1;
                            if !f.armed {
                                f.armed = true;
                                push(&mut q, now + ((PKT as f64 - f.credit) * 8e9 / r) as u64 + 1, Ev::Send(i));
                            }
                            break;
                        }
                    }
                    if f.cc.rate != 0 && now < f.pace {
                        if !f.armed {
                            f.armed = true;
                            push(&mut q, f.pace, Ev::Send(i));
                        }
                        break;
                    }
                    let inner_full = inflight as f64 / PKT as f64 >= f.iw;
                    if inflight >= f.cc.cwnd || inner_full {
                        if inner_full {
                            f.limited = f.tn - 1;
                        }
                        let max = (path.rtt_ms * 4e6).max(2e8) as u64;
                        if now - f.acked_at > max {
                            f.cc.on_timeout(f.sent);
                            f.acked_at = now;
                            continue;
                        }
                        if !f.rto {
                            f.rto = true;
                            push(&mut q, f.acked_at + max + 1, Ev::Rto(i));
                        }
                        break;
                    }
                    if f.cc.rate != 0 {
                        let quantum = (f.cc.rate / 4000).clamp(2 * PKT as u64, 65536) * 1_000_000_000 / f.cc.rate;
                        f.pace = f.pace.max(now.saturating_sub(quantum)) + PKT as u64 * 1_000_000_000 / f.cc.rate;
                    }
                    if matches!(f.kind, Kind::WeirApp(_)) {
                        f.credit -= PKT as f64;
                    }
                    f.sent = f.sent.wrapping_add(PKT);
                    let c = &f.cc;
                    f.recs[f.tn as usize % RING] = Rec {
                        t_tx: us(now),
                        delivered: c.delivered,
                        dtime: c.dtime,
                        atx: c.tx_acked,
                        sent: f.sent,
                        phase: c.mode,
                        limited: f.limited != 0,
                    };
                }
            }
            let tn = f.tn;
            f.tn += 1;
            f.sent_total += 1;
            /* the path */
            let mut drop = false;
            if let Some((r, depth)) = path.police {
                tokens = (tokens + (now - tok_at) as f64 * r / 8e9).min(depth);
                tok_at = now;
                drop = tokens < PKT as f64;
                if !drop {
                    tokens -= PKT as f64;
                }
            }
            let backlog = (busy - now as f64).max(0.0);
            qdelay[(now / 10_000_000) as usize] = backlog / 1e6;
            drop |= backlog > path.buf_ms * 1e6;
            let mut at = now as f64 + backlog;
            if !drop {
                busy = at + PKT as f64 / rate;
                at = busy;
                bad = if bad { rng.f() > 1.0 / path.burst } else { rng.f() < path.loss / path.burst / (1.0 - path.loss) };
                drop = bad;
            }
            let j = if path.jitter_ms > 0.0 { rng.f() * path.jitter_ms * 1e6 } else { 0.0 };
            if drop {
                fl[i].lost_total += 1;
                if fl[i].kind == Kind::Cubic {
                    push(&mut q, at as u64 + 2 * owd, Ev::Lost(i));
                }
            } else {
                push(&mut q, (at + j) as u64 + owd, Ev::Arrive(i, tn, PKT, now));
            }
        }
    }
    Report {
        qdelay,
        sent: fl.iter().map(|f| f.sent_total).collect(),
        lost: fl.iter().map(|f| f.lost_total).collect(),
        got: fl.into_iter().map(|f| f.got).collect(),
        modes,
    }
}

/* ---- what the algorithm promises ------------------------------------------------- */

/// Share of the capacity used between 2 and 5 s, and loss beyond the link's own.
fn alone(p: &Path) -> (f64, f64) {
    let r = run(p, &[(Kind::Weir, 0.0)], 5.0, 7);
    let cap = p.police.map_or(p.rate[0].1, |x| x.0) / 1e9;
    (r.gbit(0, 2.0, 5.0) / cap / (1.0 - p.loss), r.loss(0) - p.loss)
}

#[test]
fn fills_lossy_links() {
    for loss in [0.0, 0.01, 0.05, 0.1, 0.2] {
        let (used, extra) = alone(&Path { loss, ..Path::new(1.0, 20.0) });
        assert!(used > 0.95 && extra < 0.01, "{loss}: used {used:.2} extra loss {extra:.3}");
    }
    let (used, _) = alone(&Path { loss: 0.01, jitter_ms: 4.0, ..Path::new(1.0, 20.0) });
    assert!(used > 0.9, "jitter: {used:.2}");
    let (used, _) = alone(&Path { loss: 0.02, burst: 10.0, ..Path::new(1.0, 20.0) });
    assert!(used > 0.8, "bursts: {used:.2}");
}

#[test]
fn ten_gigabit() {
    let (used, extra) = alone(&Path { loss: 0.01, ..Path::new(10.0, 20.0) });
    assert!(used > 0.97 && extra < 0.01, "used {used:.2} extra loss {extra:.3}");
}

#[test]
fn respects_rate_limiters_and_small_buffers() {
    for loss in [0.0, 0.01] {
        let (used, extra) = alone(&Path { loss, police: Some((4e8, 256e3)), ..Path::new(2.0, 20.0) });
        assert!(used > 0.95 && extra < 0.05, "policer: used {used:.2} extra loss {extra:.3}");
    }
    let (used, extra) = alone(&Path { buf_ms: 2.0, ..Path::new(1.0, 20.0) });
    assert!(used > 0.9 && extra < 0.02, "shallow: used {used:.2} extra loss {extra:.3}");
}

#[test]
fn keeps_queues_short() {
    let r = run(&Path { buf_ms: 200.0, ..Path::new(1.0, 20.0) }, &[(Kind::Weir, 0.0)], 5.0, 3);
    let (mean, p95) = r.queue(2.0, 5.0);
    assert!(mean < 3.0 && p95 < 10.0, "{mean:.1}/{p95:.1} ms");
}

#[test]
fn shares() {
    for (first, buf, least) in [(Kind::Weir, 50.0, 0.15), (Kind::Weir, 250.0, 0.15), (Kind::Cubic, 50.0, 0.2), (Kind::Cubic, 250.0, 0.12)] {
        let p = Path { buf_ms: buf, polite: true, ..Path::new(0.1, 50.0) };
        let r = run(&p, &[(first, 0.0), (Kind::Weir, 1.0)], 40.0, 1);
        let (a, b) = (r.gbit(0, 20.0, 40.0), r.gbit(1, 20.0, 40.0));
        assert!(a.min(b) / (a + b) > least && a + b > 0.09, "buffer {buf} ms: {a:.3} and {b:.3}");
    }
}

/// Whatever the path and the mode: what we lose beyond the link's own loss stays
/// small. Anything else would be a congestion collapse of our own making.
#[test]
fn never_collapses() {
    let mut bad = Vec::new();
    for (g, rtt, bdp) in [(10.0, 20.0, 0.1), (10.0, 20.0, 0.02), (1.0, 20.0, 0.1), (0.1, 50.0, 0.1), (1.0, 50.0, 1.0)] {
        for loss in [0.0, 0.01, 0.1] {
            for kind in [Kind::Weir, Kind::WeirC] {
                let p = Path { loss, buf_ms: rtt * bdp, ..Path::new(g, rtt) };
                let r = run(&p, &[(kind, 0.0)], if g > 1.0 { 3.0 } else { 6.0 }, 11);
                let extra = r.loss(0) - loss;
                if extra >= 0.08 {
                    bad.push(format!("{g}G, {rtt} ms, buffer {bdp} bdp, loss {loss}, locked {}: {extra:.3} extra", kind == Kind::WeirC));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// An application below capacity must never be held back, and get more at once
/// when it asks for more. Capacity changes are followed both ways.
#[test]
fn follows_demand_and_capacity() {
    for p in [
        Path::new(1.0, 20.0),
        Path { loss: 0.05, ..Path::new(1.0, 20.0) },
        Path { loss: 0.02, burst: 10.0, ..Path::new(1.0, 20.0) },
        Path { jitter_ms: 5.0, ..Path::new(1.0, 20.0) },
    ] {
        let r = run(&p, &[(Kind::WeirApp(2e8), 0.0)], 5.0, 5);
        let got = r.gbit(0, 1.0, 5.0) / 0.2 / (1.0 - p.loss);
        assert!(got > 0.98, "got {got:.3} of what was offered at loss {} jitter {}", p.loss, p.jitter_ms);
    }
    let p = Path { rate: vec![(0.0, 1e9), (4.0, 2e8), (8.0, 1e9)], ..Path::new(1.0, 20.0) };
    let r = run(&p, &[(Kind::Weir, 0.0)], 12.0, 5);
    let (a, b, c) = (r.gbit(0, 2.0, 4.0), r.gbit(0, 5.0, 8.0) * 5.0, r.gbit(0, 9.5, 12.0));
    assert!(a > 0.95 && b > 0.9 && c > 0.9, "{a:.2} {b:.2} {c:.2}");
}

#[test]
#[ignore = "prints a table for tuning"]
fn table() {
    let g = |gbit: f64, rtt: f64| Path::new(gbit, rtt);
    let mut cases: Vec<(String, Path)> = Vec::new();
    for (gb, rtt) in [(10.0, 0.5), (10.0, 20.0), (10.0, 50.0), (1.0, 20.0), (0.1, 50.0), (0.02, 80.0)] {
        for loss in [0.0, 0.001, 0.01, 0.05, 0.1, 0.2] {
            cases.push((format!("{gb}G/{rtt}ms loss {:.1}%", loss * 100.0), Path { loss, ..g(gb, rtt) }));
        }
    }
    for (gb, rtt) in [(10.0, 20.0), (0.1, 50.0)] {
        cases.push((format!("{gb}G/{rtt} shallow 10%"), Path { buf_ms: rtt / 10.0, ..g(gb, rtt) }));
        cases.push((format!("{gb}G/{rtt} deep 5x"), Path { buf_ms: rtt * 5.0, ..g(gb, rtt) }));
        cases.push((format!("{gb}G/{rtt} policer 1/5"), Path { police: Some((gb * 2e8, 256e3)), ..g(gb, rtt) }));
        cases.push((format!("{gb}G/{rtt} policer 1/5 loss 1%"), Path { police: Some((gb * 2e8, 256e3)), loss: 0.01, ..g(gb, rtt) }));
        cases.push((format!("{gb}G/{rtt} burst 2%x10"), Path { loss: 0.02, burst: 10.0, ..g(gb, rtt) }));
        cases.push((format!("{gb}G/{rtt} jitter 20% loss 1%"), Path { jitter_ms: rtt / 5.0, loss: 0.01, ..g(gb, rtt) }));
    }
    let only = std::env::var("ONLY").unwrap_or_default();
    cases.retain(|c| c.0.contains(&only));
    let run1 = |(name, p): &(String, Path)| {
        let kind = match std::env::var("KIND").as_deref() {
            Ok("compete") => Kind::WeirC,
            Ok("cubic") => Kind::Cubic,
            _ => Kind::Weir,
        };
        let r = run(p, &[(kind, 0.0)], 8.0, 1);
        let cap = p.police.map_or(p.rate[0].1, |x| x.0) / 1e9;
        let (qm, q95) = r.queue(2.0, 8.0);
        let u = |a, b| r.gbit(0, a, b) / cap / (1.0 - p.loss);
        println!(
            "{name:32} use 0-1s {:.2} 2-8s {:.2}  queue {qm:7.2}/{q95:7.2} ms  extra loss {:5.2}%  {}",
            u(0.0, 1.0),
            u(2.0, 8.0),
            (r.loss(0) - p.loss) * 100.0,
            r.modes[0].iter().filter(|m| m.1 == Mode::Compete).count()
        );
    };
    std::thread::scope(|s| {
        for c in cases.chunks(cases.len().div_ceil(4).max(1)) {
            s.spawn(move || c.iter().for_each(run1));
        }
    });
}

#[test]
#[ignore = "prints a table for tuning"]
fn sharing() {
    std::thread::scope(|s| {
        for (gb, rtt) in [(10.0, 20.0), (0.1, 50.0)] {
            for b in [1.0, 0.25, 0.1, 5.0] {
                s.spawn(move || {
                    for k in [Kind::Cubic, Kind::Weir] {
                        let p = Path { buf_ms: rtt * b, ..Path::new(gb, rtt) };
                        let secs = if gb > 1.0 { 15.0 } else { 40.0 };
                        let r = run(&p, &[(k, 0.0), (Kind::Weir, 1.0)], secs, 1);
                        let (x, y) = (r.gbit(0, secs * 0.6, secs), r.gbit(1, secs * 0.6, secs));
                        println!(
                            "{gb:4}G/{rtt} buffer {b:4} bdp, first {:6} {x:7.3}, weir {y:7.3}  ratio {:6.2} use {:.2} queue {:.1} ms",
                            if k == Kind::Cubic { "cubic" } else { "weir" },
                            y / x,
                            (x + y) / gb,
                            r.queue(secs * 0.6, secs).0
                        );
                    }
                });
            }
        }
    });
}

#[test]
#[ignore = "prints one timeline: CASE=burst|jitter|..."]
fn timeline() {
    let g = Path::new;
    let c = std::env::var("CASE").unwrap_or_default();
    let (p, flows, secs): (Path, Vec<(Kind, f64)>, f64) = match c.as_str() {
        "burst" => (Path { loss: 0.02, burst: 10.0, ..g(10.0, 20.0) }, vec![(Kind::Weir, 0.0)], 3.0),
        "jitter" => (Path { jitter_ms: 4.0, loss: 0.01, ..g(10.0, 20.0) }, vec![(Kind::Weir, 0.0)], 3.0),
        "shallow" => (Path { buf_ms: 2.0, ..g(10.0, 20.0) }, vec![(Kind::Cubic, 0.0), (Kind::Weir, 1.0)], 12.0),
        "shallow2" => (Path { buf_ms: 5.0, ..g(0.1, 50.0) }, vec![(Kind::Cubic, 0.0), (Kind::Weir, 1.0)], 12.0),
        "weirs" => (Path { buf_ms: 5.0, ..g(0.1, 50.0) }, vec![(Kind::Weir, 0.0), (Kind::Weir, 1.0)], 12.0),
        "weirs10" => (Path { buf_ms: 2.0, ..g(10.0, 20.0) }, vec![(Kind::Weir, 0.0), (Kind::Weir, 1.0)], 8.0),
        "weirs1" => (g(0.1, 50.0), vec![(Kind::Weir, 0.0), (Kind::Weir, 1.0)], 40.0),
        "cubics" => (Path { buf_ms: 12.5, ..g(0.1, 50.0) }, vec![(Kind::Cubic, 0.0), (Kind::Cubic, 1.0)], 40.0),
        "cubics10" => (Path { buf_ms: 2.0, ..g(10.0, 20.0) }, vec![(Kind::Cubic, 0.0), (Kind::Cubic, 1.0)], 15.0),
        "q25" => (Path { buf_ms: 5.0, ..g(10.0, 20.0) }, vec![(Kind::Cubic, 0.0), (Kind::Weir, 1.0)], 15.0),
        "dc" => (g(10.0, 0.5), vec![(Kind::Weir, 0.0)], 1.0),
        "new1" => (g(0.1, 50.0), vec![(Kind::Cubic, 0.0), (Kind::Weir, 1.0)], 40.0),
        "col1" => (Path { buf_ms: 5.0, loss: 0.1, ..g(0.1, 50.0) }, vec![(Kind::Weir, 0.0)], 6.0),
        "comps" => (Path { buf_ms: 2.0, ..g(10.0, 20.0) }, vec![(Kind::WeirC, 0.0)], 3.0),
        "comp" => (g(0.1, 50.0), vec![(Kind::WeirC, 0.0)], 8.0),
        "pol10" => (Path { police: Some((2e9, 256e3)), ..g(10.0, 20.0) }, vec![(Kind::Weir, 0.0)], 8.0),
        "policer" => (Path { police: Some((2e7, 256e3)), ..g(0.1, 50.0) }, vec![(Kind::Weir, 0.0)], 8.0),
        _ => (Path { buf_ms: 5.0, ..g(0.1, 50.0) }, vec![(Kind::Weir, 0.0)], 4.0),
    };
    let r = run(&p, &flows, secs, 11);
    for (f, m) in r.modes.iter().enumerate() {
        for (i, (t, m, bw, cwnd, ll)) in m.iter().enumerate() {
            if i < 90 {
                println!("flow {f} {t:7.3} {:8} bw {:8} Mbit cwnd {cwnd:6} link {:.2}%", format!("{m:?}"), *bw / 125, *ll as f64 / 655.36);
            }
        }
        println!("flow {f} Gbit/s per half second: {:?}", (0..(secs * 2.0) as usize).map(|i| (r.gbit(f, i as f64 / 2.0, i as f64 / 2.0 + 0.5) * 1000.0) as u32).collect::<Vec<_>>());
        println!("extra loss {:.2}%", (r.loss(f) - p.loss) * 100.0);
    }
}

#[test]
#[ignore = "prints the spread over seeds for bursty loss"]
fn seeds() {
    for (g, burst, jit) in [(1.0, 10.0, 0.0), (10.0, 10.0, 0.0), (1.0, 1.0, 4.0)] {
        let v: Vec<String> = (1..13)
            .map(|s| {
                let p = Path { loss: 0.02, burst, jitter_ms: jit, ..Path::new(g, 20.0) };
                let r = run(&p, &[(Kind::Weir, 0.0)], 5.0, s);
                format!("{:.2}/{:.2}", r.gbit(0, 0.0, 2.0) / g, r.gbit(0, 2.0, 5.0) / g)
            })
            .collect();
        println!("{g}G burst {burst} jitter {jit}: {}", v.join(" "));
    }
}

#[test]
#[ignore = "prints how two tunnels share, over seeds"]
fn twins() {
    std::thread::scope(|t| {
        for (g, rtt) in [(10.0, 20.0), (1.0, 20.0), (0.1, 50.0)] {
            t.spawn(move || {
                for bdp in [0.1, 0.25, 1.0] {
                    let v: Vec<String> = (1..5)
                        .map(|seed| {
                            let p = Path { buf_ms: rtt * bdp, ..Path::new(g, rtt) };
                            let r = run(&p, &[(Kind::Weir, 0.0), (Kind::Weir, 1.0)], if g > 1.0 { 8.0 } else { 20.0 }, seed);
                            let (from, to) = if g > 1.0 { (4.0, 8.0) } else { (8.0, 20.0) };
                            format!("{:.0}%", 100.0 * r.gbit(1, from, to) / (r.gbit(0, from, to) + r.gbit(1, from, to)))
                        })
                        .collect();
                    println!("{g}G/{rtt} buffer {bdp} bdp, share of the newcomer: {}", v.join(" "));
                }
            });
        }
    });
}

/// Our share of the link next to an ordinary download that is there first or joins.
#[test]
#[ignore = "prints shares against CUBIC and BBR"]
fn rivals() {
    std::thread::scope(|t| {
        for (g, rtt, bdp) in [(0.2, 50.0, 1.0), (0.05, 40.0, 0.25), (0.02, 40.0, 12.0), (1.0, 20.0, 0.25), (1.0, 20.0, 1.0), (10.0, 20.0, 0.25), (10.0, 20.0, 1.0)] {
            t.spawn(move || {
                let p = Path { buf_ms: rtt * bdp, ..Path::new(g, rtt) };
                let secs = if g > 1.0 { 8.0 } else { 20.0 };
                let mut l = format!("{g:5}G {rtt} ms buffer {bdp:4} bdp:");
                for rival in [Kind::Cubic, Kind::Bbr, Kind::Weir] {
                    for late in [true, false] {
                        let f = if late { [(rival, 0.0), (Kind::Weir, 1.0)] } else { [(Kind::Weir, 0.0), (rival, 1.0)] };
                        let (r, me) = (run(&p, &f, secs, 1), late as usize);
                        let (a, b) = (r.gbit(me, secs / 3.0, secs), r.gbit(1 - me, secs / 3.0, secs));
                        let (q, _) = r.queue(secs / 3.0, secs);
                        let _ = b;
                        /* what is left for payload if repairs take what is lost, plus a fifth for not knowing which */
                        let net = a * (1.0 - 1.2 * r.loss(me));
                        l += &format!("  {} {:3.0}% net (lost {:4.1}%, {:3.0} ms)", if late { "late " } else { "first" }, 100.0 * net / g, 100.0 * r.loss(me), q);
                    }
                    l += " |";
                }
                println!("{l}");
            });
        }
    });
}
