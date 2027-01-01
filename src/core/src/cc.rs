// SPDX-License-Identifier: GPL-2.0
//! Weir: congestion control for the outer TCP.
//!
//! The tunnel hides losses from the TCP connections inside, which takes away
//! their congestion signal. So the outer connection needs a congestion control
//! of its own, and one that is made for the job: the links in question lose
//! packets for no reason, are policed without a queue, or shared with greedy
//! downloads, and the tunnel must neither collapse, nor starve, nor bully.
//!
//! What arrives is judged by three signals, all taken at the receiver: bytes
//! per time, one-way delay relative to its floor, and loss. None of them means
//! much alone; Weir therefore varies its own rate and watches the response.
//!
//! | mode    | behaviour | answers |
//! |---------|-----------|---------|
//! | OPEN    | not paced, window grows with delivery | is there a bottleneck? |
//! | DRAIN   | half rate | does the queue shrink with us, i.e. is it ours? |
//! | CRUISE  | rate = delivery rate | |
//! | UP      | 5/4 and more | is there room? |
//! | DOWN    | 3/4 | what does the link lose when it is not full? |
//! | COMPETE | see `Press`, or a cubic window | somebody else fills the queue: take it, or a fair share |
//!
//! * Loss among DOWN packets is the link's own. It is made up for in the
//!   sending rate, drives FEC, and is never taken for congestion.
//! * Loss beyond that without delay is a rate limiter: stay at what it let
//!   through. With delay and while cruising, somebody else overflowed the
//!   buffer: switch to COMPETE, which takes what it can (or, if asked to be polite,
//!   backs off and grows like CUBIC) but disregards the link's own loss.
//! * Delay is one-way, so congestion on the way back does not count.
//!
//! Rates are in KB/s (bytes per ms), times in us, bytes as on an Ethernet.

use crate::util::{before, ewma, icbrt, isqrt, scale};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Mode {
    Open,
    Drain,
    Up,
    Down,
    Cruise,
    Compete,
}

/// Remembered for every transmission until it is acknowledged.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Rec {
    pub t_tx: u32,
    /// Receiver's byte counter and clock, and send time of the newest packet
    /// acknowledged, at the time this one was sent
    pub delivered: u32,
    pub dtime: u32,
    pub atx: u32,
    /// Bytes sent up to and including this packet
    pub sent: u32,
    pub phase: Mode,
    /// The sender had nothing else to send
    pub limited: bool,
}

pub struct Ack {
    pub now: u32,
    pub tn: u32,
    pub bytes: u32,
    pub rx_us: u32,
    pub rec: Rec,
    /// Bytes sent after the acknowledged packet
    pub inflight: u32,
    /// Number the next packet will get
    pub next_tn: u32,
    /// For loss only packets count that had their chance to arrive late: of
    /// those up to `fin_tn`, `fin_pkts` made it.
    pub fin_tn: u32,
    pub fin_pkts: u32,
    /// What was remembered for `fin_tn`, if it still is
    pub fin: Option<Rec>,
}

/// Loss of our own making we accept in order to push others aside.
const PRESS_LOSS: u32 = 65536 * 25 / 100;
const ROUNDS: usize = 10;
const MIN_WIN: u32 = 15_000_000;
const CRUISE_RTTS: u32 = 6;
const PKT: u32 = 1514;
/// Window without any information: what 30 fresh TCP connections would send.
const CWND_INIT: u32 = 300 * PKT;
const CWND_MIN: u32 = 32 * PKT;
/// Packets per loss measurement, packets remembered by the averages, initial
/// variance of loss relative to independent loss (1/16).
const LOSS_WIN: u32 = 200;
const LOSS_MEM: u32 = 1500;
const BURST: u32 = 9 * 16;
/// Highest link loss made up for by sending more.
const LOSS_CAP: u32 = 65536 * 35 / 100;
const ONE: u32 = 65536;
/// Queue decay per unit of time at half rate, in %, from which on we consider
/// ourselves alone (50 would be exact).
const OWN_SLOPE: u32 = 43;

#[derive(Clone, Copy, PartialEq)]
enum Queue {
    Ours,
    Shared,
    Gone,
}

/// Minimum over the last one to two windows.
#[derive(Clone, Copy, Default)]
struct WinMin {
    cur: u32,
    prev: u32,
    at: u32,
    valid: bool,
}

impl WinMin {
    fn add(&mut self, v: u32, now: u32) {
        if !self.valid {
            *self = WinMin { cur: v, prev: v, at: now, valid: true };
        } else if now.wrapping_sub(self.at) > MIN_WIN {
            self.prev = self.cur;
            self.cur = v;
            self.at = now;
        } else if before(v, self.cur) {
            self.cur = v;
        }
    }

    fn get(&self) -> u32 {
        if before(self.cur, self.prev) {
            self.cur
        } else {
            self.prev
        }
    }
}

/// Maximum over the last `ROUNDS` round trips.
#[derive(Clone, Copy, Default)]
struct RoundMax {
    v: [u32; ROUNDS],
    round: u32,
}

impl RoundMax {
    fn add(&mut self, round: u32, v: u32) {
        while self.round != round {
            if round.wrapping_sub(self.round) > ROUNDS as u32 {
                self.round = round.wrapping_sub(ROUNDS as u32);
            }
            self.round = self.round.wrapping_add(1);
            self.v[self.round as usize % ROUNDS] = 0;
        }
        let s = &mut self.v[round as usize % ROUNDS];
        *s = (*s).max(v);
    }

    fn reset(&mut self, round: u32, v: u32) {
        *self = RoundMax { v: [0; ROUNDS], round };
        self.v[round as usize % ROUNDS] = v;
    }

    fn get(&self) -> u32 {
        self.v.iter().fold(0, |a, b| a.max(*b))
    }
}

/// Loss and delay over a run of packets that were sent in the same mode.
#[derive(Clone, Copy)]
struct LossWin {
    phase: Mode,
    tn: u32,
    pkts: u32,
    bytes: u32,
    rx: u32,
    tx: u32,
    sent: u32,
    at: u32,
    q_sum: u64,
    q_n: u32,
}

/// Window growth and back-off of RFC 9438, in packets.
#[derive(Clone, Copy, Default)]
struct Cubic {
    w: u32,
    w_max: u32,
    k_ms: u32,
    epoch: u32,
    /// Time of the last reduction
    cut_at: u32,
    /// Additive part for short round trips, 1/1024 packets
    w_est: u64,
    /// A newcomer doubles until the first loss, like any TCP
    slow_start: bool,
}

impl Cubic {
    fn start(w: u32, now: u32) -> Cubic {
        Cubic { w, w_max: w, k_ms: 0, epoch: now, cut_at: now, w_est: (w as u64) << 10, slow_start: false }
    }

    fn back_off(&mut self, now: u32) {
        self.slow_start = false;
        /* fast convergence: leave room if the peak was below the last one */
        self.w_max = if self.w < self.w_max { self.w / 20 * 17 } else { self.w };
        self.w = (self.w / 10 * 7).max(CWND_MIN / PKT);
        self.w_est = (self.w as u64) << 10;
        /* K = cbrt(W_max * 0.3 / 0.4) s */
        self.k_ms = icbrt(self.w_max.saturating_sub(self.w) as u64 * 2_500_000_000);
        self.epoch = now;
        self.cut_at = now;
    }

    fn grow(&mut self, acked: u32, idle_path: bool, now: u32) {
        if self.slow_start {
            self.w += acked;
            self.w_max = self.w;
            return;
        }
        if idle_path {
            /* nobody uses the capacity: take some, and start over from there */
            self.w += (acked / 12).max((acked != 0) as u32);
            self.w_max = self.w_max.max(self.w);
            self.w_est = (self.w as u64) << 10;
            self.epoch = now.wrapping_sub(self.k_ms.saturating_mul(1000));
            return;
        }
        let t = ((now.wrapping_sub(self.epoch) as i32).max(0) / 1000) as i64 - self.k_ms as i64;
        let t = t.clamp(-100_000, 100_000);
        /* 0.4 * t^3, t in s */
        let target = self.w_max as i64 + t * t * t / 2_500_000_000;
        self.w_est += ((acked as u64) << 10) * 9 / 17 / self.w.max(1) as u64;
        let w = target.max((self.w_est >> 10) as i64).max(0) as u32;
        /* never more than half a window per round trip */
        self.w = self.w.max(w.min(self.w + acked / 2 + 1));
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Try {
    Wait,
    Up,
    Down,
}

/// Taking capacity from others: send whatever there is to send, and repair what
/// gets lost, so that the senders inside go on growing while others back off.
/// The only question is whether less would do as well. If a bit less sent means
/// less delivered, somebody else took it. If not, we are alone, and the rest
/// was only queued or lost.
struct Press {
    /// Measure from packets on that were sent after the last change
    mark: u32,
    on: bool,
    bytes: u32,
    rx: u32,
    tn: u32,
    pkts: u32,
    q_sum: u64,
    q_n: u32,
    /// Most packets in flight during this measurement
    top: u32,
    /// Window and delivery rate before the last change
    w0: u32,
    b0: u32,
    tried: Try,
    /// Size of the change, 1/65536
    by: u32,
    /// Window for a tolerable loss, if the last one was not
    back: u32,
    /// No limit
    open: bool,
    /// Somebody else is known to be there
    company: bool,
    /// Measurements until the next experiment, and how many after that one
    wait: u32,
    hold: u32,
}

impl Press {
    const IDLE: Press = Press {
        mark: 0,
        on: false,
        bytes: 0,
        rx: 0,
        tn: 0,
        pkts: 0,
        q_sum: 0,
        q_n: 0,
        top: 0,
        w0: 0,
        b0: 0,
        tried: Try::Wait,
        by: 0,
        back: 0,
        open: false,
        company: false,
        wait: 2,
        hold: 2,
    };
}

pub struct Cc {
    /// Take from others what we can instead of sharing with them
    pub aggressive: bool,
    press: Press,
    pub srtt: u32,
    pub rttvar: u32,
    pub min_rtt: u32,
    rtt_min: WinMin,
    /// One-way delay to the peer on two unrelated clocks: only differences count
    owd_min: WinMin,
    owd_last: u32,
    pub jitter: u32,

    pub delivered: u32,
    pub dtime: u32,
    pub tn_acked: u32,
    pub tx_acked: u32,
    pub sent_acked: u32,

    round: u32,
    round_end: u32,
    r_low: u32,
    r_n: u32,
    r_bw: u32,
    r_bw_prev: u32,
    /// Rounds in a row in which even the fastest packet was queued
    standing: u32,

    bw: RoundMax,
    /// Pacing rate in bytes/s, 0: not paced
    pub rate: u64,
    /// Bytes allowed in flight
    pub cwnd: u32,
    pub mode: Mode,

    gain_up: u32,
    bw_before: u32,
    /// Start of the mode, lowest queueing delay in it
    ph_at: u32,
    ph_low: u32,
    /// Queue ownership test: first packet sent in DRAIN and the queue it met
    t_n: u32,
    t_tx: u32,
    t_q: u32,
    /// The same for UP, plus the last packet
    u_tx: u32,
    t_sent: u32,
    u_sent: u32,
    u_q: u32,
    ours: bool,
    /// When to run the next test while competing, and the interval
    test_at: u32,
    test_iv: u32,
    /// DRAIN is a test while competing: go on as before if it fails
    testing: bool,
    /// End of the last competition
    left_at: u32,

    /// Running at a known rate limit until then
    pub capped: bool,
    cap_at: u32,
    cap_us: u32,
    /// Last limit found
    cap_bw: u32,
    /// Sending rate and loss that led there, and packets sent and lost since:
    /// if slowing down did not help it was no rate limit
    cap_s: u32,
    cap_p: u32,
    cap_n: u32,
    cap_lost: u32,
    /// Experiments in a row that spoke against a rate limit
    cap_no: u32,
    /// Slowing down did help: what is lost now is the link's own
    cap_ok: bool,
    /// Windows with a queue since competing began, rounds without since then
    quiet: u32,
    /// Queueing delay at which the buffer was seen to overflow
    q_full: u32,

    /// 1/65536: all loss, the link's own, loss at full speed
    pub loss: u32,
    pub link_loss: u32,
    fast_loss: u32,
    /// How clustered losses are: variance relative to independent loss, 1/16
    burst: u32,
    /// The same without a safety margin, to size parity by
    pub spread: u32,
    /// Sending rate for which `link_loss` was known to hold in OPEN
    s_ref: u32,
    w: LossWin,
    cubic: Cubic,
    /// Nothing but OPEN so far
    fresh: bool,
    /// Lowest loss of the last windows while competing
    /// Time of the last acknowledgement in COMPETE
    c_at: u32,
    /// Short interval in OPEN: start, lowest delay, samples, receiver state
    o_at: u32,
    o_low: u32,
    o_n: u32,
    o_busy: u32,
    /// Windows in a row with terrible loss, is that under investigation, and
    /// was it found to be the link's
    o_bad: u32,
    o_back: bool,
    o_known: bool,
    o_bytes: u32,
    o_rx: u32,
}

fn kbs(bytes: u32, us: u32) -> u32 {
    if us == 0 {
        0
    } else {
        scale(bytes, 1000, us)
    }
}

/// Average over a number of packets rather than of windows.
fn avg_loss(avg: &mut u32, p: u32, n: u32, mem: u32) {
    let d = (p as i64 - *avg as i64) * n.min(mem) as i64 / mem as i64;
    *avg = (*avg as i64 + d) as u32;
}

/// Did more packets get lost than the link's own loss explains? Counts, so that
/// a handful is enough where normally nothing is lost.
fn surprising(lost: u32, n: u32, link: u32, few: u32, burst: u32) -> bool {
    let e = n as u64 * link as u64;
    lost as u64 > few as u64 + e / ONE as u64 + 3 * isqrt(burst as u64 * e * 16 / ONE as u64) as u64 / 16
}

/// Is `p`, seen in `n` packets, more than margin and chance make of `expect`?
fn excess(p: u32, expect: u32, margin: u32, n: u32, burst: u32) -> bool {
    let n = n.max(1) as u64;
    let var = (expect as u64).max(ONE as u64 / n) * ONE as u64 / n * burst as u64 / 16;
    p > expect + margin + 3 * isqrt(var)
}

impl Cc {
    pub const fn new() -> Cc {
        const W: WinMin = WinMin { cur: 0, prev: 0, at: 0, valid: false };
        Cc {
            aggressive: false,
            press: Press::IDLE,
            srtt: 0,
            rttvar: 0,
            min_rtt: 0,
            rtt_min: W,
            owd_min: W,
            owd_last: 0,
            jitter: 0,
            delivered: 0,
            dtime: 0,
            tn_acked: 0,
            tx_acked: 0,
            sent_acked: 0,
            round: 0,
            round_end: 0,
            r_low: 0,
            r_n: 0,
            r_bw: 0,
            r_bw_prev: 0,
            standing: 0,
            bw: RoundMax { v: [0; ROUNDS], round: 0 },
            rate: 0,
            cwnd: CWND_INIT,
            mode: Mode::Open,
            gain_up: 320,
            bw_before: 0,
            ph_at: 0,
            ph_low: u32::MAX,
            t_n: 0,
            t_tx: 0,
            t_q: 0,
            u_tx: 0,
            t_sent: 0,
            u_sent: 0,
            u_q: 0,
            ours: false,
            test_at: 0,
            test_iv: 0,
            left_at: 0,
            capped: false,
            cap_at: 0,
            cap_us: 0,
            cap_bw: 0,
            cap_s: 0,
            cap_p: 0,
            quiet: 0,
            cap_no: 0,
            cap_ok: false,
            testing: false,
            cap_n: 0,
            cap_lost: 0,
            q_full: 0,
            loss: 0,
            link_loss: 0,
            fast_loss: 0,
            burst: BURST,
            spread: 16,
            s_ref: 0,
            w: LossWin { phase: Mode::Open, tn: 0, pkts: 0, bytes: 0, rx: 0, tx: 0, sent: 0, at: 0, q_sum: 0, q_n: 0 },
            cubic: Cubic { w: 0, w_max: 0, k_ms: 0, epoch: 0, cut_at: 0, w_est: 0, slow_start: false },
            fresh: false,
            c_at: 0,
            o_at: 0,
            o_low: 0,
            o_n: 0,
            o_busy: 0,
            o_bad: 0,
            o_back: false,
            o_known: false,
            o_bytes: 0,
            o_rx: 0,
        }
    }

    /// Nothing came back for so long that whatever is in flight must be gone.
    pub fn on_timeout(&mut self, sent: u32) {
        self.sent_acked = sent;
        if self.mode == Mode::Open {
            self.cwnd = (self.cwnd / 2).max(CWND_MIN);
        }
    }

    /// The sender was silent for a while: what we knew may be history.
    pub fn idle(&mut self) {
        self.mode = Mode::Open;
        self.rate = 0;
        self.cwnd = CWND_INIT;
        self.gain_up = 320;
        self.s_ref = 0;
        self.capped = false;
        self.standing = 0;
        self.o_busy = 0;
        self.q_full = 0;
        self.fast_loss = self.link_loss;
        self.bw.reset(self.round, 0);
    }

    /// Compete from the start and for good.
    #[cfg(test)]
    pub fn force_compete(&mut self) {
        self.compete(0, false, 0);
        self.cubic.w = 10;
        self.cubic.slow_start = true;
        self.cwnd = 10 * PKT;
        self.test_at = u32::MAX / 2 - 1;
    }

    /// Push others aside, or share with them?
    pub fn set_aggressive(&mut self, v: bool, now: u32) {
        if v != self.aggressive {
            self.aggressive = v;
            self.press = Press::IDLE;
            self.cubic = Cubic::start(self.cubic.w, now);
        }
    }

    pub fn bw(&self) -> u32 {
        self.bw.get()
    }

    /// Time packets currently spend queued on the path.
    pub fn qdelay(&self) -> u32 {
        if self.owd_min.valid {
            self.owd_last.wrapping_sub(self.owd_min.get())
        } else {
            0
        }
    }

    pub fn on_rtt(&mut self, rtt: u32, now: u32) {
        let rtt = rtt.max(1);
        if self.srtt == 0 {
            self.srtt = rtt;
            self.rttvar = rtt / 2;
        } else {
            let d = rtt as i64 - self.srtt as i64;
            self.rttvar = (self.rttvar as i64 + (d.abs() - self.rttvar as i64) / 4) as u32;
            self.srtt = (self.srtt as i64 + d / 8).max(1) as u32;
        }
        self.rtt_min.add(rtt, now);
        self.min_rtt = self.rtt_min.get();
    }

    fn rtt(&self) -> u32 {
        self.min_rtt.max(100)
    }

    /// Delay beyond the floor that is a queue and not jitter.
    fn thresh(&self) -> u32 {
        self.rtt() / 8 + self.rtt().clamp(300, 2000) + 2 * self.jitter
    }

    /// Lower bar: loss that comes with this much delay is suspicious.
    fn thresh_loss(&self) -> u32 {
        self.rtt() / 32 + self.rtt().clamp(200, 1000) / 2 + 2 * self.jitter
    }

    fn bdp(&self) -> u32 {
        scale(self.bw(), self.rtt(), 1000).min(u32::MAX / 8)
    }

    fn enter(&mut self, mode: Mode, now: u32) {
        if mode == Mode::Up {
            self.bw_before = self.bw();
        }
        self.mode = mode;
        self.ph_at = now;
        self.ph_low = u32::MAX;
        if mode != Mode::Down {
            self.t_n = 0;
        }
        self.ours = false;
    }

    /// A rate limit made itself felt: what came through is what it allows.
    /// Stay there for a while instead of running into it every cycle.
    fn cap(&mut self, rate: u32, sent: u32, p: u32, now: u32) {
        let first = self.mode == Mode::Open;
        /* this window may include a pause; the limit is at least what we have seen */
        let rate = if first { rate.max(self.r_bw).max(self.r_bw_prev) } else { rate };
        if rate == 0 {
            return;
        }
        self.bw.reset(self.round, rate);
        if !self.capped {
            self.capped = true;
            self.cap_at = now;
            /* ask again soon, but not so soon if the answer is always the same */
            let (soon, late) = (8 * self.rtt(), (32 * self.rtt()).max(2_000_000));
            let same = rate <= self.cap_bw.saturating_add(self.cap_bw / 16);
            self.cap_us = if first || !same { soon } else { (self.cap_us * 2).clamp(soon, late) };
            self.cap_bw = rate;
        }
        /* asking costs what exceeds the limit: be modest, success makes bolder */
        self.gain_up = 288;
        self.fast_loss = self.link_loss;
        self.cap_s = sent;
        self.cap_p = p;
        self.cap_n = 0;
        self.cap_lost = 0;
        self.cap_ok = false;
        if first {
            self.enter(Mode::Drain, now);
        }
    }

    /// Running at the supposed limit: is the loss gone? A limiter lets a
    /// constant rate through, a bad link a constant share.
    fn verify(&mut self, lost: u32, n: u32, rate: u32, sent: u32, now: u32) {
        if self.cap_ok {
            let p = scale(lost, ONE, n);
            if !excess(p, self.link_loss, ONE / 50, n, self.burst) {
                self.learn_burst(lost, n);
                avg_loss(&mut self.link_loss, p, n, 2 * LOSS_MEM);
                self.fast_loss = self.link_loss;
                return;
            }
            self.cap_ok = false;
            self.cap_s = sent;
            self.cap_p = p;
        }
        self.cap_n += n;
        self.cap_lost += lost;
        if self.cap_n < 2 * LOSS_WIN {
            return;
        }
        let p = scale(self.cap_lost, ONE, self.cap_n);
        self.cap_n = 0;
        self.cap_lost = 0;
        if p < self.link_loss + ONE / 100 {
            self.cap_no = 0;
            self.cap_ok = true;
            self.o_back = false;
            return;
        }
        /* loss to expect now if that limit exists */
        let through = scale(ONE - self.cap_p, self.cap_s, sent.max(1)).min(ONE);
        let limiter = (ONE - through).max(self.link_loss);
        if self.cap_p > limiter + ONE / 40 && p > (limiter + self.cap_p) / 2 {
            /* a token bucket can fool us once */
            self.cap_no += 1;
            if self.cap_no >= 2 {
                self.link_loss = p;
                self.fast_loss = p;
                self.capped = false;
                self.cap_no = 0;
                self.gain_up = 512;
                let back = core::mem::take(&mut self.o_back);
                if back {
                    /* it is the link: go on looking for the bottleneck */
                    self.o_known = true;
                    self.s_ref = 0;
                }
                self.enter(if back { Mode::Open } else { Mode::Up }, now);
                return;
            }
        } else {
            self.cap_no = 0;
        }
        self.cap(rate, sent, p, now);
    }

    fn compete(&mut self, inflight: u32, back_off: bool, now: u32) {
        let w = scale(self.bw(), self.srtt.max(self.rtt()), 1000).max(inflight).max(CWND_MIN) / PKT;
        self.cubic = Cubic::start(w, now);
        if back_off {
            self.cubic.back_off(now);
        }
        self.capped = false;
        /* the more often this happens in a row, the longer we expect company */
        if now.wrapping_sub(self.left_at) > 30_000_000 {
            self.test_iv = 0;
        }
        self.test_iv = (self.test_iv * 2).clamp(3_000_000, 30_000_000);
        self.test_at = now.wrapping_add(self.test_iv);
        self.c_at = now;
        self.quiet = 0;
        /* begin with an experiment: without what may be our own queue */
        let q = self.qdelay();
        let by = scale(q, ONE, q + self.rtt()).clamp(ONE / 8, ONE / 2);
        self.press = Press { tried: Try::Down, by, w0: self.cubic.w, b0: self.r_bw.max(self.r_bw_prev), ..Press::IDLE };
        if inflight < CWND_INIT / 4 && self.test_iv != 0 {
            /* A queue, and hardly anything of ours in it: no need to ask. And
             * no time to lose, senders inside that start now need room. */
            self.press = Press { open: true, wait: 8, hold: 8, ..Press::IDLE };
            if self.aggressive {
                self.cubic.w = self.cubic.w.max(CWND_INIT / PKT);
            }
        } else if self.aggressive {
            self.cubic.w = (self.cubic.w - scale(self.cubic.w, by, ONE)).max(CWND_MIN / PKT);
        }
        self.enter(Mode::Compete, now);
    }

    /// The test showed that we are not alone: continue where we were.
    fn resume(&mut self, paused: u32, now: u32) {
        self.cubic.epoch = self.cubic.epoch.wrapping_add(paused);
        self.test_iv = (self.test_iv * 2).clamp(3_000_000, 30_000_000);
        self.test_at = now.wrapping_add(self.test_iv);
        self.quiet = 0;
        self.c_at = now;
        self.enter(Mode::Compete, now);
    }

    fn press(&mut self, a: &Ack, q: u32) {
        let (srtt, thresh, rtt, some) = (self.srtt.max(self.rtt()), self.thresh(), self.rtt(), self.thresh_loss());
        let p = &mut self.press;
        p.top = p.top.max(a.inflight / PKT);
        if p.open {
            /* more than is in use: never in the way of who sends */
            self.cubic.w = self.cubic.w.max(2 * p.top).max(CWND_INIT / PKT);
        }
        if !p.on {
            if p.mark == 0 || !before(a.fin_tn, p.mark) {
                (p.on, p.bytes, p.rx, p.tn, p.pkts) = (true, a.bytes, a.rx_us, a.fin_tn, a.fin_pkts);
                p.top = a.inflight / PKT;
                (p.q_sum, p.q_n) = (0, 0);
            }
            return;
        }
        p.q_sum += q as u64;
        p.q_n += 1;
        let (us, n) = (a.rx_us.wrapping_sub(p.rx), a.fin_tn.wrapping_sub(p.tn));
        let lost = scale(n.saturating_sub(a.fin_pkts.wrapping_sub(p.pkts)), ONE, n.max(1)).saturating_sub(self.link_loss);
        /* disasters need no exact measurement */
        let bad = lost > PRESS_LOSS && n > 4 * LOSS_WIN / 2 && us > srtt / 8;
        if (us < srtt + srtt / 2 || n < 20) && !bad {
            return;
        }
        let got = kbs(a.bytes.wrapping_sub(p.bytes), us);
        /* now, and all along */
        let (end, q) = (q, (p.q_sum / p.q_n as u64) as u32);
        let waste = lost > ONE / 100 || q > thresh;
        /* a fifth of the change in what we send is the least it must do */
        let worth = scale(p.b0, p.by, 5 * ONE);
        let used = p.top >= self.cubic.w / 4 * 3;
        let mut next = Try::Wait;
        match p.tried {
            _ if lost > PRESS_LOSS => {
                next = Try::Down;
                /* with company, this is what we return to */
                p.back = scale(p.top, ONE - lost, ONE - PRESS_LOSS / 5 * 3);
            }
            /* (a queue, not loss, which may be the link's) */
            Try::Down if q.min(end) > some && got < p.b0.saturating_sub(worth) => {
                /* We left room, and the path is as full as before: others took
                 * it. No more of that. */
                p.hold = (p.hold * 2).min(16);
                (p.open, p.company, p.wait) = (p.back == 0, true, p.hold);
                self.cubic.w = if p.open { 2 * p.w0 } else { core::mem::take(&mut p.back) };
            }
            Try::Down if waste => next = Try::Down,
            Try::Down => {
                /* the path is not full any more: nobody else is there */
                self.cubic.w = scale(p.b0, rtt, 1000) / PKT;
                (p.open, p.company, p.hold, p.wait, p.b0, p.back) = (false, false, 4, 4, got, 0);
                if self.test_at != u32::MAX / 2 - 1 {
                    self.left_at = a.now;
                    self.bw.reset(self.round, got.max(1));
                    self.fresh = false;
                    self.gain_up = 320;
                    /* the queue is gone already; somebody may have made room just now */
                    self.enter(Mode::Up, a.now);
                    return;
                }
            }
            Try::Up if got < p.b0.saturating_add(worth) => {
                self.cubic.w = p.w0;
                p.hold = (p.hold * 2).min(16);
                p.wait = p.hold;
                if waste {
                    next = Try::Down;
                }
            }
            Try::Up => {
                /* more helps: how much more? Larger steps while nothing is lost */
                p.hold = 2;
                p.by = if waste { ONE / 16 } else { (p.by * 2).min(ONE) };
                if used {
                    next = Try::Up;
                }
            }
            Try::Wait if lost > ONE / 20 && !p.company => next = Try::Down,
            Try::Wait if !p.open && got < p.b0 - p.b0 / 8 && used => (p.open, p.hold, p.wait) = (true, 2, 2),
            Try::Wait if p.wait > 0 => p.wait -= 1,
            Try::Wait if p.open && waste => next = Try::Down,
            Try::Wait if !p.open && used => {
                p.by = ONE / 16;
                next = Try::Up;
            }
            Try::Wait => {}
        }
        match next {
            Try::Up => {
                (p.w0, p.b0) = (self.cubic.w, got);
                self.cubic.w += scale(self.cubic.w, p.by, ONE).max(4);
            }
            Try::Down => {
                /* just what gets through, or empties the queue: alone, that is as good */
                let mine = if p.company { 0 } else { scale(q, ONE, q + rtt) };
                (p.w0, p.b0, p.by) = (p.top, got, lost.max(mine).clamp(ONE / 8, ONE / 2));
                p.open = false;
                self.cubic.w = self.cubic.w.min(p.top);
                self.cubic.w -= scale(self.cubic.w, p.by, ONE);
            }
            Try::Wait => {}
        }
        p.tried = next;
        self.cubic.w = self.cubic.w.clamp(CWND_MIN / PKT, u32::MAX / 8 / PKT);
        self.cubic.slow_start = false;
        self.press.on = false;
        self.press.mark = a.next_tn.max(1);
    }

    fn delay(&mut self, owd: u32, inflight: u32, now: u32) -> u32 {
        let d = owd.wrapping_sub(self.owd_last) as i32;
        /* only a sparse flow can tell the path's jitter from its own queue */
        if self.owd_min.valid && d.unsigned_abs() < 10_000_000 && inflight < 8 * PKT {
            self.jitter = (self.jitter as i32 + (d.abs() - self.jitter as i32) / 16) as u32;
        }
        self.owd_last = owd;
        self.owd_min.add(owd, now);
        let q = self.qdelay();
        self.r_low = if self.r_n == 0 { q } else { self.r_low.min(q) };
        self.r_n += 1;
        self.ph_low = self.ph_low.min(q);
        q
    }

    /* ---- loss ------------------------------------------------------------------ */

    /// A window of packets that suffered from nothing but the link.
    fn learn_burst(&mut self, lost: u32, n: u32) {
        let e = scale(n, self.link_loss, ONE);
        if e >= 2 {
            let d = lost.abs_diff(e) as u64;
            let v = (d * d * 16 / e as u64).min(16 * 100) as u32;
            ewma(&mut self.burst, v, 6, 24);
            self.burst = self.burst.max(4 * 16);
            ewma(&mut self.spread, v, 12, 12);
        }
    }

    fn judge(&mut self, a: &Ack, fin: &Rec) {
        let (w, now) = (self.w, a.now);
        let n = a.fin_tn.wrapping_sub(w.tn);
        let got = a.fin_pkts.wrapping_sub(w.pkts);
        let lost = n.saturating_sub(got);
        let p = scale(lost, ONE, n);
        let rate = kbs(a.bytes.wrapping_sub(w.bytes), a.rx_us.wrapping_sub(w.rx));
        let sent = kbs(fin.sent.wrapping_sub(w.sent), fin.t_tx.wrapping_sub(w.tx));
        let q = (w.q_sum / w.q_n.max(1) as u64) as u32;
        let queued = q > self.thresh_loss();

        ewma(&mut self.loss, p, 4, 16);
        /* The link cannot lose more than is lost altogether. Believe that at
         * once: an estimate that is too high makes us send too much, which
         * causes the very loss that seems to confirm it. */
        if n >= 50 && excess(self.link_loss, p, ONE / 100, n, self.burst) {
            self.link_loss = p;
            self.fast_loss = self.fast_loss.min(p);
        }
        match w.phase {
            Mode::Open => {
                if n < LOSS_WIN / 2 || self.mode != Mode::Open {
                    return;
                }
                if self.s_ref != 0 && sent > self.s_ref + self.s_ref / 8 && excess(p, self.link_loss, ONE / 20, n, self.burst) {
                    /* sending more only lost more */
                    self.cap(rate, sent, p, now);
                    return;
                }
                let base = if self.o_known { self.link_loss } else { 0 };
                let bad = !fin.limited && excess(p, base, ONE / 10, n, self.burst);
                self.o_bad = if bad { self.o_bad + 1 } else { 0 };
                if self.o_bad >= 2 {
                    /* a terrible link, or a small one that we flood: find out */
                    self.o_bad = 0;
                    self.o_back = true;
                    self.cap(rate, sent, p, now);
                    return;
                }
                let up = if self.s_ref != 0 { 4 } else { 1 };
                ewma(&mut self.link_loss, p, up, 16);
                self.s_ref = sent.max(1);
                self.fast_loss = self.link_loss;
            }
            Mode::Compete => {
                if self.mode != Mode::Compete {
                    return;
                }
                /* More sent than the path has ever delivered: what is lost
                 * then is our doing, whether or not we get to see a queue. To
                 * take it for the link's own and make up for it by sending
                 * even more would be the way into collapse. */
                let bw = self.bw().max(self.r_bw).max(rate);
                let over = sent > bw + bw / 16;
                let more = surprising(lost, n, self.link_loss, if over { 2 } else { 0 }, self.burst);
                /* one reaction per round trip and only to what was sent after the last one */
                if !self.aggressive && (queued || over) && more && !before(w.tx, self.cubic.cut_at) {
                    self.cubic.back_off(now);
                }
                self.quiet = if queued || (over && more) { 0 } else { self.quiet + 1 };
                if queued || over {
                    if p < self.link_loss {
                        avg_loss(&mut self.link_loss, p, n, LOSS_MEM);
                    }
                } else {
                    avg_loss(&mut self.link_loss, p, n, 2 * LOSS_MEM);
                }
            }
            Mode::Up | Mode::Cruise if self.capped => {
                if before(w.at, self.cap_at.wrapping_add(self.srtt)) {
                    return;
                }
                if queued && w.phase == Mode::Cruise && surprising(lost, n, self.link_loss, 2, self.burst) {
                    /* a full buffer, and we did not fill it */
                    self.compete(a.inflight, true, now);
                } else {
                    self.verify(lost, n, rate, sent, now);
                }
            }
            Mode::Up | Mode::Cruise => {
                let bw = self.bw();
                if sent < bw - bw / 8 && !queued {
                    /* the application did not even try: the link's own */
                    avg_loss(&mut self.link_loss, p, n, LOSS_MEM);
                    return;
                }
                avg_loss(&mut self.fast_loss, p, n, LOSS_MEM);
                if self.fast_loss < self.link_loss {
                    let f = self.fast_loss;
                    avg_loss(&mut self.link_loss, f, n, LOSS_MEM);
                    return;
                }
                let full = queued && surprising(lost, n, self.link_loss, 2, self.burst);
                if full {
                    self.q_full = q;
                }
                if (full && w.phase == Mode::Cruise) || excess(self.fast_loss, self.link_loss, ONE / 50, LOSS_MEM, self.burst) {
                    self.cap(rate, sent, self.fast_loss.max(p), now);
                }
            }
            Mode::Down | Mode::Drain => {
                let bw = self.bw();
                self.learn_burst(lost, n);
                if p < self.link_loss {
                    avg_loss(&mut self.link_loss, p, n, LOSS_MEM / 2);
                } else if !queued && excess(p, self.link_loss, ONE / 10, n, self.burst) {
                    /* slower, and much worse than before: less capacity all of a sudden? */
                    self.cap(rate, sent, p, now);
                } else if !queued && (w.phase == Mode::Drain || rate < bw - bw / 8) {
                    /* slower, and less came through: below any rate limit */
                    avg_loss(&mut self.link_loss, p, n, LOSS_MEM / 2);
                }
            }
        }
    }

    /// Cut the packet stream into windows that were sent in the same mode.
    fn on_loss(&mut self, a: &Ack, fin: &Rec, q: u32) {
        let n = a.fin_tn.wrapping_sub(self.w.tn);
        let same = fin.phase == self.w.phase;
        let (want, span) = match self.w.phase {
            Mode::Open => (LOSS_WIN / 2, self.rtt() / 2),
            Mode::Compete => (20, self.srtt.max(self.rtt())),
            _ => (LOSS_WIN, self.rtt() / 2),
        };
        self.w.q_sum += q as u64;
        self.w.q_n += 1;
        if same && (n < want || a.now.wrapping_sub(self.w.at) < span) {
            return;
        }
        if n > 0 && (same || n >= 20 || self.w.phase != Mode::Open) {
            self.judge(a, fin);
        }
        self.w = LossWin {
            phase: fin.phase,
            tn: a.fin_tn,
            pkts: a.fin_pkts,
            bytes: a.bytes,
            rx: a.rx_us,
            tx: fin.t_tx,
            sent: fin.sent,
            at: a.now,
            q_sum: 0,
            q_n: 0,
        };
    }

    /* ---- modes ------------------------------------------------------------------- */

    /// In OPEN, look at a quarter of a round trip at a time: senders double
    /// their rate every round, so every moment counts once the pipe is full.
    /// Returns the capacity if the path was backed up all along.
    fn watch(&mut self, a: &Ack, q: u32, pushing: bool) -> Option<u32> {
        self.o_low = if self.o_n == 0 { q } else { self.o_low.min(q) };
        self.o_n += 1;
        if a.now.wrapping_sub(self.o_at) < (self.rtt() / 4).max(250) || self.o_n < 3 {
            return None;
        }
        let busy = self.o_low > self.thresh();
        /* a link that is never idle delivers at its capacity */
        let rate = kbs(a.bytes.wrapping_sub(self.o_bytes), a.rx_us.wrapping_sub(self.o_rx));
        self.o_busy = if busy { self.o_busy + 1 } else { 0 };
        self.o_at = a.now;
        self.o_n = 0;
        if self.o_busy < 2 {
            self.o_bytes = a.bytes;
            self.o_rx = a.rx_us;
        }
        (self.o_busy >= 3 && pushing).then_some(rate)
    }

    /// We send at half the rate that used to come out. If the queue is all
    /// ours, a packet sent `dt` later finds it `dt / 2` shorter; slower decay
    /// means company, faster that the company left at the same moment.
    fn own_queue(&mut self, a: &Ack, q: u32) -> Option<Queue> {
        if a.rec.phase != Mode::Drain || before(a.rec.t_tx, self.ph_at) {
            return None;
        }
        if self.t_n == 0 {
            self.t_tx = a.rec.t_tx;
            self.t_q = q;
        }
        self.t_n += 1;
        let dt = a.rec.t_tx.wrapping_sub(self.t_tx);
        let empty = q <= self.thresh_loss() / 2;
        if !empty && (self.t_n < 5 || dt < (self.rtt() / 4 * 3).max(2000 + 16 * self.jitter)) {
            return None;
        }
        let fell = self.t_q.saturating_sub(q);
        if fell < scale(dt, OWN_SLOPE, 100) {
            Some(Queue::Shared)
        } else if empty && (dt < 1000 + 8 * self.jitter || fell > scale(dt, 65, 100)) {
            Some(Queue::Gone)
        } else {
            Some(Queue::Ours)
        }
    }

    /// Our part of the traffic in percent, from how fast the queue grew while
    /// we sent more than before: that is free with every UP.
    fn share(&self) -> Option<u32> {
        let dt = self.u_tx.wrapping_sub(self.t_tx);
        /* time the path needs for what we sent, beyond the time it had */
        let kept = scale(self.u_sent.wrapping_sub(self.t_sent), ONE - self.link_loss, ONE);
        let alone = scale(kept, 1000, self.bw_before.max(1)).saturating_sub(dt);
        if self.t_n < 5 || alone < 500 + 6 * self.jitter || self.u_q < self.thresh_loss() {
            return None;
        }
        Some(scale(self.u_q.saturating_sub(self.t_q), 100, alone))
    }

    fn step(&mut self, a: &Ack, round: bool, q: u32) {
        let (now, r) = (a.now, &a.rec);
        let (rtt, bdp, thresh) = (self.rtt(), self.bdp(), self.thresh());
        let el = now.wrapping_sub(self.ph_at);
        let (us, sent_us) = (a.rx_us.wrapping_sub(r.dtime), r.t_tx.wrapping_sub(r.atx));

        if r.phase == Mode::Up && matches!(self.mode, Mode::Up | Mode::Down) {
            if self.t_n == 0 {
                self.t_tx = r.t_tx;
                self.t_sent = r.sent;
                self.t_q = q;
            }
            /* up to the peak: a full buffer does not grow any more */
            if self.t_n == 0 || q > self.u_q + self.u_q / 16 + 20 {
                self.u_tx = r.t_tx;
                self.u_sent = r.sent;
                self.u_q = q;
            }
            self.t_n += 1;
        }
        match self.mode {
            Mode::Open => {
                /* more goes in than comes out */
                let pushing = us > sent_us + sent_us / 8;
                let full = self.watch(a, q, pushing);
                if round {
                    self.standing = if self.r_n >= 4 && self.r_low > thresh { self.standing + 1 } else { 0 };
                }
                let bw = match full {
                    Some(c) => c,
                    None if self.standing >= 3 => self.r_bw.max(self.r_bw_prev),
                    None => return,
                };
                if bw != 0 {
                    self.standing = 0;
                    self.fresh = true;
                    self.bw.reset(self.round, bw);
                    if self.aggressive {
                        /* Whose queue it is will show without slowing down to
                         * half: that would throw the senders inside off course. */
                        self.compete(a.inflight, false, now);
                    } else {
                        self.enter(Mode::Drain, now);
                    }
                }
            }
            Mode::Drain => {
                if !self.ours {
                    match self.own_queue(a, q) {
                        Some(Queue::Ours) => {
                            self.testing = false;
                            self.ours = true;
                            self.test_iv = 0;
                        }
                        Some(Queue::Gone) if !self.testing => self.ours = true,
                        Some(_) => {
                            if core::mem::take(&mut self.testing) {
                                self.resume(el, now);
                            } else {
                                /* or the path got longer; either way this is the floor for now */
                                self.owd_min.valid = false;
                                self.rtt_min.valid = false;
                                self.compete(a.inflight, false, now);
                                self.cubic.slow_start = self.fresh;
                            }
                            return;
                        }
                        None => {}
                    }
                }
                if (a.inflight <= bdp && self.ours) || el > (6 * rtt).max(2_000_000) {
                    self.fresh = false;
                    self.testing = false;
                    self.enter(Mode::Cruise, now);
                }
            }
            Mode::Up => {
                let full = self.q_full != 0 && q > self.q_full / 2;
                if (el > rtt && a.inflight >= scale(bdp, self.gain_up, 256)) || el > 3 * rtt || full {
                    self.enter(Mode::Down, now);
                }
            }
            Mode::Down => {
                /* at least until the feedback about UP is in */
                if el <= rtt + rtt / 8 || (a.inflight > bdp && el < 2 * rtt) {
                    return;
                }
                let share = self.share();
                let room = self.bw() > self.bw_before.saturating_add(scale(self.bw_before, self.gain_up - 256, 512));
                if let (Some(s @ 0..=60), false) = (share, room) {
                    /* the path is full, and mostly with others */
                    self.compete(a.inflight, false, now);
                    self.cubic.slow_start = s < 35;
                } else if self.ph_low != u32::MAX && self.ph_low > thresh {
                    self.enter(Mode::Drain, now);
                } else if !self.capped && room {
                    /* there was room: go on, faster */
                    self.gain_up = (self.gain_up + 64).min(512);
                    self.enter(Mode::Up, now);
                } else {
                    self.gain_up = 320;
                    self.enter(Mode::Cruise, now);
                }
            }
            Mode::Cruise => {
                if self.capped && now.wrapping_sub(self.cap_at) < self.cap_us {
                    if el > 16 * rtt {
                        /* keep measuring the link's own loss */
                        self.enter(Mode::Down, now);
                        self.bw_before = u32::MAX;
                    }
                } else if el > CRUISE_RTTS * rtt {
                    self.capped = false;
                    self.enter(Mode::Up, now);
                }
            }
            Mode::Compete => {
                if self.aggressive {
                    self.press(a, q);
                }
                let test = q > self.thresh_loss();
                if !self.aggressive && !before(now, self.test_at) && (test || self.quiet > 20) && self.test_at != u32::MAX / 2 - 1 {
                    /* still somebody there? */
                    self.left_at = now;
                    let c = self.r_bw.max(self.r_bw_prev);
                    self.bw.reset(self.round, c.max(1));
                    self.testing = test;
                    self.enter(if test { Mode::Drain } else { Mode::Up }, now);
                }
            }
        }
    }

    pub fn on_ack(&mut self, a: &Ack) {
        let (r, now) = (&a.rec, a.now);
        let acked = a.bytes.wrapping_sub(self.delivered);
        self.tn_acked = a.tn;
        self.tx_acked = r.t_tx;
        self.sent_acked = r.sent;
        self.delivered = a.bytes;
        self.dtime = a.rx_us;
        let q = self.delay(a.rx_us.wrapping_sub(r.t_tx), a.inflight, now);

        /* delivery rate over about a round trip */
        let us = a.rx_us.wrapping_sub(r.dtime);
        let mut rate = 0;
        let got = a.bytes.wrapping_sub(r.delivered);
        let sane = got / 4 <= self.cwnd.max(CWND_INIT);
        if (r.dtime | r.delivered) != 0 && us >= (self.rtt() / 2).max(300) && us < 10_000_000 && sane {
            rate = kbs(got, us);
        }
        self.r_bw = self.r_bw.max(rate);
        /* a sender that did not try proves nothing, except that this much is possible */
        let higher = self.mode != Mode::Open && rate > self.bw();
        if rate != 0 && !self.capped && self.mode != Mode::Drain && (!r.limited || higher) {
            self.bw.add(self.round, rate);
        }
        let round = !before(a.tn, self.round_end);
        if round {
            self.round_end = a.next_tn;
            self.round = self.round.wrapping_add(1);
        }

        if let Some(fin) = &a.fin {
            self.on_loss(a, fin, q);
        }
        self.step(a, round, q);
        if round {
            self.r_n = 0;
            self.r_bw_prev = self.r_bw;
            self.r_bw = 0;
        }
        self.output(a, acked);
    }

    fn output(&mut self, a: &Ack, acked: u32) {
        /* bw counts what arrived; to fill the link, send what it loses on top */
        let keep = ONE - self.link_loss.min(LOSS_CAP);
        let gain = match self.mode {
            Mode::Open => {
                /* inner senders at most double per round trip; leave room for that and for bursts */
                let w = scale(self.r_bw.max(self.r_bw_prev), self.srtt.max(self.rtt()), 1000);
                self.cwnd = self.cwnd.max(w.saturating_mul(4)).clamp(CWND_MIN, u32::MAX / 4);
                /* Not paced, though that would be kinder to small buffers: TCP
                 * inside (HyStart) takes the delay for congestion and leaves
                 * slow start at a fraction of the capacity. */
                self.rate = 0;
                return;
            }
            Mode::Compete => {
                if self.aggressive {
                    /* see press() */
                } else if !a.rec.limited && a.inflight + acked >= self.cwnd / 4 * 3 {
                    self.cubic.grow(acked / PKT, self.quiet > 12, a.now);
                } else {
                    /* a window that is not used must not grow, now or later */
                    let e = self.cubic.epoch.wrapping_add(a.now.wrapping_sub(self.c_at));
                    self.cubic.epoch = if before(a.now, e) { a.now } else { e };
                }
                self.c_at = a.now;
                self.cwnd = scale(self.cubic.w.saturating_mul(PKT), ONE, keep).min(u32::MAX / 4);
                let rtt = self.srtt.max(self.rtt()) as u64;
                /* evenly if we mean to overload the path: bursts would only hurt ourselves */
                let rate = self.cwnd as u64 * if self.aggressive { 1_040_000 } else { 1_250_000 } / rtt;
                /* room to grow, but in proportion to what gets through */
                let bw = self.bw().max(self.r_bw) as u64 * 1000;
                let most = bw * if self.cubic.slow_start { 2 } else { 1 } * 5 / 4 * ONE as u64 / keep as u64;
                let most = if self.aggressive { most * 2 } else { most }; /* steps are large */
                self.rate = rate.min(most.max(1_250 * CWND_MIN as u64 * 1000 / rtt));
                return;
            }
            Mode::Drain => 128,
            Mode::Up => self.gain_up,
            Mode::Down => 192,
            /* a limiter drops whatever exceeds it a bit, and each loss is a delay */
            Mode::Cruise if self.capped && self.cap_ok => 248,
            Mode::Cruise => 256,
        };
        let bw = self.bw() as u64;
        self.rate = (bw * 1000 * gain as u64 * 256 / keep as u64).max(64 * 1024);
        /* twice the pipe, plus ack aggregation and the peer's ack timer */
        let extra = (bw * (self.rtt() as u64 / 4).clamp(2000, 15_000) / 1000).min(1 << 29) as u32;
        self.cwnd = (self.bdp() * 2).max(CWND_MIN) + extra;
    }
}
