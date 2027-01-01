// SPDX-License-Identifier: GPL-2.0
//! Receive side: turns segments back into WireGuard's UDP packets, detects
//! holes, rebuilds packets from parity, asks for retransmission, restores
//! order and produces the feedback the sender's path model lives on.
//!
//! Order is kept only within an inner flow: the sender links each packet to
//! its predecessor, and a packet waits for nothing but that one.

use crate::fec::{Buf, Decoder, Group, Sink};
use crate::flow::Flow;
use crate::sys::{param, with_simd, KBox, Mem, Queue, Ring, RxStats, Side, Skb, Sym, Zero, SYM};
use crate::util::{before, expand24};
use crate::wire::{self, write_ip, AckInfo, Coded, DataExt, IpMeta, Key, Kind, Shim, ACK_FIXED, RANGE, SHIM};

/// WireGuard's own queues hold 1024 packets.
const BATCH_MIN: u32 = 128;
const BATCH_MAX: u32 = 768;
/// Time between two batches, us
const BATCH_GAP: u32 = 200;
/// WireGuard forgets counters that are 8k behind the newest one. Never let
/// other flows run so far ahead of a hole that its repair would be rejected.
const AHEAD: u32 = 6000;
pub const CAP_MIN: u32 = 512;
/// Numbers that jump further than this are not believed at once: one forged
/// segment must not make us take everything real for old. So many packets in a
/// row that agree with each other are.
const JUMP: u32 = 1 << 15;
const VOTES: u32 = 8;
/// Packets whose reordering the loss statistics can follow.
const TRACK: u32 = 1 << 16;
const TRAIL: u32 = 64;
/// Room in front of a packet we make: shim's place, UDP, IP, Ethernet, and
/// whatever a forwarding path may want. Keeps the IP header aligned.
pub const HEADROOM: u32 = 132;

/// State of a data number.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum St {
    Free = 0,
    /// Missing, not asked for yet
    Fresh,
    /// Missing, retransmission requested
    Asked,
    /// Here, waiting for its predecessor
    Held,
    Done,
    GaveUp,
}

/// Reference to a slot: index + 1, 0 is none.
type Link = u32;

pub struct Slot {
    skb: Option<Skb>,
    t_miss: u32,
    t_ask: u32,
    prev: Link,
    next: Link,
    /// The packet whose chain continues here, if it is waiting
    waiter: Link,
    st: St,
    /// Held: for its predecessor, and not only because of AHEAD
    waits: bool,
}

unsafe impl Zero for Slot {}
unsafe impl Zero for Decoder<Sym> {}
unsafe impl Zero for Group<Sym> {}

#[derive(Clone, Copy, Default)]
struct List {
    head: Link,
    tail: Link,
    n: u32,
}

impl List {
    fn push(&mut self, ring: &mut Ring<Slot>, i: u32) {
        let link = ring.idx(i) + 1;
        let s = ring.at_mut(i);
        s.prev = self.tail;
        s.next = 0;
        if self.tail != 0 {
            ring.at_mut(self.tail - 1).next = link;
        } else {
            self.head = link;
        }
        self.tail = link;
        self.n += 1;
    }

    fn remove(&mut self, ring: &mut Ring<Slot>, i: u32) {
        let (p, n) = (ring.at(i).prev, ring.at(i).next);
        if p != 0 {
            ring.at_mut(p - 1).next = n;
        } else {
            self.head = n;
        }
        if n != 0 {
            ring.at_mut(n - 1).prev = p;
        } else {
            self.tail = p;
        }
        self.n -= 1;
    }
}

/// How many of the packets sent have arrived, counting only those whose chance
/// to arrive late has passed.
struct Settle {
    bits: Ring<u64>,
    fin_tn: u32,
    fin_pkts: u32,
    /// (time, highest number then), to finish by
    marks: [(u32, u32); 16],
    first: usize,
    n: usize,
    /// The same more densely, to tell how late a packet is
    trail: Ring<(u32, u32)>,
    at: u32,
    /// Greatest delay within this and the previous second
    late: [u32; 2],
    t_late: u32,
}

impl Settle {
    fn new() -> Option<Settle> {
        Some(Settle { bits: Ring::new(TRACK / 64, false)?, fin_tn: 0, fin_pkts: 0, marks: [(0, 0); 16], first: 0, n: 0, trail: Ring::new(TRAIL, false)?, at: 0, late: [0; 2], t_late: 0 })
    }

    fn reset(&mut self) {
        for i in 0..TRACK / 64 {
            *self.bits.at_mut(i) = 0;
        }
        (self.fin_tn, self.fin_pkts, self.n) = (0, 0, 0);
        self.late = [0; 2];
        for i in 0..TRAIL {
            *self.trail.at_mut(i) = (0, 0);
        }
    }

    /// A new highest number.
    fn leads(&mut self, tn: u32, now: u32, step: u32) {
        if now.wrapping_sub(self.trail.at(self.at).0) >= step {
            self.at = self.at.wrapping_add(1);
            *self.trail.at_mut(self.at) = (now, tn);
        }
    }

    /// Packet `tn` comes after higher numbers. Remember how long after.
    fn trails(&mut self, tn: u32, now: u32) {
        let mut t = now;
        for i in 0..TRAIL {
            let (at, top) = *self.trail.at(self.at.wrapping_sub(i));
            if at == 0 || before(top, tn) {
                break;
            }
            t = at;
        }
        self.late[0] = self.late[0].max(now.wrapping_sub(t));
    }

    /// Time by which packets may be overtaken, us
    fn lateness(&mut self, now: u32) -> u32 {
        if now.wrapping_sub(self.t_late) > 1_000_000 {
            self.late = [0, self.late[0]];
            self.t_late = now;
        }
        let l = self.late[0].max(self.late[1]);
        l + l / 4
    }

    fn got(&mut self, tn: u32) {
        if !before(self.fin_tn, tn) {
            self.fin_pkts = self.fin_pkts.wrapping_add(1);
            return;
        }
        if tn.wrapping_sub(self.fin_tn) >= TRACK - 64 {
            self.finish(tn.wrapping_sub(TRACK / 2));
        }
        *self.bits.at_mut(tn / 64) |= 1 << (tn % 64);
    }

    fn finish(&mut self, to: u32) {
        if to.wrapping_sub(self.fin_tn) > TRACK && before(self.fin_tn, to) {
            /* a jump: nothing in between can have arrived */
            let n: u32 = (0..TRACK / 64).map(|i| core::mem::take(self.bits.at_mut(i)).count_ones()).sum();
            self.fin_pkts = self.fin_pkts.wrapping_add(n);
            self.fin_tn = to;
        }
        while before(self.fin_tn, to) {
            let a = self.fin_tn.wrapping_add(1);
            let left = to.wrapping_sub(self.fin_tn);
            let n = (64 - a % 64).min(left);
            let mask = (!0u64 >> (64 - n)) << (a % 64);
            let w = self.bits.at_mut(a / 64);
            self.fin_pkts = self.fin_pkts.wrapping_add((*w & mask).count_ones());
            *w &= !mask;
            self.fin_tn = self.fin_tn.wrapping_add(n);
        }
    }

    /// Time passes: everything up to what was newest `wait` ago is final.
    fn tick(&mut self, now: u32, newest: u32, wait: u32) {
        if wait == 0 {
            self.n = 0;
            return self.finish(newest);
        }
        while self.n > 0 && now.wrapping_sub(self.marks[self.first % 16].0) >= wait {
            self.finish(self.marks[self.first % 16].1);
            self.first = (self.first + 1) % 16;
            self.n -= 1;
        }
        let last = self.marks[(self.first + self.n + 15) % 16].0;
        if self.n == 0 || (self.n < 16 && now.wrapping_sub(last) >= wait / 12) {
            self.marks[(self.first + self.n) % 16] = (now, newest);
            self.n += 1;
        }
    }
}

enum Verdict {
    /// Goes up right now, nothing is in front of it
    Deliver(Skb),
    Taken,
}

/// Outcome for the segment that is being processed.
pub enum Pass {
    Inline(Skb),
    Taken,
}

pub struct Rx {
    pub ns: u64,
    pub us: u32,
    tn_max: u32,
    t_tn_max: u32,
    bytes: u32,
    settle: Settle,
    /// Everything before was delivered or given up
    next: u32,
    /// One past the highest data number seen
    high: u32,
    /// Packets from here on may be held only because of AHEAD
    edge: u32,
    slot: Ring<Slot>,
    fresh: List,
    asked: List,
    nheld: u32,
    ack_pending: u32,
    t_ack: u32,
    /// Acknowledge after so many packets
    every: u32,
    t_round: u32,
    in_round: u32,
    /// Observed reordering, us
    reo: u32,
    /// Last implausible (tn, dn), and how many agreed
    odd: (u32, u32),
    votes: u32,
    /// Round trip time as told by the peer
    rtt: u32,
    ready: Queue,
    draining: bool,
    /// Size limit of a batch, when the last one was taken, and was it full?
    batch: u32,
    t_batch: u32,
    full: bool,
    timer_at: u64,
    dec: Option<KBox<Decoder<Sym>>>,
    t_dec: u32,
    t_fec: u32,
    /// How long a hole waits for its parity, us
    fec_lag: u32,
    fec_on: bool,
    growing: bool,
    mem: Mem,
    pub st: RxStats,
}

/// Builds rebuilt packets right where they will be handed up from.
struct Rebuild<'a> {
    key: &'a Key,
    ifindex: i32,
    q: Queue,
}

impl Buf for Skb {
    fn bytes(&mut self) -> &mut [u8] {
        self.data_mut()
    }
}

impl Sink for Rebuild<'_> {
    type Out = Skb;

    fn alloc(&mut self, len: usize) -> Option<Skb> {
        Skb::alloc(HEADROOM, len as u32)
    }

    fn rebuilt(&mut self, dn: u32, coded: Coded, mut s: Skb) {
        s.trim(coded.len as usize);
        if !udp_headers(&mut s, self.key, &IpMeta::DEFAULT, coded.mtype) {
            return;
        }
        s.finish_rx(self.key.v4(), true);
        let cb = s.cb();
        cb.ifindex = self.ifindex;
        cb.dn = dn;
        cb.prev = coded.prev;
        self.q.push(s);
    }
}

/// Put WireGuard's type word, UDP and IP header in front of the payload.
fn udp_headers(s: &mut Skb, k: &Key, m: &IpMeta, mtype: u8) -> bool {
    let ulen = s.len() + wire::TYPELEN + wire::UDP_HLEN;
    let Some(h) = s.push::<12>() else { return false };
    h[0..2].copy_from_slice(&k.rport);
    h[2..4].copy_from_slice(&k.lport);
    h[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
    /* already verified; IPv6 does not allow a zero here */
    h[6..8].copy_from_slice(if k.v4() { &[0, 0] } else { &[0xff, 0xff] });
    h[8..12].copy_from_slice(&[mtype, 0, 0, 0]);
    if k.v4() {
        let Some(ip) = s.push::<20>() else { return false };
        write_ip(ip, k, false, m, 17, 0, ulen);
    } else {
        let Some(ip) = s.push::<40>() else { return false };
        write_ip(ip, k, false, m, 17, 0, ulen);
    }
    true
}

impl Rx {
    pub fn new() -> Option<Rx> {
        Some(Rx {
            ns: 0,
            us: 0,
            tn_max: 0,
            t_tn_max: 0,
            bytes: 0,
            settle: Settle::new()?,
            next: 1,
            high: 1,
            edge: 1,
            slot: Ring::new(CAP_MIN, false)?,
            fresh: List::default(),
            asked: List::default(),
            nheld: 0,
            ack_pending: 0,
            t_ack: 0,
            every: 64,
            t_round: 0,
            in_round: 0,
            reo: 0,
            odd: (0, 0),
            votes: 0,
            rtt: 0,
            ready: Queue::new(),
            draining: false,
            batch: BATCH_MIN,
            t_batch: 0,
            full: false,
            timer_at: 0,
            dec: None,
            t_dec: 0,
            t_fec: 0,
            fec_lag: 5000,
            fec_on: false,
            growing: false,
            mem: Mem::default(),
            st: RxStats::default(),
        })
    }

    /// Forget everything tied to the peer's old numbering.
    pub fn reset(&mut self) {
        for i in 0..self.slot.cap() {
            let s = self.slot.at_mut(i);
            s.skb = None;
            s.st = St::Free;
            s.waiter = 0;
        }
        self.mem.add(-self.mem.used());
        self.settle.reset();
        self.ready.clear();
        if let Some(d) = &mut self.dec {
            d.reset();
        }
        (self.tn_max, self.bytes, self.next, self.high, self.edge) = (0, 0, 1, 1, 1);
        (self.fresh, self.asked, self.nheld) = (List::default(), List::default(), 0);
        (self.ack_pending, self.reo, self.rtt, self.fec_on, self.fec_lag, self.votes) = (0, 0, 0, false, 5000, 0);
    }

    pub fn clock(&mut self, ns: u64) {
        self.ns = ns;
        self.us = (ns / 1000) as u32;
    }

    pub fn window(&self) -> (u32, u32, u32, u32) {
        (self.nheld, self.fresh.n + self.asked.n, self.reo, self.slot.cap())
    }

    /* ---- sequence space --------------------------------------------------------- */

    fn miss(&mut self, dn: u32) {
        let now = self.us;
        let s = self.slot.at_mut(dn);
        s.st = St::Fresh;
        s.skb = None;
        s.t_miss = now;
        s.waiter = 0;
        self.fresh.push(&mut self.slot, dn);
    }

    fn unmiss(&mut self, dn: u32) {
        match self.slot.at(dn).st {
            St::Fresh => self.fresh.remove(&mut self.slot, dn),
            St::Asked => self.asked.remove(&mut self.slot, dn),
            _ => {}
        }
    }

    fn missing(&self, dn: u32) -> bool {
        matches!(self.slot.at(dn).st, St::Fresh | St::Asked)
    }

    fn unhold(&mut self, i: u32) {
        let s = self.slot.at_mut(i);
        s.st = St::Done;
        if let Some(p) = s.skb.take() {
            self.mem.add(-p.truesize());
            self.ready.push(p);
        }
        self.nheld -= 1;
    }

    /// Slot `i` was delivered or given up: release what waited for it, along the chain.
    fn release(&mut self, i: u32) {
        let mut w = core::mem::take(&mut self.slot.at_mut(i).waiter);
        while w != 0 {
            let i = w - 1;
            if self.slot.at(i).st != St::Held {
                break;
            }
            if self.slot.idx(i.wrapping_sub(self.next)) >= AHEAD {
                self.slot.at_mut(i).waits = false;
                break;
            }
            self.unhold(i);
            w = core::mem::take(&mut self.slot.at_mut(i).waiter);
        }
    }

    /// Move the edge of the contiguous range.
    fn advance(&mut self) {
        while self.next != self.high && !self.missing(self.next) {
            let i = self.next;
            self.next = i.wrapping_add(1);
            self.free(i);
        }
        if before(self.edge, self.next) {
            self.edge = self.next;
        }
        while self.edge != self.high && self.edge.wrapping_sub(self.next) < AHEAD {
            let i = self.edge;
            self.edge = i.wrapping_add(1);
            self.free(i);
        }
    }

    /// Release a packet that only waited because of AHEAD.
    fn free(&mut self, i: u32) {
        let s = self.slot.at(i);
        if s.st == St::Held && !s.waits {
            self.unhold(i);
            self.release(i);
        }
    }

    fn give_up(&mut self, dn: u32) {
        self.unmiss(dn);
        self.slot.at_mut(dn).st = St::GaveUp;
        self.st.lost += 1;
        self.release(dn);
    }

    /// Everything before `dn` is no longer worth waiting for.
    fn skip_to(&mut self, dn: u32) {
        while self.next != self.high && before(self.next, dn) {
            if self.missing(self.next) {
                self.give_up(self.next);
            }
            self.advance();
        }
    }

    fn rtt_us(&self, f: &Flow) -> u32 {
        match self.rtt {
            0 => match f.srtt() {
                0 => 100_000,
                r => r,
            },
            r => r,
        }
    }

    /// Classify an arrived or rebuilt packet.
    fn insert(&mut self, f: &Flow, dn: u32, skb: Skb, prev: u16) -> Verdict {
        if before(dn, self.next) {
            if self.high.wrapping_sub(dn) < self.slot.cap() && self.slot.at(dn).st == St::GaveUp {
                /* too late for order, still useful */
                self.slot.at_mut(dn).st = St::Done;
                self.st.late += 1;
                return Verdict::Deliver(skb);
            }
            self.st.dup += 1;
            return Verdict::Taken;
        }
        let cap = self.slot.cap();
        if dn.wrapping_sub(self.next) >= cap {
            self.skip_to(dn.wrapping_sub(cap - 1));
            if dn.wrapping_sub(self.next) >= cap {
                self.restart_at(dn);
            }
        }
        if dn.wrapping_sub(self.next) > cap / 2 && cap < param!(window) && !self.growing {
            self.growing = true;
            f.todo(crate::flow::GROW_RX);
        }
        if !before(dn, self.high) {
            while self.high != dn {
                self.miss(self.high);
                self.high = self.high.wrapping_add(1);
            }
            self.high = self.high.wrapping_add(1);
            self.slot.at_mut(dn).waiter = 0;
        } else {
            if !self.missing(dn) {
                self.st.dup += 1;
                return Verdict::Taken;
            }
            self.unmiss(dn);
        }
        let pred = dn.wrapping_sub(prev as u32);
        let wait = prev != 0 && !before(pred, self.next) && (self.missing(pred) || self.slot.at(pred).st == St::Held);
        if (wait || dn.wrapping_sub(self.next) >= AHEAD) && Mem::ok() {
            self.mem.add(skb.truesize());
            let s = self.slot.at_mut(dn);
            s.st = St::Held;
            s.skb = Some(skb);
            s.waits = wait;
            self.nheld += 1;
            self.st.held += 1;
            if wait {
                self.slot.at_mut(pred).waiter = self.slot.idx(dn) + 1;
            }
            return Verdict::Taken;
        }
        let s = self.slot.at_mut(dn);
        s.st = St::Done;
        s.skb = None;
        if self.ready.is_empty() && s.waiter == 0 {
            self.advance();
            if self.ready.is_empty() && !self.draining {
                return Verdict::Deliver(skb);
            }
            self.ready.push_front(skb);
            return Verdict::Taken;
        }
        self.ready.push(skb);
        self.release(dn);
        self.advance();
        Verdict::Taken
    }

    /* ---- FEC ------------------------------------------------------------------------ */

    /// Feed the decoder; rebuilt packets are delivered or queued like others.
    fn decode(&mut self, f: &Flow, h: &Shim, s: &Skb, body: usize) {
        let len = s.len() - body;
        if len > SYM {
            return;
        }
        if self.dec.is_none() && self.us.wrapping_sub(self.t_dec) > 50_000 {
            self.dec = KBox::zeroed();
            self.t_dec = self.us;
        }
        let Some(dec) = &mut self.dec else { return };
        let copy = || {
            let mut b = Sym::alloc()?;
            s.copy_out(body, &mut b.bytes()[..len]).then_some(b)
        };
        let ready = match h.kind {
            Kind::Data(t) => {
                let x = DataExt::decode(h.c);
                dec.data(h.dn, h.a, x.stride(), Coded { mtype: t, len: len as u16, prev: x.prev }, len, copy)
            }
            Kind::Parity(row) => dec.parity(row, h.dn, h.a as usize + 1, h.c, len, copy),
            _ => None,
        };
        let Some(ready) = ready else { return };
        let mut out = Rebuild { key: &f.key, ifindex: s.cb_ref().ifindex, q: Queue::new() };
        with_simd(|simd| dec.solve(ready, simd, &mut out));
        while let Some(s) = out.q.pop() {
            let (dn, prev) = (s.cb_ref().dn, s.cb_ref().prev);
            let wanted = !before(dn, self.high)
                || (self.high.wrapping_sub(dn) < self.slot.cap()
                    && (self.missing(dn) || self.slot.at(dn).st == St::GaveUp));
            if !wanted {
                continue; /* a retransmission was faster */
            }
            if before(dn, self.high) && self.missing(dn) {
                let lag = self.us.wrapping_sub(self.slot.at(dn).t_miss);
                let lag = lag + lag / 2;
                if lag > self.fec_lag {
                    self.fec_lag = lag.min(self.rtt_us(f) / 2);
                } else {
                    self.fec_lag -= (self.fec_lag - lag) / 16;
                }
            }
            self.st.fixed += 1;
            if let Verdict::Deliver(s) = self.insert(f, dn, s, prev) {
                self.ready.push(s);
            }
        }
    }

    fn learn(&mut self, f: &Flow) {
        self.reo = self.settle.lateness(self.us).min(self.rtt_us(f) / 2);
        self.settle.tick(self.us, self.tn_max, self.reo);
    }

    /* ---- feedback --------------------------------------------------------------------- */

    fn patience(&self) -> u32 {
        let w = self.reo.max(500);
        if self.fec_on {
            w.max(self.fec_lag)
        } else {
            w
        }
    }

    /// How long bulk packets wait behind a hole: room for a few repair attempts.
    fn hold(&self, f: &Flow) -> u32 {
        let max = param!(hold_ms).saturating_mul(1000);
        if param!(arq) == 0 {
            return (self.patience() + 5000).min(max);
        }
        (self.patience() + 4 * self.rtt_us(f) + 10_000).min(max)
    }

    /// Full number of the slot at this list position.
    fn number(&self, l: Link) -> u32 {
        self.next.wrapping_add(self.slot.idx((l - 1).wrapping_sub(self.next)))
    }

    /// Collect due retransmission requests into `to`. Holes that are not worth
    /// another attempt are given up. Returns the number of ranges.
    fn requests(&mut self, f: &Flow, to: &mut [u8]) -> usize {
        let (now, wait, hold, rtt) = (self.us, self.patience(), self.hold(f), self.rtt_us(f));
        let again = rtt + rtt / 8 + self.reo + 2000;
        let arq = param!(arq) != 0;
        let (mut n, mut prev, mut run) = (0, 0u32, 0u16);
        /* one look at each hole that was already asked for, oldest request first */
        let mut left = self.asked.n + self.fresh.n;
        while left > 0 {
            left -= 1;
            let (l, due) = match (self.asked.head, self.fresh.head) {
                (a, _) if a != 0 && now.wrapping_sub(self.slot.at(a - 1).t_ask) >= again => (a, true),
                (_, b) if b != 0 && now.wrapping_sub(self.slot.at(b - 1).t_miss) >= wait => (b, true),
                _ => (0, false),
            };
            if !due {
                break;
            }
            let dn = self.number(l);
            let age = now.wrapping_sub(self.slot.at(dn).t_miss);
            if age > hold || !arq {
                if !arq && age <= hold {
                    break;
                }
                self.give_up(dn);
                self.advance();
                continue;
            }
            if n > 0 && dn == prev.wrapping_add(1) && run < u16::MAX {
                run += 1;
                wire::put_range(&mut to[(n - 1) * RANGE..], dn.wrapping_sub(run as u32 - 1), run);
            } else {
                if (n + 1) * RANGE > to.len() {
                    break;
                }
                run = 1;
                wire::put_range(&mut to[n * RANGE..], dn, 1);
                n += 1;
            }
            prev = dn;
            self.unmiss(dn);
            let s = self.slot.at_mut(dn);
            s.st = St::Asked;
            s.t_ask = now;
            self.asked.push(&mut self.slot, dn);
        }
        n
    }

    /// Send feedback if there is something to ask for, or in any case if forced.
    fn ack(&mut self, f: &Flow, mut force: bool, out: &mut Queue) {
        for _ in 0..4 {
            let holes = (self.fresh.n + self.asked.n) as usize;
            let room = holes.min(wire::MAX_RANGES) * RANGE;
            let Some(mut s) = Skb::alloc(f.headroom(), (SHIM + ACK_FIXED + room) as u32) else { return };
            let n = self.requests(f, &mut s.data_mut()[SHIM + ACK_FIXED..]);
            if n == 0 && !force {
                return;
            }
            self.learn(f);
            let a = AckInfo {
                tn_max: self.tn_max,
                rx_us: self.t_tn_max,
                delay_us: self.us.wrapping_sub(self.t_tn_max),
                bytes: self.bytes,
                fin_tn: self.settle.fin_tn,
                fin_pkts: self.settle.fin_pkts,
                dn_next: self.next,
            };
            let p = s.data_mut();
            if let Some(p) = p.first_chunk_mut::<SHIM>() {
                Shim::control(Kind::Ack).write(p);
            }
            if let Some(p) = p[SHIM..].first_chunk_mut::<ACK_FIXED>() {
                a.write(p, n as u16);
            }
            s.trim(SHIM + ACK_FIXED + n * RANGE);
            self.ack_pending = 0;
            force = false;
            let mut tx = f.tx.lock(&f.k);
            tx.clock(self.ns);
            tx.st.acks += 1;
            tx.control(f, s, out);
            drop(tx);
            if n < wire::MAX_RANGES {
                return;
            }
        }
    }

    fn ack_tick(&self, f: &Flow) -> u32 {
        (self.rtt_us(f) / 8).clamp(500, 10_000)
    }

    fn arm(&mut self, f: &Flow, us: u32) {
        let at = self.ns + us as u64 * 1000;
        if !f.established() || (self.timer_at != 0 && self.timer_at <= at) {
            return;
        }
        self.timer_at = at;
        f.k.arm(Side::Rx, at);
    }

    fn rearm(&mut self, f: &Flow) {
        if self.fresh.n + self.asked.n > 0 {
            self.arm(f, (self.rtt_us(f) / 32).clamp(250, 3000));
        } else if self.ack_pending > 0 {
            self.arm(f, self.ack_tick(f));
        }
    }

    /// Timer: holes to ask for or to give up, feedback that is due.
    pub fn tick(&mut self, f: &Flow, out: &mut Queue) {
        self.timer_at = 0;
        if !f.established() {
            return;
        }
        self.learn(f);
        let due = self.ack_pending > 0 && self.us.wrapping_sub(self.t_ack) + 100 >= self.ack_tick(f);
        if due || self.fresh.n + self.asked.n > 0 {
            self.ack(f, due, out);
        }
        self.advance();
    }

    /// Does a packet fit to what we have seen? If not, but others say the same,
    /// believe it and start over from there: that is what a long outage looks
    /// like. `new`: sent for the first time.
    fn plausible(&mut self, tn: u32, dn: u32, new: bool) -> bool {
        let ahead = before(self.high, dn) && dn.wrapping_sub(self.high) > JUMP;
        let behind = new && before(dn, self.next) && self.high.wrapping_sub(dn) >= self.slot.cap();
        let off = (tn.wrapping_sub(self.tn_max) as i32).unsigned_abs() > JUMP;
        if !ahead && !behind && !off {
            self.votes = 0;
            return true;
        }
        let near = |a: u32, b: u32| (a.wrapping_sub(b) as i32).unsigned_abs() < 1024;
        self.votes = if near(tn, self.odd.0) && near(dn, self.odd.1) { self.votes + 1 } else { 1 };
        self.odd = (tn, dn);
        if self.votes < VOTES {
            return false;
        }
        self.votes = 0;
        if off {
            self.settle.reset();
            (self.settle.fin_tn, self.tn_max) = (tn, tn);
        }
        if ahead || behind {
            self.restart_at(dn);
        }
        true
    }

    /// Give up everything that is missing, expect `dn` next.
    fn restart_at(&mut self, dn: u32) {
        self.skip_to(self.high);
        for i in 0..self.slot.cap() {
            self.slot.at_mut(i).st = St::Free;
        }
        (self.next, self.high, self.edge) = (dn, dn, dn);
    }

    fn count(&mut self, f: &Flow, tn: u32, wire_len: u32) {
        self.bytes = self.bytes.wrapping_add(wire_len);
        self.settle.got(tn);
        if before(self.tn_max, tn) {
            self.tn_max = tn;
            self.t_tn_max = self.us;
            self.settle.leads(tn, self.us, (self.reo / 32).max(20));
        } else {
            self.settle.trails(tn, self.us);
        }
        if self.ack_pending == 0 {
            self.t_ack = self.us;
        }
        self.ack_pending += 1;
        /* about 16 acks per round trip, whatever the rate */
        self.in_round += 1;
        if self.us.wrapping_sub(self.t_round) > self.rtt_us(f).max(1000) {
            self.every = (self.in_round / 16).clamp(32, 512);
            /* twice what arrives in the meantime, so that a backlog goes away */
            let n = self.in_round as u64 * 2 * BATCH_GAP as u64 / self.us.wrapping_sub(self.t_round) as u64;
            self.batch = (n as u32).clamp(BATCH_MIN, BATCH_MAX);
            self.in_round = 0;
            self.t_round = self.us;
        }
    }

    /// One TCP segment of an established flow. What follows its shim is found
    /// at `body`; everything before that may be overwritten.
    pub fn segment(
        &mut self,
        f: &Flow,
        mut s: Skb,
        h: &Shim,
        meta: &IpMeta,
        body: usize,
        may_pass: bool,
        out: &mut Queue,
    ) -> Pass {
        let plen = s.len() - body + SHIM;
        self.st.bytes += plen as u64;
        let mut pass = Pass::Taken;
        let mut h = *h;
        match h.kind {
            Kind::Data(mtype) => {
                let x = DataExt::decode(h.c);
                let retx = x.flags & wire::F_RETX != 0;
                let tn = expand24(self.tn_max, h.tn);
                h.dn = expand24(self.high, h.dn);
                self.st.data += 1;
                self.st.retx += retx as u64;
                let fits = self.plausible(tn, h.dn, !retx);
                if fits {
                    self.count(f, tn, f.key.wire_len(plen));
                }
                if x.rtt != 0 {
                    self.rtt = x.rtt.min(10_000_000);
                }
                if !fits {
                    /* WireGuard can tell whether it is genuine */
                } else if h.a != wire::NOGRP {
                    self.fec_on = true;
                    self.t_fec = self.us;
                    self.decode(f, &h, &s, body);
                } else if self.fec_on && self.us.wrapping_sub(self.t_fec) > 1_000_000 {
                    self.fec_on = false;
                }
                s.pull(body);
                if udp_headers(&mut s, &f.key, meta, mtype) {
                    s.finish_rx(f.key.v4(), !may_pass);
                    let v = if fits { self.insert(f, h.dn, s, x.prev) } else { Verdict::Deliver(s) };
                    match v {
                        Verdict::Deliver(s) if may_pass => pass = Pass::Inline(s),
                        Verdict::Deliver(s) => self.ready.push(s),
                        Verdict::Taken => {}
                    }
                }
            }
            Kind::Parity(_) => {
                let tn = expand24(self.tn_max, h.tn);
                self.st.parity += 1;
                h.dn = expand24(self.high, h.dn);
                if self.plausible(tn, h.dn, false) {
                    self.count(f, tn, f.key.wire_len(plen));
                    self.decode(f, &h, &s, body);
                }
            }
            Kind::Fwd => {
                let mut b = [0u8; 4];
                if s.copy_out(body, &mut b) {
                    let una = u32::from_be_bytes(b);
                    if before(una, self.high) {
                        self.skip_to(una);
                    }
                }
            }
            _ => {}
        }
        if self.ack_pending >= self.every {
            self.ack(f, true, out);
        }
        self.rearm(f);
        pass
    }

    /* ---- handing packets up --------------------------------------------------------------- */

    /// A batch of packets whose turn it is. The caller hands them up without
    /// the lock and then calls `delivered()`; only one CPU at a time gets any,
    /// so order survives.
    pub fn take(&mut self, f: &Flow) -> Queue {
        let mut q = Queue::new();
        if self.draining || self.ready.is_empty() {
            return q;
        }
        if self.full && self.us.wrapping_sub(self.t_batch) < BATCH_GAP {
            self.arm(f, BATCH_GAP); /* let WireGuard work on what it got */
            return q;
        }
        self.draining = true;
        while q.len() < self.batch {
            match self.ready.pop() {
                Some(s) => q.push(s),
                None => break,
            }
        }
        self.full = !self.ready.is_empty();
        self.t_batch = self.us;
        q
    }

    pub fn delivered(&mut self, f: &Flow) {
        self.draining = false;
        if !self.ready.is_empty() {
            self.arm(f, BATCH_GAP);
        }
    }

    /* ---- memory ------------------------------------------------------------------------------ */

    pub fn cap(&self) -> u32 {
        self.slot.cap()
    }

    /// Move to a ring of twice the size. Returns what is to be freed.
    pub fn grow(&mut self, n: Option<Ring<Slot>>) -> Option<Ring<Slot>> {
        self.growing = false;
        let mut n = n?;
        let old = self.slot.cap();
        if n.cap() != old * 2 {
            return Some(n);
        }
        let base = self.high.wrapping_sub(old);
        /* links name positions in the ring, which change */
        let mv = |l: Link| match l {
            0 => 0,
            l => (base.wrapping_add((l - 1).wrapping_sub(base) & (old - 1)) & (old * 2 - 1)) + 1,
        };
        for i in 0..old {
            let i = base.wrapping_add(i);
            let s = self.slot.at_mut(i);
            let d = n.at_mut(i);
            d.skb = s.skb.take();
            (d.st, d.waits, d.t_miss, d.t_ask) = (s.st, s.waits, s.t_miss, s.t_ask);
            (d.prev, d.next, d.waiter) = (mv(s.prev), mv(s.next), mv(s.waiter));
        }
        for l in [&mut self.fresh, &mut self.asked] {
            (l.head, l.tail) = (mv(l.head), mv(l.tail));
        }
        core::mem::swap(&mut self.slot, &mut n);
        Some(n)
    }
}

/// Entry for everything that arrives for an established flow.
pub fn deliver(f: &Flow) {
    let mut q = f.rx.lock(&f.k).take(f);
    if q.is_empty() {
        return;
    }
    while let Some(s) = q.pop() {
        f.net.reinject(s);
    }
    f.rx.lock(&f.k).delivered(f);
}
