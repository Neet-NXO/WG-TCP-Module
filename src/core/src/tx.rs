// SPDX-License-Identifier: GPL-2.0
//! Transmit side: encapsulation, retention for repair, retransmission, FEC
//! encoding and the paced transmit loop.
//!
//! Everything here runs under the flow's Tx lock. Finished packets go to a
//! queue of the caller, who hands them to the IP layer without the lock.

use crate::cc::{Ack, Cc, Mode, Rec};
use crate::fec::Encoder;
use crate::flow::{Conn, Flow, GROW_TX};
use crate::fq::Fq;
use crate::gf::{self, Simd};
use crate::sys::{self, param, with_simd, Dst, KBox, Mem, Net, Queue, Ring, Side, Skb, TxStats, Zero};
use crate::util::before;
use crate::wire::{self, write_ip, AckInfo, Coded, DataExt, IpMeta, Key, Kind, Shim, Tcp, SHIM, TCP_HLEN};

const SYNQ_MAX: u32 = 256;
pub const CAP_MIN: u32 = 512;
const CHAINS: u32 = 1024;

/// Accepted odds, in 1/2^32, that a FEC group loses more than its parity
/// covers and needs a retransmission. Parity costs nothing while the link has
/// room, so be generous then; on a full link it competes with the data.
const MISS_IDLE: u64 = (1 << 32) / 200;
const MISS_BUSY: u64 = (1 << 32) / 5;
/// Close a partial group after this pause, us
const FEC_FLUSH: u32 = 4000;
/// A group should not span more than this at the current rate, us
const FEC_SPAN: u32 = 2000;
const FEC_K: usize = 32;
/// Do not bother with parity below this loss rate, 1/2^16
const FEC_LOSS: u32 = 65536 / 500;
/// Send retransmissions twice above this loss rate, 1/2^16
const DUP_LOSS: u32 = 65536 / 100;
/// Distance between the two copies, so that one burst does not take both
const DUP_GAP: u32 = 12;
/// Holes looked at per acknowledgement
const ASK_MAX: u32 = 16384;
/// Payload of a merged packet
const MERGE: usize = 62_000;

/// A data packet that may be asked for again.
pub struct Slot {
    skb: Option<Skb>,
    t_tx: u32,
    /// Number of its latest transmission
    tn: u32,
    prev: u16,
    mtype: u8,
    nretx: u8,
    queued: bool,
    dup: bool,
}

unsafe impl Zero for Slot {}
unsafe impl Zero for Rec {}
unsafe impl Zero for Fq {}

pub struct Rings {
    slot: Ring<Slot>,
    rec: Ring<Rec>,
    rtxq: Ring<u32>,
}

impl Rings {
    pub fn new(cap: u32, sleep: bool) -> Option<Rings> {
        Some(Rings { slot: Ring::new(cap, sleep)?, rec: Ring::new(cap, sleep)?, rtxq: Ring::new(cap, sleep)? })
    }
}

/// Packets of equal size on their way out, to be merged.
struct Batch {
    q: Queue,
    /// Payload of all but the last one
    size: usize,
    bytes: usize,
    meta: IpMeta,
}

pub struct Tx {
    pub ns: u64,
    pub us: u32,
    pub cc: Cc,
    pub conn: Conn,
    r: Rings,
    rtx_head: u32,
    rtx_tail: u32,
    /// Next data number, oldest one not acknowledged, next transmission number
    dn: u32,
    una: u32,
    tn: u32,
    sent: u32,
    pace_ns: u64,
    /// Until this transmission is acknowledged, delivery rates say more about
    /// the application than about the path (0: not so)
    limited: u32,
    unacked: bool,
    /// When the oldest unacknowledged packet was sent, or the window reopened
    /// without an answer
    t_unacked: u32,
    t_stuck: u32,
    t_last: u32,
    probes: u32,
    /// Waiting for the connection, and handshakes, which skip the queue
    synq: Queue,
    parq: Queue,
    fq: KBox<Fq>,
    batch: Batch,
    enc: Encoder<Skb>,
    t_grp: u32,
    chain: Ring<u32>,
    pub snd_nxt: u32,
    ipid: u16,
    mark: u32,
    prio: u32,
    pub dst: Option<Dst>,
    timer_at: u64,
    growing: bool,
    mem: Mem,
    pub acks_in: u64,
    pub st: TxStats,
}

/// A segment without payload. `opts` is empty or the options of a SYN.
pub fn bare(k: &Key, dst: &Dst, mark: u32, prio: u32, t: Tcp, opts: &[u8; wire::SYN_OPTS]) -> Option<Skb> {
    let mut s = Skb::alloc(dst.info().1 + 60, t.optlen as u32)?;
    let n = t.optlen.min(opts.len());
    s.data_mut()[..n].copy_from_slice(&opts[..n]);
    headers(&mut s, k, &IpMeta::DEFAULT, &t, t.seq as u16)?;
    s.finish_tx(k.v4(), Some(dst), mark, prio);
    Some(s)
}

/// TCP and IP header in front of options and payload.
fn headers(s: &mut Skb, k: &Key, m: &IpMeta, t: &Tcp, id: u16) -> Option<()> {
    let len = s.len() + TCP_HLEN;
    t.write(s.push::<TCP_HLEN>()?, k, len);
    if k.v4() {
        write_ip(s.push::<20>()?, k, true, m, 6, id, len);
    } else {
        write_ip(s.push::<40>()?, k, true, m, 6, id, len);
    }
    Some(())
}

/// The receiver's GRO stops merging at PSH: leave it off where more of the
/// same size is likely to follow.
fn psh(plen: usize) -> u8 {
    wire::TH_ACK | if plen < 1200 { wire::TH_PSH } else { 0 }
}

impl Tx {
    pub fn new() -> Option<Tx> {
        Some(Tx {
            ns: 0,
            us: 0,
            cc: Cc::new(),
            conn: Conn::new(),
            r: Rings::new(CAP_MIN, false)?,
            rtx_head: 0,
            rtx_tail: 0,
            dn: 1,
            una: 1,
            tn: 1,
            sent: 0,
            pace_ns: 0,
            limited: 0,
            unacked: false,
            t_unacked: 0,
            t_stuck: 0,
            t_last: 0,
            probes: 0,
            synq: Queue::new(),
            parq: Queue::new(),
            fq: KBox::zeroed()?,
            batch: Batch { q: Queue::new(), size: 0, bytes: 0, meta: IpMeta::DEFAULT },
            enc: Encoder::new(),
            t_grp: 0,
            chain: Ring::new(CHAINS, false)?,
            snd_nxt: 0,
            ipid: sys::random() as u16,
            mark: 0,
            prio: 0,
            dst: None,
            timer_at: 0,
            growing: false,
            mem: Mem::default(),
            acks_in: 0,
            st: TxStats::default(),
        })
    }

    /// Forget everything tied to the old numbering. Packets that have no
    /// number yet stay.
    pub fn reset(&mut self) {
        while self.una != self.dn {
            self.forget(self.una);
            self.una = self.una.wrapping_add(1);
        }
        self.parq.clear();
        self.enc.reset();
        for i in 0..CHAINS {
            *self.chain.at_mut(i) = 0;
        }
        (self.rtx_head, self.rtx_tail) = (0, 0);
        (self.dn, self.una, self.tn) = (1, 1, 1);
        (self.sent, self.pace_ns, self.limited, self.unacked, self.probes) = (0, 0, 0, false, 0);
        self.cc = Cc::new();
    }

    pub fn clock(&mut self, ns: u64) {
        self.ns = ns;
        self.us = (ns / 1000) as u32;
    }

    /// Bytes in flight, packets waiting, window, its limit
    pub fn window(&self) -> (u32, u32, u32, u32) {
        (self.sent.wrapping_sub(self.cc.sent_acked), self.fq.len(), self.dn.wrapping_sub(self.una), self.r.slot.cap())
    }

    /// For how long the peer has owed us an answer, us
    pub fn silent(&self) -> u32 {
        if self.unacked {
            self.us.wrapping_sub(self.t_unacked)
        } else {
            0
        }
    }

    /* ---- route and headers ---------------------------------------------------------- */

    /// Learn routing and marking from WireGuard's own packets.
    pub fn learn(&mut self, f: &Flow, s: &Skb) {
        self.mark = s.mark();
        self.prio = s.priority();
        if !self.dst.as_ref().is_some_and(|d| d.is(s)) {
            if let Some(d) = Dst::of(s) {
                self.set_dst(f, d);
            }
        }
    }

    pub fn set_dst(&mut self, f: &Flow, d: Dst) {
        f.set_headroom(d.info().1);
        self.dst = Some(d);
    }

    pub fn set_mark(&mut self, mark: u32) {
        self.mark = mark;
    }

    /// Have a usable route.
    pub fn route(&mut self, f: &Flow) -> bool {
        if self.dst.as_ref().is_some_and(|d| !d.valid()) {
            self.dst = None;
        }
        if self.dst.is_none() {
            if let Some(d) = Dst::lookup(f.net, &f.key, self.mark, 0) {
                self.set_dst(f, d);
            }
        }
        self.dst.is_some()
    }

    /// Segment without payload, with everything given explicitly.
    pub fn bare(&mut self, f: &Flow, t: Tcp, opts: &[u8; wire::SYN_OPTS], out: &mut Queue) {
        if !self.route(f) {
            return;
        }
        if let Some(s) = self.dst.as_ref().and_then(|d| bare(&f.key, d, self.mark, self.prio, t, opts)) {
            out.push(s);
        }
    }

    /// Payload complete, send it as the next piece of the stream.
    fn seal(&mut self, f: &Flow, mut s: Skb, flags: u8, meta: &IpMeta, out: &mut Queue) {
        let plen = s.len() as u32;
        let t = Tcp { flags, seq: self.snd_nxt, ack: f.rcv_nxt(), optlen: 0 };
        if headers(&mut s, &f.key, meta, &t, self.ipid).is_none() {
            return;
        }
        self.ipid = self.ipid.wrapping_add(1);
        self.snd_nxt = self.snd_nxt.wrapping_add(plen);
        s.finish_tx(f.key.v4(), self.dst.as_ref(), self.mark, self.prio);
        out.push(s);
    }

    /// Control frames carry no number: they are neither paced nor acknowledged.
    pub fn control(&mut self, f: &Flow, s: Skb, out: &mut Queue) {
        if f.established() && self.route(f) {
            self.seal(f, s, wire::TH_ACK | wire::TH_PSH, &IpMeta::DEFAULT, out);
        }
    }

    pub fn message(&mut self, f: &Flow, kind: Kind, p: &[u8], out: &mut Queue) {
        let Some(mut s) = Skb::alloc(f.headroom(), (SHIM + p.len()) as u32) else { return };
        if let Some((h, d)) = s.data_mut().split_first_chunk_mut::<SHIM>() {
            Shim::control(kind).write(h);
            d.copy_from_slice(p);
        }
        self.control(f, s, out);
    }

    /* ---- merging ----------------------------------------------------------------------- */

    /// Queue a numbered packet, which begins with its shim. `cb.data`: keep it
    /// for repair.
    fn emit(&mut self, f: &Flow, s: Skb, meta: Option<&IpMeta>, out: &mut Queue) {
        let len = s.len();
        let b = &self.batch;
        let other = meta.is_some_and(|m| m.tos != b.meta.tos || m.label != b.meta.label);
        if !b.q.is_empty() && (len > b.size || b.bytes + len > MERGE || other) {
            self.flush(f, out);
        }
        let b = &mut self.batch;
        if b.q.is_empty() {
            (b.size, b.bytes) = (len, 0);
            b.meta = meta.copied().unwrap_or(IpMeta::DEFAULT);
        }
        b.q.push(s);
        b.bytes += len;
        if len < b.size {
            self.flush(f, out);
        }
    }

    fn flush(&mut self, f: &Flow, out: &mut Queue) {
        if self.batch.q.len() > 1 && param!(gso) != 0 && self.flush_merged(f, out) {
            return;
        }
        let meta = self.batch.meta;
        while let Some(mut s) = self.batch.q.pop() {
            if s.cb_ref().data && self.keep() {
                /* the headers in front stay private to the packet we send */
                if let Some(mut c) = s.share() {
                    c.pull(SHIM);
                    self.store(s.cb_ref().dn, c);
                }
            }
            let flags = psh(s.len());
            self.seal(f, s, flags, &meta, out);
        }
    }

    fn flush_merged(&mut self, f: &Flow, out: &mut Queue) -> bool {
        let (n, bytes, v4) = (self.batch.q.len(), self.batch.bytes, f.key.v4());
        let Some(d) = self.dst.as_ref() else { return false };
        let t = Tcp { flags: psh(self.batch.size), seq: self.snd_nxt, ack: f.rcv_nxt(), optlen: 0 };
        let mut h = [0u8; 60];
        let ihl = f.key.ihl();
        let (ip, tcp) = h.split_at_mut(ihl);
        write_ip(ip, &f.key, true, &self.batch.meta, 6, self.ipid, bytes + TCP_HLEN);
        let Some(tcp) = tcp.first_chunk_mut::<TCP_HLEN>() else { return false };
        t.write(tcp, &f.key, bytes + TCP_HLEN);
        let hdr = &h[..ihl + TCP_HLEN];
        let Some(m) = sys::merge(&mut self.batch.q, self.batch.size, hdr, v4, d, self.mark, self.prio) else {
            return false;
        };
        out.push(m);
        self.snd_nxt = self.snd_nxt.wrapping_add(bytes as u32);
        self.ipid = self.ipid.wrapping_add(n as u16);
        self.st.batched += n as u64;
        /* the content was copied, so the originals serve for repair */
        while let Some(mut s) = self.batch.q.pop() {
            if s.cb_ref().data && self.keep() {
                s.pull(SHIM);
                s.retire();
                self.store(s.cb_ref().dn, s);
            }
        }
        true
    }

    fn keep(&self) -> bool {
        param!(arq) != 0 && Mem::ok()
    }

    fn store(&mut self, dn: u32, s: Skb) {
        if dn.wrapping_sub(self.una) < self.dn.wrapping_sub(self.una) {
            self.mem.add(s.truesize());
            self.r.slot.at_mut(dn).skb = Some(s);
        }
    }

    fn forget(&mut self, dn: u32) {
        let s = self.r.slot.at_mut(dn);
        s.queued = false;
        if let Some(p) = s.skb.take() {
            self.mem.add(-p.truesize());
        }
    }

    /* ---- numbering, pacing --------------------------------------------------------------- */

    /// Assign the next transmission number to a packet of `plen` bytes.
    fn account(&mut self, f: &Flow, plen: usize) -> u32 {
        let (now, wire) = (self.us, f.key.wire_len(plen));
        if self.t_last != 0 && now.wrapping_sub(self.t_last) > 10_000_000 {
            self.cc.idle();
        }
        let tn = self.tn;
        self.tn = tn.wrapping_add(1);
        self.sent = self.sent.wrapping_add(wire);
        *self.r.rec.at_mut(tn) = Rec {
            t_tx: now,
            delivered: self.cc.delivered,
            dtime: self.cc.dtime,
            atx: self.cc.tx_acked,
            sent: self.sent,
            phase: self.cc.mode,
            limited: self.limited != 0,
        };
        self.t_last = now;
        if !self.unacked {
            self.unacked = true;
            (self.t_unacked, self.t_stuck) = (now, now);
        }
        self.st.bytes += plen as u64;
        if self.cc.rate != 0 {
            /* time we come late may be made up for, but not as one big burst */
            let credit = (4 * self.quantum()).min(1_000_000);
            self.pace_ns = self.pace_ns.max(self.ns.saturating_sub(credit)) + wire as u64 * 1_000_000_000 / self.cc.rate;
        }
        tn
    }

    /// Time between two bursts, ns: one timer interrupt per packet is too
    /// much at high rates.
    fn quantum(&self) -> u64 {
        match self.cc.rate {
            0 => 0,
            r => (65536 * 1_000_000_000 / r).min(250_000),
        }
    }

    fn window_open(&self) -> bool {
        self.sent.wrapping_sub(self.cc.sent_acked) < self.cc.cwnd
    }

    fn can_send(&self) -> bool {
        param!(pace) == 0 || ((self.cc.rate == 0 || self.ns >= self.pace_ns) && self.window_open())
    }

    /* ---- FEC ---------------------------------------------------------------------------------- */

    /// How many parity packets protect `k` data packets at the current loss rate?
    fn redundancy(&self, k: usize) -> usize {
        let p = self.cc.link_loss;
        match param!(fec) {
            0 => 0,
            1 if p < FEC_LOSS => 0,
            /* the estimate of a sparse flow is coarse: allow for some more */
            1 if self.limited != 0 => gf::parity_for(k, p + p / 4 + 65536 / 200, MISS_IDLE, self.cc.spread),
            1 => {
                /* a miss anywhere in the window makes everybody wait */
                let groups = (self.cc.cwnd / 3000 / k as u32).clamp(1, 64) as u64;
                gf::parity_for(k, p, MISS_BUSY / groups, self.cc.spread)
            }
            n => n as usize,
        }
    }

    fn open_group(&mut self, f: &Flow, len: usize) -> bool {
        /* packets in FEC_SPAN */
        let span = (self.cc.rate / 1_000_000 * FEC_SPAN as u64 / 1500) as usize;
        let mut k = span.clamp(FEC_K, wire::KMAX);
        let mut m = self.redundancy(k);
        if m == 0 {
            return false;
        }
        while m > wire::MMAX && k > 4 {
            k -= k / 4; /* smaller groups can take a higher share of losses */
            m = self.redundancy(k);
        }
        let (room, cap) = (f.headroom() + SHIM as u32, len.max(1500) as u32);
        let alloc = || {
            let mut s = Skb::alloc(room, cap)?;
            s.data_mut()[..len].fill(0);
            Some(s)
        };
        self.enc.begin(self.dn, k, m.min(wire::MMAX), alloc)
    }

    /// Returns the position in the group or NOGRP. `self.dn` is the packet's number.
    fn protect(&mut self, f: &Flow, c: Coded, p: &[u8]) -> u8 {
        if p.len() > wire::MAX_LEN {
            return wire::NOGRP;
        }
        if !self.enc.is_empty() && !self.enc.fits(p.len()) {
            self.close_group();
        }
        if self.enc.is_empty() && !self.open_group(f, p.len()) {
            return wire::NOGRP;
        }
        self.t_grp = self.us;
        if self.enc.rows() == 1 {
            return self.enc.add(c, p, &Simd::NONE);
        }
        with_simd(|simd| self.enc.add(c, p, simd))
    }

    /// Queue the parity of the current group.
    fn close_group(&mut self) {
        let n = self.enc.len();
        let m = if self.enc.full() { wire::MMAX } else { self.redundancy(n) };
        let q = &mut self.parq;
        self.enc.finish(m, |row, base, size, hdr, len, mut s| {
            s.trim(len);
            let h = Shim { kind: Kind::Parity(row), a: (size - 1) as u8, tn: 0, dn: base, c: hdr };
            if let Some(p) = s.push::<SHIM>() {
                h.write(p);
                s.cb().data = false;
                q.push(s);
            }
        });
    }

    /* ---- emission -------------------------------------------------------------------------------- */

    fn ext(&self, flags: u8, prev: u16) -> [u8; 4] {
        DataExt { flags, rtt: self.cc.srtt, prev }.encode()
    }

    /// Link the packet behind the previous one of its inner flow. Small packets
    /// and flows that do not care are left out: they neither wait nor make
    /// others wait.
    fn link(&mut self, s: &Skb, mtype: u8, dn: u32) -> u16 {
        let hash = s.hash();
        let unordered = hash & 1 != 0 && param!(classify) != 0;
        if mtype != 4 || param!(ordered) == 0 || s.len() <= param!(fastpass) as usize || unordered {
            return 0;
        }
        let last = core::mem::replace(self.chain.at_mut(hash >> 1), dn);
        let d = dn.wrapping_sub(last);
        if last.wrapping_sub(self.una) >= dn.wrapping_sub(self.una) || d > u16::MAX as u32 {
            return 0; /* predecessor already arrived */
        }
        d as u16
    }

    /// Turn WireGuard's UDP packet into one of ours, in place.
    fn emit_data(&mut self, f: &Flow, mut s: Skb, out: &mut Queue) {
        let mtype = s.cb_ref().mtype;
        let hdrs = f.key.ihl() + wire::UDP_HLEN + wire::TYPELEN;
        if !s.prepare_tx() || s.len() < hdrs {
            return;
        }
        let meta = IpMeta::read(s.data(), f.key.v4());
        s.pull(hdrs);

        let dn = self.dn;
        let cap = self.r.slot.cap();
        if dn.wrapping_sub(self.una) >= cap - 1 {
            /* window full: the oldest can no longer be repaired */
            self.forget(self.una);
            self.una = self.una.wrapping_add(1);
        }
        if dn.wrapping_sub(self.una) > cap / 2 && cap < param!(window) && !self.growing {
            self.growing = true;
            f.todo(GROW_TX);
        }
        let prev = self.link(&s, mtype, dn);
        let c = Coded { mtype, len: s.len() as u16, prev };
        let pos = self.protect(f, c, s.data());
        self.dn = dn.wrapping_add(1);
        let tn = self.account(f, s.len() + SHIM);
        let h = Shim { kind: Kind::Data(mtype), a: pos, tn, dn, c: self.ext(0, prev) };
        let Some(p) = s.push::<SHIM>() else { return };
        h.write(p);
        let slot = self.r.slot.at_mut(dn);
        *slot = Slot { skb: None, t_tx: self.us, tn, prev, mtype, nretx: 0, queued: false, dup: false };
        let cb = s.cb();
        (cb.dn, cb.data) = (dn, true);
        self.st.data += 1;
        self.emit(f, s, Some(&meta), out);
        if !self.enc.is_empty() && self.enc.full() {
            self.close_group();
        }
    }

    fn emit_parity(&mut self, f: &Flow, mut s: Skb, out: &mut Queue) {
        let tn = self.account(f, s.len());
        if let Some(h) = s.data_mut().first_chunk_mut::<SHIM>() {
            Shim::set_tn(h, tn);
        }
        self.st.parity += 1;
        self.emit(f, s, None, out);
    }

    fn emit_retx(&mut self, f: &Flow, dn: u32, out: &mut Queue) {
        let slot = self.r.slot.at_mut(dn);
        slot.queued = false;
        let Some(p) = &slot.skb else { return };
        let (len, mtype, prev) = (p.len(), slot.mtype, slot.prev);
        let Some(mut s) = Skb::alloc(f.headroom(), (SHIM + len) as u32) else { return };
        if !p.copy_out(0, &mut s.data_mut()[SHIM..]) {
            return;
        }
        let tn = self.account(f, SHIM + len);
        let h = Shim { kind: Kind::Data(mtype), a: wire::NOGRP, tn, dn, c: self.ext(wire::F_RETX, prev) };
        if let Some(p) = s.data_mut().first_chunk_mut::<SHIM>() {
            h.write(p);
        }
        s.cb().data = false;
        let (now, lossy) = (self.us, self.cc.link_loss > DUP_LOSS);
        let slot = self.r.slot.at_mut(dn);
        (slot.t_tx, slot.tn) = (now, tn);
        slot.nretx = slot.nretx.saturating_add(1);
        /* a repair that gets lost costs another round trip: send two where that is likely */
        let again = !slot.dup && lossy;
        slot.dup = false;
        if again {
            self.ask(dn);
            let slot = self.r.slot.at_mut(dn);
            slot.dup = slot.queued;
        }
        self.st.retx += 1;
        self.emit(f, s, None, out);
    }

    fn ask(&mut self, dn: u32) {
        let s = self.r.slot.at_mut(dn);
        if s.queued || s.skb.is_none() || self.rtx_tail.wrapping_sub(self.rtx_head) >= self.r.rtxq.cap() {
            return;
        }
        s.queued = true;
        s.dup = false;
        *self.r.rtxq.at_mut(self.rtx_tail) = dn;
        self.rtx_tail = self.rtx_tail.wrapping_add(1);
    }

    /// Next packet to repeat. `idle`: there is nothing else to send.
    fn next_retx(&mut self, idle: bool) -> Option<u32> {
        while self.rtx_head != self.rtx_tail {
            let dn = *self.r.rtxq.at(self.rtx_head);
            let s = self.r.slot.at(dn);
            let live = s.queued && dn.wrapping_sub(self.una) < self.dn.wrapping_sub(self.una);
            if live && s.dup && self.tn.wrapping_sub(s.tn) < DUP_GAP && !idle {
                return None;
            }
            self.rtx_head = self.rtx_head.wrapping_add(1);
            if live {
                return Some(dn);
            }
        }
        None
    }

    fn pending(&self) -> bool {
        self.rtx_head != self.rtx_tail || !self.parq.is_empty() || !self.synq.is_empty() || !self.fq.is_empty()
    }

    /// Tail loss probe timeout: covers the peer's ack delay and some variance.
    fn pto(&self) -> u32 {
        let rtt = if self.cc.srtt != 0 { self.cc.srtt } else { 200_000 };
        (rtt + (4 * self.cc.rttvar).max(rtt / 8) + 12_000) << self.probes.saturating_sub(2).min(5)
    }

    /// Standing queue granted to an inner flow. Flows are isolated from each
    /// other, so this only delays the bulk sender that builds it, and loss
    /// based senders need about a round trip of it to keep the link busy after
    /// backing off.
    fn queue_target(&self) -> u32 {
        self.cc.min_rtt.clamp(10_000, 150_000)
    }

    fn arm(&mut self, f: &Flow, at: u64) {
        if self.timer_at != 0 && self.timer_at <= at {
            return;
        }
        self.timer_at = at;
        f.k.arm(Side::Tx, at);
    }

    /// Send whatever pacing and window allow, then arm the timer for the rest.
    pub fn run(&mut self, f: &Flow, out: &mut Queue) {
        if !f.established() {
            return;
        }
        let (now, us) = (self.ns, self.us);
        let patience = (4 * self.cc.srtt).max(300_000);
        if self.unacked && !self.window_open() && us.wrapping_sub(self.t_stuck) >= patience {
            self.cc.on_timeout(self.sent);
            self.t_stuck = us;
        }
        if !self.enc.is_empty() && us.wrapping_sub(self.t_grp) >= FEC_FLUSH {
            self.close_group(); /* the sender pauses */
        }
        let routed = self.route(f);
        let target = self.queue_target();
        let mut more = true;
        while more && self.can_send() {
            if let Some(dn) = self.next_retx(false) {
                self.emit_retx(f, dn, out);
            } else if let Some(s) = self.parq.pop() {
                self.emit_parity(f, s, out);
            } else if let Some(s) = self.synq.pop() {
                self.emit_data(f, s, out);
            } else if let Some(s) = self.fq.next(us, target, &mut self.st.dropped) {
                self.emit_data(f, s, out);
            } else if let Some(dn) = self.next_retx(true) {
                self.emit_retx(f, dn, out);
            } else {
                self.limited = self.tn.wrapping_sub(1); /* ran dry with room to send */
                more = false;
            }
        }
        let mut at = u64::MAX;
        if more && self.pending() {
            if self.window_open() {
                at = self.pace_ns + self.quantum();
            } else {
                /* an ack reopens the window, unless those got lost too */
                let quiet = us.wrapping_sub(self.t_stuck).min(patience);
                at = now + (patience - quiet) as u64 * 1000;
            }
        }
        if !self.enc.is_empty() {
            let idle = us.wrapping_sub(self.t_grp).min(FEC_FLUSH);
            at = at.min(now + (FEC_FLUSH - idle) as u64 * 1000);
        }
        if self.una != self.dn && param!(arq) != 0 && self.probes < 10 {
            let (mut idle, mut pto) = (us.wrapping_sub(self.t_last), self.pto());
            if idle >= pto {
                /* no feedback: repeat the newest packet to get some */
                self.probes += 1;
                self.st.probes += 1;
                self.emit_retx(f, self.dn.wrapping_sub(1), out);
                if self.dn.wrapping_sub(self.una) <= 4 && self.probes > 1 {
                    /* a lone handshake or request: everything waits for it */
                    self.emit_retx(f, self.una, out);
                }
                (idle, pto) = (0, self.pto());
            }
            at = at.min(now + (pto - idle) as u64 * 1000);
        }
        if routed {
            self.flush(f, out);
        } else {
            self.batch.q.clear();
        }
        if at != u64::MAX {
            self.arm(f, at);
        }
    }

    pub fn timer(&mut self, f: &Flow, out: &mut Queue) {
        self.timer_at = 0;
        self.run(f, out);
    }

    /// A packet from WireGuard.
    pub fn send(&mut self, f: &Flow, mut s: Skb, mtype: u8, out: &mut Queue) {
        s.cb().mtype = mtype;
        if !f.established() {
            if self.synq.len() >= SYNQ_MAX {
                self.synq.pop();
                self.st.dropped += 1;
            }
            self.synq.push(s);
            return;
        }
        if mtype != 4 {
            self.synq.push(s); /* handshakes skip the queue */
        } else if !self.pending() && self.can_send() {
            self.emit_data(f, s, out);
        } else {
            s.cb().enq = self.us;
            let limit = (self.cc.rate / 4).max(2 * self.cc.cwnd as u64).clamp(256 << 10, 96 << 20);
            self.st.dropped += self.fq.push(s, limit as u32);
            if !self.can_send() && self.timer_at != 0 && self.timer_at <= self.pace_ns + self.quantum() {
                return; /* the timer takes care of it */
            }
        }
        self.run(f, out);
    }

    /* ---- acknowledgements ------------------------------------------------------------------- */

    pub fn ack(&mut self, f: &Flow, p: &[u8], out: &mut Queue) {
        let Some((a, ranges)) = AckInfo::read(p) else { return };
        let now = self.us;
        self.acks_in += 1;
        let cap = self.r.rec.cap();
        let known = self.tn.wrapping_sub(a.tn_max).wrapping_sub(1) < cap && a.tn_max != 0;
        if known && !before(a.tn_max, self.cc.tn_acked) {
            self.unacked = false;
            self.probes = 0;
            let rec = *self.r.rec.at(a.tn_max);
            let rtt = now.wrapping_sub(rec.t_tx).wrapping_sub(a.delay_us);
            if a.tn_max != self.cc.tn_acked && rtt as i32 > 0 {
                self.cc.on_rtt(rtt, now);
            }
            if self.limited != 0 && before(self.limited, a.tn_max) {
                self.limited = 0;
            }
            let fin = self.tn.wrapping_sub(a.fin_tn).wrapping_sub(1) < cap && !before(a.tn_max, a.fin_tn);
            self.cc.on_ack(&Ack {
                now,
                tn: a.tn_max,
                bytes: a.bytes,
                rx_us: a.rx_us,
                rec,
                inflight: self.sent.wrapping_sub(rec.sent),
                fin_tn: a.fin_tn,
                fin_pkts: a.fin_pkts,
                fin: fin.then(|| *self.r.rec.at(a.fin_tn)),
            });
            f.set_srtt(self.cc.srtt);
        }
        if a.dn_next.wrapping_sub(self.una) <= self.dn.wrapping_sub(self.una) {
            while self.una != a.dn_next {
                self.forget(self.una);
                self.una = self.una.wrapping_add(1);
            }
        }
        let (mut gone, mut budget) = (false, ASK_MAX);
        let crossed = self.cc.srtt - self.cc.srtt / 8;
        for (first, n) in wire::ranges(ranges) {
            for dn in (0..(n as u32).min(budget)).map(|i| first.wrapping_add(i)) {
                let s = self.r.slot.at(dn);
                if dn.wrapping_sub(self.una) >= self.dn.wrapping_sub(self.una) || s.skb.is_none() {
                    gone |= before(dn, self.dn);
                } else if s.nretx == 0 || now.wrapping_sub(s.t_tx) >= crossed {
                    self.ask(dn); /* unless the request crossed our answer */
                }
            }
            budget = budget.saturating_sub(n as u32);
        }
        if gone {
            self.message(f, Kind::Fwd, &self.una.to_be_bytes(), out);
        }
        self.run(f, out);
    }

    /* ---- memory --------------------------------------------------------------------------------- */

    pub fn cap(&self) -> u32 {
        self.r.slot.cap()
    }

    /// Move to rings of twice the size. Returns what is to be freed.
    pub fn grow(&mut self, n: Option<Rings>) -> Option<Rings> {
        self.growing = false;
        let mut n = n?;
        let old = self.r.slot.cap();
        if n.slot.cap() != old * 2 {
            return Some(n);
        }
        let mut i = self.una;
        while i != self.dn {
            core::mem::swap(n.slot.at_mut(i), self.r.slot.at_mut(i));
            i = i.wrapping_add(1);
        }
        for i in 1..=old {
            let i = self.tn.wrapping_sub(i);
            *n.rec.at_mut(i) = *self.r.rec.at(i);
        }
        let mut i = self.rtx_head;
        while i != self.rtx_tail {
            *n.rtxq.at_mut(i) = *self.r.rtxq.at(i);
            i = i.wrapping_add(1);
        }
        core::mem::swap(&mut self.r, &mut n);
        Some(n)
    }

    pub fn mode(&self) -> Mode {
        self.cc.mode
    }
}

/// Answer a segment without having a flow for it.
pub fn reply(net: Net, k: &Key, mark: u32, iif: i32, t: Tcp, syn: bool) {
    let Some(d) = Dst::lookup(net, k, mark, iif) else { return };
    let opts = wire::syn_opts(path_mss(k, &d));
    let t = Tcp { optlen: if syn { wire::SYN_OPTS } else { 0 }, ..t };
    if let Some(s) = bare(k, &d, mark, 0, t, &opts) {
        net.xmit(s);
    }
}

pub fn path_mss(k: &Key, d: &Dst) -> u16 {
    (d.info().0.min(65535) as usize).saturating_sub(k.ihl() + TCP_HLEN) as u16
}
