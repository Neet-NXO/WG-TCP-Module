// SPDX-License-Identifier: GPL-2.0
//! Entry points, called from shim.c. Hooks and timers run with BH disabled in
//! an RCU read side section.

use crate::flow::{self, Flow, Seg, State, Verdict};
use crate::rx::{self, Pass};
use crate::sys::{self, KBox, Net, Queue, RawSkb, Rcu, Report, Skb};
use crate::wire::{self, IpMeta, Key, Kind, Shim, SHIM, TCP_HLEN, TH_ACK, TH_FIN, TH_RST, TH_SYN};
use core::ffi::{c_int, c_void};
use core::sync::atomic::Ordering::Relaxed;

/* as in linux/netfilter.h, and CONTINUE: accept, but the packet was rewritten */
const NF_DROP: c_int = 0;
const NF_ACCEPT: c_int = 1;
const NF_STOLEN: c_int = 2;
const CONTINUE: c_int = 3;

impl Verdict {
    fn raw(self) -> c_int {
        let (s, v) = match self {
            Verdict::Accept(s) => (s, NF_ACCEPT),
            Verdict::Continue(s) => (s, CONTINUE),
            Verdict::Drop(s) => (s, NF_DROP),
            Verdict::Stolen => return NF_STOLEN,
        };
        s.into_raw(); /* stays with the caller */
        v
    }
}

fn key(ip: &[u8], v4: bool, lport: [u8; 2], rport: [u8; 2], outgoing: bool) -> Option<Key> {
    let (mut src, mut dst) = ([0u8; 16], [0u8; 16]);
    if v4 {
        src[..4].copy_from_slice(ip.get(12..16)?);
        dst[..4].copy_from_slice(ip.get(16..20)?);
    } else {
        src.copy_from_slice(ip.get(8..24)?);
        dst.copy_from_slice(ip.get(24..40)?);
    }
    let (laddr, raddr) = if outgoing { (src, dst) } else { (dst, src) };
    Some(Key { laddr, raddr, lport, rport, family: if v4 { 4 } else { 6 }, pad: [0; 3] })
}

/// A UDP packet of a WireGuard socket (`wg`) or port is about to leave.
fn outgoing(rcu: &Rcu, net: Net, s: Skb, wg: *mut c_void, v4: bool) -> Verdict {
    let ihl = if v4 { 20 } else { 40 };
    let mut h = [0u8; 12];
    if !s.copy_out(ihl, &mut h) {
        return Verdict::Accept(s);
    }
    let mtype = wire::msg_type(u32::from_le_bytes([h[8], h[9], h[10], h[11]]), s.len() - ihl - wire::UDP_HLEN);
    if mtype == 0 {
        return Verdict::Accept(s);
    }
    let Some(k) = key(s.data(), v4, [h[0], h[1]], [h[2], h[3]], true) else { return Verdict::Accept(s) };
    let ns = sys::ktime();
    let f = match flow::find(rcu, net, &k) {
        Some(f) => f,
        None => {
            let (state, pass) = match mtype {
                /* answering someone who reached us over plain UDP */
                2 | 3 => (State::Udp, false),
                /* live session older than this module: upgrade without a gap */
                4 if !flow::sibling(rcu, net, &k) => (State::Syn, true),
                _ => (State::Syn, false),
            };
            match Flow::create(rcu, net, &k, state, pass, ns) {
                Some(f) => f,
                None => return Verdict::Drop(s),
            }
        }
    };
    f.set_wg(wg);
    f.transmit(s, mtype, ns)
}

fn looks_ours(s: &Skb, off: usize) -> bool {
    let mut b = [0u8; 1];
    s.copy_out(off, &mut b) && Kind::decode(b[0]).is_some()
}

/// A TCP packet for this host. `gso`: payload size of the segments it was
/// merged from, or 0.
fn incoming(rcu: &Rcu, net: Net, mut s: Skb, v4: bool, ihl: usize, ifindex: i32, gso: usize) -> Verdict {
    let mut h = [0u8; TCP_HLEN];
    if !s.copy_out(ihl, &mut h) {
        return Verdict::Accept(s);
    }
    let off = ihl + (h[12] >> 4) as usize * 4;
    if off < ihl + TCP_HLEN || s.len() < off {
        return Verdict::Accept(s);
    }
    let seg = Seg {
        seq: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
        ack: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
        flags: h[13],
        ihl,
        off,
        plen: s.len() - off,
    };
    let Some(k) = key(s.data(), v4, [h[2], h[3]], [h[0], h[1]], false) else { return Verdict::Accept(s) };
    let mut f = flow::find(rcu, net, &k);
    if f.is_none_or(|f| f.state() == State::Udp) {
        /* keep this cheap: every other TCP packet of the host comes by here */
        if !sys::any_wg() || !net.enabled() {
            return Verdict::Accept(s);
        }
        let ours = if seg.has(TH_SYN) {
            !seg.has(TH_ACK) && net.port_is_wg(&k, ifindex)
        } else if !seg.has(TH_ACK) || seg.has(TH_RST) || (seg.plen != 0 && !looks_ours(&s, off)) {
            false
        } else if net.port_known(k.lport) {
            /* the peer completes a handshake, or we have lost state */
            flow::cookie_ok(net, &k, sys::ktime(), seg.ack.wrapping_sub(1))
                || (seg.plen != 0 && net.port_is_wg(&k, ifindex))
        } else {
            /* most likely forwarded or foreign traffic */
            seg.plen != 0 && sys::ratelimit() && net.port_is_wg(&k, ifindex)
        };
        if !ours {
            return Verdict::Accept(s);
        }
    }
    if !s.csum_ok(v4, ihl) {
        return Verdict::Drop(s);
    }
    let ns = sys::ktime();
    let far = |f: &Flow| (seg.seq.wrapping_sub(f.rcv_nxt()) as i32).unsigned_abs() > 1 << 26;
    if seg.has(TH_SYN | TH_RST | TH_FIN) || f.is_none_or(|f| !f.established() || far(f)) {
        f = flow::handshake(rcu, net, f, &k, &s, ifindex, &seg, ns);
    }
    let Some(f) = f else { return Verdict::Drop(s) };
    if seg.plen == 0 {
        f.alive(flow::ms(ns));
        return Verdict::Drop(s);
    }
    f.received(seg.seq.wrapping_add(seg.plen as u32), flow::ms(ns));
    s.cb().ifindex = ifindex;
    if gso != 0 && seg.plen > gso {
        merged(f, s, &seg, gso, ns)
    } else {
        single(f, s, &seg, ns)
    }
}

fn single(f: &Flow, mut s: Skb, seg: &Seg, ns: u64) -> Verdict {
    let body = seg.off + SHIM;
    if s.len() < body || !s.writable(body) {
        return Verdict::Drop(s);
    }
    let Some(h) = s.data()[seg.off..].first_chunk().and_then(Shim::read) else { return Verdict::Drop(s) };
    let mut out = Queue::new();
    let pass = if matches!(h.kind, Kind::Ack | Kind::Hello) {
        s.pull(body);
        f.control(h.kind, s, ns, &mut out);
        Pass::Taken
    } else {
        let meta = IpMeta::read(s.data(), f.key.v4());
        let mut rx = f.rx.lock(&f.k);
        if f.established() {
            rx.clock(ns);
            rx.segment(f, s, &h, &meta, body, true, &mut out)
        } else {
            drop(rx);
            return Verdict::Drop(s);
        }
    };
    f.send_all(out);
    match pass {
        Pass::Inline(s) => Verdict::Continue(s),
        Pass::Taken => {
            rx::deliver(f);
            Verdict::Stolen
        }
    }
}

/// GRO has merged consecutive segments; every one carries its own shim. Copy
/// them out: WireGuard needs separate packets, and it writes to them.
fn merged(f: &Flow, s: Skb, seg: &Seg, gso: usize, ns: u64) -> Verdict {
    let meta = IpMeta::read(s.data(), f.key.v4());
    let ifindex = s.cb_ref().ifindex;
    let mut out = Queue::new();
    let mut control = Queue::new();
    {
        let mut rx = f.rx.lock(&f.k);
        if !f.established() {
            drop(rx);
            return Verdict::Drop(s);
        }
        rx.clock(ns);
        let (mut off, end) = (seg.off, s.len());
        while off + SHIM <= end {
            let n = gso.min(end - off);
            let mut h = [0u8; SHIM];
            let Some(mut p) = Skb::alloc(rx::HEADROOM, n.saturating_sub(SHIM) as u32) else { break };
            if n >= SHIM && s.copy_out(off, &mut h) && s.copy_out(off + SHIM, p.data_mut()) {
                rx.st.merged += 1;
                p.cb().ifindex = ifindex;
                p.cb().mtype = h[0];
                match Shim::read(&h) {
                    Some(h) if matches!(h.kind, Kind::Ack | Kind::Hello) => control.push(p),
                    Some(h) => {
                        rx.segment(f, p, &h, &meta, 0, false, &mut out);
                    }
                    None => {}
                }
            }
            off += n;
        }
    }
    while let Some(p) = control.pop() {
        if let Some(k) = Kind::decode(p.cb_ref().mtype) {
            f.control(k, p, ns, &mut out);
        }
    }
    f.send_all(out);
    rx::deliver(f);
    Verdict::Stolen
}

fn report(f: &Flow) -> Report {
    let rx = f.rx.lock(&f.k);
    let (held, missing, reorder, rx_cap) = rx.window();
    let st = rx.st;
    drop(rx);
    let tx = f.tx.lock(&f.k);
    let (inflight, queue, tx_window, tx_cap) = tx.window();
    let c = &tx.cc;
    Report {
        key: f.key,
        state: f.state() as u32,
        passive: tx.conn.passive as u32,
        mss: f.mss.load(Relaxed),
        min_rtt: c.min_rtt,
        srtt: c.srtt,
        rttvar: c.rttvar,
        qdelay: c.qdelay(),
        jitter: c.jitter,
        loss: c.loss,
        link_loss: c.link_loss,
        bw: c.bw(),
        cwnd: c.cwnd,
        inflight,
        mode: c.mode as u32,
        capped: c.capped as u32,
        queue,
        tx_window,
        tx_cap,
        held,
        missing,
        reorder,
        rx_cap,
        rate: c.rate,
        tx: tx.st,
        rx: sys::RxStats { acks: tx.acks_in, ..st },
    }
}

/* ---- C ABI ------------------------------------------------------------------------------ */

// SAFETY of all of these: shim.c passes what it got from the kernel, in the
// contexts described above.

#[no_mangle]
pub unsafe extern "C" fn wgt_rs_init() {
    flow::init();
}

#[cfg(not(test))]
#[panic_handler]
fn panic(i: &core::panic::PanicInfo) -> ! {
    sys::panic(i.location().map_or(0, |l| l.line()))
}

#[no_mangle]
pub unsafe extern "C" fn wgt_rs_out(net: *mut c_void, s: *mut RawSkb, wg: *mut c_void, v4: c_int) -> c_int {
    let (rcu, s) = unsafe { (Rcu::assume(), Skb::from_raw(s)) };
    outgoing(&rcu, Net(net), s, wg, v4 != 0).raw()
}

#[no_mangle]
pub unsafe extern "C" fn wgt_rs_in(net: *mut c_void, s: *mut RawSkb, v4: c_int, ihl: u32, ifindex: c_int, gso: u32) -> c_int {
    let (rcu, s) = unsafe { (Rcu::assume(), Skb::from_raw(s)) };
    incoming(&rcu, Net(net), s, v4 != 0, ihl as usize, ifindex, gso as usize).raw()
}

#[no_mangle]
pub unsafe extern "C" fn wgt_rs_tx_timer(f: *const Flow) {
    unsafe { &*f }.tx_timer();
}

#[no_mangle]
pub unsafe extern "C" fn wgt_rs_rx_timer(f: *const Flow) {
    unsafe { &*f }.rx_timer();
}

#[no_mangle]
pub unsafe extern "C" fn wgt_rs_maint(f: *const Flow) {
    unsafe { (*f).maintain(&Rcu::assume()) };
}

/// Process context, the flow is kept alive by the caller.
#[no_mangle]
pub unsafe extern "C" fn wgt_rs_work(f: *const Flow) {
    unsafe { &*f }.work();
}

/// Process context, after a grace period, with timers and work stopped.
#[no_mangle]
pub unsafe extern "C" fn wgt_rs_free(f: *mut Flow) {
    drop(unsafe { KBox::from_raw(f) });
}

#[no_mangle]
pub unsafe extern "C" fn wgt_rs_kill_all(net: *mut c_void) {
    flow::kill_all(&unsafe { Rcu::assume() }, Net(net));
}

#[no_mangle]
pub unsafe extern "C" fn wgt_rs_flows() -> u32 {
    flow::count()
}

/// KB kept for repair
#[no_mangle]
pub unsafe extern "C" fn wgt_rs_kept() -> u64 {
    (sys::Mem::total().max(0) >> 10) as u64
}

#[no_mangle]
pub unsafe extern "C" fn wgt_rs_show(seq: *mut c_void, net: *mut c_void) {
    let rcu = unsafe { Rcu::assume() };
    for f in flow::each(&rcu, Net(net)) {
        sys::report(seq, &report(f));
    }
}
