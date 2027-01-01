// SPDX-License-Identifier: GPL-2.0
//! Flow table, TCP handshake emulation, maintenance.
//!
//! The passive side keeps no state until the peer has proven its address: the
//! SYN-ACK sequence number is a keyed cookie, as with TCP syncookies.

use crate::rx::{self, Rx};
use crate::sys::{self, param, Dst, KBox, KFlow, Lock, Mem, Net, Queue, Rcu, Ring, Side, Skb};
use crate::tx::{self, Rings, Tx};
use crate::util::before;
use crate::wire::{self, Hello, Key, Kind, Tcp, TH_ACK, TH_FIN, TH_RST, TH_SYN};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering::*};

/// What a flow is doing. Changes only under both locks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum State {
    /// Three way handshake
    Syn = 1,
    Estab,
    /// The peer does not have this module: left alone
    Udp,
    Dead,
}

/* deferred to process context */
pub const GROW_TX: u32 = 1;
pub const GROW_RX: u32 = 2;
const MTU: u32 = 4;

const MAX_FLOWS: u32 = 65536;
const HASH_BITS: u32 = 12;
/// Sequence numbers this far off do not belong to the connection.
const SEQ_WINDOW: u32 = 1 << 26;
/// A connection that never concerned WireGuard ends after this time, ms
const UNPROVEN: u32 = 20_000;

/// Connection setup, protected by the Tx lock.
pub struct Conn {
    iss: u32,
    syn_tries: u8,
    pub passive: bool,
    /// While connecting, let WireGuard's packets through as UDP: there is a
    /// live session that should not notice.
    pub pass_udp: bool,
    /// Our WireGuard has sent something on this connection
    proven: bool,
    t_syn: u32,
    t_estab: u32,
    /// A RST came in at this time (ms), which may be a fake
    rst_at: Option<u32>,
    hello_seen: bool,
    hello_acked: bool,
    hello_tries: u8,
    cid: u32,
    peer_cid: u32,
    peer_ts: u32,
}

impl Conn {
    pub fn new() -> Conn {
        Conn {
            iss: 0,
            syn_tries: 0,
            passive: false,
            pass_udp: false,
            proven: false,
            t_syn: 0,
            t_estab: 0,
            rst_at: None,
            hello_seen: false,
            hello_acked: false,
            hello_tries: 0,
            cid: sys::random(),
            peer_cid: 0,
            peer_ts: 0,
        }
    }
}

pub struct Flow {
    pub key: Key,
    pub net: Net,
    /// Hash chain
    next: AtomicPtr<Flow>,
    /// Protected by the table lock
    hashed: AtomicU32,
    state: AtomicU32,
    todo: AtomicU32,
    /// WireGuard interface this flow belongs to, for identification only
    wg: AtomicPtr<c_void>,
    pub mss: AtomicU32,
    srtt: AtomicU32,
    room: AtomicU32,
    /// End of what the peer has sent, for our ACK field
    rcv_nxt: AtomicU32,
    /// Was it ever connected?
    seen: AtomicU32,
    last_tx: AtomicU32,
    last_rx: AtomicU32,
    pub rx: Lock<Rx>,
    pub tx: Lock<Tx>,
    pub k: KFlow,
}

// SAFETY: everything that changes is atomic or behind a lock
unsafe impl Sync for Flow {}

static TABLE: [AtomicPtr<Flow>; 1 << HASH_BITS] = [const { AtomicPtr::new(ptr::null_mut()) }; 1 << HASH_BITS];
static NFLOWS: AtomicU32 = AtomicU32::new(0);
static SEED: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];

/// What becomes of a packet the hooks have shown us.
pub enum Verdict {
    /// Not ours, untouched
    Accept(Skb),
    /// Rewritten, continues where it was
    Continue(Skb),
    Drop(Skb),
    Stolen,
}

/// A TCP header as far as we care.
#[derive(Clone, Copy)]
pub struct Seg {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    /// Of the IP header, and of IP and TCP header together
    pub ihl: usize,
    pub off: usize,
    pub plen: usize,
}

impl Seg {
    pub fn has(&self, flags: u8) -> bool {
        self.flags & flags != 0
    }
}

pub fn ms(ns: u64) -> u32 {
    (ns / 1_000_000) as u32
}

pub fn init() {
    for s in &SEED {
        s.store(sys::random(), Relaxed);
    }
}

pub fn count() -> u32 {
    NFLOWS.load(Relaxed)
}

/// The local address is left out so that a roamed flow shares its
/// predecessor's bucket.
fn bucket(k: &Key) -> &'static AtomicPtr<Flow> {
    let s = |i: usize| (SEED[i].load(Relaxed) as u64) << 32 | SEED[i + 1].load(Relaxed) as u64;
    let w = |i: usize| u32::from_ne_bytes([k.raddr[i], k.raddr[i + 1], k.raddr[i + 2], k.raddr[i + 3]]) as u64;
    let mix = |a: u64, b: u64| {
        let p = a as u128 * b as u128;
        p as u64 ^ (p >> 64) as u64
    };
    let ports = u32::from_ne_bytes([k.lport[0], k.lport[1], k.rport[0], k.rport[1]]) as u64;
    let mut h = mix(w(0) << 32 | ports ^ s(0), s(1) | 1);
    if !k.v4() {
        h = mix(h ^ (w(4) << 32 | w(8)), s(2) | 1) ^ w(12);
    }
    let h = mix(h ^ s(1), s(0) | 1);
    &TABLE[(h >> 32) as usize % (1 << HASH_BITS)]
}

/// All flows in a chain. They stay valid for the RCU section, or for as long
/// as the table lock is held.
fn chain<'a>(_: &'a Rcu, head: &AtomicPtr<Flow>) -> impl Iterator<Item = &'a Flow> {
    let mut p = head.load(Acquire);
    core::iter::from_fn(move || {
        // SAFETY: unlinked flows are freed after a grace period
        let f = unsafe { p.as_ref() }?;
        p = f.next.load(Acquire);
        Some(f)
    })
}

pub fn find<'a>(rcu: &'a Rcu, net: Net, k: &Key) -> Option<&'a Flow> {
    if count() == 0 {
        return None;
    }
    chain(rcu, bucket(k)).find(|f| f.net == net && f.key == *k)
}

/// Is this peer known to speak TCP from another local address (roaming)?
pub fn sibling(rcu: &Rcu, net: Net, k: &Key) -> bool {
    chain(rcu, bucket(k)).any(|f| f.net == net && f.key.same_remote(k) && f.seen.load(Relaxed) != 0)
}

pub fn each<'a>(rcu: &'a Rcu, net: Net) -> impl Iterator<Item = &'a Flow> {
    TABLE.iter().flat_map(|b| chain(rcu, b)).filter(move |f| f.net == net)
}

fn cookie(net: Net, k: &Key, slot: u32) -> u32 {
    let mut b = [0u8; 48];
    b[..16].copy_from_slice(&k.laddr);
    b[16..32].copy_from_slice(&k.raddr);
    b[32..34].copy_from_slice(&k.lport);
    b[34..36].copy_from_slice(&k.rport);
    b[36] = k.family;
    b[40..44].copy_from_slice(&slot.to_ne_bytes());
    /* a forwarding namespace must not mistake it for its own */
    b[44..48].copy_from_slice(&net.id().to_ne_bytes());
    sys::siphash(&b) as u32
}

fn cookie_slot(ns: u64) -> u32 {
    (ns >> 36) as u32
}

pub fn cookie_ok(net: Net, k: &Key, ns: u64, isn: u32) -> bool {
    let s = cookie_slot(ns);
    isn == cookie(net, k, s) || isn == cookie(net, k, s.wrapping_sub(1))
}

impl Flow {
    /// Returns an existing flow if somebody else was faster.
    pub fn create<'a>(rcu: &'a Rcu, net: Net, key: &Key, state: State, pass_udp: bool, ns: u64) -> Option<&'a Flow> {
        if count() >= MAX_FLOWS || !Mem::ok() {
            return None;
        }
        let parts = |p| Some((KFlow::new(p)?, Rx::new()?, Tx::new()?));
        let mut new = KBox::place(parts, |(k, rx, tx)| Flow {
            key: *key,
            net,
            next: AtomicPtr::new(ptr::null_mut()),
            hashed: AtomicU32::new(1),
            state: AtomicU32::new(state as u32),
            todo: AtomicU32::new(0),
            wg: AtomicPtr::new(ptr::null_mut()),
            mss: AtomicU32::new(0),
            srtt: AtomicU32::new(0),
            room: AtomicU32::new(128),
            rcv_nxt: AtomicU32::new(0),
            seen: AtomicU32::new(0),
            last_tx: AtomicU32::new(ms(ns)),
            last_rx: AtomicU32::new(ms(ns)),
            rx: Lock::new(Side::Rx, rx),
            tx: Lock::new(Side::Tx, tx),
            k,
        })?;
        new.tx.get_mut().conn.pass_udp = pass_udp;
        let b = bucket(key);
        let raced = sys::table_locked(|| {
            if let Some(f) = chain(rcu, b).find(|f| f.net == net && f.key == *key) {
                return Err((f, new)); /* dropped without the lock */
            }
            new.next.store(b.load(Relaxed), Relaxed);
            let p = new.into_raw();
            b.store(p, Release);
            NFLOWS.fetch_add(1, Relaxed);
            // SAFETY: in the table now, see chain()
            Ok(unsafe { &*p })
        });
        let f = match raced {
            Ok(f) => f,
            Err((f, _)) => return Some(f),
        };
        if state == State::Udp {
            f.k.maint(60_000);
        }
        Some(f)
    }

    pub fn state(&self) -> State {
        match self.state.load(Relaxed) {
            1 => State::Syn,
            2 => State::Estab,
            3 => State::Udp,
            _ => State::Dead,
        }
    }

    pub fn established(&self) -> bool {
        self.state.load(Relaxed) == State::Estab as u32
    }

    fn set_state(&self, s: State) {
        self.state.store(s as u32, Relaxed);
    }

    pub fn srtt(&self) -> u32 {
        self.srtt.load(Relaxed)
    }

    pub fn set_srtt(&self, v: u32) {
        self.srtt.store(v, Relaxed);
    }

    /// Room for all headers up to TCP.
    pub fn headroom(&self) -> u32 {
        self.room.load(Relaxed)
    }

    pub fn set_headroom(&self, link: u32) {
        self.room.store(link + 60, Relaxed);
    }

    pub fn rcv_nxt(&self) -> u32 {
        self.rcv_nxt.load(Relaxed)
    }

    /// Something arrived that ends at `end`.
    pub fn received(&self, end: u32, now: u32) {
        if before(self.rcv_nxt(), end) {
            self.rcv_nxt.store(end, Relaxed);
        }
        self.alive(now);
    }

    pub fn alive(&self, now: u32) {
        if self.last_rx.load(Relaxed) != now {
            self.last_rx.store(now, Relaxed);
        }
    }

    fn sending(&self, now: u32) {
        if self.last_tx.load(Relaxed) != now {
            self.last_tx.store(now, Relaxed);
        }
    }

    /// Have `work()` called in process context. Under a lock of the flow or in
    /// an RCU section, where the flow cannot die unnoticed.
    pub fn todo(&self, what: u32) {
        if self.state() != State::Dead && self.todo.fetch_or(what, AcqRel) & what == 0 {
            self.k.work();
        }
    }

    pub fn set_wg(&self, wg: *mut c_void) {
        if self.wg.load(Relaxed) != wg {
            self.wg.store(wg, Relaxed);
            if self.established() {
                self.todo(MTU);
            }
        }
    }

    pub fn work(&self) {
        let what = self.todo.swap(0, AcqRel);
        if what & GROW_TX != 0 {
            let cap = self.tx.lock(&self.k).cap() * 2;
            let n = if cap <= param!(window) { Rings::new(cap, true) } else { None };
            let old = self.tx.lock(&self.k).grow(n);
            drop(old); /* without the lock */
        }
        if what & GROW_RX != 0 {
            let cap = self.rx.lock(&self.k).cap() * 2;
            let n = if cap <= param!(window) { Ring::new(cap, true) } else { None };
            let old = self.rx.lock(&self.k).grow(n);
            drop(old);
        }
        if what & MTU != 0 && param!(auto_mtu) != 0 {
            sys::clamp_mtu(self.wg.load(Relaxed), self.mss.load(Relaxed));
        }
    }

    /* ---- end ------------------------------------------------------------------------------ */

    /// Remove from the table. True for the one who did it. Table lock held.
    fn unlink(&self) -> bool {
        if self.hashed.swap(0, Relaxed) == 0 {
            return false;
        }
        let mut at = bucket(&self.key);
        loop {
            let p = at.load(Relaxed);
            if ptr::eq(p, self) {
                at.store(self.next.load(Relaxed), Release);
                break;
            }
            // SAFETY: members of the chain are valid while the table is locked
            match unsafe { p.as_ref() } {
                Some(f) => at = &f.next,
                None => break,
            }
        }
        NFLOWS.fetch_sub(1, Relaxed);
        true
    }

    pub fn kill(&self, rst: bool) {
        if sys::table_locked(|| self.unlink()) {
            self.die(rst);
        }
    }

    fn die(&self, rst: bool) {
        let mut out = Queue::new();
        {
            let _rx = self.rx.lock(&self.k);
            let mut tx = self.tx.lock(&self.k);
            if rst && self.established() {
                let t = Tcp { flags: TH_RST | TH_ACK, seq: tx.snd_nxt, ack: self.rcv_nxt(), optlen: 0 };
                tx.bare(self, t, &[0; wire::SYN_OPTS], &mut out);
            }
            /* nobody arms a timer or queues work for a dead flow */
            self.set_state(State::Dead);
        }
        self.send_all(out);
        self.k.kill();
    }

    pub fn send_all(&self, mut out: Queue) {
        while let Some(s) = out.pop() {
            self.net.xmit(s);
        }
    }

    /* ---- connection setup, Tx lock held ------------------------------------------------------ */

    fn syn(&self, tx: &mut Tx, ack: bool, out: &mut Queue) {
        if !tx.route(self) {
            return;
        }
        let mss = tx.dst.as_ref().map_or(1400, |d| tx::path_mss(&self.key, d));
        let t = Tcp {
            flags: if ack { TH_SYN | TH_ACK } else { TH_SYN },
            seq: tx.conn.iss,
            ack: if ack { self.rcv_nxt() } else { 0 },
            optlen: wire::SYN_OPTS,
        };
        tx.bare(self, t, &wire::syn_opts(mss), out);
    }

    fn connect(&self, tx: &mut Tx, out: &mut Queue) {
        const BACKOFF: [u32; 5] = [250, 500, 1000, 1000, 2000];
        let c = &mut tx.conn;
        let n = c.syn_tries as usize;
        if n == 0 {
            c.iss = sys::random();
            tx.snd_nxt = tx.conn.iss.wrapping_add(1);
        }
        tx.conn.t_syn = tx.us;
        tx.conn.syn_tries = tx.conn.syn_tries.saturating_add(1);
        self.syn(tx, false, out);
        self.k.maint(BACKOFF[n.min(BACKOFF.len() - 1)]);
    }

    fn hello(&self, tx: &mut Tx, out: &mut Queue) {
        let c = &mut tx.conn;
        let h = Hello {
            version: wire::PROTO,
            flags: if c.hello_seen { wire::H_SEEN } else { 0 } | if c.hello_acked { 0 } else { wire::H_WANT },
            mss: self.mss.load(Relaxed) as u16,
            cid: c.cid,
            ts: tx.us,
            echo: core::mem::take(&mut c.peer_ts), /* only good while fresh */
        };
        tx.message(self, Kind::Hello, &h.encode(), out);
    }

    /// The path or the peer wants smaller segments. Nobody has reason to ask
    /// for less than what IPv6 guarantees.
    fn lower_mss(&self, mss: u16) {
        let mss = mss.max(1280 - 60);
        if (mss as u32) < self.mss.load(Relaxed) {
            self.mss.store(mss as u32, Relaxed);
            self.todo(MTU);
        }
    }

    /// Both locks held: a new connection, with everything that is tied to the
    /// old one forgotten.
    fn establish(&self, rx: &mut Rx, tx: &mut Tx, rcv_nxt: u32) {
        rx.reset();
        tx.reset();
        let (now, c) = (ms(tx.ns), &mut tx.conn);
        c.cid = sys::random();
        c.peer_cid = 0;
        c.peer_ts = 0;
        (c.hello_seen, c.hello_acked, c.hello_tries) = (false, false, 0);
        c.pass_udp = false;
        c.rst_at = None;
        c.t_estab = now;
        tx.snd_nxt = tx.conn.iss.wrapping_add(1);
        self.rcv_nxt.store(rcv_nxt, Relaxed);
        self.last_rx.store(now, Relaxed);
        self.last_tx.store(now, Relaxed);
        self.mss.store(65535, Relaxed);
        self.srtt.store(0, Relaxed);
        self.seen.store(1, Relaxed);
        tx.st.connects += 1;
        self.set_state(State::Estab);
        if tx.route(self) {
            if let Some(d) = &tx.dst {
                self.lower_mss(tx::path_mss(&self.key, d));
            }
        }
        self.k.maint(250);
    }

    /// False if the peer is not the one we have been talking to.
    fn hello_in(&self, tx: &mut Tx, h: &Hello, out: &mut Queue) -> bool {
        if tx.conn.peer_cid != 0 && tx.conn.peer_cid != h.cid {
            return false;
        }
        if h.version != wire::PROTO {
            sys::version_mismatch(h.version as u32);
        }
        tx.conn.peer_cid = h.cid;
        tx.conn.peer_ts = h.ts;
        self.lower_mss(h.mss);
        if h.flags & wire::H_SEEN != 0 {
            tx.conn.hello_acked = true;
            let rtt = tx.us.wrapping_sub(h.echo);
            if h.echo != 0 && rtt < 10_000_000 {
                tx.cc.on_rtt(rtt, tx.us);
                self.set_srtt(tx.cc.srtt);
            }
        }
        tx.conn.hello_seen = true;
        if h.flags & wire::H_WANT != 0 {
            self.hello(tx, out);
        }
        true
    }

    /* ---- traffic ---------------------------------------------------------------------------------- */

    /// WireGuard sends a packet, still in UDP form.
    pub fn transmit(&self, s: Skb, mtype: u8, ns: u64) -> Verdict {
        self.sending(ms(ns));
        if self.state() == State::Udp {
            return Verdict::Accept(s);
        }
        let mut out = Queue::new();
        let raw = s.as_raw();
        {
            let mut tx = self.tx.lock(&self.k);
            tx.clock(ns);
            tx.conn.proven = true;
            tx.learn(self, &s);
            match self.state() {
                State::Syn => {
                    if tx.conn.syn_tries == 0 {
                        self.connect(&mut tx, &mut out);
                    }
                    if tx.conn.pass_udp {
                        drop(tx);
                        self.send_all(out);
                        return Verdict::Accept(s);
                    }
                    tx.send(self, s, mtype, &mut out);
                }
                State::Estab => tx.send(self, s, mtype, &mut out),
                State::Udp => return Verdict::Accept(s),
                State::Dead => return Verdict::Drop(s),
            }
        }
        if out.len() == 1 && out.peek().is_some_and(|s| s.as_raw() == raw) {
            /* common case: just continue on the normal path */
            return out.pop().map_or(Verdict::Stolen, Verdict::Continue);
        }
        self.send_all(out);
        Verdict::Stolen
    }

    /// An acknowledgement or a HELLO, with everything up to its shim cut off.
    pub fn control(&self, kind: Kind, mut s: Skb, ns: u64, out: &mut Queue) {
        if !s.linearize() {
            return;
        }
        let mut stranger = false;
        {
            let mut tx = self.tx.lock(&self.k);
            if !self.established() {
                return;
            }
            tx.clock(ns);
            match kind {
                Kind::Ack => tx.ack(self, s.data(), out),
                Kind::Hello => {
                    if let Some(h) = Hello::decode(s.data()) {
                        stranger = !self.hello_in(&mut tx, &h, out);
                    }
                }
                _ => {}
            }
        }
        if stranger {
            self.kill(false); /* it restarted, and the numbers did not tell */
        }
    }

    pub fn tx_timer(&self) {
        let mut out = Queue::new();
        {
            let mut tx = self.tx.lock(&self.k);
            tx.clock(sys::ktime());
            tx.timer(self, &mut out);
        }
        self.send_all(out);
    }

    pub fn rx_timer(&self) {
        let mut out = Queue::new();
        {
            let mut rx = self.rx.lock(&self.k);
            rx.clock(sys::ktime());
            rx.tick(self, &mut out);
        }
        self.send_all(out);
        rx::deliver(self);
    }

    pub fn maintain(&self, rcu: &Rcu) {
        let _ = rcu;
        let (mut out, mut kill, mut next) = (Queue::new(), false, 1000);
        {
            let mut rx = self.rx.lock(&self.k);
            let mut tx = self.tx.lock(&self.k);
            tx.clock(sys::ktime());
            let now = ms(tx.ns);
            let sent = now.wrapping_sub(self.last_tx.load(Relaxed)) as i32;
            let heard = now.wrapping_sub(self.last_rx.load(Relaxed)) as i32;
            match self.state() {
                State::Syn => {
                    if sent > 30_000 {
                        kill = true; /* WireGuard itself gave up */
                    } else if tx.conn.pass_udp && tx.conn.syn_tries >= 6 {
                        /* peer has no module; keep talking UDP, try again later */
                        self.set_state(State::Udp);
                        tx.conn.syn_tries = 0;
                        next = 300_000;
                    } else {
                        self.connect(&mut tx, &mut out);
                        next = 0;
                    }
                }
                State::Udp => {
                    /* WireGuard rehandshakes every 2 minutes while there is traffic */
                    if sent > 180_000 {
                        kill = true;
                    } else if tx.conn.pass_udp {
                        self.set_state(State::Syn);
                        self.connect(&mut tx, &mut out);
                        next = 0;
                    } else {
                        next = 60_000;
                    }
                }
                State::Estab => {
                    let mut dead = tx.silent() > (10 * tx.cc.srtt).max(6_000_000) && heard > 6000;
                    if let Some(at) = tx.conn.rst_at {
                        if (self.last_rx.load(Relaxed).wrapping_sub(at) as i32) > 50 {
                            tx.conn.rst_at = None; /* bogus, the peer is alive */
                        } else if now.wrapping_sub(at) > 2 * tx.cc.srtt / 1000 + 200 {
                            dead = true;
                        }
                        next = 100;
                    }
                    let unproven = !tx.conn.proven && now.wrapping_sub(tx.conn.t_estab) > UNPROVEN;
                    if dead {
                        rx.reset();
                        tx.reset();
                        self.set_state(State::Syn);
                        tx.conn.passive = false;
                        tx.conn.syn_tries = 0;
                        tx.conn.rst_at = None;
                        if sent < 10_000 {
                            self.connect(&mut tx, &mut out);
                        } else {
                            kill = true;
                        }
                        next = 0;
                    } else if unproven || sent.min(heard) as u32 > param!(idle).saturating_mul(1000) {
                        kill = true;
                    } else if !tx.conn.hello_acked && tx.conn.hello_tries < 20 {
                        tx.conn.hello_tries += 1;
                        self.hello(&mut tx, &mut out);
                        next = 250;
                    }
                }
                State::Dead => next = 0,
            }
            if !kill && next != 0 {
                self.k.maint(next);
            }
        }
        self.send_all(out);
        if kill {
            self.kill(true);
        }
    }

    /* ---- segments that are not simply the next ones of an established flow ------------------------- */

    fn reset_in(&self, s: &Seg, ns: u64) {
        let mut tx = self.tx.lock(&self.k);
        tx.clock(ns);
        match self.state() {
            /* Could be a rebooted peer or something in the middle. Only believe
             * it if the peer then stays silent (see maintain()). */
            State::Estab if (s.seq.wrapping_sub(self.rcv_nxt()) as i32).unsigned_abs() < 1 << 20 => {
                tx.st.resets += 1;
                tx.conn.rst_at.get_or_insert(ms(ns));
                self.k.maint(100);
            }
            State::Syn if tx.conn.pass_udp && s.ack == tx.conn.iss.wrapping_add(1) => {
                tx.conn.syn_tries = tx.conn.syn_tries.max(200); /* refused: stay on UDP */
            }
            _ => {}
        }
    }

    /// While connecting. True if the connection is up now.
    fn syn_in(&self, s: &Seg, mss: u16, ns: u64) -> bool {
        let mut out = Queue::new();
        let mut up = false;
        {
            let mut rx = self.rx.lock(&self.k);
            let mut tx = self.tx.lock(&self.k);
            tx.clock(ns);
            if self.state() != State::Syn {
                return false;
            }
            let ours = s.has(TH_ACK) && s.ack == tx.conn.iss.wrapping_add(1) && tx.conn.syn_tries != 0;
            if s.flags & (TH_SYN | TH_ACK) == TH_SYN {
                /* simultaneous open */
                self.rcv_nxt.store(s.seq.wrapping_add(1), Relaxed);
                tx.conn.passive = true;
                self.syn(&mut tx, true, &mut out);
            } else if ours && (s.has(TH_SYN) || (tx.conn.passive && s.seq.wrapping_sub(self.rcv_nxt()) < SEQ_WINDOW)) {
                let (rtt, now) = (tx.us.wrapping_sub(tx.conn.t_syn), tx.us);
                let rcv_nxt = if s.has(TH_SYN) { s.seq.wrapping_add(1) } else { self.rcv_nxt() };
                self.establish(&mut rx, &mut tx, rcv_nxt);
                if s.has(TH_SYN) {
                    self.lower_mss(mss);
                }
                if tx.conn.syn_tries == 1 {
                    tx.cc.on_rtt(rtt, now);
                    self.set_srtt(tx.cc.srtt);
                }
                let t = Tcp { flags: TH_ACK, seq: tx.snd_nxt, ack: rcv_nxt, optlen: 0 };
                tx.bare(self, t, &[0; wire::SYN_OPTS], &mut out);
                self.hello(&mut tx, &mut out);
                tx.run(self, &mut out);
                up = true;
            }
        }
        self.send_all(out);
        up
    }

    /// The peer has completed a handshake that we kept no record of.
    fn accept(&self, s: &Seg, d: Option<Dst>, mark: u32, ns: u64) -> bool {
        let mut out = Queue::new();
        {
            let mut rx = self.rx.lock(&self.k);
            let mut tx = self.tx.lock(&self.k);
            tx.clock(ns);
            if self.state() != State::Syn || tx.conn.syn_tries != 0 {
                return false;
            }
            tx.conn.passive = true;
            tx.conn.iss = s.ack.wrapping_sub(1);
            tx.set_mark(mark);
            if let Some(d) = d {
                tx.set_dst(self, d);
            }
            self.establish(&mut rx, &mut tx, s.seq);
            self.hello(&mut tx, &mut out);
        }
        self.send_all(out);
        true
    }
}

/// Everything that is not an in-window segment of an established flow.
/// Returns the flow if the segment's payload should be processed now.
pub fn handshake<'a>(
    rcu: &'a Rcu,
    net: Net,
    f: Option<&'a Flow>,
    k: &Key,
    skb: &Skb,
    iif: i32,
    s: &Seg,
    ns: u64,
) -> Option<&'a Flow> {
    if let (Some(f), true) = (f, s.has(TH_RST)) {
        f.reset_in(s, ns);
        return None;
    }
    if let Some(f) = f.filter(|f| f.state() == State::Syn) {
        let mut o = [0u8; 40];
        let n = (s.off - s.ihl - wire::TCP_HLEN).min(40);
        let known = s.has(TH_SYN) && skb.copy_out(s.ihl + wire::TCP_HLEN, &mut o[..n]);
        let mss = if known { wire::parse_mss(&o[..n]) } else { 536 };
        return (f.syn_in(s, mss, ns) && s.plen != 0).then_some(f);
    }
    if s.has(TH_SYN) {
        if !s.has(TH_ACK) {
            let isn = cookie(net, k, cookie_slot(ns));
            let t = Tcp { flags: TH_SYN | TH_ACK, seq: isn, ack: s.seq.wrapping_add(1), optlen: 0 };
            tx::reply(net, k, skb.mark(), iif, t, true);
        }
        return None;
    }
    if s.has(TH_FIN) || !s.has(TH_ACK) {
        return None;
    }
    if cookie_ok(net, k, ns, s.ack.wrapping_sub(1)) {
        if s.plen == 0 {
            return None; /* data or HELLO follows and creates the flow */
        }
        if let Some(f) = f {
            f.kill(false);
        }
        let f = Flow::create(rcu, net, k, State::Syn, false, ns)?;
        let d = Dst::lookup(net, k, skb.mark(), iif);
        return f.accept(s, d, skb.mark(), ns).then_some(f);
    }
    if f.is_none() && s.plen != 0 && sys::ratelimit() {
        /* we lost state (reboot, module reload): tell the peer to reconnect */
        tx::reply(net, k, skb.mark(), iif, Tcp { flags: TH_RST, seq: s.ack, ack: 0, optlen: 0 }, false);
    }
    None
}

/// The namespace goes away or is switched off. Process context.
pub fn kill_all(rcu: &Rcu, net: Net) {
    for f in each(rcu, net) {
        f.kill(true);
    }
}
