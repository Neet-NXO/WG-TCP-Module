// SPDX-License-Identifier: GPL-2.0
//! The kernel side of `sys.rs` for `cargo test`: packets, timers and routes in
//! virtual time, and a link with losses between two hosts. Runs the complete
//! core, and notices leaks, corruption, duplicates and reordering.

#![allow(unsafe_op_in_unsafe_fn, unused_doc_comments, clippy::all)]

use crate::entry::*;
use crate::flow::Flow;
use crate::sys::{Layout, RawParams, RawSkb, Report};
use crate::wire::{fold, sum, Key};
use core::ffi::{c_int, c_void};
use std::alloc::{alloc, alloc_zeroed, dealloc, Layout as L};
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::mem::{offset_of, size_of};
use std::sync::atomic::AtomicU32;
use std::sync::Mutex;

use crate::sim::Rng;

#[repr(C)]
struct S {
    next: *mut S,
    cb: [u64; 6],
    dst: usize,
    data: *mut u8,
    head: *mut u8,
    len: u32,
    data_len: u32,
    truesize: u32,
    hash: u32,
    mark: u32,
    priority: u32,
    end: usize,
    gso: u32,
    /// Reference count in front of the buffer
    refs: *mut u32,
}

#[no_mangle]
static wgt_layout: Layout = Layout {
    next: offset_of!(S, next) as u16,
    len: offset_of!(S, len) as u16,
    data_len: offset_of!(S, data_len) as u16,
    data: offset_of!(S, data) as u16,
    head: offset_of!(S, head) as u16,
    cb: offset_of!(S, cb) as u16,
    hash: offset_of!(S, hash) as u16,
    truesize: offset_of!(S, truesize) as u16,
    mark: offset_of!(S, mark) as u16,
    priority: offset_of!(S, priority) as u16,
    dst: offset_of!(S, dst) as u16,
};

#[no_mangle]
static wgt_params: RawParams = RawParams {
    arq: AtomicU32::new(1),
    ordered: AtomicU32::new(1),
    fec: AtomicU32::new(1),
    pace: AtomicU32::new(1),
    classify: AtomicU32::new(1),
    hold_ms: AtomicU32::new(600),
    fastpass: AtomicU32::new(512),
    auto_mtu: AtomicU32::new(1),
    idle: AtomicU32::new(900),
    window: AtomicU32::new(65536),
    gso: AtomicU32::new(1),
    aggressive: AtomicU32::new(1),
};

#[no_mangle]
static wgt_mem_max: i64 = 1 << 30;

struct K {
    rs: *mut c_void,
    timer: [u64; 2],
    maint: u64,
    work: bool,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Ev {
    Packet(usize, usize),
    Timer(usize, usize),
    Maint(usize),
    Work(usize),
    Kill(usize),
}

#[derive(Default)]
struct World {
    now: u64,
    id: u64,
    q: BinaryHeap<Reverse<(u64, u64, Ev)>>,
    rng: u64,
    loss: f64,
    jitter: u64,
    /// ns per byte, and when the transmitters are free again
    ns_byte: f64,
    busy: [f64; 2],
    gro: bool,
    held: [Vec<usize>; 2],
    live: HashMap<usize, usize>,
    dsts: i64,
    flows: HashSet<usize>,
    /// (host, counter) received; highest counter per (host, hash)
    got: HashSet<(usize, u64)>,
    newest: HashMap<(usize, u32), u64>,
    inversions: usize,
    dups: usize,
    foreign: usize,
    wire: usize,
    merged: usize,
    blocked: bool,
}

thread_local!(static W: RefCell<World> = RefCell::new(World::default()));
/// The flow table is shared by all threads
static SERIAL: Mutex<()> = Mutex::new(());

fn w<R>(f: impl FnOnce(&mut World) -> R) -> R {
    W.with(|w| f(&mut w.borrow_mut()))
}

impl World {
    fn f(&mut self) -> f64 {
        let mut r = Rng(self.rng);
        let v = r.f();
        self.rng = r.0;
        v
    }

    fn at(&mut self, t: u64, e: Ev) {
        self.id += 1;
        self.q.push(Reverse((t, self.id, e)));
    }
}

/* ---- memory ------------------------------------------------------------------------ */

unsafe fn get(n: usize, zero: bool) -> *mut u8 {
    let l = L::from_size_align(n.max(1), 64).unwrap();
    let p = if zero { alloc_zeroed(l) } else { alloc(l) };
    w(|w| w.live.insert(p as usize, n.max(1)));
    p
}

#[no_mangle]
unsafe extern "C" fn k_zalloc(n: usize, _sleep: c_int) -> *mut u8 {
    get(n, true)
}

#[no_mangle]
unsafe extern "C" fn k_alloc(n: usize) -> *mut u8 {
    let p = get(n, false);
    p.write_bytes(0xa5, n);
    p
}

#[no_mangle]
unsafe extern "C" fn k_free(p: *mut u8) {
    let n = w(|w| w.live.remove(&(p as usize))).expect("double or wild free");
    dealloc(p, L::from_size_align(n, 64).unwrap());
}

#[no_mangle]
extern "C" fn k_panic(line: u32) -> ! {
    panic!("core panicked at line {line}")
}

#[no_mangle]
extern "C" fn k_ktime() -> u64 {
    w(|w| w.now)
}

#[no_mangle]
extern "C" fn k_random() -> u32 {
    w(|w| (w.f() * 4294967296.0) as u32)
}

#[no_mangle]
unsafe extern "C" fn k_siphash(p: *const u8, n: usize) -> u64 {
    core::slice::from_raw_parts(p, n).iter().fold(0xcbf29ce484222325, |h, b| (h ^ *b as u64).wrapping_mul(0x100000001b3))
}

#[no_mangle]
extern "C" fn k_fpu_begin() -> c_int {
    #[cfg(target_arch = "x86_64")]
    return std::arch::is_x86_feature_detected!("avx2") as c_int;
    #[cfg(not(target_arch = "x86_64"))]
    0
}

#[no_mangle]
extern "C" fn k_fpu_end() {}

/* ---- packets ------------------------------------------------------------------------- */

unsafe fn skb(head: u32, len: u32) -> *mut S {
    let (size, s) = ((head + len) as usize, get(size_of::<S>(), true) as *mut S);
    let b = get(size + 64, false);
    b.write_bytes(0xee, size + 64);
    *(b as *mut u32) = 1;
    (*s).refs = b as *mut u32;
    (*s).head = b.add(64);
    (*s).data = (*s).head.add(head as usize);
    (*s).end = (*s).head as usize + size;
    (*s).len = len;
    (*s).truesize = (size + 832) as u32;
    s
}

unsafe fn bytes<'a>(s: *const S) -> &'a mut [u8] {
    core::slice::from_raw_parts_mut((*s).data, (*s).len as usize)
}

#[no_mangle]
unsafe extern "C" fn k_skb_alloc(head: u32, len: u32) -> *mut RawSkb {
    skb(head, len) as *mut RawSkb
}

#[no_mangle]
unsafe extern "C" fn k_skb_free(s: *mut RawSkb) {
    let s = s as *mut S;
    if (*s).dst != 0 {
        w(|w| w.dsts -= 1);
    }
    *(*s).refs -= 1;
    if *(*s).refs == 0 {
        k_free((*s).refs as *mut u8);
    }
    k_free(s as *mut u8);
}

#[no_mangle]
unsafe extern "C" fn k_skb_drop(s: *mut RawSkb) {
    k_skb_free(s);
}

#[no_mangle]
unsafe extern "C" fn k_skb_trim(s: *mut RawSkb, len: u32) {
    let s = s as *mut S;
    (*s).len = (*s).len.min(len);
}

#[no_mangle]
unsafe extern "C" fn k_skb_share(s: *mut RawSkb) -> *mut RawSkb {
    let c = get(size_of::<S>(), false) as *mut S;
    *c = core::ptr::read(s as *mut S);
    (*c).next = core::ptr::null_mut();
    (*c).dst = 0;
    *(*c).refs += 1;
    c as *mut RawSkb
}

#[no_mangle]
unsafe extern "C" fn k_skb_retire(s: *mut RawSkb) {
    let s = s as *mut S;
    if (*s).dst != 0 {
        w(|w| w.dsts -= 1);
        (*s).dst = 0;
    }
}

#[no_mangle]
unsafe extern "C" fn k_skb_tx_prepare(s: *mut RawSkb) -> c_int {
    let s = s as *mut S;
    let room = (*s).data as usize - (*s).head as usize;
    assert!(room >= 46, "headroom {room}");
    0
}

#[no_mangle]
unsafe extern "C" fn k_skb_tx_finish(s: *mut RawSkb, v4: c_int, dst: *mut c_void, _mark: u32, _prio: u32) {
    let s = s as *mut S;
    if (*s).dst == 0 && !dst.is_null() {
        (*s).dst = dst as usize;
        w(|w| w.dsts += 1);
    }
    assert_ne!((*s).dst, 0);
    /* finish the checksum as the hardware would */
    let ihl = if v4 != 0 { 20 } else { 40 };
    let b = bytes(s);
    if (*s).gso == 0 {
        let c = !fold(sum(&b[ihl..]));
        b[ihl + 16..ihl + 18].copy_from_slice(&c.to_be_bytes());
    }
}

#[no_mangle]
unsafe extern "C" fn k_gso_build(
    list: *mut RawSkb,
    n: u32,
    mss: u32,
    hdr: *const u8,
    hlen: u32,
    v4: c_int,
    dst: *mut c_void,
    mark: u32,
    prio: u32,
) -> *mut RawSkb {
    let mut all = core::slice::from_raw_parts(hdr, hlen as usize).to_vec();
    let (mut p, mut seen) = (list as *mut S, 0);
    while !p.is_null() {
        let last = (*p).next.is_null();
        assert!((*p).len == mss || (last && (*p).len <= mss));
        all.extend_from_slice(bytes(p));
        p = (*p).next;
        seen += 1;
    }
    assert!(seen == n && all.len() < 65536);
    w(|w| w.merged += 1);
    let s = skb(64, all.len() as u32);
    bytes(s).copy_from_slice(&all);
    (*s).gso = mss;
    k_skb_tx_finish(s as *mut RawSkb, v4, dst, mark, prio);
    s as *mut RawSkb
}

#[no_mangle]
unsafe extern "C" fn k_skb_writable(s: *mut RawSkb, n: u32) -> c_int {
    let s = s as *mut S;
    assert_eq!(*(*s).refs, 1);
    -((n > (*s).len) as c_int)
}

#[no_mangle]
extern "C" fn k_skb_linearize(_s: *mut RawSkb) -> c_int {
    0
}

#[no_mangle]
unsafe extern "C" fn k_skb_copy(s: *const RawSkb, off: u32, to: *mut u8, n: u32) -> c_int {
    let b = bytes(s as *const S);
    match b.get(off as usize..off as usize + n as usize) {
        Some(b) => {
            to.copy_from_nonoverlapping(b.as_ptr(), b.len());
            0
        }
        None => -1,
    }
}

#[no_mangle]
unsafe extern "C" fn k_skb_rx_finish(_s: *mut RawSkb, _v4: c_int, _built: c_int) {}

#[no_mangle]
extern "C" fn k_csum_ok(_s: *mut RawSkb, _v4: c_int, _ihl: u32) -> c_int {
    1
}

/* ---- the link ----------------------------------------------------------------------------- */

/// Host 1 or 2 sends; segments travel one by one.
#[no_mangle]
unsafe extern "C" fn k_xmit(net: *mut c_void, p: *mut RawSkb) {
    let (s, from) = (p as *mut S, net as usize);
    let b = bytes(s);
    let v4 = b[0] >> 4 == 4;
    let ihl = if v4 { 20 } else { 40 };
    let h = ihl + 20;
    let gso = (*s).gso as usize;
    let parts: Vec<&[u8]> = if gso != 0 { b[h..].chunks(gso).collect() } else { vec![&b[h..]] };
    let seq = u32::from_be_bytes(b[ihl + 4..ihl + 8].try_into().unwrap());
    let mut off = 0;
    for part in parts {
        let mut head = b[..h].to_vec();
        head[ihl + 4..ihl + 8].copy_from_slice(&(seq + 0).wrapping_add(off).to_be_bytes());
        off += part.len() as u32;
        if gso == 0 {
            let n = if v4 { 4 } else { 16 };
            let a = if v4 { 12 } else { 8 };
            assert_eq!(fold(sum(&b[ihl..]) + sum(&b[a..a + 2 * n]) + 6 + (b.len() - ihl) as u32), 0xffff, "TCP checksum");
        }
        let q = skb(64, (h + part.len()) as u32);
        bytes(q)[..h].copy_from_slice(&head);
        bytes(q)[h..].copy_from_slice(part);
        w(|w| {
            w.wire += 1;
            let start = w.busy[from - 1].max(w.now as f64);
            let backlog = start - w.now as f64;
            let gone = w.f() < w.loss || w.blocked || backlog > 20e6;
            if !gone {
                w.busy[from - 1] = start + (part.len() + 60) as f64 * w.ns_byte;
            }
            let t = w.busy[from - 1] as u64 + 10_000_000 + (w.f() * w.jitter as f64) as u64;
            w.at(t, Ev::Packet(3 - from, if gone { 0 } else { q as usize }));
            if gone {
                w.held[0].push(q as usize);
            }
        });
        let lost: Vec<usize> = w(|w| core::mem::take(&mut w.held[0]));
        for q in lost {
            k_skb_free(q as *mut RawSkb);
        }
    }
    k_skb_free(p);
}

unsafe fn arrive(host: usize, s: *mut S) {
    let b = bytes(s);
    let v4 = b[0] >> 4 == 4;
    let ihl = if v4 { 20 } else { 40 };
    match wgt_rs_in(host as *mut c_void, s as *mut RawSkb, v4 as c_int, ihl, 1, (*s).gso) {
        0 => k_skb_free(s as *mut RawSkb),
        1 => {
            w(|w| w.foreign += 1);
            k_skb_free(s as *mut RawSkb);
        }
        2 => {}
        _ => up(host, s),
    }
}

/// WireGuard receives a packet.
unsafe fn up(host: usize, s: *mut S) {
    if HOSTILE.with(|h| *h.borrow()) && !genuine(bytes(s)) {
        return k_skb_free(s as *mut RawSkb);
    }
    let b = bytes(s);
    let ihl = if b[0] >> 4 == 4 { 20 } else { 40 };
    let m = &b[ihl + 8..];
    assert_eq!(u16::from_be_bytes([b[ihl + 4], b[ihl + 5]]) as usize, b.len() - ihl);
    assert_eq!(m[..4], [4, 0, 0, 0]);
    let n = u64::from_le_bytes(m[8..16].try_into().unwrap());
    let hash = u32::from_le_bytes(m[4..8].try_into().unwrap());
    assert!(m[16..].iter().enumerate().all(|(i, v)| *v == fill(n, i)), "corrupt payload of {n}");
    w(|w| {
        if !w.got.insert((host, n)) {
            w.dups += 1;
        }
        let e = w.newest.entry((host, hash)).or_insert(n);
        if *e > n && hash & 1 == 0 {
            w.inversions += 1;
        }
        *e = (*e).max(n);
    });
    k_skb_free(s as *mut RawSkb);
}

fn genuine(b: &[u8]) -> bool {
    let m = &b[if b[0] >> 4 == 4 { 28 } else { 48 }..];
    let Some(n) = m.get(8..16) else { return false };
    let n = u64::from_le_bytes(n.try_into().unwrap());
    n < 1 << 30 && m[..4] == [4, 0, 0, 0] && m[16..].iter().enumerate().all(|(i, v)| *v == fill(n, i))
}

fn fill(n: u64, i: usize) -> u8 {
    (n as usize * 31 + i * 7 + (i >> 8)) as u8
}

#[no_mangle]
unsafe extern "C" fn k_reinject(net: *mut c_void, s: *mut RawSkb, ifindex: c_int) {
    assert_eq!(ifindex, 1);
    up(net as usize, s as *mut S);
}

/* ---- routes --------------------------------------------------------------------------------- */

const DST: usize = 0x1000;

#[no_mangle]
extern "C" fn k_route(_net: *mut c_void, _k: *const Key, _mark: u32, _iif: c_int) -> *mut c_void {
    w(|w| w.dsts += 1);
    DST as *mut c_void
}

#[no_mangle]
unsafe extern "C" fn k_dst_learn(s: *mut RawSkb, _cookie: *mut u32) -> *mut c_void {
    if (*(s as *mut S)).dst == 0 {
        return core::ptr::null_mut();
    }
    w(|w| w.dsts += 1);
    DST as *mut c_void
}

#[no_mangle]
extern "C" fn k_dst_valid(_d: *mut c_void, _cookie: u32) -> c_int {
    1
}

#[no_mangle]
extern "C" fn k_dst_release(_d: *mut c_void) {
    w(|w| w.dsts -= 1);
}

#[no_mangle]
unsafe extern "C" fn k_dst_info(_d: *mut c_void, mtu: *mut u32, room: *mut u32) {
    (*mtu, *room) = (1500, 16);
}

/* ---- flows -------------------------------------------------------------------------------------- */

#[no_mangle]
extern "C" fn k_flow_new(rs: *mut c_void) -> *mut c_void {
    let k = Box::into_raw(Box::new(K { rs, timer: [0; 2], maint: 0, work: false }));
    w(|w| w.flows.insert(k as usize));
    k as *mut c_void
}

#[no_mangle]
unsafe extern "C" fn k_flow_free(f: *mut c_void) {
    assert!(w(|w| w.flows.remove(&(f as usize))));
    drop(Box::from_raw(f as *mut K));
}

thread_local!(static LOCKS: RefCell<Vec<(usize, u32)>> = const { RefCell::new(Vec::new()) });

#[no_mangle]
extern "C" fn k_lock(f: *mut c_void, which: u32) {
    LOCKS.with(|l| {
        let mut l = l.borrow_mut();
        /* never two flows at once, and Rx (1) before Tx (0) */
        assert!(l.iter().all(|(g, s)| *g == f as usize && *s > which), "lock order: {l:?} then {which}");
        l.push((f as usize, which));
    });
}

#[no_mangle]
extern "C" fn k_unlock(f: *mut c_void, which: u32) {
    LOCKS.with(|l| {
        let mut l = l.borrow_mut();
        let i = l.iter().position(|e| *e == (f as usize, which)).expect("not locked");
        l.remove(i);
    });
}

#[no_mangle]
unsafe extern "C" fn k_arm(f: *mut c_void, which: u32, at: u64) {
    let k = &mut *(f as *mut K);
    w(|w| {
        let at = at.max(w.now + 1);
        k.timer[which as usize] = at;
        w.at(at, Ev::Timer(f as usize, which as usize));
    });
}

#[no_mangle]
unsafe extern "C" fn k_maint(f: *mut c_void, ms: u32) {
    let k = &mut *(f as *mut K);
    w(|w| {
        k.maint = w.now + ms as u64 * 1_000_000 + 1;
        w.at(k.maint, Ev::Maint(f as usize));
    });
}

#[no_mangle]
unsafe extern "C" fn k_work(f: *mut c_void) {
    (*(f as *mut K)).work = true;
    w(|w| w.at(w.now + 20_000, Ev::Work(f as usize)));
}

#[no_mangle]
unsafe extern "C" fn k_kill(f: *mut c_void) {
    w(|w| w.at(w.now + 1_000_000, Ev::Kill(f as usize)));
}

#[no_mangle]
extern "C" fn k_table_lock() {}
#[no_mangle]
extern "C" fn k_table_unlock() {}
#[no_mangle]
extern "C" fn k_enabled(_net: *mut c_void) -> c_int {
    1
}
#[no_mangle]
extern "C" fn k_net_id(net: *mut c_void) -> u32 {
    net as usize as u32
}
#[no_mangle]
extern "C" fn k_any_wg() -> c_int {
    1
}
#[no_mangle]
extern "C" fn k_port_known(_net: *mut c_void, _port: u16) -> c_int {
    1
}
#[no_mangle]
extern "C" fn k_port_is_wg(_net: *mut c_void, _k: *const Key, _ifindex: c_int) -> c_int {
    1
}
#[no_mangle]
extern "C" fn k_ratelimit() -> c_int {
    1
}
#[no_mangle]
extern "C" fn k_clamp_mtu(_wg: *mut c_void, mss: u32) {
    assert!(mss >= 536);
}
#[no_mangle]
extern "C" fn k_version_mismatch(_theirs: u32) {}

thread_local!(static REPORTS: RefCell<Vec<Report>> = const { RefCell::new(Vec::new()) });

#[no_mangle]
unsafe extern "C" fn k_report(_seq: *mut c_void, r: *const Report) {
    REPORTS.with(|v| v.borrow_mut().push(*r));
}

/* ---- the test bench ---------------------------------------------------------------------------------- */

struct Bench {
    v4: bool,
    n: u64,
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl Bench {
    fn new(v4: bool, loss: f64, jitter_ms: f64, gbit: f64, seed: u64) -> Bench {
        let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        w(|w| {
            *w = World {
                rng: seed * 7919 + 1,
                loss,
                jitter: (jitter_ms * 1e6) as u64,
                ns_byte: 8.0 / gbit,
                now: 1_000_000_000,
                ..World::default()
            }
        });
        LOCKS.with(|l| l.borrow_mut().clear());
        HOSTILE.with(|h| *h.borrow_mut() = false);
        unsafe { wgt_rs_init() };
        Bench { v4, n: 0, _serial: serial }
    }

    /// WireGuard on `host` sends one data message of `len` bytes.
    fn send(&mut self, host: usize, len: usize, hash: u32) -> u64 {
        self.n += 1;
        let n = self.n;
        let ihl = if self.v4 { 20 } else { 40 };
        unsafe {
            let s = skb(120, (ihl + 8 + 16 + len) as u32);
            let b = bytes(s);
            b.fill(0);
            let (a, c) = (host as u8, 3 - host as u8);
            if self.v4 {
                b[0] = 0x45;
                b[8] = 64;
                b[9] = 17;
                b[12..16].copy_from_slice(&[10, 0, 0, a]);
                b[16..20].copy_from_slice(&[10, 0, 0, c]);
            } else {
                b[0] = 0x60;
                b[6] = 17;
                b[7] = 64;
                b[23] = a;
                b[39] = c;
            }
            b[ihl..ihl + 4].copy_from_slice(&[0xca, 0x6c, 0xca, 0x6c]);
            let ulen = (b.len() - ihl) as u16;
            b[ihl + 4..ihl + 6].copy_from_slice(&ulen.to_be_bytes());
            let m = &mut b[ihl + 8..];
            m[0] = 4;
            m[4..8].copy_from_slice(&hash.to_le_bytes());
            m[8..16].copy_from_slice(&n.to_le_bytes());
            for (i, v) in m[16..].iter_mut().enumerate() {
                *v = fill(n, i);
            }
            (*s).hash = hash;
            (*s).dst = DST;
            w(|w| w.dsts += 1);
            let net = host as *mut c_void;
            match wgt_rs_out(net, s as *mut RawSkb, 0x2000 as *mut c_void, self.v4 as c_int) {
                0 => k_skb_free(s as *mut RawSkb),
                1 => {
                    /* plain UDP, arrives somehow */
                    w(|w| w.foreign += 1);
                    up(3 - host, s);
                }
                2 => {}
                _ => k_xmit(net, s as *mut RawSkb),
            }
        }
        n
    }

    fn run(&mut self, ms: f64) {
        let end = w(|w| w.now) + (ms * 1e6) as u64;
        loop {
            let next = w(|w| match w.q.peek() {
                Some(Reverse((t, _, _))) if *t <= end => {
                    let Reverse((t, _, e)) = w.q.pop().unwrap();
                    w.now = w.now.max(t);
                    Some((t, e))
                }
                _ => None,
            });
            let Some((t, e)) = next else { break };
            let live = |k: usize| w(|w| w.flows.contains(&k));
            unsafe {
                match e {
                    Ev::Packet(_, 0) => {}
                    Ev::Packet(h, s) => {
                        let s = s as *mut S;
                        if w(|w| w.gro) {
                            self.gro(h, s);
                        } else {
                            arrive(h, s);
                        }
                    }
                    Ev::Timer(k, i) if live(k) => {
                        let k = k as *mut K;
                        if (*k).timer[i] == t {
                            (*k).timer[i] = 0;
                            let f = (*k).rs as *const Flow;
                            if i == 0 {
                                wgt_rs_tx_timer(f)
                            } else {
                                wgt_rs_rx_timer(f)
                            }
                        }
                    }
                    Ev::Maint(k) if live(k) => {
                        let k = k as *mut K;
                        if (*k).maint == t {
                            wgt_rs_maint((*k).rs as *const Flow);
                        }
                    }
                    Ev::Work(k) if live(k) => {
                        let k = k as *mut K;
                        if core::mem::take(&mut (*k).work) {
                            wgt_rs_work((*k).rs as *const Flow);
                        }
                    }
                    Ev::Kill(k) if live(k) => wgt_rs_free((*(k as *mut K)).rs as *mut Flow),
                    _ => {}
                }
            }
            assert!(LOCKS.with(|l| l.borrow().is_empty()));
        }
        w(|w| w.now = end);
    }

    /// Merge up to 8 consecutive segments like GRO does.
    unsafe fn gro(&mut self, h: usize, s: *mut S) {
        let off = if self.v4 { 40 } else { 60 };
        let take = |w: &mut World, s: *mut S| {
            let l = &w.held[1];
            let Some(&f) = l.first() else { return true };
            let last = *l.last().unwrap() as *const S;
            let seq = |p: *const S| u32::from_be_bytes(bytes(p)[off - 16..off - 12].try_into().unwrap());
            (*last).len == (*(f as *const S)).len
                && (*s).len <= (*last).len
                && l.len() < 8
                && seq(s) == seq(last).wrapping_add((*last).len - off as u32)
                && bytes(f as *const S)[..off - 20] [off - 24..] == bytes(s)[..off - 20][off - 24..]
        };
        if !w(|w| take(w, s)) {
            self.gro_flush();
        }
        w(|w| {
            w.held[1].push(s as usize);
            w.held[0].clear();
        });
        let more = w(|w| w.held[1].len() < 8 && w.q.peek().is_some_and(|Reverse((t, _, e))| *t < w.now + 20_000 && matches!(e, Ev::Packet(x, p) if *x == h && *p != 0)));
        if !more {
            self.gro_flush();
        }
    }

    unsafe fn gro_flush(&mut self) {
        let l = w(|w| core::mem::take(&mut w.held[1]));
        let Some(&first) = l.first() else { return };
        let (first, off) = (first as *mut S, if self.v4 { 40 } else { 60 });
        let host = if self.v4 { bytes(first)[19] } else { bytes(first)[39] } as usize;
        if l.len() == 1 {
            return arrive(host, first);
        }
        let mut all = bytes(first).to_vec();
        for &p in &l[1..] {
            all.extend_from_slice(&bytes(p as *const S)[off..]);
        }
        let m = skb(64, all.len() as u32);
        bytes(m).copy_from_slice(&all);
        (*m).gso = (*first).len - off as u32;
        for p in l {
            k_skb_free(p as *mut RawSkb);
        }
        arrive(host, m);
    }

    fn reports(&self, host: usize) -> Vec<Report> {
        REPORTS.with(|v| v.borrow_mut().clear());
        unsafe { wgt_rs_show(core::ptr::null_mut(), host as *mut c_void) };
        REPORTS.with(|v| v.borrow().clone())
    }

    /// Everything that was allocated must be gone.
    fn finish(mut self) {
        unsafe {
            wgt_rs_kill_all(1 as *mut c_void);
            wgt_rs_kill_all(2 as *mut c_void);
        }
        self.run(2000.0);
        unsafe {
            assert_eq!((wgt_rs_flows(), wgt_rs_kept()), (0, 0));
        }
        /* packets in flight are the link's */
        while let Some(Reverse((_, _, e))) = w(|w| w.q.pop()) {
            if let Ev::Packet(_, s) = e {
                if s != 0 {
                    unsafe { k_skb_free(s as *mut RawSkb) };
                }
            }
        }
        w(|w| {
            assert!(w.flows.is_empty() && w.live.is_empty(), "{} flows, {} allocations left", w.flows.len(), w.live.len());
            assert_eq!(w.dsts, 0, "route references");
        });
    }
}

/// Bulk data one way and small replies, `n` packets at `gbit` offered load.
fn transfer(b: &mut Bench, n: usize, gbit: f64, size: usize) -> (usize, usize) {
    let before = w(|w| w.got.len());
    let gap = size as f64 * 8.0 / gbit / 1e6;
    let mut sent = 0;
    for i in 0..n {
        b.send(1, size, 2 * (i as u32 % 3) + 2);
        sent += 1;
        if i % 8 == 0 {
            b.send(2, 52, 11);
            sent += 1;
        }
        b.run(gap);
    }
    b.run(1500.0);
    (sent, w(|w| w.got.len()) - before)
}

#[test]
fn clean_path() {
    for (v4, gro) in [(true, false), (false, false), (true, true), (false, true)] {
        let mut b = Bench::new(v4, 0.0, 0.0, 1.0, 1);
        w(|w| w.gro = gro);
        let (sent, got) = transfer(&mut b, 6000, 0.12, 1384);
        w(|w| {
            assert_eq!((got, w.dups, w.inversions), (sent, 0, 0));
        });
        let r = b.reports(1);
        assert!(r.len() == 1 && r[0].state == 2 && r[0].tx.retx == 0, "{} flows", r.len());
        b.finish();
    }
}

#[test]
fn losses_are_repaired() {
    for (seed, v4) in [(1, true), (2, false), (3, true)] {
        for loss in [0.01, 0.05, 0.15] {
            let mut b = Bench::new(v4, loss, 0.0, 1.0, seed);
            w(|w| w.gro = seed == 3);
            let (sent, got) = transfer(&mut b, 6000, 0.3, 1384);
            let lost = sent - got;
            let (dups, inv) = w(|w| (w.dups, w.inversions));
            let (t, x) = (b.reports(1)[0].tx, b.reports(2)[0].rx);
            assert!(
                lost.saturating_sub(t.dropped as usize) * 500 < sent && dups == 0,
                "loss {loss}: {lost} of {sent} lost ({} queue, {} given up), {dups} duplicates",
                t.dropped,
                x.lost
            );
            assert!(inv * 200 < sent, "{inv} out of order");
            b.finish();
        }
    }
}

#[test]
fn reordering_path() {
    let mut b = Bench::new(true, 0.01, 3.0, 1.0, 5);
    let (sent, got) = transfer(&mut b, 8000, 0.2, 1384);
    let (dups, inv) = w(|w| (w.dups, w.inversions));
    assert!((sent - got) * 500 < sent && dups == 0 && inv * 200 < sent, "{} of {sent} lost, {dups} dup, {inv} ooo", sent - got);
    b.finish();
}

#[test]
fn overload_uses_big_packets_and_stays_in_order() {
    let mut b = Bench::new(true, 0.005, 0.0, 1.0, 9);
    let n = 60_000;
    let (sent, got) = transfer(&mut b, n, 1.5, 1384);
    let (dups, inv, merged) = w(|w| (w.dups, w.inversions, w.merged));
    assert!(merged > 500, "{merged} merged");
    assert!(dups == 0 && inv * 200 < sent, "{dups} duplicates, {inv} out of order");
    assert!(got as f64 > sent as f64 * 0.55, "{got} of {sent}");
    b.finish();
}

#[test]
fn peer_restart_and_outage() {
    let mut b = Bench::new(true, 0.0, 0.0, 1.0, 4);
    transfer(&mut b, 500, 0.1, 1000);
    unsafe { wgt_rs_kill_all(2 as *mut c_void) };
    let (_, got) = transfer(&mut b, 2000, 0.01, 1000);
    assert!(got > 1500, "{got} after a restart");
    w(|w| w.blocked = true);
    transfer(&mut b, 1000, 0.001, 1000);
    w(|w| w.blocked = false);
    b.run(3000.0);
    let (sent, got) = transfer(&mut b, 1000, 0.01, 1000);
    assert!(got * 10 > sent * 9, "{got} of {sent} after an outage");
    b.finish();
}

/// Whatever arrives: no panic, no leak, and the connection works afterwards.
#[test]
fn hostile_segments() {
    for seed in 1..5 {
        let mut b = Bench::new(seed % 2 == 0, 0.01, 0.0, 1.0, seed);
        HOSTILE.with(|h| *h.borrow_mut() = true);
        transfer(&mut b, 2000, 0.3, 1384);
        for round in 0..60_000 {
            if round % 20 == 0 {
                b.send(1, 1384, 2);
                b.send(2, 200, 4);
            }
            let (host, at) = (1 + round % 2, b.reports_rcv(1 + round % 2));
            let Some((key, rcv)) = at else {
                b.run(5.0);
                continue;
            };
            unsafe {
                let ihl = key.ihl();
                let plen = 12 + w(|w| if w.f() < 0.3 { (w.f() * 1400.0) as usize } else { (w.f() * 60.0) as usize });
                let s = skb(64, (ihl + 20 + plen) as u32);
                let p = bytes(s);
                w(|w| p.iter_mut().for_each(|v| *v = (w.f() * 256.0) as u8));
                if key.v4() {
                    p[0] = 0x45;
                    p[9] = 6;
                    p[12..16].copy_from_slice(&key.raddr[..4]);
                    p[16..20].copy_from_slice(&key.laddr[..4]);
                } else {
                    p[0] = 0x60;
                    p[6] = 6;
                    p[8..24].copy_from_slice(&key.raddr);
                    p[24..40].copy_from_slice(&key.laddr);
                }
                let t = &mut p[ihl..];
                t[0..2].copy_from_slice(&key.rport);
                t[2..4].copy_from_slice(&key.lport);
                t[4..8].copy_from_slice(&rcv.to_be_bytes());
                t[12] = 0x50;
                let r = w(|w| w.f());
                t[13] = if r < 0.97 { 0x10 } else { t[13] };
                /* mostly valid kinds, and numbers close to real ones */
                let kinds = [0xd4, 0xd4, 0xd1, 0xe0, 0xe3, 0xef, 0xa0, 0xa0, 0xc0, 0xf0, 0x55];
                let (r, near) = w(|w| ((w.f() * kinds.len() as f64) as usize, w.f() < 0.5));
                t[20] = kinds[r];
                if near {
                    let base = w(|w| (w.f() * 6000.0) as u32).to_be_bytes();
                    t[22..25].copy_from_slice(&base[1..]);
                    t[25..28].copy_from_slice(&base[1..]);
                    if t[20] == 0xa0 && t.len() > 20 + 12 + 30 {
                        for f in [0, 4, 5, 6] {
                            let v = w(|w| (w.f() * 6000.0) as u32).to_be_bytes();
                            t[32 + f * 4..36 + f * 4].copy_from_slice(&v);
                        }
                    }
                }
                if w(|w| w.f() < 0.1) && plen > 200 {
                    (*s).gso = 100;
                }
                hostile(host, s, ihl);
            }
            if round % 50 == 0 {
                b.run(1.0);
            }
        }
        w(|w| w.loss = 0.0);
        b.run(20_000.0);
        let (sent, got) = transfer(&mut b, 3000, 0.01, 1000);
        if got * 10 <= sent * 8 {
            for h in 1..3 {
                for r in b.reports(h) {
                    let x = &r.rx;
                    eprintln!(
                        "host {h} state {} connects {} tx data {} retx {} acks {} dropped {} probes {} window {}/{} queue {} inflight {} cwnd {} rate {} mode {} rtt {}/{} link {} | rx data {} acks {} dup {} late {} lost {} holding {} missing {} cap {} reo {}",
                        r.state, r.tx.connects, r.tx.data, r.tx.retx, r.tx.acks, r.tx.dropped, r.tx.probes, r.tx_window, r.tx_cap, r.queue, r.inflight, r.cwnd, r.rate, r.mode, r.min_rtt, r.srtt, r.link_loss,
                        x.data, x.acks, x.dup, x.late, x.lost, r.held, r.missing, r.rx_cap, r.reorder
                    );
                }
            }
            panic!("seed {seed}: {got} of {sent} after the attack");
        }
        b.finish();
    }
}

impl Bench {
    fn reports_rcv(&self, host: usize) -> Option<(Key, u32)> {
        let r = self.reports(host);
        let r = r.iter().find(|r| r.state == 2)?;
        Some((r.key, rcv_nxt(host, &r.key)))
    }
}

fn rcv_nxt(host: usize, k: &Key) -> u32 {
    let rcu = unsafe { crate::sys::Rcu::assume() };
    crate::flow::find(&rcu, crate::sys::Net(host as *mut c_void), k).map_or(0, |f| f.rcv_nxt())
}

unsafe fn hostile(host: usize, s: *mut S, ihl: usize) {
    match wgt_rs_in(host as *mut c_void, s as *mut RawSkb, (ihl == 20) as c_int, ihl as u32, 1, (*s).gso) {
        2 => {}
        _ => k_skb_free(s as *mut RawSkb),
    }
}

/// Garbage may come out without being an error.
thread_local!(static HOSTILE: RefCell<bool> = const { RefCell::new(false) });
