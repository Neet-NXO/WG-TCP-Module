// SPDX-License-Identifier: GPL-2.0
//! The kernel as seen from here: declarations of what shim.c provides, and
//! types that make it safe to use. Other files contain `unsafe` only for the
//! vector code (`gf`), the lockless flow table (`flow`), the entry points
//! (`entry`), and to state that a type may be all zeros.

use crate::gf::Simd;
use crate::wire::{IpMeta, Key};
use core::cell::UnsafeCell;
use core::ffi::{c_int, c_void};
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicI64, AtomicU32, Ordering::Relaxed};

#[repr(C)]
pub struct RawSkb {
    _p: [u8; 0],
}

/// Where things are in `struct sk_buff`, filled in by the C compiler.
#[repr(C)]
pub struct Layout {
    pub next: u16,
    pub len: u16,
    pub data_len: u16,
    pub data: u16,
    pub head: u16,
    pub cb: u16,
    pub hash: u16,
    pub truesize: u16,
    pub mark: u16,
    pub priority: u16,
    pub dst: u16,
}

/// Module parameters, writable at run time.
#[repr(C)]
pub struct RawParams {
    pub arq: AtomicU32,
    pub ordered: AtomicU32,
    pub fec: AtomicU32,
    pub pace: AtomicU32,
    pub classify: AtomicU32,
    pub hold_ms: AtomicU32,
    pub fastpass: AtomicU32,
    pub auto_mtu: AtomicU32,
    pub idle: AtomicU32,
    pub window: AtomicU32,
    pub gso: AtomicU32,
    pub aggressive: AtomicU32,
}

/// One line of /proc/net/wg_tcp, formatted in C.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Report {
    pub key: Key,
    pub state: u32,
    pub passive: u32,
    pub mss: u32,
    pub min_rtt: u32,
    pub srtt: u32,
    pub rttvar: u32,
    pub qdelay: u32,
    pub jitter: u32,
    pub loss: u32,
    pub link_loss: u32,
    pub bw: u32,
    pub cwnd: u32,
    pub inflight: u32,
    pub mode: u32,
    pub capped: u32,
    pub queue: u32,
    pub tx_window: u32,
    pub tx_cap: u32,
    pub held: u32,
    pub missing: u32,
    pub reorder: u32,
    pub rx_cap: u32,
    pub rate: u64,
    pub tx: TxStats,
    pub rx: RxStats,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TxStats {
    pub data: u64,
    pub parity: u64,
    pub retx: u64,
    pub acks: u64,
    pub bytes: u64,
    pub batched: u64,
    pub dropped: u64,
    pub probes: u64,
    pub connects: u64,
    pub resets: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RxStats {
    pub data: u64,
    pub parity: u64,
    pub retx: u64,
    pub acks: u64,
    pub bytes: u64,
    pub fixed: u64,
    pub lost: u64,
    pub dup: u64,
    pub late: u64,
    pub held: u64,
    pub merged: u64,
}

mod k {
    use super::*;

    extern "C" {
        pub static wgt_layout: Layout;
        pub static wgt_params: RawParams;
        pub static wgt_mem_max: i64;

        pub fn k_panic(line: u32) -> !;
        pub fn k_zalloc(n: usize, sleep: c_int) -> *mut u8;
        pub fn k_alloc(n: usize) -> *mut u8;
        pub fn k_free(p: *mut u8);
        pub fn k_ktime() -> u64;
        pub fn k_random() -> u32;
        pub fn k_siphash(p: *const u8, n: usize) -> u64;
        pub fn k_fpu_begin() -> c_int;
        pub fn k_fpu_end();

        pub fn k_skb_free(s: *mut RawSkb);
        pub fn k_skb_drop(s: *mut RawSkb);
        pub fn k_skb_alloc(head: u32, len: u32) -> *mut RawSkb;
        pub fn k_skb_trim(s: *mut RawSkb, len: u32);
        pub fn k_skb_share(s: *mut RawSkb) -> *mut RawSkb;
        pub fn k_skb_retire(s: *mut RawSkb);
        pub fn k_skb_tx_prepare(s: *mut RawSkb) -> c_int;
        pub fn k_skb_tx_finish(s: *mut RawSkb, v4: c_int, dst: *mut c_void, mark: u32, prio: u32);
        pub fn k_gso_build(list: *mut RawSkb, n: u32, mss: u32, hdr: *const u8, hlen: u32, v4: c_int, dst: *mut c_void, mark: u32, prio: u32) -> *mut RawSkb;
        pub fn k_xmit(net: *mut c_void, s: *mut RawSkb);
        pub fn k_skb_writable(s: *mut RawSkb, n: u32) -> c_int;
        pub fn k_skb_linearize(s: *mut RawSkb) -> c_int;
        pub fn k_skb_copy(s: *const RawSkb, off: u32, to: *mut u8, n: u32) -> c_int;
        pub fn k_skb_rx_finish(s: *mut RawSkb, v4: c_int, built: c_int);
        pub fn k_reinject(net: *mut c_void, s: *mut RawSkb, ifindex: c_int);

        pub fn k_route(net: *mut c_void, k: *const Key, mark: u32, iif: c_int) -> *mut c_void;
        pub fn k_dst_learn(s: *mut RawSkb, cookie: *mut u32) -> *mut c_void;
        pub fn k_dst_valid(d: *mut c_void, cookie: u32) -> c_int;
        pub fn k_dst_release(d: *mut c_void);
        pub fn k_dst_info(d: *mut c_void, mtu: *mut u32, room: *mut u32);

        pub fn k_flow_new(rs: *mut c_void) -> *mut c_void;
        pub fn k_flow_free(f: *mut c_void);
        pub fn k_lock(f: *mut c_void, which: u32);
        pub fn k_unlock(f: *mut c_void, which: u32);
        pub fn k_arm(f: *mut c_void, which: u32, at: u64);
        pub fn k_maint(f: *mut c_void, ms: u32);
        pub fn k_work(f: *mut c_void);
        pub fn k_kill(f: *mut c_void);
        pub fn k_table_lock();
        pub fn k_table_unlock();

        pub fn k_enabled(net: *mut c_void) -> c_int;
        pub fn k_net_id(net: *mut c_void) -> u32;
        pub fn k_any_wg() -> c_int;
        pub fn k_port_known(net: *mut c_void, port: u16) -> c_int;
        pub fn k_port_is_wg(net: *mut c_void, k: *const Key, ifindex: c_int) -> c_int;
        pub fn k_csum_ok(s: *mut RawSkb, v4: c_int, ihl: u32) -> c_int;
        pub fn k_ratelimit() -> c_int;
        pub fn k_clamp_mtu(wg: *mut c_void, mss: u32);
        pub fn k_version_mismatch(theirs: u32);
        pub fn k_report(seq: *mut c_void, r: *const Report);
    }
}

/* ---- odds and ends ------------------------------------------------------------------ */

pub fn ktime() -> u64 {
    unsafe { k::k_ktime() }
}

pub fn random() -> u32 {
    unsafe { k::k_random() }
}

pub fn siphash(p: &[u8]) -> u64 {
    unsafe { k::k_siphash(p.as_ptr(), p.len()) }
}

pub fn panic(line: u32) -> ! {
    unsafe { k::k_panic(line) }
}

pub fn table_locked<R>(f: impl FnOnce() -> R) -> R {
    unsafe { k::k_table_lock() };
    let r = f();
    unsafe { k::k_table_unlock() };
    r
}

pub fn ratelimit() -> bool {
    unsafe { k::k_ratelimit() != 0 }
}

pub fn clamp_mtu(wg: *mut c_void, mss: u32) {
    unsafe { k::k_clamp_mtu(wg, mss) }
}

pub fn version_mismatch(theirs: u32) {
    unsafe { k::k_version_mismatch(theirs) }
}

pub fn any_wg() -> bool {
    unsafe { k::k_any_wg() != 0 }
}

pub fn params() -> &'static RawParams {
    unsafe { &k::wgt_params }
}

macro_rules! param {
    ($name:ident) => {
        $crate::sys::params().$name.load(core::sync::atomic::Ordering::Relaxed)
    };
}
pub(crate) use param;

/// Run with vector registers if this context allows them.
pub fn with_simd<R>(f: impl FnOnce(&Simd) -> R) -> R {
    if unsafe { k::k_fpu_begin() } != 0 {
        // SAFETY: until k_fpu_end(), which is after the last use
        let r = f(unsafe { &Simd::available() });
        unsafe { k::k_fpu_end() };
        r
    } else {
        f(&Simd::NONE)
    }
}

/* ---- memory --------------------------------------------------------------------------- */

/// Types for which all zero bytes are a valid value.
///
/// # Safety
/// Exactly that.
pub unsafe trait Zero {}

/// One zero initialised object. `None` if there is no memory.
pub struct KBox<T>(NonNull<T>);

unsafe impl<T: Send> Send for KBox<T> {}

impl<T: Zero> KBox<T> {
    pub fn zeroed() -> Option<KBox<T>> {
        NonNull::new(unsafe { k::k_zalloc(size_of::<T>(), 0) } as *mut T).map(KBox)
    }
}

impl<T> KBox<T> {
    /// Build a value that wants to know its own address, which stays valid
    /// until the box is dropped. `parts` are made first, then put together
    /// right in place: stacks are small in the kernel.
    pub fn place<P>(parts: impl FnOnce(*mut c_void) -> Option<P>, whole: impl FnOnce(P) -> T) -> Option<KBox<T>> {
        let p = NonNull::new(unsafe { k::k_zalloc(size_of::<T>(), 0) })?;
        let Some(v) = parts(p.as_ptr() as *mut c_void) else {
            unsafe { k::k_free(p.as_ptr()) };
            return None;
        };
        let p = p.as_ptr() as *mut T;
        // SAFETY: fresh memory of the right size
        unsafe {
            p.write(whole(v));
            Some(KBox(NonNull::new_unchecked(p)))
        }
    }

    pub fn into_raw(self) -> *mut T {
        let p = self.0.as_ptr();
        core::mem::forget(self);
        p
    }

    /// # Safety
    /// `p` came from `into_raw()`, and nobody else uses it any more.
    pub unsafe fn from_raw(p: *mut T) -> KBox<T> {
        KBox(unsafe { NonNull::new_unchecked(p) })
    }
}

impl<T> Deref for KBox<T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { self.0.as_ref() }
    }
}

impl<T> DerefMut for KBox<T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { self.0.as_mut() }
    }
}

impl<T> Drop for KBox<T> {
    fn drop(&mut self) {
        unsafe {
            ptr::drop_in_place(self.0.as_ptr());
            k::k_free(self.0.as_ptr() as *mut u8);
        }
    }
}

/// A power of two sized array addressed by serial numbers. Every index is
/// valid, which makes the packet path free of bounds checks and panics.
pub struct Ring<T> {
    p: NonNull<T>,
    mask: u32,
}

unsafe impl<T: Send> Send for Ring<T> {}

impl<T: Zero> Ring<T> {
    /// `sleep`: in process context without locks.
    pub fn new(cap: u32, sleep: bool) -> Option<Ring<T>> {
        let cap = cap.next_power_of_two();
        let p = unsafe { k::k_zalloc(cap as usize * size_of::<T>(), sleep as c_int) } as *mut T;
        Some(Ring { p: NonNull::new(p)?, mask: cap - 1 })
    }
}

impl<T> Ring<T> {
    pub fn cap(&self) -> u32 {
        self.mask + 1
    }

    pub fn idx(&self, i: u32) -> u32 {
        i & self.mask
    }

    #[inline(always)]
    pub fn at(&self, i: u32) -> &T {
        // SAFETY: the allocation has mask + 1 elements
        unsafe { &*self.p.as_ptr().add((i & self.mask) as usize) }
    }

    #[inline(always)]
    pub fn at_mut(&mut self, i: u32) -> &mut T {
        unsafe { &mut *self.p.as_ptr().add((i & self.mask) as usize) }
    }
}

impl<T> Drop for Ring<T> {
    fn drop(&mut self) {
        unsafe {
            for i in 0..=self.mask as usize {
                ptr::drop_in_place(self.p.as_ptr().add(i));
            }
            k::k_free(self.p.as_ptr() as *mut u8);
        }
    }
}

unsafe impl Zero for u32 {}
unsafe impl Zero for u64 {}
unsafe impl Zero for (u32, u32) {}

/// Bytes of packets kept for repair, all flows together.
static MEM: AtomicI64 = AtomicI64::new(0);

/// One flow's contribution, settled with the global counter in larger steps.
#[derive(Default)]
pub struct Mem {
    used: i64,
    settled: i64,
}

impl Mem {
    pub fn add(&mut self, v: i64) {
        self.used += v;
        if (self.used - self.settled).abs() >= 128 * 1024 || self.used == 0 {
            MEM.fetch_add(self.used - self.settled, Relaxed);
            self.settled = self.used;
        }
    }

    pub fn used(&self) -> i64 {
        self.used
    }

    pub fn ok() -> bool {
        MEM.load(Relaxed) < unsafe { k::wgt_mem_max }
    }

    pub fn total() -> i64 {
        MEM.load(Relaxed)
    }
}

impl Drop for Mem {
    fn drop(&mut self) {
        MEM.fetch_sub(self.settled, Relaxed);
    }
}

/* ---- namespaces, routes ------------------------------------------------------------------ */

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(transparent)]
pub struct Net(pub *mut c_void);

impl Net {
    pub fn enabled(self) -> bool {
        unsafe { k::k_enabled(self.0) != 0 }
    }

    pub fn id(self) -> u32 {
        unsafe { k::k_net_id(self.0) }
    }

    pub fn port_known(self, port: [u8; 2]) -> bool {
        unsafe { k::k_port_known(self.0, u16::from_ne_bytes(port)) != 0 }
    }

    /// Is a local WireGuard bound to the UDP twin of this TCP address?
    pub fn port_is_wg(self, k: &Key, ifindex: i32) -> bool {
        unsafe { k::k_port_is_wg(self.0, k, ifindex) != 0 }
    }

    /// Hand a finished packet to the IP layer. BH may be enabled.
    pub fn xmit(self, s: Skb) {
        unsafe { k::k_xmit(self.0, s.into_raw()) }
    }

    /// Put a packet back where it was taken from on its way in.
    pub fn reinject(self, s: Skb) {
        let i = s.cb_ref().ifindex;
        unsafe { k::k_reinject(self.0, s.into_raw(), i) }
    }
}

/// A route, holding a reference.
pub struct Dst {
    p: NonNull<c_void>,
    cookie: u32,
}

unsafe impl Send for Dst {}

impl Dst {
    pub fn lookup(net: Net, k: &Key, mark: u32, iif: i32) -> Option<Dst> {
        NonNull::new(unsafe { k::k_route(net.0, k, mark, iif) }).map(|p| Dst { p, cookie: 0 })
    }

    pub fn of(s: &Skb) -> Option<Dst> {
        let mut cookie = 0;
        NonNull::new(unsafe { k::k_dst_learn(s.0.as_ptr(), &mut cookie) }).map(|p| Dst { p, cookie })
    }

    pub fn is(&self, s: &Skb) -> bool {
        s.field::<usize>(unsafe { k::wgt_layout.dst }) & !1 == self.p.as_ptr() as usize
    }

    pub fn valid(&self) -> bool {
        unsafe { k::k_dst_valid(self.p.as_ptr(), self.cookie) != 0 }
    }

    /// Path MTU and room for link layer headers
    pub fn info(&self) -> (u32, u32) {
        let (mut mtu, mut room) = (0, 0);
        unsafe { k::k_dst_info(self.p.as_ptr(), &mut mtu, &mut room) };
        (mtu, room)
    }
}

impl Drop for Dst {
    fn drop(&mut self) {
        unsafe { k::k_dst_release(self.p.as_ptr()) }
    }
}

/* ---- packets ------------------------------------------------------------------------------ */

/// Our part of `skb->cb` while a packet is ours.
#[repr(C)]
pub struct Cb {
    pub ifindex: i32,
    pub enq: u32,
    pub meta: IpMeta,
    pub dn: u32,
    pub mtype: u8,
    pub data: bool,
    pub prev: u16,
}

const _: () = assert!(size_of::<Cb>() <= 48 && align_of::<Cb>() <= 8);

/// An owned `struct sk_buff`. The bytes reachable through `data()` are linear
/// and not shared with anybody who writes.
#[repr(transparent)]
pub struct Skb(NonNull<RawSkb>);

unsafe impl Send for Skb {}
unsafe impl Zero for Option<Skb> {}

impl Skb {
    /// # Safety
    /// `p` is a valid skb the caller owns.
    pub unsafe fn from_raw(p: *mut RawSkb) -> Skb {
        Skb(unsafe { NonNull::new_unchecked(p) })
    }

    pub fn into_raw(self) -> *mut RawSkb {
        let p = self.0.as_ptr();
        core::mem::forget(self);
        p
    }

    pub fn as_raw(&self) -> *mut RawSkb {
        self.0.as_ptr()
    }

    /// `len` bytes of uninitialised content behind `head` bytes of headroom.
    pub fn alloc(head: u32, len: u32) -> Option<Skb> {
        NonNull::new(unsafe { k::k_skb_alloc(head, len) }).map(Skb)
    }

    #[inline(always)]
    fn ptr<T>(&self, off: u16) -> *mut T {
        // SAFETY: an offset the C compiler computed for a field of type T
        unsafe { (self.0.as_ptr() as *mut u8).add(off as usize) as *mut T }
    }

    #[inline(always)]
    fn field<T: Copy>(&self, off: u16) -> T {
        unsafe { *self.ptr::<T>(off) }
    }

    pub fn len(&self) -> usize {
        self.field::<u32>(unsafe { k::wgt_layout.len }) as usize
    }

    pub fn truesize(&self) -> i64 {
        self.field::<u32>(unsafe { k::wgt_layout.truesize }) as i64
    }

    pub fn hash(&self) -> u32 {
        self.field(unsafe { k::wgt_layout.hash })
    }

    pub fn mark(&self) -> u32 {
        self.field(unsafe { k::wgt_layout.mark })
    }

    pub fn priority(&self) -> u32 {
        self.field(unsafe { k::wgt_layout.priority })
    }

    fn linear_len(&self) -> usize {
        self.len() - self.field::<u32>(unsafe { k::wgt_layout.data_len }) as usize
    }

    fn data_ptr(&self) -> *mut u8 {
        self.field(unsafe { k::wgt_layout.data })
    }

    /// The linear part.
    pub fn data(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.data_ptr(), self.linear_len()) }
    }

    pub fn data_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.data_ptr(), self.linear_len()) }
    }

    pub fn cb_ref(&self) -> &Cb {
        unsafe { &*self.ptr::<Cb>(k::wgt_layout.cb) }
    }

    pub fn cb(&mut self) -> &mut Cb {
        unsafe { &mut *self.ptr::<Cb>(k::wgt_layout.cb) }
    }

    /// Drop bytes from the front. Never more than the linear part has.
    pub fn pull(&mut self, n: usize) {
        let n = n.min(self.linear_len());
        unsafe {
            *self.ptr::<*mut u8>(k::wgt_layout.data) = self.data_ptr().add(n);
            *self.ptr::<u32>(k::wgt_layout.len) -= n as u32;
        }
    }

    /// Prepend `N` bytes, whose content is whatever was there. `None` if the
    /// headroom does not suffice.
    pub fn push<const N: usize>(&mut self) -> Option<&mut [u8; N]> {
        unsafe {
            let d = self.data_ptr();
            let head: *mut u8 = self.field(k::wgt_layout.head);
            if (d as usize) < head as usize + N {
                return None;
            }
            let d = d.sub(N);
            *self.ptr::<*mut u8>(k::wgt_layout.data) = d;
            *self.ptr::<u32>(k::wgt_layout.len) += N as u32;
            Some(&mut *(d as *mut [u8; N]))
        }
    }

    pub fn trim(&mut self, len: usize) {
        unsafe { k::k_skb_trim(self.0.as_ptr(), len as u32) }
    }

    /// Another reference to the payload. The headers in front of it stay
    /// private to `self`.
    pub fn share(&mut self) -> Option<Skb> {
        NonNull::new(unsafe { k::k_skb_share(self.0.as_ptr()) }).map(Skb)
    }

    /// Cut all ties (socket, route, conntrack) of a packet that is only kept
    /// for its content.
    pub fn retire(&mut self) {
        unsafe { k::k_skb_retire(self.0.as_ptr()) }
    }

    /// Make it linear and private, with headroom for what we prepend.
    pub fn prepare_tx(&mut self) -> bool {
        unsafe { k::k_skb_tx_prepare(self.0.as_ptr()) == 0 }
    }

    /// The headers are in place: set offsets and checksum offload, and the
    /// route if it has none.
    pub fn finish_tx(&mut self, v4: bool, dst: Option<&Dst>, mark: u32, prio: u32) {
        let d = dst.map_or(ptr::null_mut(), |d| d.p.as_ptr());
        unsafe { k::k_skb_tx_finish(self.0.as_ptr(), v4 as c_int, d, mark, prio) }
    }

    /// Make the first `n` bytes linear and writable.
    pub fn writable(&mut self, n: usize) -> bool {
        unsafe { k::k_skb_writable(self.0.as_ptr(), n as u32) == 0 }
    }

    pub fn linearize(&mut self) -> bool {
        unsafe { k::k_skb_linearize(self.0.as_ptr()) == 0 }
    }

    /// Copy content from anywhere in the packet.
    pub fn copy_out(&self, off: usize, to: &mut [u8]) -> bool {
        unsafe { k::k_skb_copy(self.0.as_ptr(), off as u32, to.as_mut_ptr(), to.len() as u32) == 0 }
    }

    /// An incoming packet whose headers were rewritten, or that was built here.
    pub fn finish_rx(&mut self, v4: bool, built: bool) {
        unsafe { k::k_skb_rx_finish(self.0.as_ptr(), v4 as c_int, built as c_int) }
    }

    pub fn csum_ok(&mut self, v4: bool, ihl: usize) -> bool {
        unsafe { k::k_csum_ok(self.0.as_ptr(), v4 as c_int, ihl as u32) != 0 }
    }

    /// Like dropping it, but shows up as a loss in the kernel's statistics.
    pub fn discard(self) {
        unsafe { k::k_skb_drop(self.into_raw()) }
    }
}

impl Drop for Skb {
    fn drop(&mut self) {
        unsafe { k::k_skb_free(self.0.as_ptr()) }
    }
}

/// FIFO of packets, linked through `skb->next`.
#[derive(Default)]
pub struct Queue {
    head: Option<Skb>,
    tail: Option<NonNull<RawSkb>>,
    n: u32,
}

unsafe impl Send for Queue {}

impl Queue {
    pub const fn new() -> Queue {
        Queue { head: None, tail: None, n: 0 }
    }

    /// # Safety
    /// `p` starts a list of packets linked through `skb->next` that the caller owns.
    pub unsafe fn from_list(mut p: *mut RawSkb) -> Queue {
        let mut q = Queue::new();
        while !p.is_null() {
            let s = unsafe { Skb::from_raw(p) };
            p = s.field(unsafe { k::wgt_layout.next });
            q.push(s);
        }
        q
    }

    pub fn len(&self) -> u32 {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn push(&mut self, s: Skb) {
        let p = s.0;
        unsafe {
            *s.ptr::<*mut RawSkb>(k::wgt_layout.next) = ptr::null_mut();
            match self.tail {
                Some(t) => {
                    let t = core::mem::ManuallyDrop::new(Skb(t));
                    *t.ptr::<*mut RawSkb>(k::wgt_layout.next) = s.into_raw();
                }
                None => self.head = Some(s),
            }
        }
        self.tail = Some(p);
        self.n += 1;
    }

    pub fn push_front(&mut self, s: Skb) {
        let old = self.head.take();
        if old.is_none() {
            return self.push(s);
        }
        unsafe { *s.ptr::<*mut RawSkb>(k::wgt_layout.next) = old.map_or(ptr::null_mut(), Skb::into_raw) };
        self.head = Some(s);
        self.n += 1;
    }

    pub fn pop(&mut self) -> Option<Skb> {
        let s = self.head.take()?;
        let next = s.ptr::<*mut RawSkb>(unsafe { k::wgt_layout.next });
        unsafe {
            self.head = NonNull::new(*next).map(Skb);
            *next = ptr::null_mut();
        }
        if self.head.is_none() {
            self.tail = None;
        }
        self.n -= 1;
        Some(s)
    }

    pub fn peek(&mut self) -> Option<&mut Skb> {
        self.head.as_mut()
    }

    pub fn clear(&mut self) {
        while self.pop().is_some() {}
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Merge packets of the same size (the last may be shorter) into one that the
/// network card cuts apart again. `hdr` are the headers for all of them.
pub fn merge(list: &mut Queue, mss: usize, hdr: &[u8], v4: bool, dst: &Dst, mark: u32, prio: u32) -> Option<Skb> {
    let first = list.head.as_ref()?.as_raw();
    let d = dst.p.as_ptr();
    NonNull::new(unsafe {
        k::k_gso_build(first, list.n, mss as u32, hdr.as_ptr(), hdr.len() as u32, v4 as c_int, d, mark, prio)
    })
    .map(Skb)
}

/// Largest packet the FEC decoder keeps a copy of.
pub const SYM: usize = 2048;

#[repr(transparent)]
pub struct Sym(NonNull<u8>);

unsafe impl Send for Sym {}
unsafe impl Zero for Option<Sym> {}

impl Sym {
    pub fn alloc() -> Option<Sym> {
        NonNull::new(unsafe { k::k_alloc(SYM) }).map(Sym)
    }
}

impl crate::fec::Buf for Sym {
    fn bytes(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.0.as_ptr(), SYM) }
    }
}

impl Drop for Sym {
    fn drop(&mut self) {
        unsafe { k::k_free(self.0.as_ptr()) }
    }
}

/* ---- the C half of a flow: locks, timers, work ---------------------------------------------- */

pub struct KFlow(NonNull<c_void>);

unsafe impl Send for KFlow {}
unsafe impl Sync for KFlow {}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Side {
    Tx,
    Rx,
}

impl KFlow {
    pub fn new(rs: *mut c_void) -> Option<KFlow> {
        NonNull::new(unsafe { k::k_flow_new(rs) }).map(KFlow)
    }

    /// Run the side's timer function at `at` (or earlier, if it was set to).
    pub fn arm(&self, s: Side, at: u64) {
        unsafe { k::k_arm(self.0.as_ptr(), s as u32, at) }
    }

    pub fn maint(&self, ms: u32) {
        unsafe { k::k_maint(self.0.as_ptr(), ms) }
    }

    pub fn work(&self) {
        unsafe { k::k_work(self.0.as_ptr()) }
    }

    /// Tear the flow down once nobody can see it any more.
    pub fn kill(&self) {
        unsafe { k::k_kill(self.0.as_ptr()) }
    }
}

impl Drop for KFlow {
    fn drop(&mut self) {
        unsafe { k::k_flow_free(self.0.as_ptr()) }
    }
}

/// Data behind one of the two spinlocks of a flow. Lock order: Rx, then Tx.
pub struct Lock<T> {
    side: Side,
    v: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    pub const fn new(side: Side, v: T) -> Lock<T> {
        Lock { side, v: UnsafeCell::new(v) }
    }

    pub fn lock<'a>(&'a self, k: &'a KFlow) -> Guard<'a, T> {
        unsafe { k::k_lock(k.0.as_ptr(), self.side as u32) };
        Guard { l: self, k, _p: PhantomData }
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.v.get_mut()
    }
}

pub struct Guard<'a, T> {
    l: &'a Lock<T>,
    k: &'a KFlow,
    /// Stays on this CPU
    _p: PhantomData<*mut ()>,
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { &*self.l.v.get() }
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.l.v.get() }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        unsafe { k::k_unlock(self.k.0.as_ptr(), self.l.side as u32) }
    }
}

/// Proof of being inside an RCU read side section. Flows found under it stay
/// valid for its lifetime.
pub struct Rcu(PhantomData<*mut ()>);

impl Rcu {
    /// # Safety
    /// The caller is in such a section for as long as the value lives.
    pub unsafe fn assume() -> Rcu {
        Rcu(PhantomData)
    }
}

pub fn report(seq: *mut c_void, r: &Report) {
    unsafe { k::k_report(seq, r) }
}
