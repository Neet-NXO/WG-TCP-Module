// SPDX-License-Identifier: GPL-2.0
//! FEC groups: incremental encoder, and decoder for whatever arrives.
//!
//! Data packets are sent as they are, parity follows when a group is complete
//! or its sender pauses. Several groups may be interleaved: the packets of one
//! are `stride` numbers apart, so that a burst of losses hits all of them a bit
//! and not one of them too hard. Buffers come from the caller through `Buf`, so that
//! parity is computed right inside the packets that will carry it.

use crate::gf::{self, Simd};
use crate::sys::{KBox, Zero};
use crate::util::before;
use crate::wire::{Coded, KMAX, MMAX};

/// A packet sized piece of memory.
pub trait Buf: Sized {
    fn bytes(&mut self) -> &mut [u8];
}

pub struct Encoder<B> {
    rows: [Option<B>; MMAX],
    hdr: [[u8; 4]; MMAX],
    n: usize,
    m: usize,
    len: usize,
}

impl<B: Buf> Encoder<B> {
    pub const fn new() -> Self {
        Encoder { rows: [const { None }; MMAX], hdr: [[0; 4]; MMAX], n: 0, m: 0, len: 0 }
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn rows(&self) -> usize {
        self.m
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Can a packet of this length join? An empty group takes any.
    pub fn accepts(&mut self, len: usize) -> bool {
        self.rows[0].as_mut().is_none_or(|b| b.bytes().len() >= len)
    }

    /// Start a group with `m` parity packets.
    pub fn begin(&mut self, m: usize, mut alloc: impl FnMut() -> Option<B>) -> bool {
        self.reset();
        for r in self.rows.iter_mut().take(m) {
            *r = alloc();
            if r.is_none() {
                self.reset();
                return false;
            }
        }
        self.m = m.min(MMAX);
        true
    }

    /// Returns the position of the packet in the group.
    pub fn add(&mut self, coded: Coded, data: &[u8], simd: &Simd) -> u8 {
        let c = gf::column(self.n);
        let h = coded.encode();
        for ((row, hdr), c) in self.rows.iter_mut().zip(self.hdr.iter_mut()).zip(c).take(self.m) {
            if let Some(b) = row {
                let b = b.bytes();
                if data.len() > self.len {
                    b[self.len..data.len()].fill(0); /* fresh ground */
                }
                gf::add_row(&mut b[..data.len()], data, *c, simd);
                gf::add_scaled(hdr, &h, *c);
            }
        }
        self.len = self.len.max(data.len());
        self.n += 1;
        (self.n - 1) as u8
    }

    /// Hand out a row of the finished group: header and buffer.
    pub fn row(&mut self, j: usize) -> Option<([u8; 4], B)> {
        let b = self.rows.get_mut(j)?.take()?;
        (self.n > 0).then_some((self.hdr[j % MMAX], b))
    }

    /// Length of all rows
    pub fn size(&self) -> usize {
        self.len
    }

    pub fn reset(&mut self) {
        for r in &mut self.rows {
            *r = None;
        }
        self.hdr = [[0; 4]; MMAX];
        self.n = 0;
        self.m = 0;
        self.len = 0;
    }
}

pub struct Group<B> {
    done: bool,
    base: u32,
    /// Distance between packets, 0 until the first data packet tells
    stride: u8,
    /// Size, 0 until the first parity packet tells
    k: u8,
    got: u128,
    pgot: u16,
    plen: u16,
    len: [u16; KMAX],
    hdr: [[u8; 4]; KMAX],
    data: [Option<B>; KMAX],
    par: [Option<B>; MMAX],
    phdr: [[u8; 4]; MMAX],
}

impl<B> Group<B> {
    fn clear(&mut self) {
        for d in &mut self.data {
            *d = None;
        }
        for p in &mut self.par {
            *p = None;
        }
    }

    fn renew(&mut self, base: u32) {
        self.clear();
        self.base = base;
        self.done = false;
        (self.stride, self.k, self.got, self.pgot, self.plen) = (0, 0, 0, 0, 0);
    }
}

pub const GROUPS: usize = 48;
const CACHE: usize = 16;

/// A group that can be solved now.
pub struct Ready(usize);

pub struct Decoder<B> {
    g: [Option<KBox<Group<B>>>; GROUPS],
    /// Where the group with this base was last seen
    cache: [u8; CACHE],
}

/// Takes rebuilt packets. They are computed right in the buffer it provides.
pub trait Sink {
    type Out: Buf;
    fn alloc(&mut self, len: usize) -> Option<Self::Out>;
    /// Data number, type/length/chain, and a buffer that is at least as long.
    fn rebuilt(&mut self, dn: u32, coded: Coded, b: Self::Out);
}

impl<B: Buf> Decoder<B>
where
    Group<B>: Zero,
{
    pub const fn new() -> Self {
        Decoder { g: [const { None }; GROUPS], cache: [0; CACHE] }
    }

    pub fn reset(&mut self) {
        for g in &mut self.g {
            *g = None;
        }
    }

    fn find(&mut self, base: u32) -> Option<(usize, &mut Group<B>)> {
        let c = base as usize % CACHE;
        let mut at = self.cache[c] as usize % GROUPS;
        if !self.g[at].as_ref().is_some_and(|g| g.base == base) {
            /* the group itself, else an unused place, else the oldest one */
            let (mut free, mut old) = (None, None);
            let mut hit = None;
            for (i, g) in self.g.iter().enumerate() {
                match g {
                    None => free = Some(i),
                    Some(g) if g.base == base => hit = Some(i),
                    Some(g) => {
                        /* what is far off, in whatever direction, goes first */
                        let far = (g.base.wrapping_sub(base) as i32).unsigned_abs() > 1 << 14;
                        let b = if far { base.wrapping_sub(1 << 15) } else { g.base };
                        if old.is_none_or(|(_, o)| before(b, o)) {
                            old = Some((i, b));
                        }
                    }
                }
            }
            at = match (hit, free, old) {
                (Some(i), _, _) => i,
                (_, Some(i), _) => {
                    let mut g = KBox::<Group<B>>::zeroed()?;
                    g.renew(base);
                    self.g[i] = Some(g);
                    i
                }
                (_, _, Some((i, b))) => {
                    if before(base, b) {
                        return None; /* older than anything we track */
                    }
                    self.g[i].as_mut()?.renew(base);
                    i
                }
                _ => return None,
            };
            self.cache[c] = at as u8;
        }
        Some((at, self.g[at].as_mut()?))
    }

    /// A data packet that belongs to a group. `copy` provides a private copy
    /// of its `len` bytes if it is worth keeping.
    pub fn data(
        &mut self,
        dn: u32,
        pos: u8,
        stride: u8,
        coded: Coded,
        len: usize,
        copy: impl FnOnce() -> Option<B>,
    ) -> Option<Ready> {
        let p = pos as usize;
        if p >= KMAX || stride == 0 {
            return None;
        }
        let (i, g) = self.find(dn.wrapping_sub(p as u32 * stride as u32))?;
        if g.done || g.got >> p & 1 != 0 || (g.stride != 0 && g.stride != stride) {
            return None;
        }
        g.data[p] = Some(copy()?);
        g.stride = stride;
        g.len[p] = len as u16;
        g.hdr[p] = coded.encode();
        g.got |= 1 << p;
        g.ready().then_some(Ready(i))
    }

    pub fn parity(
        &mut self,
        row: u8,
        base: u32,
        k: usize,
        hdr: [u8; 4],
        len: usize,
        copy: impl FnOnce() -> Option<B>,
    ) -> Option<Ready> {
        let j = row as usize;
        if j >= MMAX || k == 0 || k > KMAX {
            return None;
        }
        let (i, g) = self.find(base)?;
        if g.done || g.pgot >> j & 1 != 0 || (g.k != 0 && (g.k as usize != k || g.plen as usize != len)) {
            return None;
        }
        g.par[j] = Some(copy()?);
        g.phdr[j] = hdr;
        g.k = k as u8;
        g.plen = len as u16;
        g.pgot |= 1 << j;
        g.ready().then_some(Ready(i))
    }

    pub fn solve<S: Sink>(&mut self, r: Ready, simd: &Simd, out: &mut S) {
        if let Some(g) = self.g.get_mut(r.0).and_then(Option::as_mut) {
            g.solve(simd, out);
        }
    }
}

impl<B: Buf> Group<B> {
    fn lost(&self) -> u128 {
        let all = if self.k as usize >= KMAX { !0 } else { (1u128 << self.k) - 1 };
        all & !self.got
    }

    /// Something is missing, and there is enough to rebuild it.
    fn ready(&mut self) -> bool {
        if self.k == 0 {
            return false;
        }
        let e = self.lost().count_ones();
        if e == 0 {
            self.done = true;
            self.clear();
            return false;
        }
        self.pgot.count_ones() >= e && (self.stride != 0 || self.k == 1)
    }

    fn solve<S: Sink>(&mut self, simd: &Simd, out: &mut S) {
        let (k, plen) = (self.k as usize, self.plen as usize);
        let mut lost = self.lost();
        let e = (lost.count_ones() as usize).min(MMAX);
        let (mut miss, mut row) = ([0u8; MMAX], [0u8; MMAX]);
        let mut p = self.pgot;
        for (i, r) in miss.iter_mut().zip(&mut row).take(e) {
            *i = lost.trailing_zeros() as u8;
            lost &= lost.wrapping_sub(1);
            *r = p.trailing_zeros() as u8;
            p &= p.wrapping_sub(1);
        }
        let (mut m, mut inv) = ([[0u8; MMAX]; MMAX], [[0u8; MMAX]; MMAX]);
        for (m, r) in m.iter_mut().zip(&row).take(e) {
            for (m, i) in m.iter_mut().zip(&miss).take(e) {
                *m = gf::column(*i as usize)[*r as usize % MMAX];
            }
        }
        self.done = true;
        if !gf::invert(&mut m, &mut inv, e) {
            self.clear();
            return;
        }
        
        /* strip the known packets from the parity: what remains is a system in the lost ones */
        for i in (0..k).filter(|i| self.got >> i & 1 != 0) {
            let (c, n) = (gf::column(i), (self.len[i] as usize).min(plen));
            let Some(d) = self.data[i].as_mut() else { continue };
            let d = &d.bytes()[..n];
            for r in row[..e].iter().map(|r| *r as usize % MMAX) {
                if let Some(p) = self.par[r].as_mut() {
                    gf::add_row(&mut p.bytes()[..n], d, c[r], simd);
                }
                gf::add_scaled(&mut self.phdr[r], &self.hdr[i], c[r]);
            }
        }
        for i in 0..e {
            let mut h = [0u8; 4];
            for r in 0..e {
                gf::add_scaled(&mut h, &self.phdr[row[r] as usize % MMAX], inv[i][r]);
            }
            let coded = Coded::decode(h);
            if coded.len as usize > plen {
                continue;
            }
            let Some(mut b) = out.alloc(plen) else { continue };
            {
                let b = &mut b.bytes()[..plen];
                b.fill(0);
                for r in 0..e {
                    if let Some(p) = self.par[row[r] as usize % MMAX].as_mut() {
                        gf::add_row(b, &p.bytes()[..plen], inv[i][r], simd);
                    }
                }
            }
            out.rebuilt(self.base.wrapping_add(miss[i] as u32 * self.stride as u32), coded, b);
        }
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::Rng;

    use crate::sys::Sym;

    impl Buf for Vec<u8> {
        fn bytes(&mut self) -> &mut [u8] {
            self
        }
    }

    const CAP: usize = 1500;

    #[derive(Default)]
    struct Got(Vec<(u32, Coded, Vec<u8>)>);

    impl Sink for Got {
        type Out = Vec<u8>;
        fn alloc(&mut self, len: usize) -> Option<Vec<u8>> {
            Some(vec![0x55; len])
        }
        fn rebuilt(&mut self, dn: u32, coded: Coded, b: Vec<u8>) {
            assert!(coded.len as usize <= b.len());
            self.0.push((dn, coded, b));
        }
    }

    fn sym(p: &[u8]) -> Option<Sym> {
        let mut v = Sym::alloc()?;
        v.bytes()[..p.len()].copy_from_slice(p);
        Some(v)
    }

    /// Any pattern of at most m losses is repaired, whatever the order of arrival.
    #[test]
    fn repairs_everything_it_can() {
        let mut r = Rng(9);
        let mut enc: Encoder<Vec<u8>> = Encoder::new();
        let mut dec: Box<Decoder<Sym>> = Box::new(Decoder::new());
        let (mut dn, mut rebuilt_total) = (0xffff_fff0u32, 0);
        for round in 0..400 {
            let k = 1 + (r.f() * if round % 4 == 0 { KMAX as f64 } else { 20.0 }) as usize;
            let m = 1 + (r.f() * MMAX as f64) as usize;
            let stride = if k == 1 { 1 } else { 1 << (round % 4) };
            assert!(enc.begin(m, || Some(vec![0xaa; CAP])));
            let mut sent: Vec<(Coded, Vec<u8>)> = Vec::new();
            for i in 0..k.min(KMAX) {
                let len = (r.f() * 1453.0) as usize;
                let d: Vec<u8> = (0..len).map(|_| (r.f() * 256.0) as u8).collect();
                let c = Coded { mtype: 1 + (i % 4) as u8, len: len as u16, prev: i as u16 * 3 };
                assert!(enc.accepts(len));
                assert_eq!(enc.add(c, &d, &Simd::NONE), i as u8);
                sent.push((c, d));
            }
            let mut par = Vec::new();
            assert_eq!(enc.len(), sent.len());
            for j in 0..MMAX {
                if let Some((hdr, b)) = enc.row(j) {
                    par.push((j as u8, hdr, enc.size(), b));
                }
            }
            enc.reset();
            assert_eq!(par.len(), m);
            /* lose up to m packets of either kind, shuffle the rest */
            let mut all: Vec<usize> = (0..sent.len() + m).collect();
            for i in (1..all.len()).rev() {
                all.swap(i, (r.f() * (i + 1) as f64) as usize);
            }
            let lose = (r.f() * (m + 1) as f64) as usize;
            let (lost, arrive) = all.split_at(lose.min(all.len()));
            /* with all data lost there is nobody to tell the stride */
            let blind = sent.len() > 1 && (0..sent.len()).all(|i| lost.contains(&i));
            let mut out = Got::default();
            for &i in arrive {
                if i < sent.len() {
                    let (c, d) = &sent[i];
                    if let Some(r) = dec.data(dn.wrapping_add(i as u32 * stride), i as u8, stride as u8, *c, d.len(), || sym(d)) {
                        dec.solve(r, &Simd::NONE, &mut out);
                    }
                } else {
                    let (row, hdr, len, b) = &par[i - sent.len()];
                    if let Some(r) = dec.parity(*row, dn, sent.len(), *hdr, *len, || sym(b)) {
                        dec.solve(r, &Simd::NONE, &mut out);
                    }
                }
            }
            /* a packet may also be rebuilt before it arrives late: then it is a duplicate, not an error */
            for (d, c, b) in &out.0 {
                let (wc, wd) = &sent[(d.wrapping_sub(dn) / stride) as usize];
                assert_eq!(c, wc);
                assert_eq!(&b[..c.len as usize], &wd[..]);
            }
            for &i in lost.iter().filter(|i| **i < sent.len() && !blind) {
                assert!(out.0.iter().any(|o| o.0 == dn.wrapping_add(i as u32 * stride)), "round {round}: {i} not repaired");
            }
            rebuilt_total += out.0.len();
            dn = dn.wrapping_add(sent.len() as u32 * stride);
        }
        assert!(rebuilt_total > 500);
    }

    #[test]
    fn garbage_is_harmless() {
        let mut r = Rng(3);
        let mut dec: Box<Decoder<Sym>> = Box::new(Decoder::new());
        for _ in 0..200_000 {
            let mut u = |n: f64| (r.f() * n) as u32;
            let (a, b, len) = (u(400.0), u(260.0), u(1453.0) as usize);
            let h = u(4e9).to_be_bytes();
            let mut out = Got::default();
            let ready = if u(2.0) == 0 {
                dec.data(a, b as u8, 1 << (b % 4), Coded::decode(h), len, || sym(&[1; CAP]))
            } else {
                dec.parity(b as u8 % 20, a, u(140.0) as usize, h, len, || sym(&[2; CAP]))
            };
            if let Some(r) = ready {
                dec.solve(r, &Simd::NONE, &mut out);
            }
        }
    }
}
