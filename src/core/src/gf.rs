// SPDX-License-Identifier: GPL-2.0
//! Reed-Solomon over GF(2^8), polynomial 0x11d, with a normalised Cauchy
//! matrix: any `m` of the `k + m` packets may be lost, and row 0 is plain XOR.
//! All tables are computed at compile time.

use crate::util::isqrt;
use crate::wire::{KMAX, MMAX};

const fn mul_slow(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1d } else { 0 };
        b >>= 1;
    }
    r
}

const fn inv_slow(a: u8) -> u8 {
    /* a^254 */
    let (mut r, mut p, mut i) = (1, a, 0);
    while i < 7 {
        p = mul_slow(p, p);
        r = mul_slow(r, p);
        i += 1;
    }
    r
}

#[repr(C, align(32))]
struct Nibbles([[u8; 32]; 256]);

/// Products with every low and every high nibble.
static NIB: Nibbles = {
    let mut t = [[0u8; 32]; 256];
    let mut i = 0;
    while i < 256 {
        let mut j = 0;
        while j < 16 {
            t[i][j] = mul_slow(i as u8, j as u8);
            t[i][16 + j] = mul_slow(i as u8, (j as u8) << 4);
            j += 1;
        }
        i += 1;
    }
    Nibbles(t)
};

/// 1 / (x_row + y_col), columns scaled so that row 0 is all ones.
static COEF: [[u8; MMAX]; KMAX] = {
    let mut t = [[0u8; MMAX]; KMAX];
    let mut c = 0;
    while c < KMAX {
        let mut r = 0;
        while r < MMAX {
            t[c][r] = mul_slow(inv_slow((128 + r) as u8 ^ c as u8), 128 ^ c as u8);
            r += 1;
        }
        c += 1;
    }
    t
};

#[inline]
pub fn mul(a: u8, b: u8) -> u8 {
    let t = &NIB.0[a as usize];
    t[(b & 15) as usize] ^ t[16 + (b >> 4) as usize]
}

/// Coefficients of all rows for one data packet.
#[inline]
pub fn column(col: usize) -> &'static [u8; MMAX] {
    &COEF[col % KMAX]
}

/// `dst ^= c * src`, for headers and short runs.
pub fn add_scaled(dst: &mut [u8], src: &[u8], c: u8) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= mul(c, *s);
    }
}

fn add(dst: &mut [u8], src: &[u8]) {
    let n = dst.len().min(src.len());
    let (d, dr) = dst[..n].as_chunks_mut::<8>();
    let (s, sr) = src[..n].as_chunks::<8>();
    for (d, s) in d.iter_mut().zip(s) {
        *d = (u64::from_ne_bytes(*d) ^ u64::from_ne_bytes(*s)).to_ne_bytes();
    }
    for (d, s) in dr.iter_mut().zip(sr) {
        *d ^= s;
    }
}

const fn double(v: u64) -> u64 {
    ((v << 1) & 0xfefe_fefe_fefe_fefe) ^ (((v >> 7) & 0x0101_0101_0101_0101) * 0x1d)
}

/// Eight bytes at a time in a plain register: a product is the sum of those
/// doublings of the source whose bit is set in the coefficient.
fn add_scaled_wide(dst: &mut [u8], src: &[u8], c: u8) {
    let n = dst.len().min(src.len());
    let mut mask = [0u64; 8];
    for (b, m) in mask.iter_mut().enumerate() {
        *m = if c >> b & 1 != 0 { !0 } else { 0 };
    }
    let (d, dr) = dst[..n].as_chunks_mut::<8>();
    let (s, sr) = src[..n].as_chunks::<8>();
    for (d, s) in d.iter_mut().zip(s) {
        let (mut p, mut v) = (u64::from_ne_bytes(*s), 0);
        for m in &mask {
            v ^= p & m;
            p = double(p);
        }
        *d = (u64::from_ne_bytes(*d) ^ v).to_ne_bytes();
    }
    add_scaled(dr, sr, c);
}

/// Vector code for the bulk of a row. Implemented for CPUs where it pays off.
#[cfg(target_arch = "x86_64")]
mod simd {
    use core::arch::asm;

    pub const BLOCK: usize = 64;

    /// # Safety
    /// AVX2 must be usable here and now; `dst` and `src` hold `blocks` blocks.
    pub unsafe fn add_scaled(dst: *mut u8, src: *const u8, tab: &[u8; 32], blocks: usize) {
        static LOW: [u8; 32] = [0x0f; 32];
        /* Inside the kernel the compiler neither knows nor uses vector registers. */
        unsafe {
            asm!(
                "vbroadcasti128 ymm5, [{tab}]",
                "vbroadcasti128 ymm6, [{tab} + 16]",
                "vmovdqu ymm7, [{low}]",
                "2:",
                "vmovdqu ymm0, [{s}]",
                "vmovdqu ymm2, [{s} + 32]",
                "vpsrlq ymm1, ymm0, 4",
                "vpsrlq ymm3, ymm2, 4",
                "vpand ymm0, ymm0, ymm7",
                "vpand ymm1, ymm1, ymm7",
                "vpand ymm2, ymm2, ymm7",
                "vpand ymm3, ymm3, ymm7",
                "vpshufb ymm0, ymm5, ymm0",
                "vpshufb ymm1, ymm6, ymm1",
                "vpshufb ymm2, ymm5, ymm2",
                "vpshufb ymm3, ymm6, ymm3",
                "vpxor ymm0, ymm0, ymm1",
                "vpxor ymm2, ymm2, ymm3",
                "vpxor ymm0, ymm0, [{d}]",
                "vpxor ymm2, ymm2, [{d} + 32]",
                "vmovdqu [{d}], ymm0",
                "vmovdqu [{d} + 32], ymm2",
                "add {s}, 64",
                "add {d}, 64",
                "dec {n}",
                "jnz 2b",
                "vzeroupper",
                tab = in(reg) tab.as_ptr(),
                low = in(reg) LOW.as_ptr(),
                s = inout(reg) src => _,
                d = inout(reg) dst => _,
                n = inout(reg) blocks => _,
                options(nostack)
            );
        }
    }
}

/// Vector registers, where the caller may use them. Obtained from the
/// environment for a run of calls, because that is what it costs.
pub struct Simd(#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))] bool);

impl Simd {
    pub const NONE: Simd = Simd(false);

    /// # Safety
    /// AVX2 (on x86) must be available and remain usable during the lifetime of the value.
    pub const unsafe fn available() -> Simd {
        Simd(true)
    }
}

/// `dst ^= c * src`
pub fn add_row(dst: &mut [u8], src: &[u8], c: u8, simd: &Simd) {
    if c == 1 {
        return add(dst, src);
    }
    #[cfg(target_arch = "x86_64")]
    if simd.0 {
        let n = dst.len().min(src.len());
        let blocks = n / simd::BLOCK;
        if blocks != 0 {
            // SAFETY: `simd` vouches for the instructions, the lengths were checked
            unsafe { simd::add_scaled(dst.as_mut_ptr(), src.as_ptr(), &NIB.0[c as usize], blocks) };
        }
        let done = blocks * simd::BLOCK;
        return add_scaled(&mut dst[done..n], &src[done..n], c);
    }
    let _ = simd;
    add_scaled_wide(dst, src, c);
}

pub type Matrix = [[u8; MMAX]; MMAX];

/// Inverts the upper left `n` by `n` part of `m` into `inv`, which begins as
/// zero. False if it is singular, which a Cauchy matrix never is.
pub fn invert(m: &mut Matrix, inv: &mut Matrix, n: usize) -> bool {
    for (i, r) in inv.iter_mut().enumerate() {
        r[i] = 1;
    }
    for i in 0..n.min(MMAX) {
        let Some(p) = (i..n.min(MMAX)).find(|&r| m[r][i] != 0) else { return false };
        m.swap(i, p);
        inv.swap(i, p);
        let d = inv_slow(m[i][i]);
        for v in m[i].iter_mut().chain(inv[i].iter_mut()) {
            *v = mul(*v, d);
        }
        let (mi, ii) = (m[i], inv[i]);
        for r in (0..n.min(MMAX)).filter(|&r| r != i) {
            let c = m[r][i];
            for j in 0..MMAX {
                m[r][j] ^= mul(c, mi[j]);
                inv[r][j] ^= mul(c, ii[j]);
            }
        }
    }
    true
}

/// Smallest `m` for which more than `m` of `k + m` packets get lost with a
/// probability below `target`. `p` in 1/2^16, `target` in 1/2^32. `burst`
/// (1/16, see `Cc`) is the variance of losses relative to independent ones.
/// Returns more than `MMAX` if that is not enough.
pub fn parity_for(k: usize, p: u32, target: u64, burst: u32) -> usize {
    let p = p.min(60000) as u64;
    let ratio = (p << 16) / (65536 - p); /* p / (1 - p) */
    let mut none = 1u64 << 32;
    for _ in 0..k {
        none = (none * (65536 - p)) >> 16;
    }
    let mut m = 0;
    while m <= MMAX {
        let (mut term, mut sum) = (none, none);
        for i in 0..m {
            term = ((term * ratio) >> 16) * (k + m - i) as u64 / (i as u64 + 1);
            sum += term;
        }
        if (1u64 << 32).saturating_sub(sum) <= target {
            break;
        }
        none = (none * (65536 - p)) >> 16;
        m += 1;
    }
    if m > 1 && burst > 16 {
        /* clustered losses spread further around the same mean */
        let mean = (k as u64 * p / 65536) as usize;
        let wide = isqrt(burst as u64 * 16) as usize; /* sqrt(burst / 16) * 16 */
        m = mean + (m - mean.min(m)) * wide.min(40) / 16;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::Rng;

    fn simd() -> Simd {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            return unsafe { Simd::available() };
        }
        Simd::NONE
    }

    #[test]
    fn field() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv_slow(a)), 1);
            assert_eq!(mul(a, 1), a);
        }
        assert!(COEF.iter().all(|c| c[0] == 1 && c.iter().all(|v| *v != 0)));
    }

    #[test]
    fn rows_agree() {
        let mut r = Rng(5);
        let src: Vec<u8> = (0..1453).map(|_| (r.f() * 256.0) as u8).collect();
        for c in [0u8, 1, 2, 0x80, 0xff, 77] {
            for len in [0, 1, 7, 8, 63, 64, 65, 1453] {
                let base: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let (mut a, mut b, mut d) = (base.clone(), base.clone(), base);
                add_scaled(&mut a, &src[..len], c);
                add_row(&mut b, &src[..len], c, &Simd::NONE);
                add_row(&mut d, &src[..len], c, &simd());
                assert!(a == b && a == d, "c {c} len {len}");
            }
        }
    }

    #[test]
    fn sizing() {
        let t = |x: f64| (x * 4294967296.0) as u64;
        assert_eq!(parity_for(32, 0, t(0.005), 16), 0);
        assert_eq!(parity_for(1, 3277, t(0.005), 16), 1); /* 5%: one copy leaves 0.25% */
        assert_eq!(parity_for(1, 6554, t(0.005), 16), 2);
        let m = parity_for(32, 655, t(0.005), 16);
        assert!((2..=3).contains(&m), "{m}");
        assert!(parity_for(32, 655, t(0.00001), 16) > m);
        assert!(parity_for(64, 30000, t(0.005), 16) > MMAX);
    }
}
