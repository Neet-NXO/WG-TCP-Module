// SPDX-License-Identifier: GPL-2.0
//! Integer helpers: serial number arithmetic, roots, averages.

/// `a` is before `b` on a wrapping 32 bit circle.
#[inline(always)]
pub const fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Recover the full number closest to `reference` from its low 24 bits.
#[inline(always)]
pub const fn expand24(reference: u32, low: u32) -> u32 {
    let d = (low.wrapping_sub(reference) << 8) as i32 >> 8;
    reference.wrapping_add(d as u32)
}

pub const fn isqrt(v: u64) -> u32 {
    let (mut r, mut bit, mut v) = (0u64, 1u64 << 62, v);
    while bit > v {
        bit >>= 2;
    }
    while bit != 0 {
        if v >= r + bit {
            v -= r + bit;
            r = (r >> 1) + bit;
        } else {
            r >>= 1;
        }
        bit >>= 2;
    }
    r as u32
}

pub const fn icbrt(mut v: u64) -> u32 {
    let (mut r, mut s) = (0u64, 63i32);
    while s >= 0 {
        r <<= 1;
        let b = (3 * r * (r + 1) + 1) << s;
        if (v >> s) >= 3 * r * (r + 1) + 1 {
            v -= b;
            r += 1;
        }
        s -= 3;
    }
    r as u32
}

/// Exponential average with different weights (1/up, 1/down).
#[inline]
pub fn ewma(avg: &mut u32, v: u32, up: u32, down: u32) {
    if v > *avg {
        *avg += (v - *avg).div_ceil(up);
    } else {
        *avg -= (*avg - v) / down;
    }
}

/// `v * num / den` without intermediate overflow for 32 bit factors.
#[inline(always)]
pub const fn scale(v: u32, num: u32, den: u32) -> u32 {
    let r = v as u64 * num as u64 / den as u64;
    if r > u32::MAX as u64 {
        u32::MAX
    } else {
        r as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_numbers() {
        assert!(before(u32::MAX, 0) && !before(0, u32::MAX) && !before(5, 5));
        for r in [0u32, 5, 0x7fffff, 0x800000, 0xffffff, 0x1000000, u32::MAX] {
            for d in [-8_000_000i32, -1, 0, 1, 8_000_000] {
                let v = r.wrapping_add(d as u32);
                assert_eq!(expand24(r, v & 0xffffff), v);
            }
        }
    }

    #[test]
    fn roots() {
        for v in (0..5000u64).chain([u32::MAX as u64, 1 << 40, (1 << 60) - 1]) {
            let (s, c) = (isqrt(v) as u64, icbrt(v) as u64);
            assert!(s * s <= v && (s + 1) * (s + 1) > v, "sqrt {v}");
            assert!(c * c * c <= v && (c + 1).pow(3) > v, "cbrt {v}");
        }
    }
}
