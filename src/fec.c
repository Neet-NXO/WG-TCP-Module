// SPDX-License-Identifier: GPL-2.0
/*
 * Reed-Solomon over GF(2^8), polynomial 0x11d, with a normalised Cauchy matrix:
 * any m of the k+m packets may be lost, and row 0 is plain XOR.
 */
#include <linux/random.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif
#include "wg_tcp.h"

static u8 gf_exp[512], gf_log[256];
static u8 gf_coef[WGT_MMAX][WGT_KMAX];
/* products with every low and every high nibble */
static u8 gf_nib[256][32] __aligned(32);

static u8 gf_mul(u8 a, u8 b)
{
	return a && b ? gf_exp[gf_log[a] + gf_log[b]] : 0;
}

static u8 gf_inv(u8 a)
{
	return gf_exp[255 - gf_log[a]];
}

u8 wgt_gf_coef(unsigned int row, unsigned int col)
{
	return gf_coef[row][col];
}

/* dst ^= c * src, for headers and short runs */
void wgt_gf_muladd(u8 *dst, const u8 *src, u8 c, unsigned int len)
{
	const u8 *t = gf_nib[c];

	for (; len; len--, dst++, src++)
		*dst ^= t[*src & 15] ^ t[16 + (*src >> 4)];
}

static void gf_xor(u8 *dst, const u8 *src, unsigned int len)
{
	for (; len >= 8; len -= 8, dst += 8, src += 8)
		put_unaligned(get_unaligned((u64 *)dst) ^ get_unaligned((const u64 *)src), (u64 *)dst);
	while (len--)
		*dst++ ^= *src++;
}

static u64 gf_double(u64 v)
{
	return ((v << 1) & 0xfefefefefefefefeull) ^ (((v >> 7) & 0x0101010101010101ull) * 0x1d);
}

/*
 * Eight bytes at a time in a plain register: a product is the sum of those
 * doublings of the source whose bit is set in the coefficient, and the
 * doublings are shared by all rows.
 */
static void gf_rows_generic(u8 *const *dst, const u8 *src, const u8 *c, int m, unsigned int len)
{
	unsigned int off, n = len & ~7u;
	u64 mask[WGT_MMAX][8];
	int j, b;

	for (j = 0; j < m; j++)
		for (b = 0; b < 8; b++)
			mask[j][b] = c[j] >> b & 1 ? ~0ull : 0;
	for (off = 0; off < n; off += 8) {
		u64 p[8];

		p[0] = get_unaligned((const u64 *)(src + off));
		for (b = 1; b < 8; b++)
			p[b] = gf_double(p[b - 1]);
		for (j = 0; j < m; j++) {
			u64 *d = (u64 *)(dst[j] + off), v = 0;

			for (b = 0; b < 8; b++)
				v ^= p[b] & mask[j][b];
			put_unaligned(get_unaligned(d) ^ v, d);
		}
	}
	for (j = 0; j < m; j++)
		wgt_gf_muladd(dst[j] + n, src + n, c[j], len - n);
}

#ifdef CONFIG_X86
#include <asm/cpufeature.h>
#include <asm/fpu/api.h>

static bool gf_avx2 __ro_after_init;

static void gf_avx2_row(u8 *dst, const u8 *src, const u8 *tab, unsigned int blocks)
{
	static const u8 low[16] __aligned(16) = { [0 ... 15] = 0x0f };

	/* the compiler does not know (or use) vector registers in the kernel: no clobbers for them */
	asm volatile("vbroadcasti128 (%[tab]), %%ymm5\n"
		     "vbroadcasti128 16(%[tab]), %%ymm6\n"
		     "vbroadcasti128 %[low], %%ymm7\n"
		     "1:\n"
		     "vmovdqu (%[src]), %%ymm0\n"
		     "vmovdqu 32(%[src]), %%ymm2\n"
		     "vpsrlq $4, %%ymm0, %%ymm1\n"
		     "vpsrlq $4, %%ymm2, %%ymm3\n"
		     "vpand %%ymm7, %%ymm0, %%ymm0\n"
		     "vpand %%ymm7, %%ymm1, %%ymm1\n"
		     "vpand %%ymm7, %%ymm2, %%ymm2\n"
		     "vpand %%ymm7, %%ymm3, %%ymm3\n"
		     "vpshufb %%ymm0, %%ymm5, %%ymm0\n"
		     "vpshufb %%ymm1, %%ymm6, %%ymm1\n"
		     "vpshufb %%ymm2, %%ymm5, %%ymm2\n"
		     "vpshufb %%ymm3, %%ymm6, %%ymm3\n"
		     "vpxor %%ymm1, %%ymm0, %%ymm0\n"
		     "vpxor %%ymm3, %%ymm2, %%ymm2\n"
		     "vpxor (%[dst]), %%ymm0, %%ymm0\n"
		     "vpxor 32(%[dst]), %%ymm2, %%ymm2\n"
		     "vmovdqu %%ymm0, (%[dst])\n"
		     "vmovdqu %%ymm2, 32(%[dst])\n"
		     "add $64, %[src]\n"
		     "add $64, %[dst]\n"
		     "dec %[n]\n"
		     "jnz 1b\n"
		     : [src] "+r" (src), [dst] "+r" (dst), [n] "+r" (blocks)
		     : [tab] "r" (tab), [low] "m" (*(const u8 (*)[16])low)
		     : "memory", "cc");
}

static bool gf_rows_simd(u8 *const *dst, const u8 *src, const u8 *c, int m, unsigned int len)
{
	unsigned int n = len & ~63u;
	int j;

	if (!gf_avx2 || !n || !irq_fpu_usable())
		return false;
	kernel_fpu_begin();
	for (j = 0; j < m; j++)
		gf_avx2_row(dst[j], src, gf_nib[c[j]], n / 64);
	asm volatile("vzeroupper");
	kernel_fpu_end();
	for (j = 0; j < m; j++)
		wgt_gf_muladd(dst[j] + n, src + n, c[j], len - n);
	return true;
}

static void __init gf_simd_init(void)
{
	gf_avx2 = boot_cpu_has(X86_FEATURE_AVX2) &&
		  cpu_has_xfeatures(XFEATURE_MASK_SSE | XFEATURE_MASK_YMM, NULL);
}
#else
static bool gf_rows_simd(u8 *const *dst, const u8 *src, const u8 *c, int m, unsigned int len)
{
	return false;
}

static void __init gf_simd_init(void) { }
#endif

/* dst[j] ^= c[j] * src for m rows */
void wgt_gf_rows(u8 *const *dst, const u8 *src, const u8 *c, int m, unsigned int len)
{
	if (m && c[0] == 1) {	/* first Cauchy row: XOR */
		gf_xor(dst[0], src, len);
		dst++;
		c++;
		m--;
	}
	if (m && !gf_rows_simd(dst, src, c, m, len))
		gf_rows_generic(dst, src, c, m, len);
}

/*
 * Smallest m for which more than m of k + m packets get lost with a probability
 * below target; p and target in 1/65536. MMAX + 1 if there is none.
 */
int wgt_fec_parity(int k, u32 p, u32 target)
{
	u64 ratio = div_u64((u64)p << 16, 65536 - min(p, 60000u));	/* p / (1 - p) */
	int m, i, n;

	for (m = 0; m <= WGT_MMAX; m++) {
		u64 term = 1ull << 32, sum;

		n = k + m;
		for (i = 0; i < n; i++)
			term = (term * (65536 - p)) >> 16;	/* nothing lost */
		sum = term;
		for (i = 0; i < m; i++) {
			term = div_u64(((term * ratio) >> 16) * (n - i), i + 1);
			sum += term;
		}
		if (sum >= (1ull << 32) || ((1ull << 32) - sum) >> 16 < target)
			return m;
	}
	return m;
}

/* Gauss-Jordan; destroys m */
int wgt_gf_invert(u8 m[WGT_MMAX][WGT_MMAX], u8 inv[WGT_MMAX][WGT_MMAX], int n)
{
	int i, j, k;

	for (i = 0; i < n; i++)
		for (j = 0; j < n; j++)
			inv[i][j] = i == j;
	for (i = 0; i < n; i++) {
		u8 d;

		for (k = i; k < n && !m[k][i]; k++)
			;
		if (k == n)
			return -EINVAL;
		if (k != i)
			for (j = 0; j < n; j++) {
				swap(m[k][j], m[i][j]);
				swap(inv[k][j], inv[i][j]);
			}
		d = gf_inv(m[i][i]);
		for (j = 0; j < n; j++) {
			m[i][j] = gf_mul(m[i][j], d);
			inv[i][j] = gf_mul(inv[i][j], d);
		}
		for (k = 0; k < n; k++) {
			u8 c = m[k][i];

			if (k == i || !c)
				continue;
			for (j = 0; j < n; j++) {
				m[k][j] ^= gf_mul(c, m[i][j]);
				inv[k][j] ^= gf_mul(c, inv[i][j]);
			}
		}
	}
	return 0;
}

void __init wgt_gf_init(void)
{
	int i, j, x = 1;

	for (i = 0; i < 255; i++) {
		gf_exp[i] = gf_exp[i + 255] = x;
		gf_log[x] = i;
		x <<= 1;
		if (x & 0x100)
			x ^= 0x11d;
	}
	for (i = 0; i < 256; i++)
		for (j = 0; j < 16; j++) {
			gf_nib[i][j] = gf_mul(i, j);
			gf_nib[i][16 + j] = gf_mul(i, j << 4);
		}
	gf_simd_init();
	/* 1 / (x_j + y_i), columns scaled so that the first row is all ones */
	for (j = 0; j < WGT_MMAX; j++)
		for (i = 0; i < WGT_KMAX; i++)
			gf_coef[j][i] = gf_mul(gf_inv((128 + j) ^ i), (128 + 0) ^ i);
}

/* Encode, lose the maximum number of packets, decode; compares SIMD and generic code too. */
int __init wgt_gf_selftest(void)
{
	enum { L = 333, K = 9 };
	u8 m[WGT_MMAX][WGT_MMAX], inv[WGT_MMAX][WGT_MMAX], c[WGT_MMAX];
	u8 *mem = kzalloc((K + 4 * WGT_MMAX) * L, GFP_KERNEL), *d[K];
	u8 *p[WGT_MMAX], *q[WGT_MMAX], *out[WGT_MMAX];
	int i, j, err = 0;

	if (!mem)
		return -ENOMEM;
	for (i = 0; i < K; i++) {
		d[i] = mem + i * L;
		get_random_bytes(d[i], L);
	}
	for (j = 0; j < WGT_MMAX; j++) {
		p[j] = mem + (K + j) * L;
		q[j] = mem + (K + WGT_MMAX + j) * L;
		out[j] = mem + (K + 2 * WGT_MMAX + j) * L;
	}
	for (i = 0; i < K; i++) {
		for (j = 0; j < WGT_MMAX; j++)
			c[j] = gf_coef[j][i];
		wgt_gf_rows(p, d[i], c, WGT_MMAX, L);
		for (j = 0; j < WGT_MMAX; j++)
			wgt_gf_muladd(q[j], d[i], c[j], L);
	}
	for (j = 0; j < WGT_MMAX; j++)
		if (memcmp(p[j], q[j], L))
			err = -EIO;
	/* packets 0..MMAX-1 are gone, only the last one is left */
	for (i = WGT_MMAX; i < K; i++) {
		for (j = 0; j < WGT_MMAX; j++)
			c[j] = gf_coef[j][i];
		wgt_gf_rows(p, d[i], c, WGT_MMAX, L);
	}
	for (j = 0; j < WGT_MMAX; j++)
		for (i = 0; i < WGT_MMAX; i++)
			m[j][i] = gf_coef[j][i];
	if (wgt_gf_invert(m, inv, WGT_MMAX))
		err = -EIO;
	for (j = 0; j < WGT_MMAX && !err; j++) {
		for (i = 0; i < WGT_MMAX; i++)
			c[i] = inv[i][j];
		wgt_gf_rows(out, p[j], c, WGT_MMAX, L);
	}
	for (j = 0; j < WGT_MMAX && !err; j++)
		if (memcmp(out[j], d[j], L))
			err = -EIO;
	kfree(mem);
	return err;
}
