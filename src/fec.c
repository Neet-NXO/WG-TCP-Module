// SPDX-License-Identifier: GPL-2.0
/*
 * Reed-Solomon over GF(2^8), polynomial 0x11d, with a normalised Cauchy matrix:
 * any m of the k+m packets may be lost, and row 0 is plain XOR.
 */
#include <linux/unaligned.h>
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

void wgt_gf_init(void)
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
	/* 1 / (x_j + y_i), columns scaled so that the first row is all ones */
	for (j = 0; j < WGT_MMAX; j++)
		for (i = 0; i < WGT_KMAX; i++)
			gf_coef[j][i] = gf_mul(gf_inv((128 + j) ^ i), (128 + 0) ^ i);
}

/* dst ^= c * src */
void wgt_gf_muladd(u8 *dst, const u8 *src, u8 c, unsigned int len)
{
	const u8 *t = gf_nib[c];

	if (c == 1) {
		for (; len >= 8; len -= 8, dst += 8, src += 8)
			put_unaligned(get_unaligned((u64 *)dst) ^ get_unaligned((const u64 *)src), (u64 *)dst);
		while (len--)
			*dst++ ^= *src++;
		return;
	}
	if (!c)
		return;
	for (; len; len--, dst++, src++)
		*dst ^= t[*src & 15] ^ t[16 + (*src >> 4)];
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
