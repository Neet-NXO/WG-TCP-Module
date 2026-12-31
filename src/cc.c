// SPDX-License-Identifier: GPL-2.0
/*
 * Path model: BBR style bandwidth and round trip estimation, plus the loss
 * estimate that drives FEC.
 *
 * Without evidence of a bottleneck nothing is limited and the tunnel behaves
 * like plain WireGuard. Evidence is either our own queue (somebody wants to
 * send more than we let through) or a standing queue on the path: a whole
 * round trip in which even the fastest packet took longer than it could, one
 * way. Jitter alone does not qualify, nor does congestion on the way back.
 * Where bursts overflow a shallow buffer they are smoothed even before the
 * capacity is known, at a rate that leaves every inner sender room to double.
 *
 * Loss by itself is not a congestion signal here; telling weak links from full
 * ones is the whole point. Loss seen while the path has no queue is a property
 * of the link: it is compensated for and covered by FEC. The pacing rate
 * follows what is actually delivered, so repairs never pile onto a full link.
 *
 * Rates are measured on the receiver's clock and byte counter, which makes the
 * samples immune to delayed, lost or compressed acks.
 */
#include "wg_tcp.h"

enum { WGT_CC_STARTUP, WGT_CC_DRAIN, WGT_CC_PROBE_BW, WGT_CC_PROBE_RTT };

#define GAIN_UNIT	256
#define GAIN_DRAIN	128
#define GAIN_STARTUP	640

static const u16 wgt_cycle[] = { 320, 192, 256, 256, 256, 256, 256, 256 };

#define WGT_BW_ROUNDS	10
#define WGT_MIN_WIN	(15 * USEC_PER_SEC)
#define WGT_PROBE_RTT	(10 * USEC_PER_SEC)
#define WGT_CWND_MIN	(32 * 1500)
#define WGT_LOSS_CAP	(65536 * 35 / 100)
#define WGT_LOSSY	(65536 / 100)

const char *wgt_cc_mode(const struct wgt_cc *cc)
{
	static const char * const n[] = { "startup", "drain", "probe_bw", "probe_rtt" };

	return n[cc->mode];
}

void wgt_cc_init(struct wgt_cc *cc)
{
	memset(cc, 0, sizeof(*cc));
	cc->cwnd = U32_MAX / 4;
}

/* The sender was silent for a while: what we knew may be history. */
void wgt_cc_idle(struct wgt_cc *cc)
{
	cc->mode = WGT_CC_STARTUP;
	cc->rate = 0;
	cc->cwnd = U32_MAX / 4;
	cc->full_bw = 0;
	cc->full_cnt = 0;
	minmax_reset(&cc->bw, cc->round, 0);
	minmax_reset(&cc->bw_any, cc->round, 0);
}

static void wgt_min_add(struct wgt_min *m, u32 v, u32 now)
{
	if (!m->valid) {
		m->cur = m->prev = v;
		m->at = now;
		m->valid = true;
	} else if (now - m->at > WGT_MIN_WIN) {
		m->prev = m->cur;
		m->cur = v;
		m->at = now;
	} else if (seq_lt(v, m->cur)) {
		m->cur = v;
	}
}

static u32 wgt_min_get(const struct wgt_min *m)
{
	return seq_lt(m->cur, m->prev) ? m->cur : m->prev;
}

void wgt_cc_rtt(struct wgt_cc *cc, u32 rtt, u32 now)
{
	if (!cc->srtt) {
		cc->srtt = max(rtt, 1u);
		cc->rttvar = rtt / 2;
	} else {
		cc->rttvar += ((s32)abs((s32)(rtt - cc->srtt)) - (s32)cc->rttvar) / 4;
		cc->srtt = max_t(s32, cc->srtt + (s32)(rtt - cc->srtt) / 8, 1);
	}
	wgt_min_add(&cc->rtt_min, max(rtt, 1u), now);
	cc->min_rtt = wgt_min_get(&cc->rtt_min);
}

/* Delay beyond the floor that cannot be explained by jitter. */
static u32 wgt_cc_thresh(const struct wgt_cc *cc)
{
	return cc->min_rtt / 8 + 2000 + 2 * cc->owd_jitter;
}

/* Latest estimate of the time packets spend queued on the path */
u32 wgt_cc_qdelay(const struct wgt_cc *cc)
{
	return cc->owd_min.valid ? cc->owd_last - wgt_min_get(&cc->owd_min) : 0;
}

static void wgt_cc_owd(struct wgt_cc *cc, u32 owd, u32 inflight, u32 now)
{
	u32 d = abs((s32)(owd - cc->owd_last));

	/* only a sparse flow can tell the path's jitter from its own queue */
	if (cc->owd_min.valid && d < 10 * USEC_PER_SEC && inflight < 8 * 1500)
		cc->owd_jitter += ((s32)d - (s32)cc->owd_jitter) / 16;
	cc->owd_last = owd;
	wgt_min_add(&cc->owd_min, owd, now);
	if (!cc->r_samples++ || seq_lt(owd, cc->r_owd))
		cc->r_owd = owd;
	if (!cc->l_n++ || wgt_cc_qdelay(cc) < cc->l_low)
		cc->l_low = wgt_cc_qdelay(cc);
	cc->l_owd += wgt_cc_qdelay(cc);
	if (wgt_cc_qdelay(cc) < cc->min_rtt / 16 + 1000)
		cc->low_at = now;
}

static void wgt_ewma_loss(u32 *avg, u32 p)
{
	/* follow increases quickly, decay slowly: bad links are bad in bouts */
	if (p > *avg)
		*avg += (p - *avg + 3) / 4;
	else
		*avg -= (*avg - p) / 16;
}

static void wgt_cc_loss(struct wgt_cc *cc, u32 tn, u32 pkts, u32 now)
{
	u32 sent = tn - cc->l_tn, got = pkts - cc->l_pkts, p, q;
	bool clean;

	if (sent < 100 || now - cc->l_at < cc->min_rtt / 2)
		return;
	p = got < sent ? (u32)div_u64((u64)(sent - got) << 16, sent) : 0;
	wgt_ewma_loss(&cc->loss, p);
	q = cc->l_n ? div_u64(cc->l_owd, cc->l_n) : 0;
	if (cc->mode == WGT_CC_STARTUP)
		clean = q < 1000 + cc->min_rtt / 64 + 2 * cc->owd_jitter;
	else	/* paced at what the path delivers: only a standing queue is suspicious */
		clean = !cc->l_probe && cc->l_low < wgt_cc_thresh(cc);
	if (p < cc->link_loss)
		cc->link_loss -= (cc->link_loss - p) / 8;
	else if (clean)
		wgt_ewma_loss(&cc->link_loss, p);
	else if (p > cc->link_loss + WGT_LOSSY)
		cc->smooth = true;
	cc->l_tn = tn;
	cc->l_pkts = pkts;
	cc->l_at = now;
	cc->l_owd = 0;
	cc->l_n = 0;
	cc->l_probe = false;
}

static u32 wgt_cc_bdp(const struct wgt_cc *cc, u32 bw)
{
	u64 bdp = (u64)bw * 1000 * (cc->min_rtt ?: USEC_PER_MSEC);

	return min_t(u64, div_u64(bdp, USEC_PER_SEC), U32_MAX / 8);
}

/* Round over: was there a standing queue all along? */
static bool wgt_cc_queue(const struct wgt_cc *cc)
{
	return cc->r_samples >= 4 && cc->r_owd - wgt_min_get(&cc->owd_min) > wgt_cc_thresh(cc);
}

void wgt_cc_ack(struct wgt_cc *cc, const struct wgt_tnrec *r, u32 tn, u32 bytes, u32 pkts, u32 rx_us,
		u32 inflight, u32 now)
{
	u32 got = bytes - r->delivered, us = rx_us - r->dtime, kbs = 0, bw, bdp, gain, cwnd_gain;
	bool round = false;

	cc->tn_acked = tn;
	cc->sent_acked = r->sent;
	cc->delivered = bytes;
	cc->dtime = rx_us;
	wgt_cc_owd(cc, rx_us - r->t_tx, inflight, now);

	if ((r->dtime || r->delivered) && us >= max(cc->min_rtt / 2, 500u) && us < 10 * USEC_PER_SEC)
		kbs = min_t(u64, div_u64((u64)got * 1000, us), U32_MAX);
	cc->r_bw = max(cc->r_bw, kbs);
	if (kbs) {
		minmax_running_max(&cc->bw_any, WGT_BW_ROUNDS, cc->round, kbs);
		if (!r->app_limited) {
			minmax_running_max(&cc->bw, WGT_BW_ROUNDS, cc->round, kbs);
			cc->r_full = true;
		}
	}

	if (!seq_lt(r->delivered, cc->round_end)) {
		cc->round_end = bytes;
		cc->round++;
		round = true;
		cc->queue = wgt_cc_queue(cc);
		if (cc->queue && cc->r_bw)
			minmax_running_max(&cc->bw, WGT_BW_ROUNDS, cc->round, cc->r_bw);
	}
	/* losses while we push harder than the path delivers are our own fault */
	cc->l_probe |= cc->mode == WGT_CC_DRAIN || (cc->mode == WGT_CC_PROBE_BW && cc->cycle < 2);
	wgt_cc_loss(cc, tn, pkts, now);
	bw = minmax_get(&cc->bw);
	bdp = wgt_cc_bdp(cc, bw);

	switch (cc->mode) {
	case WGT_CC_STARTUP:
		if (!round)
			break;
		if (cc->queue && cc->r_bw) {
			/* a link that is backed up delivers at its capacity */
			cc->mode = WGT_CC_DRAIN;
		} else if (cc->r_full) {
			/* or: we hold packets back, yet delivery stopped growing */
			if (bw >= cc->full_bw + cc->full_bw / 4) {
				cc->full_bw = bw;
				cc->full_cnt = 0;
			} else if (++cc->full_cnt >= 3) {
				cc->mode = WGT_CC_DRAIN;
			}
		}
		break;
	case WGT_CC_DRAIN:
		if (inflight <= bdp) {
			cc->mode = WGT_CC_PROBE_BW;
			cc->cycle = 2;
			cc->cycle_at = now;
		}
		break;
	case WGT_CC_PROBE_BW: {
		u32 el = now - cc->cycle_at;
		bool next = el > cc->min_rtt;

		if (wgt_cycle[cc->cycle] > GAIN_UNIT)
			next = next && inflight >= bdp + bdp / 4;
		else if (wgt_cycle[cc->cycle] < GAIN_UNIT)
			next = next || inflight <= bdp;
		if (next || el > 4 * cc->min_rtt) {
			cc->cycle = (cc->cycle + 1) % ARRAY_SIZE(wgt_cycle);
			cc->cycle_at = now;
		}
		if (now - cc->low_at > WGT_PROBE_RTT) {
			cc->mode = WGT_CC_PROBE_RTT;
			cc->probe_rtt_done = 0;
		}
		break;
	}
	case WGT_CC_PROBE_RTT:
		if (!cc->probe_rtt_done) {
			if (inflight <= bdp / 2 + WGT_CWND_MIN) {
				cc->probe_rtt_done = (now + max(cc->srtt, 20000u)) | 1;
			}
		} else if (!seq_lt(now, cc->probe_rtt_done)) {
			/* still slow with nothing of ours in the way: the path itself changed */
			if (cc->r_samples && wgt_cc_qdelay(cc) > wgt_cc_thresh(cc)) {
				cc->owd_min.valid = false;
				cc->rtt_min.valid = false;
			}
			cc->low_at = now;
			cc->mode = WGT_CC_PROBE_BW;
			cc->cycle = 2;
			cc->cycle_at = now;
		}
		break;
	}
	if (round) {
		cc->r_samples = 0;
		cc->r_bw = 0;
		cc->r_full = false;
	}

	switch (cc->mode) {
	case WGT_CC_STARTUP:
		if (!cc->smooth)
			return;
		cc->rate = max_t(u64, cc->rate, 64 * 1500ULL * USEC_PER_SEC / max(cc->min_rtt, 1000u));
		cc->rate = max_t(u64, cc->rate, (u64)minmax_get(&cc->bw_any) * 1000 * GAIN_STARTUP / GAIN_UNIT);
		return;
	case WGT_CC_DRAIN:
		gain = GAIN_DRAIN;
		cwnd_gain = 2 * GAIN_UNIT;
		break;
	case WGT_CC_PROBE_RTT:
		gain = GAIN_UNIT;
		cwnd_gain = GAIN_UNIT / 2;
		break;
	default:
		gain = wgt_cycle[cc->cycle];
		cwnd_gain = 2 * GAIN_UNIT;
	}
	/* bw counts what arrived; to fill the link, send what it loses on top */
	cc->rate = div_u64((u64)bw * 1000 * gain * GAIN_UNIT,
			   65536 - min_t(u32, cc->link_loss, WGT_LOSS_CAP));
	cc->rate = max_t(u64, cc->rate, 32 * 1024);
	/* plus ack aggregation and the peer's ack timer */
	cc->cwnd = max_t(u64, (u64)bdp * cwnd_gain / GAIN_UNIT, WGT_CWND_MIN) + min_t(u64, (u64)bw * 15, U32_MAX / 8);
}
