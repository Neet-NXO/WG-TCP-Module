// SPDX-License-Identifier: GPL-2.0
/*
 * Path model: BBR style bandwidth and round trip estimation, plus the loss
 * estimate that drives FEC. Loss is not a congestion signal here - telling the
 * two apart is the whole point on a weak link - but the pacing rate follows
 * what is actually delivered, so repairs can never pile onto a full bottleneck.
 *
 * Rates are measured on the receiver's clock and byte counter, which makes the
 * samples immune to delayed, lost or compressed acks.
 */
#include "wg_tcp.h"

enum { WGT_CC_STARTUP, WGT_CC_DRAIN, WGT_CC_PROBE_BW, WGT_CC_PROBE_RTT };

#define GAIN_UNIT	256
#define GAIN_HIGH	739		/* 2/ln(2) */
#define GAIN_DRAIN	88

static const u16 wgt_cycle[] = { 320, 192, 256, 256, 256, 256, 256, 256 };

#define WGT_BW_ROUNDS	10
#define WGT_MIN_RTT_WIN	(10 * USEC_PER_SEC)
#define WGT_CWND_MIN	(16 * 1500)

const char *wgt_cc_mode(const struct wgt_cc *cc)
{
	static const char * const n[] = { "startup", "drain", "probe_bw", "probe_rtt" };

	return n[cc->mode];
}

void wgt_cc_init(struct wgt_cc *cc)
{
	memset(cc, 0, sizeof(*cc));
	cc->cwnd = 1 << 20;	/* until there is a bandwidth sample */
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
	if (!cc->min_rtt || rtt <= cc->min_rtt) {
		cc->min_rtt = max(rtt, 1u);
		cc->min_rtt_at = now;
	}
}

static void wgt_cc_loss(struct wgt_cc *cc, u32 tn, u32 pkts)
{
	u32 sent = tn - cc->l_tn, got = pkts - cc->l_pkts, p;

	if (sent < 100)
		return;
	p = got < sent ? (u32)div_u64((u64)(sent - got) << 16, sent) : 0;
	/* follow increases quickly, decay slowly: bad links are bad in bouts */
	if (p > cc->loss)
		cc->loss += (p - cc->loss) / 4;
	else
		cc->loss -= (cc->loss - p) / 16;
	cc->l_tn = tn;
	cc->l_pkts = pkts;
}

static u32 wgt_cc_bdp(const struct wgt_cc *cc)
{
	u64 bdp = (u64)minmax_get(&cc->bw) * 1000 * (cc->min_rtt ?: USEC_PER_MSEC);

	return min_t(u64, div_u64(bdp, USEC_PER_SEC), U32_MAX / 8);
}

void wgt_cc_ack(struct wgt_cc *cc, const struct wgt_tnrec *r, u32 tn, u32 bytes, u32 pkts, u32 rx_us,
		u32 inflight, u32 now)
{
	u32 got = bytes - r->delivered, us = rx_us - r->dtime, bw, bdp, gain, cwnd_gain;
	bool have = r->dtime || r->delivered;

	cc->tn_acked = tn;
	cc->pkts_acked = pkts;
	cc->sent_acked = r->sent;
	cc->delivered = bytes;
	cc->dtime = rx_us;
	wgt_cc_loss(cc, tn, pkts);

	cc->round_start = false;
	if (!seq_lt(r->delivered, cc->round_end)) {
		cc->round_end = bytes;
		cc->round++;
		cc->round_start = true;
	}
	if (have && us >= max(cc->min_rtt / 2, 500u) && us < 10 * USEC_PER_SEC && got) {
		u32 kbs = min_t(u64, div_u64((u64)got * 1000, us), U32_MAX);

		if (!r->app_limited || kbs >= minmax_get(&cc->bw))
			minmax_running_max(&cc->bw, WGT_BW_ROUNDS, cc->round, kbs);
	}
	bw = minmax_get(&cc->bw);
	if (!bw)
		return;
	bdp = wgt_cc_bdp(cc);

	switch (cc->mode) {
	case WGT_CC_STARTUP:
		if (!cc->round_start || r->app_limited)
			break;
		if (bw >= cc->full_bw + cc->full_bw / 4) {
			cc->full_bw = bw;
			cc->full_cnt = 0;
		} else if (++cc->full_cnt >= 3) {
			cc->mode = WGT_CC_DRAIN;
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
		if (now - cc->min_rtt_at > WGT_MIN_RTT_WIN) {
			cc->mode = WGT_CC_PROBE_RTT;
			cc->probe_rtt_done = 0;
		}
		break;
	}
	case WGT_CC_PROBE_RTT:
		if (!cc->probe_rtt_done) {
			if (inflight <= bdp / 2 + WGT_CWND_MIN) {
				/* queue is empty now; whatever we measure is the new floor */
				cc->probe_rtt_done = (now + max(cc->srtt, 20000u)) | 1;
				cc->min_rtt = cc->srtt;
				cc->min_rtt_at = now;
			}
		} else if (!seq_lt(now, cc->probe_rtt_done)) {
			cc->min_rtt_at = now;
			cc->mode = WGT_CC_PROBE_BW;
			cc->cycle = 2;
			cc->cycle_at = now;
		}
		break;
	}

	switch (cc->mode) {
	case WGT_CC_STARTUP:
		gain = cwnd_gain = GAIN_HIGH;
		break;
	case WGT_CC_DRAIN:
		gain = GAIN_DRAIN;
		cwnd_gain = GAIN_HIGH;
		break;
	case WGT_CC_PROBE_RTT:
		gain = GAIN_UNIT;
		cwnd_gain = GAIN_UNIT / 2;
		break;
	default:
		gain = wgt_cycle[cc->cycle];
		cwnd_gain = 2 * GAIN_UNIT;
	}
	cc->rate = max_t(u64, (u64)bw * 1000 * gain / GAIN_UNIT, 16 * 1024);
	cc->cwnd = max_t(u64, (u64)bdp * cwnd_gain / GAIN_UNIT, WGT_CWND_MIN);
	/* ack aggregation and the peer's ack timer */
	cc->cwnd += min_t(u64, (u64)bw * 15, U32_MAX / 8);
}
