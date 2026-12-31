// SPDX-License-Identifier: GPL-2.0
/*
 * Path model: how much the path delivers, how long it takes, and how much of
 * the loss is the link's own. Derived from BBR, with different evidence.
 *
 * Until there is proof of a bottleneck nothing is limited and the tunnel
 * behaves like plain WireGuard. Afterwards the sender is paced at the delivery
 * rate, probing for more once per cycle: UP (faster), DOWN (slower), CRUISE.
 *
 * The cycle doubles as a controlled experiment, which is what tells weak links
 * from full ones:
 *  - Packets sent during DOWN cannot overload anything. What gets lost among
 *    them is the link's own loss; it is compensated for and covered by FEC.
 *  - Loss beyond that among faster packets means we exceed a rate limit
 *    (policer, shallow buffer): the delivery rate seen meanwhile is the limit.
 *  - A queue that does not shrink while we hold back (DRAIN) belongs to
 *    somebody else. Insisting on an empty one would mean to starve next to a
 *    greedy download, so leave the competition to the inner flows, as plain
 *    WireGuard does. A path that simply got longer looks the same.
 *
 * Queues are recognised by one-way delay, on two unrelated clocks, so that
 * congestion on the way back is not mistaken for our own. Rates are measured
 * on the receiver's clock and byte counter, which makes them immune to
 * delayed, lost or compressed acks.
 */
#include "wg_tcp.h"

enum { WGT_CC_STARTUP, WGT_CC_DRAIN, WGT_CC_UP, WGT_CC_DOWN, WGT_CC_CRUISE };

#define GAIN_UNIT	256
#define GAIN_UP		320
#define GAIN_UP_MAX	512
#define GAIN_DOWN	192
#define GAIN_DRAIN	128

#define WGT_BW_ROUNDS	10
#define WGT_CRUISE_RTTS	6
#define WGT_MIN_WIN	(15 * USEC_PER_SEC)
#define WGT_CWND_MIN	(32 * 1500)
#define WGT_LOSS_CAP	(65536 * 35 / 100)
#define WGT_WINDOW	200		/* packets per loss measurement */
#define WGT_LOSS_MEM	1500		/* packets remembered by the loss averages */
#define WGT_BURST	9		/* variance of real loss, relative to independent loss */
#define WGT_RETEST	(3 * USEC_PER_SEC)

const char *wgt_cc_mode(const struct wgt_cc *cc)
{
	static const char * const n[] = { "startup", "drain", "up", "down", "cruise" };

	return n[cc->mode];
}

void wgt_cc_init(struct wgt_cc *cc)
{
	memset(cc, 0, sizeof(*cc));
	cc->cwnd = U32_MAX / 4;
	cc->gain_up = GAIN_UP;
}

/* The sender was silent for a while: what we knew may be history. */
void wgt_cc_idle(struct wgt_cc *cc)
{
	cc->mode = WGT_CC_STARTUP;
	cc->rate = 0;
	cc->cwnd = U32_MAX / 4;
	cc->gain_up = GAIN_UP;
	cc->s_ref = 0;
	cc->capped = false;
	cc->foreign = false;
	cc->queue_rounds = 0;
	cc->fast_loss = cc->link_loss;
	minmax_reset(&cc->bw, cc->round, 0);
}

/* ---- delay ---------------------------------------------------------------- */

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

static u32 wgt_cc_owd(struct wgt_cc *cc, u32 owd, u32 inflight, u32 now)
{
	u32 d = abs((s32)(owd - cc->owd_last));

	/* only a sparse flow can tell the path's jitter from its own queue */
	if (cc->owd_min.valid && d < 10 * USEC_PER_SEC && inflight < 8 * 1500)
		cc->owd_jitter += ((s32)d - (s32)cc->owd_jitter) / 16;
	cc->owd_last = owd;
	wgt_min_add(&cc->owd_min, owd, now);
	d = wgt_cc_qdelay(cc);
	if (!cc->r_samples++ || d < cc->r_low)
		cc->r_low = d;
	cc->ph_low = min(cc->ph_low, d);
	return d;
}

/* ---- loss -------------------------------------------------------------------- */

static void wgt_ewma(u32 *avg, u32 p, int up, int down)
{
	if (p > *avg)
		*avg += DIV_ROUND_UP(p - *avg, up);
	else
		*avg -= (*avg - p) / down;
}

/* average over a number of packets rather than of windows */
static void wgt_avg_loss(u32 *avg, u32 p, u32 n, u32 mem)
{
	*avg += (s32)(((s64)p - *avg) * (s32)min(n, mem) / (s32)mem);
}

/* Is p, seen in n packets, more than margin and chance make of the expected rate? */
static bool wgt_loss_excess(u32 p, u32 expect, u32 margin, u32 n)
{
	u32 sigma = int_sqrt64(div_u64((u64)max(expect, 65536u / n) * 65536 * WGT_BURST, n));

	return p > expect + margin + 3 * sigma;
}

static u32 wgt_kbs(u32 bytes, u32 us)
{
	return us ? min_t(u64, div_u64((u64)bytes * 1000, us), U32_MAX) : 0;
}

static void wgt_cc_enter(struct wgt_cc *cc, u8 mode, u32 now)
{
	if (mode == WGT_CC_UP)
		cc->bw_before = minmax_get(&cc->bw);
	cc->mode = mode;
	cc->ph_at = now;
	cc->ph_low = U32_MAX;
	cc->ph_n = 0;
	cc->foreign_known = false;
}

/*
 * A rate limit made itself felt: what came through is what it allows. Stay
 * there for a while instead of running into it every cycle.
 */
static void wgt_cc_cap(struct wgt_cc *cc, u32 kbs, u32 now)
{
	bool first = cc->mode == WGT_CC_STARTUP;

	if (first)	/* this window may include a pause; the limit is at least what we have seen */
		kbs = max3(kbs, cc->r_bw, cc->r_bw_prev);
	if (!kbs)
		return;
	minmax_reset(&cc->bw, cc->round, kbs);
	cc->capped = true;
	cc->cap_at = now;
	cc->cap_us = first ? 8 * cc->min_rtt : max(2 * USEC_PER_SEC, 32 * cc->min_rtt);
	cc->gain_up = GAIN_UP;
	cc->fast_loss = cc->link_loss;
	if (first)
		wgt_cc_enter(cc, WGT_CC_DRAIN, now);
}

static void wgt_loss_window(struct wgt_cc *cc, const struct wgt_tnrec *r, u32 n, u32 got, u32 kbs, u32 now)
{
	u32 p = got < n ? (u32)div_u64((u64)(n - got) << 16, n) : 0;
	u32 skbs = wgt_kbs(r->sent - cc->w_sent, r->t_tx - cc->w_tx), bw = minmax_get(&cc->bw);

	wgt_ewma(&cc->loss, p, 4, 16);
	if (cc->w_phase == WGT_CC_STARTUP) {
		if (n < 100)
			return;
		if (cc->s_ref && skbs > cc->s_ref + cc->s_ref / 8 &&
		    wgt_loss_excess(p, cc->link_loss, 65536 / 20, n)) {
			/* sending more only lost more */
			wgt_cc_cap(cc, kbs, now);
			return;
		}
		wgt_ewma(&cc->link_loss, p, cc->s_ref ? 4 : 1, 16);
		cc->s_ref = max(skbs, 1u);
		cc->fast_loss = cc->link_loss;
	} else if (cc->w_phase == WGT_CC_UP || cc->w_phase == WGT_CC_CRUISE) {
		if (skbs < bw - bw / 8) {	/* the application did not even try */
			wgt_avg_loss(&cc->link_loss, p, n, WGT_LOSS_MEM);
			return;
		}
		wgt_avg_loss(&cc->fast_loss, p, n, WGT_LOSS_MEM);
		if (cc->fast_loss < cc->link_loss)
			wgt_avg_loss(&cc->link_loss, cc->fast_loss, n, WGT_LOSS_MEM);
		else if (wgt_loss_excess(cc->fast_loss, cc->link_loss, 65536 / 50, WGT_LOSS_MEM))
			wgt_cc_cap(cc, kbs, now);
	} else {
		wgt_avg_loss(&cc->link_loss, p, n, WGT_LOSS_MEM / 2);
	}
}

/* Cut the packet stream into windows that were sent in the same phase. */
static void wgt_cc_loss(struct wgt_cc *cc, const struct wgt_tnrec *r, u32 tn, u32 pkts, u32 bytes, u32 rx_us, u32 now)
{
	u32 n = tn - cc->w_tn;

	if (r->phase == cc->w_phase && (n < (r->phase == WGT_CC_STARTUP ? WGT_WINDOW / 2 : WGT_WINDOW) || now - cc->w_at < cc->min_rtt / 2))
		return;
	if (r->phase != cc->w_phase && n < 20 && cc->w_phase == WGT_CC_STARTUP)
		n = 0;
	if (n)
		wgt_loss_window(cc, r, n, pkts - cc->w_pkts, wgt_kbs(bytes - cc->w_bytes, rx_us - cc->w_rx), now);
	cc->w_phase = r->phase;
	cc->w_tn = tn;
	cc->w_pkts = pkts;
	cc->w_bytes = bytes;
	cc->w_rx = rx_us;
	cc->w_tx = r->t_tx;
	cc->w_sent = r->sent;
	cc->w_at = now;
}

/* ---- state machine --------------------------------------------------------------- */

static u32 wgt_cc_bdp(const struct wgt_cc *cc)
{
	u64 bdp = (u64)minmax_get(&cc->bw) * 1000 * (cc->min_rtt ?: USEC_PER_MSEC);

	return min_t(u64, div_u64(bdp, USEC_PER_SEC), U32_MAX / 8);
}

/*
 * We send at half the rate that used to come out. If the queue is ours, every
 * packet sent dt later finds it dt / 2 shorter.
 */
enum { WGT_Q_UNKNOWN, WGT_Q_OURS, WGT_Q_FOREIGN };

static int wgt_cc_whose_queue(struct wgt_cc *cc, const struct wgt_tnrec *r, u32 qdelay)
{
	u32 dt;

	if (r->phase != WGT_CC_DRAIN || seq_lt(r->t_tx, cc->ph_at))
		return WGT_Q_UNKNOWN;
	if (!cc->ph_n++) {
		cc->ph_tx = r->t_tx;
		cc->ph_q = qdelay;
	}
	dt = r->t_tx - cc->ph_tx;
	if (cc->ph_n < 5 || dt < max(cc->min_rtt / 2, 20000u))
		return WGT_Q_UNKNOWN;
	return qdelay + dt / 5 < cc->ph_q || qdelay <= wgt_cc_thresh(cc) ? WGT_Q_OURS : WGT_Q_FOREIGN;
}

static void wgt_cc_step(struct wgt_cc *cc, const struct wgt_tnrec *r, bool round, u32 inflight, u32 us, u32 qdelay,
			u32 now)
{
	u32 el = now - cc->ph_at, rtt = max(cc->min_rtt, 1000u), bdp = wgt_cc_bdp(cc);

	switch (cc->mode) {
	case WGT_CC_STARTUP:
		if (!round)
			break;
		if (cc->r_samples < 4 || cc->r_low <= wgt_cc_thresh(cc) || !cc->r_bw) {
			cc->queue_rounds = 0;
			cc->foreign = false;
			break;
		}
		if (cc->foreign && now - cc->test_at < WGT_RETEST)
			break;
		/*
		 * Even the fastest packet of the round queued. Our doing if more
		 * goes in than comes out, and probably so if it does not go away.
		 */
		if (us > r->t_tx - r->atx + (r->t_tx - r->atx) / 4 || ++cc->queue_rounds >= 3) {
			minmax_reset(&cc->bw, cc->round, cc->r_bw);
			wgt_cc_enter(cc, WGT_CC_DRAIN, now);
		}
		break;
	case WGT_CC_DRAIN:
		if (!cc->foreign_known) {
			int q = wgt_cc_whose_queue(cc, r, qdelay);

			if (q == WGT_Q_FOREIGN) {
				wgt_cc_idle(cc);
				cc->foreign = true;
				cc->test_at = now;
				/* or the path got longer; either way this is the floor for now */
				cc->owd_min.valid = false;
				cc->rtt_min.valid = false;
				break;
			}
			cc->foreign_known = q == WGT_Q_OURS;
		}
		if ((inflight <= bdp && (cc->foreign_known || el > rtt)) || el > 2 * USEC_PER_SEC)
			wgt_cc_enter(cc, WGT_CC_CRUISE, now);
		break;
	case WGT_CC_UP:
		if ((el > rtt && inflight >= bdp / 4 * 5) || el > 3 * rtt)
			wgt_cc_enter(cc, WGT_CC_DOWN, now);
		break;
	case WGT_CC_DOWN:
		/* at least until the feedback about UP is in */
		if (el <= rtt + rtt / 8 || (inflight > bdp && el < 2 * rtt))
			break;
		if (cc->ph_low != U32_MAX && cc->ph_low > wgt_cc_thresh(cc))
			wgt_cc_enter(cc, WGT_CC_DRAIN, now);
		else if (!cc->capped && minmax_get(&cc->bw) > cc->bw_before + cc->bw_before / 8) {
			/* there was room: go on, faster */
			cc->gain_up = min_t(u32, cc->gain_up + 64, GAIN_UP_MAX);
			wgt_cc_enter(cc, WGT_CC_UP, now);
		} else {
			cc->gain_up = GAIN_UP;
			wgt_cc_enter(cc, WGT_CC_CRUISE, now);
		}
		break;
	case WGT_CC_CRUISE:
		if (cc->capped && now - cc->cap_at < cc->cap_us) {
			/* keep measuring the link's own loss */
			if (el > 16 * rtt) {
				cc->bw_before = U32_MAX / 2;
				wgt_cc_enter(cc, WGT_CC_DOWN, now);
			}
			break;
		}
		if (el > WGT_CRUISE_RTTS * rtt) {
			cc->capped = false;
			wgt_cc_enter(cc, WGT_CC_UP, now);
		}
		break;
	}
}

void wgt_cc_ack(struct wgt_cc *cc, const struct wgt_tnrec *r, u32 tn, u32 bytes, u32 pkts, u32 rx_us,
		u32 inflight, u32 now)
{
	u32 us = rx_us - r->dtime, kbs = 0, bw, bdp, gain, qdelay;
	bool round;

	cc->tn_acked = tn;
	cc->tx_acked = r->t_tx;
	cc->sent_acked = r->sent;
	cc->delivered = bytes;
	cc->dtime = rx_us;
	qdelay = wgt_cc_owd(cc, rx_us - r->t_tx, inflight, now);

	if ((r->dtime || r->delivered) && us >= max(cc->min_rtt / 2, 500u) && us < 10 * USEC_PER_SEC)
		kbs = wgt_kbs(bytes - r->delivered, us);
	cc->r_bw = max(cc->r_bw, kbs);
	/* a sender that did not try proves nothing, except that this much is possible */
	if (kbs && !cc->capped && (!r->app_limited || (cc->mode != WGT_CC_STARTUP && kbs > minmax_get(&cc->bw))))
		minmax_running_max(&cc->bw, WGT_BW_ROUNDS, cc->round, kbs);
	round = !seq_lt(r->delivered, cc->round_end);
	if (round) {
		cc->round_end = bytes;
		cc->round++;
	}
	wgt_cc_loss(cc, r, tn, pkts, bytes, rx_us, now);
	wgt_cc_step(cc, r, round, inflight, us, qdelay, now);
	if (round) {
		cc->r_samples = 0;
		cc->r_bw_prev = cc->r_bw;
		cc->r_bw = 0;
	}

	bw = minmax_get(&cc->bw);
	switch (cc->mode) {
	case WGT_CC_STARTUP:
		return;
	case WGT_CC_DRAIN:
		gain = GAIN_DRAIN;
		break;
	case WGT_CC_UP:
		gain = cc->gain_up;
		break;
	case WGT_CC_DOWN:
		gain = GAIN_DOWN;
		break;
	default:
		gain = GAIN_UNIT;
	}
	/* bw counts what arrived; to fill the link, send what it loses on top */
	cc->rate = div_u64((u64)bw * 1000 * gain * GAIN_UNIT, 65536 - min_t(u32, cc->link_loss, WGT_LOSS_CAP));
	cc->rate = max_t(u64, cc->rate, 32 * 1024);
	/* twice the pipe, plus ack aggregation and the peer's ack timer */
	bdp = wgt_cc_bdp(cc);
	cc->cwnd = max(bdp * 2, WGT_CWND_MIN) + min_t(u64, (u64)bw * 15, U32_MAX / 8);
}
