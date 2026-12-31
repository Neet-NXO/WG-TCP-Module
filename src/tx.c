// SPDX-License-Identifier: GPL-2.0
/*
 * Transmit side: encapsulation, retention for repair, retransmission,
 * FEC encoding and the paced transmit loop.
 *
 * Everything here runs under tx.lock; finished packets are collected on a
 * caller supplied list and handed to the IP layer after the lock is dropped.
 */
#include <linux/netfilter/nf_conntrack_common.h>
#include <net/ip6_checksum.h>
#include <net/ip6_route.h>
#include <net/route.h>
#include <net/tcp.h>
#include "wg_tcp.h"

#define WGT_SYNQ_MAX	256

/*
 * Accepted odds, in 1/1000, that a FEC group loses more than its parity covers
 * and needs a retransmission. Parity costs nothing while the link has room, so
 * be generous then; on a full link it competes with the data.
 */
#define WGT_FEC_MISS_IDLE	5
#define WGT_FEC_MISS_BUSY	200
/* send retransmissions twice above this loss rate, 1/1000 */
#define WGT_DUP_LOSS		10
#define WGT_CAP_MIN	512

/* ---- packet construction ---------------------------------------------------- */

static void wgt_push_tcp_ip(struct sk_buff *skb, const struct wgt_key *k, u8 flags, u32 seq, u32 ack,
			    int optlen, const void *iphdr, u16 ipid, int ttl)
{
	struct tcphdr *th;
	int len;

	if (optlen)
		skb_push(skb, optlen);	/* options were placed there by the caller */
	th = skb_push(skb, sizeof(*th));
	skb_reset_transport_header(skb);
	len = skb->len;
	memset(th, 0, sizeof(*th));
	th->source = k->lport;
	th->dest = k->rport;
	th->seq = htonl(seq);
	th->ack_seq = htonl(ack);
	th->doff = (sizeof(*th) + optlen) / 4;
	((u8 *)th)[13] = flags;
	th->window = htons((flags & 0x04) ? 0 : 0xffff);
	skb->ip_summed = CHECKSUM_PARTIAL;
	skb->csum_start = skb_transport_header(skb) - skb->head;
	skb->csum_offset = offsetof(struct tcphdr, check);
	skb->encapsulation = 0;

	if (k->family == NFPROTO_IPV4) {
		struct iphdr *iph = skb_push(skb, sizeof(*iph));

		th->check = ~tcp_v4_check(len, k->laddr.ip, k->raddr.ip, 0);
		skb_reset_network_header(skb);
		if (iphdr) {
			memcpy(iph, iphdr, sizeof(*iph));
		} else {
			memset(iph, 0, sizeof(*iph));
			iph->version = 4;
			iph->ihl = 5;
			iph->ttl = ttl;
			iph->id = htons(ipid);
			iph->saddr = k->laddr.ip;
			iph->daddr = k->raddr.ip;
		}
		iph->protocol = IPPROTO_TCP;
		iph->tot_len = htons(skb->len);
		ip_send_check(iph);
		skb->protocol = htons(ETH_P_IP);
	} else {
		struct ipv6hdr *ip6 = skb_push(skb, sizeof(*ip6));

		th->check = ~tcp_v6_check(len, &k->laddr.in6, &k->raddr.in6, 0);
		skb_reset_network_header(skb);
		if (iphdr) {
			memcpy(ip6, iphdr, sizeof(*ip6));
		} else {
			memset(ip6, 0, sizeof(*ip6));
			ip6->version = 6;
			ip6->hop_limit = ttl;
			ip6->saddr = k->laddr.in6;
			ip6->daddr = k->raddr.in6;
		}
		ip6->nexthdr = IPPROTO_TCP;
		ip6->payload_len = htons(len);
		skb->protocol = htons(ETH_P_IPV6);
	}
}

/* Room for TCP payload; headers are pushed afterwards. */
static struct sk_buff *wgt_alloc(const struct dst_entry *dst, int len)
{
	int room = LL_RESERVED_SPACE(dst->dev) + sizeof(struct ipv6hdr) + sizeof(struct tcphdr) + 40;
	struct sk_buff *skb = alloc_skb(room + len, GFP_ATOMIC);

	if (skb)
		skb_reserve(skb, room);
	return skb;
}

struct sk_buff *wgt_tcp_skb(struct net *net, const struct wgt_key *k, struct dst_entry *dst, u32 mark,
			    u8 flags, u32 seq, u32 ack, const void *opt, int optlen, const void *data, int len)
{
	struct sk_buff *skb = wgt_alloc(dst, len);

	if (!skb)
		return NULL;
	if (len)
		skb_put_data(skb, data, len);
	if (optlen)
		memcpy(skb->data - optlen, opt, optlen);
	wgt_push_tcp_ip(skb, k, flags, seq, ack, optlen, NULL, (u16)seq, 64);
	skb->mark = mark;
	skb_dst_set(skb, dst_clone(dst));
	return skb;
}

struct dst_entry *wgt_route(struct net *net, const struct wgt_key *k, u32 mark, int iif)
{
	int pass;

	/*
	 * A full-tunnel peer routes everything unmarked into the tunnel itself;
	 * answer through the interface the peer came in on in that case.
	 */
	for (pass = 0; pass < 2; pass++) {
		int oif = pass ? iif : 0;
		struct dst_entry *dst;

		if (k->family == NFPROTO_IPV4) {
			struct flowi4 fl4 = {
				.flowi4_oif = oif,
				.flowi4_mark = mark,
				.flowi4_proto = IPPROTO_TCP,
				.saddr = k->laddr.ip,
				.daddr = k->raddr.ip,
				.fl4_sport = k->lport,
				.fl4_dport = k->rport,
			};
			struct rtable *rt = ip_route_output_key(net, &fl4);

			if (IS_ERR(rt))
				continue;
			dst = &rt->dst;
		} else {
			struct flowi6 fl6 = {
				.flowi6_oif = oif,
				.flowi6_mark = mark,
				.flowi6_proto = IPPROTO_TCP,
				.saddr = k->laddr.in6,
				.daddr = k->raddr.in6,
				.fl6_sport = k->lport,
				.fl6_dport = k->rport,
			};

			dst = ip6_route_output(net, NULL, &fl6);
			if (dst->error) {
				dst_release(dst);
				continue;
			}
		}
		if (dst->dev->rtnl_link_ops && !strcmp(dst->dev->rtnl_link_ops->kind, "wireguard") && !pass) {
			dst_release(dst);
			continue;
		}
		return dst;
	}
	return NULL;
}

struct dst_entry *wgt_tx_dst(struct wgt_flow *f)
{
	struct wgt_tx *tx = &f->tx;

	if (tx->dst && tx->dst->obsolete && !dst_check(tx->dst, tx->dst_cookie)) {
		dst_release(tx->dst);
		tx->dst = NULL;
	}
	if (!tx->dst) {
		tx->dst = wgt_route(f->net, &f->key, tx->mark, 0);
		tx->dst_cookie = 0;
	}
	return tx->dst;
}

/* Learn routing and marking from WireGuard's own packets. */
static void wgt_tx_learn(struct wgt_flow *f, const struct sk_buff *skb)
{
	struct dst_entry *dst = skb_dst(skb);
	struct wgt_tx *tx = &f->tx;

	tx->mark = skb->mark;
	tx->priority = skb->priority;
	if (likely(tx->dst == dst) || !dst || !dst_hold_safe(dst))
		return;
	dst_release(tx->dst);
	tx->dst = dst;
	tx->dst_cookie = 0;
	if (f->key.family == NFPROTO_IPV6)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
		tx->dst_cookie = rt6_get_cookie(dst_rt6_info(dst));
#else
		tx->dst_cookie = rt6_get_cookie((struct rt6_info *)dst);
#endif
}

void wgt_xmit_list(struct net *net, struct sk_buff_head *q)
{
	struct sk_buff *skb;

	while ((skb = __skb_dequeue(q))) {
		/* local origin, TCP already: no reason to pass the hooks (again) */
		nf_reset_ct(skb);
		skb->ignore_df = 1;
		if (skb->protocol == htons(ETH_P_IP)) {
			memset(IPCB(skb), 0, sizeof(*IPCB(skb)));
			IPCB(skb)->flags = IPSKB_REROUTED;
		} else {
			memset(IP6CB(skb), 0, sizeof(*IP6CB(skb)));
			IP6CB(skb)->flags = IP6SKB_REROUTED;
		}
		local_bh_disable();
		dst_output(net, NULL, skb);
		local_bh_enable();
	}
}

static void wgt_seg_finish(struct wgt_flow *f, struct sk_buff *skb, u8 flags, const void *iph)
{
	struct wgt_tx *tx = &f->tx;
	u32 plen = skb->len;

	wgt_push_tcp_ip(skb, &f->key, flags, tx->snd_nxt, READ_ONCE(f->rx.rcv_nxt), 0, iph, tx->ipid++, 64);
	tx->snd_nxt += plen;
}

/* Control frames carry no tn: they are neither paced nor acknowledged. */
void wgt_tx_ctl(struct wgt_flow *f, u8 kind, const void *data, int len, struct sk_buff_head *out)
{
	struct dst_entry *dst = wgt_tx_dst(f);
	struct wgt_hdr *h;
	struct sk_buff *skb;

	if (!dst || f->state != WGT_ESTAB)
		return;
	skb = wgt_alloc(dst, WGT_HLEN + len);
	if (!skb)
		return;
	h = skb_put_zero(skb, WGT_HLEN);
	h->kt = kind;
	skb_put_data(skb, data, len);
	wgt_seg_finish(f, skb, TCPHDR_ACK | TCPHDR_PSH, NULL);
	skb->mark = f->tx.mark;
	skb->priority = f->tx.priority;
	skb_dst_set(skb, dst_clone(dst));
	__skb_queue_tail(out, skb);
}

/* ---- numbering, pacing ---------------------------------------------------------- */

static void wgt_tx_account(struct wgt_flow *f, struct wgt_hdr *h, u32 plen)
{
	struct wgt_tx *tx = &f->tx;
	struct wgt_tnrec *r = &tx->rec[tx->tn & (tx->cap - 1)];
	u32 now = tx->us, wire = wgt_wire_len(f, plen);

	if (now - tx->t_last > 10 * USEC_PER_SEC && tx->t_last)
		wgt_cc_idle(&tx->cc);
	put24(h->tn, tx->tn);
	tx->tn++;
	tx->sent += wire;
	r->t_tx = now;
	r->delivered = tx->cc.delivered;
	r->dtime = tx->cc.dtime;
	r->sent = tx->sent;
	r->atx = tx->cc.tx_acked;
	r->phase = tx->cc.mode;
	r->app_limited = tx->limited;
	tx->t_last = now;
	if (!tx->unacked) {
		tx->unacked = true;
		tx->t_unacked = now;
	}
	f->st.tx_bytes += plen;
	if (tx->cc.rate && wgt_p_pace) {
		/* an idle link earns at most a millisecond of burst */
		tx->pace_ns = max(tx->pace_ns, tx->ns - NSEC_PER_MSEC) +
			      div64_u64((u64)wire * NSEC_PER_SEC, tx->cc.rate);
	}
}

static bool wgt_can_send(const struct wgt_tx *tx, u64 now)
{
	if (!wgt_p_pace || !tx->cc.rate)
		return true;
	return now >= tx->pace_ns && tx->sent - tx->cc.sent_acked < tx->cc.cwnd;
}

/* ---- FEC encoder ------------------------------------------------------------------ */

/* How many parity packets protect k data packets at the current loss rate? */
static int wgt_fec_m(struct wgt_flow *f, int k)
{
	int mode = READ_ONCE(wgt_p_fec), i;
	struct wgt_tx *tx = &f->tx;
	u32 p = tx->cc.link_loss;

	if (mode > 1)
		return min(mode, WGT_MMAX);
	if (mode < 1 || p < 65536 / 500)
		return 0;
	if (abs((s32)(p - tx->fec_p)) > tx->fec_p / 16) {
		tx->fec_p = p;
		for (i = 1; i <= WGT_KMAX; i++) {
			tx->fec_m[0][i] = wgt_fec_parity(i, p, WGT_FEC_MISS_BUSY * 65536 / 1000);
			/* the estimate of a sparse flow is coarse: allow for some more */
			tx->fec_m[1][i] = wgt_fec_parity(i, p + p / 4 + 65536 / 200, WGT_FEC_MISS_IDLE * 65536 / 1000);
		}
	}
	return tx->fec_m[!!tx->limited][k];
}

/* Emit the parity of the current group into the parity queue. */
static void wgt_fec_close(struct wgt_flow *f)
{
	struct wgt_tx *tx = &f->tx;
	struct dst_entry *dst;
	int j, m = tx->grp_m;

	if (!tx->grp_n)
		return;
	if (tx->grp_n < tx->grp_k)
		m = min(m, wgt_fec_m(f, tx->grp_n));
	dst = wgt_tx_dst(f);
	for (j = 0; dst && j < m; j++) {
		struct sk_buff *skb = wgt_alloc(dst, WGT_HLEN + tx->grp_len);
		struct wgt_hdr *h;

		if (!skb)
			break;
		h = skb_put(skb, WGT_HLEN);
		h->kt = WGT_K_PARITY;
		h->a = j << 5 | (tx->grp_n - 1);
		put24(h->dn, tx->grp_base);
		memcpy(h->c, tx->par_hdr[j], 4);
		skb_put_data(skb, tx->par[j], tx->grp_len);
		__skb_queue_tail(&tx->parq, skb);
	}
	tx->grp_n = 0;
}

static bool wgt_fec_begin(struct wgt_flow *f, u32 dn, u32 len)
{
	struct wgt_tx *tx = &f->tx;
	int k = clamp(READ_ONCE(wgt_p_fec_k), 1, WGT_KMAX);
	int j, m = wgt_fec_m(f, k);

	if (!m)
		return false;
	while (m > WGT_MMAX && k > 4) {	/* smaller groups can take a higher share of losses */
		k -= 4;
		m = wgt_fec_m(f, k);
	}
	m = min(m, WGT_MMAX);
	if (len > tx->par_size) {
		u32 sz = max_t(u32, roundup_pow_of_two(len), 2048);

		for (j = 0; j < WGT_MMAX; j++) {
			kfree(tx->par[j]);
			tx->par[j] = NULL;
		}
		tx->par_size = 0;
		for (j = 0; j < WGT_MMAX; j++) {
			tx->par[j] = kmalloc(sz, GFP_ATOMIC);
			if (!tx->par[j])
				return false;
		}
		tx->par_size = sz;
	}
	tx->grp_base = dn;
	tx->grp_k = k;
	tx->grp_m = m;
	tx->grp_len = 0;
	memset(tx->par_hdr, 0, sizeof(tx->par_hdr));
	return true;
}

/* Returns the position in the group or WGT_NOGRP. The payload must be linear. */
static u8 wgt_fec_add(struct wgt_flow *f, u32 dn, u8 type, u16 prev, const u8 *p, u32 len)
{
	struct wgt_tx *tx = &f->tx;
	struct wgt_coded hdr = {
		.tl = htons((type - 1) << 14 | len),
		.prev = htons(prev),
	};
	u8 c[WGT_MMAX];
	int i, j;

	if (len > WGT_MAX_LEN)
		return WGT_NOGRP;
	if (tx->grp_n && len > tx->par_size)
		wgt_fec_close(f);
	if (!tx->grp_n && !wgt_fec_begin(f, dn, len))
		return WGT_NOGRP;
	i = tx->grp_n++;
	for (j = 0; j < tx->grp_m; j++) {
		c[j] = wgt_gf_coef(j, i);
		if (len > tx->grp_len)
			memset(tx->par[j] + tx->grp_len, 0, len - tx->grp_len);
		wgt_gf_muladd(tx->par_hdr[j], (u8 *)&hdr, c[j], 4);
	}
	wgt_gf_rows(tx->par, p, c, tx->grp_m, len);
	tx->grp_len = max_t(u32, tx->grp_len, len);
	tx->t_grp = tx->us;
	return i;
}

/* ---- data path --------------------------------------------------------------------- */

static void wgt_slot_free(struct wgt_tx *tx, u32 dn)
{
	struct wgt_txslot *s = &tx->slot[dn & (tx->cap - 1)];

	if (s->skb) {
		wgt_mem_add(&tx->mem, -(long)s->skb->truesize);
		consume_skb(s->skb);
		s->skb = NULL;
	}
	s->queued = false;
}

static void wgt_fill_data(const struct wgt_tx *tx, struct wgt_hdr *h, u32 dn, u8 flags, u16 prev)
{
	put24(h->dn, dn);
	h->c[0] = flags;
	h->c[1] = wgt_rtt_enc(tx->cc.srtt);
	put_unaligned_be16(prev, &h->c[2]);
}

/*
 * The receiver's GRO stops merging at PSH: leave it off where more of the same
 * size is likely to follow.
 */
static u8 wgt_psh(u32 plen)
{
	return TCPHDR_ACK | (plen < 1200 ? TCPHDR_PSH : 0);
}

/*
 * Link the packet behind the previous one of its inner flow. Small packets and
 * flows that do not care are left out: they neither wait nor make others wait.
 */
static u16 wgt_chain(struct wgt_tx *tx, const struct sk_buff *skb, u8 type, u32 dn)
{
	u32 *last = &tx->chain[(skb->hash >> 1) & (ARRAY_SIZE(tx->chain) - 1)], d;

	if (type != 4 || !READ_ONCE(wgt_p_ordered) || skb->len <= READ_ONCE(wgt_p_fastpass) ||
	    ((skb->hash & 1) && READ_ONCE(wgt_p_classify)))
		return 0;
	d = dn - *last;
	if (*last - tx->una >= dn - tx->una || d > U16_MAX)
		d = 0;		/* predecessor already arrived */
	*last = dn;
	return d;
}

/*
 * Turn WireGuard's UDP packet into one of ours, in place. Consumes the skb on
 * failure.
 */
static bool wgt_emit_data(struct wgt_flow *f, struct sk_buff *skb, u8 type)
{
	int ihl = f->key.family == NFPROTO_IPV4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr);
	int hdrs = ihl + sizeof(struct udphdr) + WGT_TYPELEN;
	struct wgt_tx *tx = &f->tx;
	struct wgt_txslot *s;
	struct wgt_hdr *h;
	u8 iph[40], pos;
	u32 dn;

	if (skb_linearize(skb) || skb_cow_head(skb, sizeof(struct tcphdr) + WGT_HLEN +
					       LL_RESERVED_SPACE(skb_dst(skb)->dev))) {
		kfree_skb(skb);
		return false;
	}
	memcpy(iph, skb->data, ihl);
	__skb_pull(skb, hdrs);

	dn = tx->dn++;
	if (tx->dn - tx->una > tx->cap - 1) {	/* window full: the oldest can no longer be repaired */
		wgt_slot_free(tx, tx->una);
		tx->una++;
	}
	if (tx->dn - tx->una > tx->cap / 2 && tx->cap < wgt_p_window && !test_and_set_bit(WGT_FL_GROW_TX, &f->flags))
		queue_work(wgt_wq, &f->work);
	s = &tx->slot[dn & (tx->cap - 1)];
	s->type = type;
	s->nretx = 0;
	s->queued = false;
	s->t_tx = tx->us;
	if (wgt_p_arq && wgt_mem_ok()) {
		s->skb = skb_clone(skb, GFP_ATOMIC);
		if (s->skb) {
			skb_dst_drop(s->skb);
			nf_reset_ct(s->skb);
			/*
			 * We only reference the payload: the headers stay private
			 * to the outgoing skb. (__skb_header_release() must not be
			 * used here, it presets the count and would lose the clone.)
			 */
			wgt_mem_add(&tx->mem, s->skb->truesize);
			s->skb->nohdr = 1;
			atomic_add(1 << SKB_DATAREF_SHIFT, &skb_shinfo(s->skb)->dataref);
		}
	}
	s->prev = wgt_chain(tx, skb, type, dn);
	pos = wgt_fec_add(f, dn, type, s->prev, skb->data, skb->len);

	h = skb_push(skb, WGT_HLEN);
	h->kt = WGT_K_DATA | type;
	h->a = pos;
	wgt_fill_data(tx, h, dn, 0, s->prev);
	wgt_tx_account(f, h, skb->len);
	wgt_seg_finish(f, skb, wgt_psh(skb->len), iph);
	f->st.tx_data++;
	if (tx->grp_n && tx->grp_n >= tx->grp_k)
		wgt_fec_close(f);
	return true;
}

static void wgt_rtx_add(struct wgt_tx *tx, u32 dn)
{
	struct wgt_txslot *s = &tx->slot[dn & (tx->cap - 1)];

	if (s->queued || !s->skb || tx->rtx_tail - tx->rtx_head >= tx->cap)
		return;
	s->queued = true;
	s->dup = false;
	tx->rtxq[tx->rtx_tail++ & (tx->cap - 1)] = dn;
}

static struct sk_buff *wgt_emit_retx(struct wgt_flow *f, u32 dn)
{
	struct wgt_tx *tx = &f->tx;
	struct wgt_txslot *s = &tx->slot[dn & (tx->cap - 1)];
	struct dst_entry *dst = wgt_tx_dst(f);
	struct sk_buff *skb;
	struct wgt_hdr *h;

	s->queued = false;
	if (!dst || !s->skb)
		return NULL;
	skb = wgt_alloc(dst, WGT_HLEN + s->skb->len);
	if (!skb)
		return NULL;
	h = skb_put(skb, WGT_HLEN);
	h->kt = WGT_K_DATA | s->type;
	h->a = WGT_NOGRP;
	wgt_fill_data(tx, h, dn, WGT_F_RETX, s->prev);
	skb_copy_bits(s->skb, 0, skb_put(skb, s->skb->len), s->skb->len);
	wgt_tx_account(f, h, skb->len);
	wgt_seg_finish(f, skb, wgt_psh(skb->len), NULL);
	skb->mark = tx->mark;
	skb->priority = tx->priority;
	skb_dst_set(skb, dst_clone(dst));
	s->t_tx = tx->us;
	s->tn = tx->tn;
	if (s->nretx < 255)
		s->nretx++;
	/* a repair that gets lost costs another round trip: send two where that is likely */
	if (!s->dup && tx->cc.link_loss > 65536 * WGT_DUP_LOSS / 1000) {
		wgt_rtx_add(tx, dn);
		s->dup = s->queued;
	} else {
		s->dup = false;
	}
	f->st.tx_retx++;
	return skb;
}

static struct sk_buff *wgt_emit_parity(struct wgt_flow *f, struct sk_buff *skb)
{
	struct wgt_tx *tx = &f->tx;
	struct dst_entry *dst = wgt_tx_dst(f);

	if (!dst) {
		kfree_skb(skb);
		return NULL;
	}
	wgt_tx_account(f, (struct wgt_hdr *)skb->data, skb->len);
	wgt_seg_finish(f, skb, wgt_psh(skb->len), NULL);
	skb->mark = tx->mark;
	skb->priority = tx->priority;
	skb_dst_set(skb, dst_clone(dst));
	f->st.tx_parity++;
	return skb;
}

/* gap between two copies, so that one burst does not take both */
#define WGT_DUP_GAP	12

static bool wgt_rtx_next(struct wgt_tx *tx, u32 *dn, bool idle)
{
	while (tx->rtx_head != tx->rtx_tail) {
		u32 d = tx->rtxq[tx->rtx_head & (tx->cap - 1)];
		struct wgt_txslot *s = &tx->slot[d & (tx->cap - 1)];

		if (d - tx->una < tx->dn - tx->una && s->queued) {
			if (s->dup && tx->tn - s->tn < WGT_DUP_GAP && !idle)
				return false;
			tx->rtx_head++;
			*dn = d;
			return true;
		}
		tx->rtx_head++;
	}
	return false;
}

/* Tail loss probe timeout: covers the peer's ack delay and some variance. */
static u32 wgt_pto(const struct wgt_tx *tx)
{
	u32 rtt = tx->cc.srtt ?: 200 * USEC_PER_MSEC;

	return (rtt + max(4 * tx->cc.rttvar, rtt / 8) + 12 * USEC_PER_MSEC) << clamp(tx->tlp_cnt - 2, 0, 5);
}

static bool wgt_tx_pending(const struct wgt_tx *tx)
{
	return tx->rtx_head != tx->rtx_tail || !skb_queue_empty(&tx->parq) || !skb_queue_empty(&tx->synq) ||
	       (tx->fq && wgt_fq_len(tx->fq));
}

static void wgt_tx_arm(struct wgt_flow *f, u64 at)
{
	struct wgt_tx *tx = &f->tx;

	if (tx->timer_at && tx->timer_at <= at)
		return;
	tx->timer_at = at;
	hrtimer_start(&tx->timer, ns_to_ktime(at), HRTIMER_MODE_ABS_SOFT);
}

/*
 * Standing queue granted to an inner flow. Flows are isolated from each other,
 * so this only delays the bulk sender that builds it, and loss based senders
 * need about a round trip of it to keep the link busy after backing off.
 */
static u32 wgt_qtarget(const struct wgt_tx *tx)
{
	return clamp(tx->cc.min_rtt, 10000u, 150000u);
}

/* Send whatever pacing and window allow, then arm the timer for the rest. */
void wgt_tx_run(struct wgt_flow *f, struct sk_buff_head *out)
{
	struct wgt_tx *tx = &f->tx;
	u64 now = tx->ns, at = 0;
	struct sk_buff *skb;
	bool more = true;
	u32 dn, us;

	if (f->state != WGT_ESTAB)
		return;
	while (more && wgt_can_send(tx, now)) {
		if (wgt_rtx_next(tx, &dn, false)) {
			skb = wgt_emit_retx(f, dn);
		} else if ((skb = __skb_dequeue(&tx->parq))) {
			skb = wgt_emit_parity(f, skb);
		} else if ((skb = __skb_dequeue(&tx->synq)) ||
			   (tx->fq && (skb = wgt_fq_dequeue(tx->fq, tx->us, wgt_qtarget(tx), &f->st.q_drop)))) {
			if (!wgt_emit_data(f, skb, WGT_CB(skb)->type))
				skb = NULL;
		} else if (wgt_rtx_next(tx, &dn, true)) {
			skb = wgt_emit_retx(f, dn);
		} else {
			/*
			 * Ran dry with room to send: until everything up to here
			 * is acknowledged, delivery rates say more about the
			 * application than about the path.
			 */
			tx->limited = tx->tn - 1;
			more = false;
		}
		if (skb)
			__skb_queue_tail(out, skb);
	}
	us = tx->us;
	if (more && wgt_tx_pending(tx)) {
		if (tx->sent - tx->cc.sent_acked < tx->cc.cwnd) {
			at = tx->pace_ns;
		} else {	/* window closed: an ack reopens it, unless those got lost too */
			u32 quiet = us - tx->t_unacked, max = max(4 * tx->cc.srtt, 500000u);

			if (quiet >= max) {
				tx->cc.sent_acked = tx->sent;
				tx->t_unacked = us;
				quiet = max;
			}
			at = now + (u64)(max - quiet) * NSEC_PER_USEC;
		}
	}
	if (tx->grp_n) {	/* close the group once the sender pauses */
		u32 idle = us - tx->t_grp, flush = READ_ONCE(wgt_p_fec_flush_us);

		if (idle >= flush) {
			wgt_fec_close(f);
			if (!skb_queue_empty(&tx->parq))
				at = now;
		} else {
			at = min_not_zero(at, now + (u64)(flush - idle) * NSEC_PER_USEC);
		}
	}
	if (tx->una != tx->dn && wgt_p_arq && tx->tlp_cnt < 10) {
		u32 idle = us - tx->t_last, pto = wgt_pto(tx);

		if (idle >= pto) {	/* no feedback: resend the newest packet to get some */
			tx->tlp_cnt++;
			f->st.tlp++;
			skb = wgt_emit_retx(f, tx->dn - 1);
			if (skb)
				__skb_queue_tail(out, skb);
			/* a lone handshake or request: everything waits for it */
			if (tx->dn - tx->una <= 4 && tx->tlp_cnt > 1) {
				skb = wgt_emit_retx(f, tx->una);
				if (skb)
					__skb_queue_tail(out, skb);
			}
			idle = 0;
			pto = wgt_pto(tx);
		}
		at = min_not_zero(at, now + (u64)(pto - idle) * NSEC_PER_USEC);
	}
	if (at)
		wgt_tx_arm(f, at);
}

static enum hrtimer_restart wgt_tx_timer(struct hrtimer *t)
{
	struct wgt_flow *f = container_of(t, struct wgt_flow, tx.timer);
	struct sk_buff_head out;

	__skb_queue_head_init(&out);
	rcu_read_lock();
	spin_lock(&f->tx.lock);
	wgt_clock(&f->tx);
	f->tx.timer_at = 0;
	wgt_tx_run(f, &out);
	spin_unlock(&f->tx.lock);
	wgt_xmit_list(f->net, &out);
	rcu_read_unlock();
	return HRTIMER_NORESTART;
}

/* WireGuard sends a packet. Netfilter verdict; the skb is still in UDP form. */
unsigned int wgt_tx(struct wgt_flow *f, struct sk_buff *skb, u8 type)
{
	struct wgt_tx *tx = &f->tx;
	struct sk_buff_head out;
	unsigned int verdict = NF_STOLEN;

	if (f->state == WGT_UDP) {
		WRITE_ONCE(f->last_tx, jiffies);
		return NF_ACCEPT;
	}
	__skb_queue_head_init(&out);
	spin_lock_bh(&tx->lock);
	wgt_clock(tx);
	f->last_tx = jiffies;
	wgt_tx_learn(f, skb);
	switch (f->state) {
	case WGT_SYN:
		if (!f->syn_tries)
			wgt_flow_connect(f, &out);
		if (f->pass_udp) {
			verdict = NF_ACCEPT;
			break;
		}
		if (skb_queue_len(&tx->synq) >= WGT_SYNQ_MAX) {
			kfree_skb(__skb_dequeue(&tx->synq));
			f->st.q_drop++;
		}
		WGT_CB(skb)->type = type;
		__skb_queue_tail(&tx->synq, skb);
		break;
	case WGT_ESTAB:
		if ((!tx->fq || !wgt_fq_len(tx->fq)) && skb_queue_empty(&tx->parq) && skb_queue_empty(&tx->synq) &&
		    tx->rtx_head == tx->rtx_tail && wgt_can_send(tx, tx->ns)) {
			if (!wgt_emit_data(f, skb, type))
				break;
			__skb_queue_tail(&out, skb);
		} else if (type != 4 || !tx->fq) {
			WGT_CB(skb)->type = type;	/* handshakes skip the queue */
			__skb_queue_tail(&tx->synq, skb);
		} else {
			WGT_CB(skb)->type = type;
			WGT_CB(skb)->enq_us = tx->us;
			f->st.q_drop += wgt_fq_enqueue(tx->fq, skb,
						       max_t(u64, div_u64(tx->cc.rate, 4), 256 * 1024));
		}
		wgt_tx_run(f, &out);
		break;
	default:
		kfree_skb(skb);
	}
	spin_unlock_bh(&tx->lock);
	if (verdict == NF_STOLEN && skb_queue_len(&out) == 1 && skb_peek(&out) == skb) {
		__skb_unlink(skb, &out);	/* common case: just continue on the normal path */
		nf_reset_ct(skb);
		return NF_ACCEPT;
	}
	wgt_xmit_list(f->net, &out);
	return verdict;
}

/* ---- acknowledgements --------------------------------------------------------------- */

void wgt_tx_ack_in(struct wgt_flow *f, const struct wgt_ack *a, unsigned int len, struct sk_buff_head *out)
{
	struct wgt_tx *tx = &f->tx;
	u32 now = tx->us, next = ntohl(a->dn_next), tn = ntohl(a->tn_max);
	int i, n = min_t(int, ntohs(a->n), (len - sizeof(*a)) / sizeof(a->r[0]));
	bool gone = false;

	tx->unacked = false;
	tx->tlp_cnt = 0;
	if (tx->tn - tn - 1 < tx->cap && !seq_lt(tn, tx->cc.tn_acked)) {
		const struct wgt_tnrec *r = &tx->rec[tn & (tx->cap - 1)];
		u32 rtt = now - r->t_tx - ntohl(a->delay_us);

		if (tn != tx->cc.tn_acked && (s32)rtt > 0)
			wgt_cc_rtt(&tx->cc, rtt, now);
		if (tx->limited && seq_lt(tx->limited, tn))
			tx->limited = 0;
		wgt_cc_ack(&tx->cc, r, tn, ntohl(a->bytes), ntohl(a->pkts), ntohl(a->rx_us),
			   tx->sent - r->sent, now);
	}
	if (next - tx->una <= tx->dn - tx->una) {
		while (tx->una != next) {
			wgt_slot_free(tx, tx->una);
			tx->una++;
		}
	}
	for (i = 0; i < n; i++) {
		u32 dn = ntohl(a->r[i].dn), cnt = min_t(u32, ntohs(a->r[i].len), tx->cap);

		for (; cnt--; dn++) {
			struct wgt_txslot *s = &tx->slot[dn & (tx->cap - 1)];

			if (dn - tx->una >= tx->dn - tx->una || !s->skb) {
				gone |= seq_lt(dn, tx->dn);
				continue;
			}
			/* a repeated request may have crossed our answer */
			if (s->nretx && now - s->t_tx < tx->cc.srtt - (tx->cc.srtt >> 3))
				continue;
			wgt_rtx_add(tx, dn);
		}
	}
	if (gone) {
		struct wgt_fwd fwd = { .dn_una = htonl(tx->una) };

		wgt_tx_ctl(f, WGT_K_FWD, &fwd, sizeof(fwd), out);
	}
	wgt_tx_run(f, out);
}

/* ---- memory ----------------------------------------------------------------------------- */

struct wgt_rings {
	struct wgt_txslot *slot;
	struct wgt_tnrec *rec;
	u32 *rtxq;
};

static void wgt_rings_free(struct wgt_rings *r)
{
	kvfree(r->slot);
	kvfree(r->rec);
	kvfree(r->rtxq);
}

static int wgt_rings_alloc(struct wgt_rings *r, u32 cap, gfp_t gfp)
{
	r->slot = kvcalloc(cap, sizeof(*r->slot), gfp);
	r->rec = kvcalloc(cap, sizeof(*r->rec), gfp);
	r->rtxq = kvcalloc(cap, sizeof(*r->rtxq), gfp);
	if (r->slot && r->rec && r->rtxq)
		return 0;
	wgt_rings_free(r);
	return -ENOMEM;
}

int wgt_tx_alloc(struct wgt_tx *tx)
{
	struct wgt_rings r;

	if (wgt_rings_alloc(&r, WGT_CAP_MIN, GFP_ATOMIC))
		return -ENOMEM;
	tx->slot = r.slot;
	tx->rec = r.rec;
	tx->rtxq = r.rtxq;
	tx->cap = WGT_CAP_MIN;
	tx->fq = wgt_fq_new(GFP_ATOMIC);
	return tx->fq ? 0 : -ENOMEM;
}

/* Process context: double the window. */
void wgt_tx_grow(struct wgt_flow *f)
{
	struct wgt_tx *tx = &f->tx;
	u32 cap = tx->cap * 2, i;
	struct wgt_rings n;

	if (cap > wgt_p_window || wgt_rings_alloc(&n, cap, GFP_KERNEL))
		return;
	spin_lock_bh(&tx->lock);
	if (f->state == WGT_ESTAB) {
		for (i = tx->una; i != tx->dn; i++)
			n.slot[i & (cap - 1)] = tx->slot[i & (tx->cap - 1)];
		for (i = tx->tn - tx->cap; i != tx->tn; i++)
			n.rec[i & (cap - 1)] = tx->rec[i & (tx->cap - 1)];
		for (i = tx->rtx_head; i != tx->rtx_tail; i++)
			n.rtxq[i & (cap - 1)] = tx->rtxq[i & (tx->cap - 1)];
		swap(tx->slot, n.slot);
		swap(tx->rec, n.rec);
		swap(tx->rtxq, n.rtxq);
		tx->cap = cap;
	}
	spin_unlock_bh(&tx->lock);
	wgt_rings_free(&n);
}

/* tx lock held; keeps synq, which has not been numbered yet */
void wgt_tx_reset(struct wgt_tx *tx)
{
	for (; tx->una != tx->dn; tx->una++)
		wgt_slot_free(tx, tx->una);
	__skb_queue_purge(&tx->parq);
	tx->rtx_head = tx->rtx_tail = 0;
	tx->dn = tx->una = tx->tn = 1;
	tx->sent = 0;
	tx->unacked = false;
	tx->tlp_cnt = 0;
	tx->grp_n = 0;
	tx->pace_ns = 0;
	tx->limited = 0;
	memset(tx->chain, 0, sizeof(tx->chain));
	wgt_cc_init(&tx->cc);
}

void wgt_tx_free(struct wgt_tx *tx)
{
	int j;

	if (tx->slot)
		wgt_tx_reset(tx);
	__skb_queue_purge(&tx->synq);
	wgt_fq_free(tx->fq);
	for (j = 0; j < WGT_MMAX; j++)
		kfree(tx->par[j]);
	kvfree(tx->slot);
	kvfree(tx->rec);
	kvfree(tx->rtxq);
	dst_release(tx->dst);
}

void wgt_tx_init(struct wgt_flow *f)
{
	struct wgt_tx *tx = &f->tx;

	spin_lock_init(&tx->lock);
	__skb_queue_head_init(&tx->synq);
	__skb_queue_head_init(&tx->parq);
	tx->ipid = get_random_u32();
	tx->tn = tx->dn = tx->una = 1;
	wgt_hrtimer_setup(&tx->timer, wgt_tx_timer, CLOCK_MONOTONIC, HRTIMER_MODE_ABS_SOFT);
	wgt_cc_init(&tx->cc);
}
