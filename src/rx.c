// SPDX-License-Identifier: GPL-2.0
/*
 * Receive side: turns segments back into WireGuard's UDP packets, detects
 * holes, rebuilds packets from parity, asks for retransmission, restores order
 * and produces the feedback the sender's path model lives on.
 *
 * Small packets (games, voice, DNS, acks) never wait behind a hole: ordering
 * matters to bulk TCP, latency to everything else, and size tells them apart.
 */
#include <linux/bitops.h>
#include <linux/if_bridge.h>
#include <linux/netdevice.h>
#include "wg_tcp.h"

#define WGT_CAP_MIN	512
#define WGT_DRAIN_BATCH	256	/* WireGuard's own queues hold 1024 */
#define WGT_DRAIN_GAP	200	/* us */

/* ---- handing packets up ------------------------------------------------------ */

typedef int (*wgt_okfn_t)(struct net *, struct sock *, struct sk_buff *);
static wgt_okfn_t wgt_okfn4, wgt_okfn6;

/*
 * Packets we have stolen re-enter at the PRE_ROUTING hook they were taken from,
 * so that conntrack and filters see them like any other. The continuation is
 * not exported; remember it when passing by (but not from a bridge's fake
 * traversal, which has its own).
 */
void wgt_learn_okfn(const struct sk_buff *skb, const struct nf_hook_state *state)
{
	wgt_okfn_t *p = state->pf == NFPROTO_IPV4 ? &wgt_okfn4 : &wgt_okfn6;

	if (unlikely(!READ_ONCE(*p)) && !netif_is_bridge_port(state->in) && !netif_is_bridge_master(state->in))
		WRITE_ONCE(*p, state->okfn);
}

static void wgt_restore_cb(struct sk_buff *skb)
{
	if (skb->protocol == htons(ETH_P_IP)) {
		memset(IPCB(skb), 0, sizeof(*IPCB(skb)));
		IPCB(skb)->iif = skb->skb_iif;
	} else {
		memset(IP6CB(skb), 0, sizeof(*IP6CB(skb)));
		IP6CB(skb)->iif = skb->skb_iif;
		IP6CB(skb)->nhoff = offsetof(struct ipv6hdr, nexthdr);
	}
}

/* RCU, BH off */
void wgt_reinject(struct net *net, struct sk_buff *skb)
{
	struct net_device *dev = dev_get_by_index_rcu(net, WGT_CB(skb)->ifindex);
	bool v4 = skb->protocol == htons(ETH_P_IP);
	wgt_okfn_t okfn = v4 ? READ_ONCE(wgt_okfn4) : READ_ONCE(wgt_okfn6);

	if (!dev) {
		kfree_skb(skb);
		return;
	}
	skb->dev = dev;
	skb->skb_iif = dev->ifindex;
	wgt_restore_cb(skb);
	if (okfn)
		NF_HOOK(v4 ? NFPROTO_IPV4 : NFPROTO_IPV6, NF_INET_PRE_ROUTING, net, NULL, skb, dev, NULL, okfn);
	else
		netif_receive_skb(skb);
}

static void wgt_fill_udp(struct udphdr *uh, const struct wgt_key *k, u32 ulen, u8 type)
{
	uh->source = k->rport;
	uh->dest = k->lport;
	uh->len = htons(ulen);
	uh->check = k->family == NFPROTO_IPV4 ? 0 : CSUM_MANGLED_0;
	*(__le32 *)(uh + 1) = cpu_to_le32(type);
}

/* In place; ihl + TCP header + shim are linear and writable. */
static void wgt_decap(const struct wgt_flow *f, struct sk_buff *skb, int ihl, int thl, u8 type)
{
	int shift = thl + WGT_HLEN - (int)sizeof(struct udphdr) - WGT_TYPELEN;

	memmove(skb->data + shift, skb->data, ihl);
	__skb_pull(skb, shift);
	skb_reset_network_header(skb);
	skb_set_transport_header(skb, ihl);
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	skb->csum_level = 0;
	wgt_fill_udp(udp_hdr(skb), &f->key, skb->len - ihl, type);
	if (f->key.family == NFPROTO_IPV4) {
		struct iphdr *iph = ip_hdr(skb);

		iph->protocol = IPPROTO_UDP;
		iph->tot_len = htons(skb->len);
		ip_send_check(iph);
	} else {
		ipv6_hdr(skb)->nexthdr = IPPROTO_UDP;
		ipv6_hdr(skb)->payload_len = htons(skb->len - ihl);
	}
}

/* A packet that never arrived, rebuilt from parity. */
static struct sk_buff *wgt_build_udp(const struct wgt_flow *f, u8 type, const u8 *data, u32 len, int ifindex)
{
	bool v4 = f->key.family == NFPROTO_IPV4;
	int ihl = v4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr);
	int hdrs = ihl + sizeof(struct udphdr) + WGT_TYPELEN;
	struct sk_buff *skb = alloc_skb(NET_SKB_PAD + ETH_HLEN + hdrs + len + 2, GFP_ATOMIC);

	if (!skb)
		return NULL;
	skb_reserve(skb, NET_SKB_PAD + ETH_HLEN + 2);
	skb_reset_mac_header(skb);
	skb_put_zero(skb, hdrs);
	skb_put_data(skb, data, len);
	skb_reset_network_header(skb);
	skb_set_transport_header(skb, ihl);
	skb->pkt_type = PACKET_HOST;
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	WGT_CB(skb)->ifindex = ifindex;
	wgt_fill_udp(udp_hdr(skb), &f->key, skb->len - ihl, type);
	if (v4) {
		struct iphdr *iph = ip_hdr(skb);

		iph->version = 4;
		iph->ihl = 5;
		iph->ttl = 64;
		iph->protocol = IPPROTO_UDP;
		iph->tot_len = htons(skb->len);
		iph->saddr = f->key.raddr.ip;
		iph->daddr = f->key.laddr.ip;
		ip_send_check(iph);
		skb->protocol = htons(ETH_P_IP);
	} else {
		struct ipv6hdr *ip6 = ipv6_hdr(skb);

		ip6->version = 6;
		ip6->hop_limit = 64;
		ip6->nexthdr = IPPROTO_UDP;
		ip6->payload_len = htons(skb->len - ihl);
		ip6->saddr = f->key.raddr.in6;
		ip6->daddr = f->key.laddr.in6;
		skb->protocol = htons(ETH_P_IPV6);
	}
	return skb;
}

/* ---- sequence space ----------------------------------------------------------------- */

static struct wgt_rxslot *wgt_slot(const struct wgt_rx *rx, u32 dn)
{
	return &rx->slot[dn & (rx->cap - 1)];
}

static void wgt_miss_add(struct wgt_rx *rx, u32 dn, u32 now)
{
	struct wgt_rxslot *s = wgt_slot(rx, dn);
	u16 i = dn & (rx->cap - 1);

	s->state = WGT_S_MISSING;
	s->skb = NULL;
	s->t_miss = now;
	s->nacks = 0;
	s->waiter = WGT_NIL;
	s->next = WGT_NIL;
	s->prev = rx->miss_tail;
	if (rx->miss_tail != WGT_NIL)
		rx->slot[rx->miss_tail].next = i;
	else
		rx->miss_head = i;
	rx->miss_tail = i;
	rx->nmiss++;
}

static void wgt_miss_del(struct wgt_rx *rx, struct wgt_rxslot *s)
{
	if (s->prev != WGT_NIL)
		rx->slot[s->prev].next = s->next;
	else
		rx->miss_head = s->next;
	if (s->next != WGT_NIL)
		rx->slot[s->next].prev = s->prev;
	else
		rx->miss_tail = s->prev;
	rx->nmiss--;
}

/*
 * WireGuard forgets counters that are 8k behind the newest one. Never let other
 * flows run so far ahead of a hole that its repair would be rejected.
 */
#define WGT_AHEAD	6000

static void wgt_held_pop(struct wgt_rx *rx, struct wgt_rxslot *s)
{
	wgt_mem_add(&rx->mem, -(long)s->skb->truesize);
	__skb_queue_tail(&rx->ready, s->skb);
	s->skb = NULL;
	s->state = WGT_S_DONE;
	rx->nheld--;
}

/* s was delivered or given up: release what waited for it, along the chain. */
static void wgt_rx_release(struct wgt_rx *rx, struct wgt_rxslot *s)
{
	while (s->waiter != WGT_NIL) {
		u16 i = s->waiter;

		s->waiter = WGT_NIL;
		s = &rx->slot[i];
		if (s->state != WGT_S_HELD || ((i - rx->next) & (rx->cap - 1)) >= WGT_AHEAD)
			break;
		wgt_held_pop(rx, s);
	}
}

/* Move the edge of the contiguous range. */
static void wgt_rx_advance(struct wgt_rx *rx)
{
	while (rx->next != rx->high) {
		struct wgt_rxslot *s = wgt_slot(rx, rx->next);

		if (s->state == WGT_S_MISSING)
			break;
		rx->next++;
		if (s->state == WGT_S_HELD) {	/* only waited because of WGT_AHEAD */
			wgt_held_pop(rx, s);
			wgt_rx_release(rx, s);
		}
	}
}

static void wgt_rx_giveup(struct wgt_flow *f, struct wgt_rxslot *s)
{
	wgt_miss_del(&f->rx, s);
	s->state = WGT_S_GAVEUP;
	f->rx.lost++;
	f->st.rx_lost++;
	wgt_rx_release(&f->rx, s);
}

/* Everything before dn is no longer worth waiting for. */
static void wgt_rx_skip_to(struct wgt_flow *f, u32 dn)
{
	struct wgt_rx *rx = &f->rx;

	while (rx->next != rx->high && seq_lt(rx->next, dn)) {
		struct wgt_rxslot *s = wgt_slot(rx, rx->next);

		if (s->state == WGT_S_MISSING)
			wgt_rx_giveup(f, s);
		wgt_rx_advance(rx);
	}
}

static u32 wgt_rtt(const struct wgt_flow *f)
{
	return f->rx.rtt ?: READ_ONCE(f->tx.cc.srtt) ?: 100 * USEC_PER_MSEC;
}

enum { WGT_V_DROP, WGT_V_HELD, WGT_V_DELIVER };
enum { WGT_SRC_WIRE, WGT_SRC_RETX, WGT_SRC_FEC };

/* Classify an arrived or rebuilt packet. HELD means the skb was consumed. */
static int wgt_rx_insert(struct wgt_flow *f, u32 dn, struct sk_buff *skb, u16 prev, int src)
{
	struct wgt_rx *rx = &f->rx;
	struct wgt_rxslot *s, *p;
	u32 now = rx->us;

	if (seq_lt(dn, rx->next)) {
		s = wgt_slot(rx, dn);
		if (rx->high - dn < rx->cap && s->state == WGT_S_GAVEUP) {
			s->state = WGT_S_DONE;	/* too late for order, still useful */
			f->st.rx_late++;
			return WGT_V_DELIVER;
		}
		f->st.rx_dup++;
		return WGT_V_DROP;
	}
	if (dn - rx->next >= rx->cap) {
		wgt_rx_skip_to(f, dn - rx->cap + 1);
		if (dn - rx->next >= rx->cap)	/* a long outage: start over from here */
			rx->next = rx->high = dn;
	}
	if (dn - rx->next > rx->cap / 2 && rx->cap < wgt_p_window && f->state == WGT_ESTAB &&
	    !test_and_set_bit(WGT_FL_GROW_RX, &f->flags))
		queue_work(wgt_wq, &f->work);

	s = wgt_slot(rx, dn);
	if (!seq_lt(dn, rx->high)) {
		while (rx->high != dn)
			wgt_miss_add(rx, rx->high++, now);
		rx->high++;
		s->waiter = WGT_NIL;
	} else {
		if (s->state != WGT_S_MISSING) {
			f->st.rx_dup++;
			return WGT_V_DROP;
		}
		wgt_miss_del(rx, s);
		if (src == WGT_SRC_WIRE) {	/* merely reordered: learn to be patient */
			u32 late = now - s->t_miss;

			late += late / 4;
			if (late > rx->reo)
				rx->reo = min(late, wgt_rtt(f) / 2);
			else
				rx->reo -= (rx->reo - late) / 32;
		}
	}
	s->skb = NULL;
	p = prev ? wgt_slot(rx, dn - prev) : NULL;
	if (((p && !seq_lt(dn - prev, rx->next) && (p->state == WGT_S_MISSING || p->state == WGT_S_HELD)) ||
	    dn - rx->next >= WGT_AHEAD) && wgt_mem_ok()) {
		s->skb = skb;
		s->state = WGT_S_HELD;
		wgt_mem_add(&rx->mem, skb->truesize);
		rx->nheld++;
		f->st.rx_held++;
		if (p)
			p->waiter = dn & (rx->cap - 1);
		return WGT_V_HELD;
	}
	s->state = WGT_S_DONE;
	if (skb_queue_empty(&rx->ready) && s->waiter == WGT_NIL) {
		wgt_rx_advance(rx);
		if (skb_queue_empty(&rx->ready))
			return WGT_V_DELIVER;	/* nothing behind it */
		__skb_queue_head(&rx->ready, skb);
		return WGT_V_HELD;
	}
	__skb_queue_tail(&rx->ready, skb);
	wgt_rx_release(rx, s);
	wgt_rx_advance(rx);
	return WGT_V_HELD;
}

/* ---- FEC decoder ---------------------------------------------------------------------- */

static void wgt_grp_clear(struct wgt_grp *g)
{
	int i;

	for (i = 0; i < WGT_KMAX; i++) {
		kfree(g->sym[i]);
		g->sym[i] = NULL;
	}
	for (i = 0; i < WGT_MMAX; i++) {
		kfree(g->par[i]);
		g->par[i] = NULL;
	}
}

static struct wgt_grp *wgt_grp_get(struct wgt_rx *rx, u32 base)
{
	struct wgt_grp *g, *victim = NULL;
	int i;

	if (!rx->grp) {
		rx->grp = kvcalloc(WGT_GRPS, sizeof(*rx->grp), GFP_ATOMIC);
		if (!rx->grp)
			return NULL;
	}
	for (i = 0; i < WGT_GRPS; i++) {
		g = &rx->grp[i];
		if (!g->used) {
			if (!victim || victim->used)
				victim = g;
			continue;
		}
		if (g->base == base)
			return g;
		/* the next group begins right behind this one: nothing is missing */
		if (!g->done && g->got && !(g->got & (g->got + 1)) && g->base + hweight32(g->got) == base) {
			g->done = true;
			wgt_grp_clear(g);
		}
		if (!victim || (victim->used && seq_lt(g->base, victim->base)))
			victim = g;
	}
	if (victim->used) {
		if (seq_lt(base, victim->base))
			return NULL;	/* older than anything we track */
		wgt_grp_clear(victim);
	}
	memset(victim, 0, sizeof(*victim));
	victim->used = true;
	victim->base = base;
	victim->t_first = rx->us;
	return victim;
}

static void wgt_grp_solve(struct wgt_flow *f, struct wgt_grp *g, int ifindex)
{
	u8 m[WGT_MMAX][WGT_MMAX], inv[WGT_MMAX][WGT_MMAX];
	u8 miss[WGT_MMAX], row[WGT_MMAX], c[WGT_MMAX], *par[WGT_MMAX];
	struct wgt_coded hdr;
	struct wgt_rx *rx = &f->rx;
	int i, j, e = 0, r = 0;
	u8 *buf;

	for (i = 0; i < g->k; i++) {
		if (g->got & BIT(i))
			continue;
		if (e == WGT_MMAX)
			return;
		miss[e++] = i;
	}
	if (!e) {
		g->done = true;
		wgt_grp_clear(g);
		return;
	}
	if (hweight16(g->pgot) < e)
		return;
	for (j = 0; r < e; j++)
		if (g->pgot & BIT(j))
			row[r++] = j;
	for (r = 0; r < e; r++)
		for (i = 0; i < e; i++)
			m[r][i] = wgt_gf_coef(row[r], miss[i]);
	buf = kmalloc(g->plen, GFP_ATOMIC);
	if (!buf || wgt_gf_invert(m, inv, e))
		goto out;

	/* strip the known packets from the parity, leaving a system in the lost ones */
	for (r = 0; r < e; r++)
		par[r] = g->par[row[r]];
	for (i = 0; i < g->k; i++) {
		if (!(g->got & BIT(i)))
			continue;
		for (r = 0; r < e; r++) {
			c[r] = wgt_gf_coef(row[r], i);
			wgt_gf_muladd(g->phdr[row[r]], (u8 *)&g->hdr[i], c[r], 4);
		}
		wgt_gf_rows(par, g->sym[i], c, e, min(g->len[i], g->plen));
	}
	for (i = 0; i < e; i++) {
		u32 dn = g->base + miss[i], len;
		struct sk_buff *skb;
		struct wgt_rxslot *s = wgt_slot(rx, dn);
		u32 lag;

		if (seq_lt(dn, rx->high) &&
		    (rx->high - dn >= rx->cap || (s->state != WGT_S_MISSING && s->state != WGT_S_GAVEUP)))
			continue;	/* a retransmission was faster */
		memset(buf, 0, g->plen);
		memset(&hdr, 0, sizeof(hdr));
		for (r = 0; r < e; r++) {
			wgt_gf_rows(&buf, par[r], &inv[i][r], 1, g->plen);
			wgt_gf_muladd((u8 *)&hdr, g->phdr[row[r]], inv[i][r], 4);
		}
		len = ntohs(hdr.tl) & WGT_MAX_LEN;
		if (len > g->plen)
			continue;
		skb = wgt_build_udp(f, (ntohs(hdr.tl) >> 14) + 1, buf, len, ifindex);
		if (!skb)
			continue;
		if (seq_lt(dn, rx->high) && s->state == WGT_S_MISSING) {
			lag = rx->us - s->t_miss;
			lag += lag / 2;
			if (lag > rx->fec_lag)
				rx->fec_lag = min(lag, wgt_rtt(f) / 2);
			else
				rx->fec_lag -= (rx->fec_lag - lag) / 16;
		}
		switch (wgt_rx_insert(f, dn, skb, ntohs(hdr.prev), WGT_SRC_FEC)) {
		case WGT_V_DELIVER:
			__skb_queue_tail(&rx->ready, skb);
			break;
		case WGT_V_DROP:
			kfree_skb(skb);
			continue;
		}
		rx->fixed++;
		f->st.rx_fixed++;
	}
out:
	kfree(buf);
	g->done = true;
	wgt_grp_clear(g);
}

static void wgt_grp_data(struct wgt_flow *f, u32 dn, u8 pos, u8 type, u16 prev, const struct sk_buff *skb, int off)
{
	struct wgt_grp *g;
	u32 len = skb->len - off;

	if (pos >= WGT_KMAX)
		return;
	g = wgt_grp_get(&f->rx, dn - pos);
	if (!g || g->done || g->got & BIT(pos))
		return;
	g->sym[pos] = kmalloc(max(len, 1u), GFP_ATOMIC);
	if (!g->sym[pos])
		return;
	skb_copy_bits(skb, off, g->sym[pos], len);
	g->len[pos] = len;
	g->hdr[pos].tl = htons((type - 1) << 14 | len);
	g->hdr[pos].prev = htons(prev);
	g->got |= BIT(pos);
	if (g->k)
		wgt_grp_solve(f, g, WGT_CB(skb)->ifindex);
}

static void wgt_grp_parity(struct wgt_flow *f, const struct wgt_hdr *h, u32 base, const struct sk_buff *skb, int off)
{
	struct wgt_grp *g;
	u32 len = skb->len - off;
	u8 row = h->a >> 5, k = (h->a & 31) + 1;

	g = wgt_grp_get(&f->rx, base);
	if (!g || g->done || g->pgot & BIT(row) || (g->k && (g->k != k || g->plen != len)))
		return;
	g->par[row] = kmalloc(max(len, 1u), GFP_ATOMIC);
	if (!g->par[row])
		return;
	skb_copy_bits(skb, off, g->par[row], len);
	memcpy(g->phdr[row], h->c, 4);
	g->k = k;
	g->plen = len;
	g->pgot |= BIT(row);
	wgt_grp_solve(f, g, WGT_CB(skb)->ifindex);
}

/* ---- feedback ------------------------------------------------------------------------------ */

static u32 wgt_reo_wait(const struct wgt_flow *f)
{
	const struct wgt_rx *rx = &f->rx;
	u32 w = max(rx->reo, 500u);

	if (rx->fec_on)
		w = max(w, rx->fec_lag);
	return w;
}

/* Collect due retransmission requests. Returns their number. */
static int wgt_collect_nacks(struct wgt_flow *f, struct wgt_range *r, u32 now)
{
	struct wgt_rx *rx = &f->rx;
	u32 wait = wgt_reo_wait(f), rtt = wgt_rtt(f), again = rtt + rtt / 8 + rx->reo + 2000;
	u32 base = rx->next, prev = 0;
	int n = 0;
	u16 i;

	if (!wgt_p_arq)
		return 0;
	for (i = rx->miss_head; i != WGT_NIL; i = rx->slot[i].next) {
		struct wgt_rxslot *s = &rx->slot[i];
		u32 dn = base + ((i - base) & (rx->cap - 1));

		if (now - s->t_miss < wait)
			break;		/* the list is ordered by age */
		if (s->nacks && now - s->t_nack < again)
			continue;
		if (n && dn == prev + 1) {
			be16_add_cpu(&r[n - 1].len, 1);
		} else {
			if (n == WGT_MAX_RANGES)
				break;
			r[n].dn = htonl(dn);
			r[n++].len = htons(1);
		}
		prev = dn;
		s->t_nack = now;
		if (s->nacks < 255)
			s->nacks++;
	}
	return n;
}

struct wgt_ackbuf {
	struct wgt_ack a;
	struct wgt_range r[WGT_MAX_RANGES];
} __packed;

/* rx lock held; takes tx lock */
static void wgt_ack_out(struct wgt_flow *f, bool force, struct sk_buff_head *out)
{
	struct wgt_rx *rx = &f->rx;
	struct wgt_ackbuf b;
	u32 now = rx->us;
	int n = wgt_collect_nacks(f, b.r, now);

	if (!n && !force)
		return;
	b.a.tn_max = htonl(rx->tn_max);
	b.a.pkts = htonl(rx->pkts);
	b.a.bytes = htonl(rx->bytes);
	b.a.rx_us = htonl(rx->t_tn_max);
	b.a.delay_us = htonl(now - rx->t_tn_max);
	b.a.dn_next = htonl(rx->next);
	b.a.fixed = htonl(rx->fixed);
	b.a.lost = htonl(rx->lost);
	b.a.reserved = 0;
	b.a.n = htons(n);
	rx->ack_pending = 0;
	spin_lock(&f->tx.lock);
	f->tx.ns = rx->ns;
	f->tx.us = rx->us;
	wgt_tx_ctl(f, WGT_K_ACK, &b, sizeof(b.a) + n * sizeof(b.r[0]), out);
	f->st.tx_ack++;
	spin_unlock(&f->tx.lock);
}

static u32 wgt_ack_tick(const struct wgt_flow *f)
{
	return clamp(wgt_rtt(f) / 8, 1000u, 10000u);
}

static u32 wgt_nack_tick(const struct wgt_flow *f)
{
	return clamp(wgt_rtt(f) / 32, 500u, 3000u);
}

static void wgt_rx_arm(struct wgt_flow *f, u32 us)
{
	struct wgt_rx *rx = &f->rx;
	u64 at = rx->ns + (u64)us * NSEC_PER_USEC;

	if (f->state != WGT_ESTAB || (rx->timer_at && rx->timer_at <= at))
		return;
	rx->timer_at = at;
	hrtimer_start(&rx->timer, ns_to_ktime(at), HRTIMER_MODE_ABS_SOFT);
}

static void wgt_rx_rearm(struct wgt_flow *f)
{
	struct wgt_rx *rx = &f->rx;

	if (!skb_queue_empty(&rx->ready))
		wgt_rx_arm(f, WGT_DRAIN_GAP);
	else if (rx->nmiss)
		wgt_rx_arm(f, wgt_nack_tick(f));
	else if (rx->ack_pending)
		wgt_rx_arm(f, wgt_ack_tick(f));
}

/* How long bulk packets wait behind a hole: room for a few repair attempts. */
static u32 wgt_hold(const struct wgt_flow *f)
{
	u32 max = READ_ONCE(wgt_p_hold_ms) * USEC_PER_MSEC;

	if (!wgt_p_arq)
		return min(wgt_reo_wait(f) + 5000, max);
	return min(wgt_reo_wait(f) + 4 * wgt_rtt(f) + 10000, max);
}

/*
 * Release in-order packets. Called with the rx lock held, which is dropped
 * while the stack runs; only one CPU at a time does this, so order survives.
 */
static void wgt_rx_drain(struct wgt_flow *f)
{
	struct wgt_rx *rx = &f->rx;
	struct sk_buff_head q;
	struct sk_buff *skb;
	int n = 0;

	if (rx->draining || skb_queue_empty(&rx->ready))
		return;
	rx->draining = true;
	__skb_queue_head_init(&q);
	while (n++ < WGT_DRAIN_BATCH && (skb = __skb_dequeue(&rx->ready)))
		__skb_queue_tail(&q, skb);
	spin_unlock(&rx->lock);
	while ((skb = __skb_dequeue(&q)))
		wgt_reinject(f->net, skb);
	spin_lock(&rx->lock);
	rx->draining = false;
}

static enum hrtimer_restart wgt_rx_timer(struct hrtimer *t)
{
	struct wgt_flow *f = container_of(t, struct wgt_flow, rx.timer);
	struct wgt_rx *rx = &f->rx;
	struct sk_buff_head out;
	u32 now;

	__skb_queue_head_init(&out);
	rcu_read_lock();
	spin_lock(&rx->lock);
	rx->timer_at = 0;
	if (f->state != WGT_ESTAB)
		goto out;
	wgt_clock(rx);
	now = rx->us;
	while (rx->miss_head != WGT_NIL && now - rx->slot[rx->miss_head].t_miss > wgt_hold(f))
		wgt_rx_giveup(f, &rx->slot[rx->miss_head]);
	wgt_rx_advance(rx);
	wgt_ack_out(f, rx->ack_pending && now - rx->t_ack >= wgt_ack_tick(f) - 100, &out);
	wgt_rx_drain(f);
	wgt_rx_rearm(f);
out:
	spin_unlock(&rx->lock);
	wgt_xmit_list(f->net, &out);
	rcu_read_unlock();
	return HRTIMER_NORESTART;
}

/* ---- segment input ----------------------------------------------------------------------------- */

static void wgt_rx_tn(struct wgt_rx *rx, const struct wgt_hdr *h, u32 wire)
{
	u32 tn = expand24(rx->tn_max, get24(h->tn)), now = rx->us;

	rx->pkts++;
	rx->bytes += wire;
	if (seq_lt(rx->tn_max, tn)) {
		rx->tn_max = tn;
		rx->t_tn_max = now;
	}
	if (!rx->ack_pending++)
		rx->t_ack = now;
}

/*
 * One TCP segment of an established flow, network header at skb->data.
 * Returns NF_ACCEPT when the skb (now UDP again) should simply continue.
 */
unsigned int wgt_rx(struct wgt_flow *f, struct sk_buff *skb, int ihl, bool may_inline)
{
	int thl, off, verdict = WGT_V_DROP;
	struct wgt_rx *rx = &f->rx;
	struct sk_buff_head out;
	struct wgt_hdr h;
	u32 plen, end, dn;
	bool ctl = false;

	if (!pskb_may_pull(skb, ihl + sizeof(struct tcphdr)))
		goto drop;
	skb_set_transport_header(skb, ihl);
	thl = tcp_hdrlen(skb);
	off = ihl + thl + WGT_HLEN;
	if (skb->len < off || skb_ensure_writable(skb, off))
		goto drop;
	memcpy(&h, skb->data + ihl + thl, WGT_HLEN);
	plen = skb->len - ihl - thl;
	end = ntohl(tcp_hdr(skb)->seq) + plen;

	__skb_queue_head_init(&out);
	WRITE_ONCE(f->last_rx, jiffies);
	spin_lock(&rx->lock);
	if (f->state != WGT_ESTAB) {
		spin_unlock(&rx->lock);
		goto drop;
	}
	wgt_clock(rx);
	if (seq_lt(rx->rcv_nxt, end))
		WRITE_ONCE(rx->rcv_nxt, end);
	f->st.rx_bytes += plen;

	if (WGT_IS_DATA(h.kt)) {
		u8 type = h.kt & 0x0f;
		u32 rtt = wgt_rtt_dec(h.c[1]);
		u16 prev = get_unaligned_be16(&h.c[2]);

		wgt_rx_tn(rx, &h, wgt_wire_len(f, plen));
		if (rtt)
			rx->rtt = rtt;
		dn = expand24(rx->high, get24(h.dn));
		f->st.rx_data++;
		if (h.c[0] & WGT_F_RETX)
			f->st.rx_retx++;
		if (h.a != WGT_NOGRP) {
			rx->fec_on = true;
			rx->t_fec = rx->us;
			wgt_grp_data(f, dn, h.a, type, prev, skb, off);
		} else if (rx->fec_on && rx->us - rx->t_fec > USEC_PER_SEC) {
			rx->fec_on = false;
		}
		wgt_decap(f, skb, ihl, thl, type);
		verdict = wgt_rx_insert(f, dn, skb, prev, h.c[0] & WGT_F_RETX ? WGT_SRC_RETX : WGT_SRC_WIRE);
		if (verdict == WGT_V_DELIVER && (!may_inline || rx->draining)) {
			__skb_queue_tail(&rx->ready, skb);
			verdict = WGT_V_HELD;
		}
	} else if (h.kt == WGT_K_PARITY) {
		wgt_rx_tn(rx, &h, wgt_wire_len(f, plen));
		f->st.rx_parity++;
		wgt_grp_parity(f, &h, expand24(rx->high, get24(h.dn)), skb, off);
	} else {
		ctl = true;
	}

	if (ctl) {
		const u8 *p;
		u32 len = skb->len - off;

		if (skb_linearize(skb)) {
			spin_unlock(&rx->lock);
			goto drop;
		}
		p = skb->data + off;
		if (h.kt == WGT_K_FWD && len >= sizeof(struct wgt_fwd)) {
			u32 una = ntohl(((const struct wgt_fwd *)p)->dn_una);

			if (seq_lt(una, rx->high))
				wgt_rx_skip_to(f, una);
		} else if (h.kt == WGT_K_HELLO && len >= sizeof(struct wgt_hello)) {
			const struct wgt_hello *hl = (const void *)p;

			if (f->peer_cid && f->peer_cid != ntohl(hl->cid)) {
				/* peer restarted and we did not notice from the numbers */
				spin_unlock(&rx->lock);
				wgt_flow_kill(f, false);
				goto drop;
			}
			spin_lock(&f->tx.lock);
			wgt_clock(&f->tx);
			wgt_hello_in(f, hl, &out);
			spin_unlock(&f->tx.lock);
		} else if (h.kt == WGT_K_ACK && len >= sizeof(struct wgt_ack)) {
			f->st.rx_ack++;
			spin_lock(&f->tx.lock);
			wgt_clock(&f->tx);
			wgt_tx_ack_in(f, (const struct wgt_ack *)p, len, &out);
			spin_unlock(&f->tx.lock);
		}
	}
	if (rx->ack_pending >= 64)
		wgt_ack_out(f, true, &out);
	/* the current packet goes first if it is delivered inline: see insert() */
	if (verdict != WGT_V_DELIVER)
		wgt_rx_drain(f);
	wgt_rx_rearm(f);
	spin_unlock(&rx->lock);
	wgt_xmit_list(f->net, &out);

	if (verdict == WGT_V_DELIVER) {
		wgt_restore_cb(skb);
		return NF_ACCEPT;
	}
	if (verdict == WGT_V_HELD)
		return NF_STOLEN;
drop:
	consume_skb(skb);
	return NF_STOLEN;
}

/* ---- memory ----------------------------------------------------------------------------------------- */

int wgt_rx_alloc(struct wgt_rx *rx)
{
	rx->slot = kvcalloc(WGT_CAP_MIN, sizeof(*rx->slot), GFP_ATOMIC);
	if (!rx->slot)
		return -ENOMEM;
	rx->cap = WGT_CAP_MIN;
	return 0;
}

void wgt_rx_grow(struct wgt_flow *f)
{
	struct wgt_rx *rx = &f->rx;
	u32 old = rx->cap, cap = old * 2, i;
	struct wgt_rxslot *n;

	if (cap > wgt_p_window)
		return;
	n = kvcalloc(cap, sizeof(*n), GFP_KERNEL);
	if (!n)
		return;
	spin_lock_bh(&rx->lock);
	if (f->state != WGT_ESTAB) {
		spin_unlock_bh(&rx->lock);
		kvfree(n);
		return;
	}
	for (i = rx->high - old; i != rx->high; i++) {
		struct wgt_rxslot *s = &rx->slot[i & (old - 1)], *d = &n[i & (cap - 1)];
		u32 base = rx->high - old;

		*d = *s;
		if (s->state != WGT_S_MISSING)
			continue;
#define WGT_MOVE(x) ((x) == WGT_NIL ? WGT_NIL : (base + (((x) - base) & (old - 1))) & (cap - 1))
		d->prev = WGT_MOVE(s->prev);
		d->next = WGT_MOVE(s->next);
	}
	i = rx->high - old;
	{
		u32 base = i;

		rx->miss_head = WGT_MOVE(rx->miss_head);
		rx->miss_tail = WGT_MOVE(rx->miss_tail);
	}
#undef WGT_MOVE
	swap(rx->slot, n);
	rx->cap = cap;
	spin_unlock_bh(&rx->lock);
	kvfree(n);
}

void wgt_rx_reset(struct wgt_rx *rx)
{
	int i;

	wgt_mem_add(&rx->mem, -rx->mem.used);
	for (i = 0; i < rx->cap; i++) {
		kfree_skb(rx->slot[i].skb);
		memset(&rx->slot[i], 0, sizeof(rx->slot[i]));
	}
	__skb_queue_purge(&rx->ready);
	if (rx->grp) {
		for (i = 0; i < WGT_GRPS; i++) {
			wgt_grp_clear(&rx->grp[i]);
			rx->grp[i].used = false;
		}
	}
	rx->tn_max = 0;
	rx->pkts = rx->bytes = 0;
	rx->next = rx->high = 1;
	rx->miss_head = rx->miss_tail = WGT_NIL;
	rx->nmiss = rx->nheld = 0;
	rx->ack_pending = 0;
	rx->reo = 0;
	rx->rtt = 0;
	rx->fec_on = false;
	rx->fec_lag = 5000;
	rx->fixed = rx->lost = 0;
}

void wgt_rx_free(struct wgt_rx *rx)
{
	if (rx->slot)
		wgt_rx_reset(rx);
	__skb_queue_purge(&rx->ready);
	kvfree(rx->slot);
	kvfree(rx->grp);
}

void wgt_rx_init(struct wgt_flow *f)
{
	struct wgt_rx *rx = &f->rx;

	spin_lock_init(&rx->lock);
	__skb_queue_head_init(&rx->ready);
	rx->next = rx->high = 1;
	rx->miss_head = rx->miss_tail = WGT_NIL;
	rx->fec_lag = 5000;
	wgt_hrtimer_setup(&rx->timer, wgt_rx_timer, CLOCK_MONOTONIC, HRTIMER_MODE_ABS_SOFT);
}
