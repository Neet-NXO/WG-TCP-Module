// SPDX-License-Identifier: GPL-2.0
/*
 * Flow table, TCP handshake emulation, maintenance timer.
 *
 * The passive side keeps no state until the peer has proven its address: the
 * SYN-ACK sequence number is a keyed cookie, as with TCP syncookies.
 */
#include <linux/jhash.h>
#include <linux/random.h>
#include <linux/siphash.h>
#include "wg_tcp.h"

struct hlist_head wgt_table[1 << WGT_HASH_BITS];
DEFINE_SPINLOCK(wgt_table_lock);
atomic_t wgt_nflows;
static u32 wgt_hash_rnd;
static siphash_key_t wgt_cookie_key;

#define WGT_MAX_FLOWS	65536

/* laddr is left out so that a roamed flow shares its predecessor's bucket */
static u32 wgt_hash(const struct wgt_key *k)
{
	u32 p = (__force u32)k->lport << 16 | (__force u32)k->rport;
	u32 h = k->family == NFPROTO_IPV4 ? (__force u32)k->raddr.ip : ipv6_addr_hash(&k->raddr.in6);

	return jhash_2words(h, p, wgt_hash_rnd) >> (32 - WGT_HASH_BITS);
}

static bool wgt_addr_eq(u8 family, const union nf_inet_addr *a, const union nf_inet_addr *b)
{
	return family == NFPROTO_IPV4 ? a->ip == b->ip : ipv6_addr_equal(&a->in6, &b->in6);
}

static bool wgt_key_eq(const struct wgt_key *a, const struct wgt_key *b, bool local)
{
	return a->family == b->family && a->lport == b->lport && a->rport == b->rport &&
	       wgt_addr_eq(a->family, &a->raddr, &b->raddr) &&
	       (!local || wgt_addr_eq(a->family, &a->laddr, &b->laddr));
}

/* RCU */
struct wgt_flow *wgt_flow_find(struct net *net, const struct wgt_key *k)
{
	struct wgt_flow *f;

	if (!atomic_read(&wgt_nflows))
		return NULL;
	hlist_for_each_entry_rcu(f, &wgt_table[wgt_hash(k)], node)
		if (f->net == net && wgt_key_eq(&f->key, k, true))
			return f;
	return NULL;
}

/* Is this peer known to speak TCP from another local address (roaming)? */
bool wgt_flow_sibling(struct net *net, const struct wgt_key *k)
{
	struct wgt_flow *f;

	hlist_for_each_entry_rcu(f, &wgt_table[wgt_hash(k)], node)
		if (f->net == net && wgt_key_eq(&f->key, k, false) && READ_ONCE(f->estab_at))
			return true;
	return false;
}

static void wgt_flow_rcu(struct rcu_head *h)
{
	kfree(container_of(h, struct wgt_flow, rcu));
}

void wgt_flow_put(struct wgt_flow *f)
{
	if (refcount_dec_and_test(&f->refs))
		call_rcu(&f->rcu, wgt_flow_rcu);
}

static void wgt_flow_kill_work(struct work_struct *w)
{
	struct wgt_flow *f = container_of(w, struct wgt_flow, kill);

	synchronize_rcu();	/* the hooks look at flows without a reference */
	cancel_work_sync(&f->work);
	timer_delete_sync(&f->maint);
	hrtimer_cancel(&f->tx.timer);
	hrtimer_cancel(&f->rx.timer);
	wgt_tx_free(&f->tx);
	wgt_rx_free(&f->rx);
	wgt_flow_put(f);
}

static void wgt_flow_unhash(struct wgt_flow *f)
{
	hlist_del_init_rcu(&f->node);
	atomic_dec(&wgt_nflows);
}

/* Any context with BH off. The flow must have been unhashed by the caller. */
static void wgt_flow_die(struct wgt_flow *f, bool rst)
{
	struct sk_buff_head out;

	__skb_queue_head_init(&out);
	spin_lock_bh(&f->rx.lock);
	spin_lock(&f->tx.lock);
	wgt_clock(&f->tx);
	if (rst && f->state == WGT_ESTAB) {
		struct dst_entry *dst = wgt_tx_dst(f);
		struct sk_buff *skb = dst ? wgt_tcp_skb(f->net, &f->key, dst, f->tx.mark, 0x14, f->tx.snd_nxt,
							f->rx.rcv_nxt, NULL, 0, NULL, 0) : NULL;

		if (skb)
			__skb_queue_tail(&out, skb);
	}
	/* nobody arms a timer or queues work for a dead flow */
	WRITE_ONCE(f->state, WGT_DEAD);
	spin_unlock(&f->tx.lock);
	spin_unlock_bh(&f->rx.lock);
	wgt_xmit_list(f->net, &out);
	queue_work(wgt_wq, &f->kill);
}

void wgt_flow_kill(struct wgt_flow *f, bool rst)
{
	bool mine;

	spin_lock_bh(&wgt_table_lock);
	mine = !hlist_unhashed(&f->node);
	if (mine)
		wgt_flow_unhash(f);
	spin_unlock_bh(&wgt_table_lock);
	if (mine)
		wgt_flow_die(f, rst);
}

void wgt_flow_kill_all(struct net *net)
{
	struct wgt_flow *f;
	int i;

	for (i = 0; i < ARRAY_SIZE(wgt_table); i++) {
again:
		spin_lock_bh(&wgt_table_lock);
		hlist_for_each_entry(f, &wgt_table[i], node) {
			if (f->net != net)
				continue;
			wgt_flow_unhash(f);
			spin_unlock_bh(&wgt_table_lock);
			/* ours alone now; only the kill work below drops the last ref */
			wgt_flow_die(f, true);
			goto again;
		}
		spin_unlock_bh(&wgt_table_lock);
	}
}

static void wgt_flow_work(struct work_struct *w)
{
	struct wgt_flow *f = container_of(w, struct wgt_flow, work);

	if (test_and_clear_bit(WGT_FL_GROW_TX, &f->flags))
		wgt_tx_grow(f);
	if (test_and_clear_bit(WGT_FL_GROW_RX, &f->flags))
		wgt_rx_grow(f);
	if (test_and_clear_bit(WGT_FL_MTU, &f->flags) && wgt_p_auto_mtu)
		wgt_clamp_mtu(READ_ONCE(f->wg), READ_ONCE(f->mss));
}

/* ---- handshake -------------------------------------------------------------- */

#define WGT_WSCALE	12

static u16 wgt_path_mss(const struct wgt_key *k, const struct dst_entry *dst)
{
	u32 mtu = dst_mtu(dst);

	return min_t(u32, mtu, 65535) - (k->family == NFPROTO_IPV6 ? 40 : 20) - 20;
}

/* mss, sackOK, wscale: what Linux sends without timestamps */
static int wgt_syn_opts(u8 *o, u16 mss)
{
	static const u8 rest[] = { 1, 1, TCPOPT_SACK_PERM, TCPOLEN_SACK_PERM,
				   1, TCPOPT_WINDOW, TCPOLEN_WINDOW, WGT_WSCALE };

	o[0] = TCPOPT_MSS;
	o[1] = TCPOLEN_MSS;
	put_unaligned_be16(mss, o + 2);
	memcpy(o + 4, rest, sizeof(rest));
	return 4 + sizeof(rest);
}

static u16 wgt_parse_mss(const struct sk_buff *skb, const struct tcphdr *th, int off)
{
	int len = th->doff * 4 - sizeof(*th), i = 0;
	u8 _o[40], *o;

	o = skb_header_pointer(skb, off + sizeof(*th), len, _o);
	while (o && i < len && o[i] != TCPOPT_EOL) {
		if (o[i] == TCPOPT_NOP) {
			i++;
			continue;
		}
		if (i + 1 >= len || o[i + 1] < 2 || i + o[i + 1] > len)
			break;
		if (o[i] == TCPOPT_MSS && o[i + 1] == TCPOLEN_MSS)
			return get_unaligned_be16(o + i + 2);
		i += o[i + 1];
	}
	return 536;
}

static u32 wgt_cookie(struct net *net, const struct wgt_key *k, u32 slot)
{
	struct {
		struct wgt_key k;
		u32 slot, ns;
	} d;

	memset(&d, 0, sizeof(d));
	d.k = *k;
	d.slot = slot;
	d.ns = net->ns.inum;	/* a forwarding namespace must not mistake it for its own */
	return siphash(&d, sizeof(d), &wgt_cookie_key);
}

static u32 wgt_cookie_slot(void)
{
	return jiffies / (64 * HZ);
}

bool wgt_cookie_ok(struct net *net, const struct wgt_key *k, u32 isn)
{
	u32 slot = wgt_cookie_slot();

	return isn == wgt_cookie(net, k, slot) || isn == wgt_cookie(net, k, slot - 1);
}

static void wgt_syn_out(struct wgt_flow *f, bool ack, struct sk_buff_head *out)
{
	struct dst_entry *dst = wgt_tx_dst(f);
	struct sk_buff *skb;
	u8 opt[40];
	int n;

	if (!dst)
		return;
	n = wgt_syn_opts(opt, wgt_path_mss(&f->key, dst));
	skb = wgt_tcp_skb(f->net, &f->key, dst, f->tx.mark, ack ? 0x12 : 0x02, f->tx.iss,
			  ack ? f->rx.rcv_nxt : 0, opt, n, NULL, 0);
	if (skb)
		__skb_queue_tail(out, skb);
}

/* tx lock held */
int wgt_flow_connect(struct wgt_flow *f, struct sk_buff_head *out)
{
	static const u16 backoff_ms[] = { 250, 500, 1000, 1000, 2000 };

	if (!f->syn_tries) {
		f->tx.iss = get_random_u32();
		f->tx.snd_nxt = f->tx.iss + 1;
	}
	f->t_syn = now_us();
	wgt_syn_out(f, false, out);
	mod_timer(&f->maint, jiffies + msecs_to_jiffies(backoff_ms[min_t(int, f->syn_tries,
							ARRAY_SIZE(backoff_ms) - 1)]) + 1);
	if (f->syn_tries < 255)
		f->syn_tries++;
	return 0;
}

static void wgt_hello_out(struct wgt_flow *f, struct sk_buff_head *out)
{
	struct wgt_hello h = {
		.version = WGT_PROTO,
		.flags = (f->hello_seen ? WGT_H_SEEN : 0) | (f->hello_acked ? 0 : WGT_H_WANT),
		.mss = htons(f->mss),
		.cid = htonl(f->cid),
		.ts = htonl(now_us()),
		.ts_echo = htonl(f->peer_ts),
	};

	f->peer_ts = 0;		/* only good while fresh */

	wgt_tx_ctl(f, WGT_K_HELLO, &h, sizeof(h), out);
}

static void wgt_set_mss(struct wgt_flow *f, u16 mss)
{
	if (mss >= f->mss)
		return;
	f->mss = mss;
	if (f->state != WGT_DEAD) {
		set_bit(WGT_FL_MTU, &f->flags);
		queue_work(wgt_wq, &f->work);
	}
}

/* Both locks held. */
void wgt_flow_established(struct wgt_flow *f, u32 rcv_nxt, struct sk_buff_head *out)
{
	struct dst_entry *dst = wgt_tx_dst(f);

	WRITE_ONCE(f->rx.rcv_nxt, rcv_nxt);
	f->tx.snd_nxt = f->tx.iss + 1;
	f->mss = 65535;
	f->hello_seen = f->hello_acked = false;
	f->hello_tries = 0;
	f->pass_udp = false;
	f->rst_at = 0;
	f->last_rx = f->last_tx = jiffies;
	WRITE_ONCE(f->estab_at, jiffies ?: 1);
	f->st.connects++;
	WRITE_ONCE(f->state, WGT_ESTAB);
	if (dst)
		wgt_set_mss(f, wgt_path_mss(&f->key, dst));
	mod_timer(&f->maint, jiffies + msecs_to_jiffies(250));
}

/* Both locks held. Forget everything tied to the old numbering. */
bool wgt_flow_reset_transport(struct wgt_flow *f)
{
	wgt_tx_reset(&f->tx);
	wgt_rx_reset(&f->rx);
	f->cid = get_random_u32();
	f->peer_cid = 0;
	return true;
}

/* tx lock held */
void wgt_hello_in(struct wgt_flow *f, const struct wgt_hello *h, struct sk_buff_head *out)
{
	u32 now = now_us();

	if (h->version != WGT_PROTO)
		pr_warn_ratelimited("peer speaks protocol version %u, expected %u\n", h->version, WGT_PROTO);
	f->peer_cid = ntohl(h->cid);
	f->peer_ts = ntohl(h->ts);
	wgt_set_mss(f, ntohs(h->mss));
	if (h->flags & WGT_H_SEEN) {
		u32 rtt = now - ntohl(h->ts_echo);

		f->hello_acked = true;
		if (h->ts_echo && rtt < 10 * USEC_PER_SEC)
			wgt_cc_rtt(&f->tx.cc, rtt, now);
	}
	f->hello_seen = true;
	if (h->flags & WGT_H_WANT)
		wgt_hello_out(f, out);
}

static void wgt_reply(struct net *net, const struct wgt_key *k, struct sk_buff *in, u8 flags, u32 seq, u32 ack,
		      bool syn)
{
	struct dst_entry *dst = wgt_route(net, k, in->mark, WGT_CB(in)->ifindex);
	struct sk_buff_head out;
	struct sk_buff *skb;
	u8 opt[40];
	int n = 0;

	if (!dst)
		return;
	if (syn)
		n = wgt_syn_opts(opt, wgt_path_mss(k, dst));
	skb = wgt_tcp_skb(net, k, dst, in->mark, flags, seq, ack, opt, n, NULL, 0);
	dst_release(dst);
	if (!skb)
		return;
	__skb_queue_head_init(&out);
	__skb_queue_tail(&out, skb);
	wgt_xmit_list(net, &out);
}

/*
 * Everything that is not an in-window segment of an established flow.
 * Returns the flow when the segment's payload should be processed now.
 */
struct wgt_flow *wgt_handshake_in(struct net *net, struct wgt_flow *f, const struct wgt_key *k,
				  struct sk_buff *skb, const struct tcphdr *th, unsigned int plen)
{
	static DEFINE_RATELIMIT_STATE(rs, HZ, 100);
	int off = skb->len - plen - th->doff * 4;
	u32 seq = ntohl(th->seq), ack = ntohl(th->ack_seq);
	struct sk_buff_head out;
	struct wgt_flow *ret = NULL;

	if (f && th->rst) {
		/*
		 * Could be a rebooted peer or something in the middle. Only
		 * believe it if the peer then stays silent (see wgt_maint()).
		 */
		if (f->state == WGT_ESTAB && abs((s32)(seq - f->rx.rcv_nxt)) < (1 << 20)) {
			f->st.resets++;
			if (!f->rst_at)
				f->rst_at = jiffies ?: 1;
			mod_timer(&f->maint, jiffies + msecs_to_jiffies(100));
		} else if (f->state == WGT_SYN && f->pass_udp && ack == f->tx.iss + 1) {
			f->syn_tries = max_t(u8, f->syn_tries, 200);	/* refused: stay on UDP */
		}
		return NULL;
	}

	if (f && f->state == WGT_SYN) {
		u16 mss = th->syn ? wgt_parse_mss(skb, th, off) : 0;

		__skb_queue_head_init(&out);
		spin_lock_bh(&f->rx.lock);
		spin_lock(&f->tx.lock);
		wgt_clock(&f->tx);
		if (f->state != WGT_SYN) {
			spin_unlock(&f->tx.lock);
			spin_unlock_bh(&f->rx.lock);
			return NULL;
		}
		if (th->syn && !th->ack) {	/* simultaneous open */
			f->rx.rcv_nxt = seq + 1;
			f->passive = true;
			wgt_syn_out(f, true, &out);
		} else if (th->ack && ack == f->tx.iss + 1 &&
			   (th->syn || (f->passive && seq - f->rx.rcv_nxt < (1 << 26)))) {
			u32 rtt = now_us() - f->t_syn;
			struct sk_buff *q;
			struct dst_entry *dst;

			wgt_flow_reset_transport(f);
			wgt_flow_established(f, th->syn ? seq + 1 : f->rx.rcv_nxt, &out);
			if (th->syn && mss)
				wgt_set_mss(f, mss);
			if (f->syn_tries == 1)
				wgt_cc_rtt(&f->tx.cc, rtt, now_us());
			dst = wgt_tx_dst(f);
			q = dst ? wgt_tcp_skb(net, k, dst, f->tx.mark, 0x10, f->tx.snd_nxt, f->rx.rcv_nxt,
					      NULL, 0, NULL, 0) : NULL;
			if (q)
				__skb_queue_tail(&out, q);
			wgt_hello_out(f, &out);
			wgt_tx_run(f, &out);
			if (plen)
				ret = f;
		}
		spin_unlock(&f->tx.lock);
		spin_unlock_bh(&f->rx.lock);
		wgt_xmit_list(net, &out);
		return ret;
	}

	if (th->syn) {
		if (!th->ack)
			wgt_reply(net, k, skb, 0x12, wgt_cookie(net, k, wgt_cookie_slot()), seq + 1, true);
		return NULL;
	}
	if (th->fin || !th->ack)
		return NULL;

	if (wgt_cookie_ok(net, k, ack - 1)) {
		if (!plen)
			return NULL;	/* data or HELLO follows and creates the flow */
		if (f)
			wgt_flow_kill(f, false);
		f = wgt_flow_new(net, k, WGT_SYN, false);
		if (!f)
			return NULL;
		__skb_queue_head_init(&out);
		spin_lock_bh(&f->rx.lock);
		spin_lock(&f->tx.lock);
		wgt_clock(&f->tx);
		if (f->state == WGT_SYN && !f->syn_tries) {
			f->passive = true;
			f->tx.iss = ack - 1;
			f->tx.mark = skb->mark;
			f->tx.dst = wgt_route(net, k, skb->mark, WGT_CB(skb)->ifindex);
			f->tx.dst_cookie = 0;
			wgt_flow_reset_transport(f);
			wgt_flow_established(f, seq, &out);
			wgt_hello_out(f, &out);
			ret = f;
		}
		spin_unlock(&f->tx.lock);
		spin_unlock_bh(&f->rx.lock);
		wgt_xmit_list(net, &out);
		return ret;
	}
	if (!f && plen && __ratelimit(&rs))
		/* we lost state (reboot, module reload): tell the peer to reconnect */
		wgt_reply(net, k, skb, 0x04, ack, 0, false);
	return NULL;
}

/* ---- maintenance --------------------------------------------------------------- */

static void wgt_maint(struct timer_list *t)
{
	struct wgt_flow *f = timer_container_of(f, t, maint);
	unsigned long now = jiffies, next = HZ;
	struct sk_buff_head out;
	bool kill = false;

	__skb_queue_head_init(&out);
	rcu_read_lock();
	spin_lock(&f->rx.lock);
	spin_lock(&f->tx.lock);
	wgt_clock(&f->tx);
	switch (f->state) {
	case WGT_SYN:
		if (time_after(now, f->last_tx + 30 * HZ)) {
			kill = true;	/* WireGuard itself gave up */
		} else if (f->pass_udp && f->syn_tries >= 6) {
			/* peer has no module; keep talking UDP, try again later */
			f->state = WGT_UDP;
			f->syn_tries = 0;
			next = 300 * HZ;
		} else {
			wgt_flow_connect(f, &out);
			next = 0;
		}
		break;
	case WGT_UDP:
		/* WireGuard rehandshakes every 2 minutes while there is traffic */
		if (time_after(now, f->last_tx + 180 * HZ)) {
			kill = true;
		} else if (f->pass_udp) {
			f->state = WGT_SYN;
			wgt_flow_connect(f, &out);
			next = 0;
		} else {
			next = 60 * HZ;
		}
		break;
	case WGT_ESTAB: {
		u32 quiet = now_us() - f->tx.t_unacked;
		bool dead = f->tx.unacked && quiet > max_t(u32, 6 * USEC_PER_SEC, 10 * f->tx.cc.srtt) &&
			    time_after(now, f->last_rx + 6 * HZ);

		if (f->rst_at) {
			if (time_after(f->last_rx, f->rst_at + msecs_to_jiffies(50)))
				f->rst_at = 0;		/* bogus, the peer is alive */
			else if (time_after(now, f->rst_at + usecs_to_jiffies(2 * f->tx.cc.srtt) +
						 msecs_to_jiffies(200)))
				dead = true;
			next = msecs_to_jiffies(100);
		}
		if (dead) {
			wgt_flow_reset_transport(f);
			f->state = WGT_SYN;
			f->passive = false;
			f->syn_tries = 0;
			f->rst_at = 0;
			if (time_before(now, f->last_tx + 10 * HZ))
				wgt_flow_connect(f, &out);
			else
				kill = true;
			next = 0;
		} else if (time_after(now, max(f->last_rx, f->last_tx) + READ_ONCE(wgt_p_idle_s) * HZ)) {
			kill = true;
		} else if (!f->hello_acked && f->hello_tries < 20) {
			f->hello_tries++;
			wgt_hello_out(f, &out);
			next = msecs_to_jiffies(250);
		}
		break;
	}
	default:
		next = 0;
	}
	if (!kill && next)
		mod_timer(&f->maint, now + next);
	spin_unlock(&f->tx.lock);
	spin_unlock(&f->rx.lock);
	wgt_xmit_list(f->net, &out);
	if (kill)
		wgt_flow_kill(f, true);
	rcu_read_unlock();
}

/* RCU, BH off. Returns an existing flow if somebody else was faster. */
struct wgt_flow *wgt_flow_new(struct net *net, const struct wgt_key *k, u8 state, bool pass_udp)
{
	struct wgt_flow *f, *o;
	struct hlist_head *b;

	if (atomic_read(&wgt_nflows) >= WGT_MAX_FLOWS)
		return NULL;
	f = kzalloc(sizeof(*f), GFP_ATOMIC);
	if (!f)
		return NULL;
	f->key = *k;
	f->net = net;
	f->state = state;
	f->pass_udp = pass_udp;
	f->cid = get_random_u32();
	f->last_tx = f->last_rx = jiffies;
	refcount_set(&f->refs, 1);
	INIT_WORK(&f->work, wgt_flow_work);
	INIT_WORK(&f->kill, wgt_flow_kill_work);
	timer_setup(&f->maint, wgt_maint, 0);
	wgt_tx_init(f);
	wgt_rx_init(f);
	if (state != WGT_UDP && (wgt_tx_alloc(&f->tx) || wgt_rx_alloc(&f->rx)))
		goto fail;

	b = &wgt_table[wgt_hash(k)];
	spin_lock_bh(&wgt_table_lock);
	hlist_for_each_entry(o, b, node) {
		if (o->net == net && wgt_key_eq(&o->key, k, true)) {
			spin_unlock_bh(&wgt_table_lock);
			wgt_tx_free(&f->tx);
			wgt_rx_free(&f->rx);
			kfree(f);
			return o;
		}
	}
	hlist_add_head_rcu(&f->node, b);
	atomic_inc(&wgt_nflows);
	spin_unlock_bh(&wgt_table_lock);
	if (state == WGT_UDP)
		mod_timer(&f->maint, jiffies + 60 * HZ);
	return f;
fail:
	wgt_tx_free(&f->tx);
	wgt_rx_free(&f->rx);
	kfree(f);
	return NULL;
}

void wgt_flow_init(void)
{
	get_random_bytes(&wgt_hash_rnd, sizeof(wgt_hash_rnd));
	get_random_bytes(&wgt_cookie_key, sizeof(wgt_cookie_key));
}
