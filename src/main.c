// SPDX-License-Identifier: GPL-2.0
/*
 * Module glue: parameters, WireGuard device registry, netfilter hooks.
 *
 * Egress:  WireGuard's UDP packet is caught last in POST_ROUTING, so conntrack,
 *          NAT and the host's filter rules have only ever seen UDP.
 * Ingress: the TCP segment is turned back into that UDP packet first thing in
 *          PRE_ROUTING, for the same reason.
 */
#include <linux/etherdevice.h>
#include <linux/if_bridge.h>
#include <linux/inetdevice.h>
#include <linux/mm.h>
#include <linux/netfilter_bridge.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/ratelimit.h>
#include <linux/rtnetlink.h>
#include <net/addrconf.h>
#include <net/netns/generic.h>
#include <net/route.h>
#include <net/rtnetlink.h>
#include <net/udp.h>
#include "wg_tcp.h"

static bool wgt_p_enabled = true;
module_param_named(enabled, wgt_p_enabled, bool, 0444);
MODULE_PARM_DESC(enabled, "Initial value of the per-netns sysctl net.wg_tcp.enabled");
bool wgt_p_arq = true;
module_param_named(arq, wgt_p_arq, bool, 0644);
MODULE_PARM_DESC(arq, "Repair losses by retransmission");
bool wgt_p_ordered = true;
module_param_named(ordered, wgt_p_ordered, bool, 0644);
MODULE_PARM_DESC(ordered, "Keep the order within each inner flow while a hole is being repaired");
int wgt_p_fec = 1;
module_param_named(fec, wgt_p_fec, int, 0644);
MODULE_PARM_DESC(fec, "Forward error correction: 0 off, 1 adaptive, N>1 fixed N parity packets per group");
int wgt_p_fec_k = 32;
module_param_named(fec_k, wgt_p_fec_k, int, 0644);
MODULE_PARM_DESC(fec_k, "Data packets per FEC group (max 32)");
int wgt_p_fec_flush_us = 4000;
module_param_named(fec_flush_us, wgt_p_fec_flush_us, int, 0644);
MODULE_PARM_DESC(fec_flush_us, "Close a partial FEC group after this idle time");
bool wgt_p_pace = true;
module_param_named(pace, wgt_p_pace, bool, 0644);
MODULE_PARM_DESC(pace, "Bandwidth estimation, pacing and fair queueing in front of the bottleneck");
bool wgt_p_classify = true;
module_param_named(classify, wgt_p_classify, bool, 0644);
MODULE_PARM_DESC(classify, "Look at packets entering the tunnel: only TCP and QUIC need in-order delivery");
int wgt_p_hold_ms = 600;
module_param_named(hold_ms, wgt_p_hold_ms, int, 0644);
MODULE_PARM_DESC(hold_ms, "Upper bound for holding packets behind a hole");
int wgt_p_fastpass = 512;
module_param_named(fastpass, wgt_p_fastpass, int, 0644);
MODULE_PARM_DESC(fastpass, "Packets up to this size never wait for others");
bool wgt_p_auto_mtu = true;
module_param_named(auto_mtu, wgt_p_auto_mtu, bool, 0644);
MODULE_PARM_DESC(auto_mtu, "Lower the WireGuard interface MTU when the path needs it");
int wgt_p_idle_s = 900;
module_param_named(idle, wgt_p_idle_s, int, 0644);
MODULE_PARM_DESC(idle, "Forget a flow after this many idle seconds");
int wgt_p_window = 16384;
module_param_named(window, wgt_p_window, int, 0444);
MODULE_PARM_DESC(window, "Maximum packets kept for repair per flow and direction");
static int wgt_p_mem_mb;
module_param_named(mem_mb, wgt_p_mem_mb, int, 0444);
MODULE_PARM_DESC(mem_mb, "Limit for packets kept for repair, all flows together (default: 1/16 of RAM)");
static ushort wgt_ports[16];
static int wgt_nports;
module_param_array_named(ports, wgt_ports, ushort, &wgt_nports, 0444);
MODULE_PARM_DESC(ports, "Extra UDP ports to treat as WireGuard (userspace implementations)");

struct workqueue_struct *wgt_wq;
atomic_long_t wgt_mem;
long wgt_mem_max;
static unsigned int wgt_net_id;

struct wgt_net *wgt_pernet(struct net *net)
{
	return net_generic(net, wgt_net_id);
}

/* ---- registry of WireGuard interfaces ------------------------------------ */

struct wgt_dev {
	struct list_head list;
	struct rcu_head rcu;
	struct net_device *dev;
};

static LIST_HEAD(wgt_devs);	/* writers hold RTNL */

static bool wgt_dev_is_wg(const struct net_device *dev)
{
	const struct rtnl_link_ops *ops = dev ? dev->rtnl_link_ops : NULL;

	return ops && !strcmp(ops->kind, "wireguard");
}

static int wgt_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct wgt_dev *d;

	if (!wgt_dev_is_wg(dev))
		return NOTIFY_DONE;
	switch (event) {
	case NETDEV_REGISTER:
		list_for_each_entry(d, &wgt_devs, list)
			if (d->dev == dev)	/* moved between namespaces */
				return NOTIFY_DONE;
		d = kzalloc(sizeof(*d), GFP_KERNEL);
		if (!d)
			return NOTIFY_DONE;
		d->dev = dev;
		/* room for the longer header, saves a reallocation per packet */
		dev->needed_headroom += sizeof(struct tcphdr) + WGT_HLEN;
		list_add_rcu(&d->list, &wgt_devs);
		break;
	case NETDEV_UNREGISTER:
		list_for_each_entry(d, &wgt_devs, list) {
			if (d->dev != dev)
				continue;
			dev->needed_headroom -= sizeof(struct tcphdr) + WGT_HLEN;
			list_del_rcu(&d->list);
			kfree_rcu(d, rcu);
			break;
		}
		break;
	}
	return NOTIFY_DONE;
}

static struct notifier_block wgt_netdev_nb = { .notifier_call = wgt_netdev_event };

/*
 * WireGuard's sockets carry their wg_device, which is the interface's private
 * area, as user data. Returns that pointer as an opaque identity.
 */
void *wgt_sock_wg(const struct sock *sk)
{
	struct wgt_dev *d;
	void *ud;

	if (!sk || !sk_fullsock(sk) || sk->sk_protocol != IPPROTO_UDP || !udp_sk(sk)->encap_type)
		return NULL;
	ud = rcu_dereference_sk_user_data(sk);
	if (!ud)
		return NULL;
	list_for_each_entry_rcu(d, &wgt_devs, list)
		if (netdev_priv(d->dev) == ud)
			return ud;
	return NULL;
}

static bool wgt_port_listed(__be16 port)
{
	int i;

	for (i = 0; i < wgt_nports; i++)
		if (wgt_ports[i] == ntohs(port))
			return true;
	return false;
}

static bool wgt_port_known(const struct wgt_net *wn, __be16 port)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(wn->port); i++)
		if (READ_ONCE(wn->port[i]) == port)
			return true;
	return wgt_nports && wgt_port_listed(port);
}

/* Is a local WireGuard bound to the UDP twin of this TCP address? */
bool wgt_port_is_wg(struct net *net, const struct wgt_key *k, struct net_device *dev, void **wg)
{
	struct sock *sk = NULL;

	*wg = NULL;
	if (k->family == NFPROTO_IPV4) {
		if (inet_addr_type_dev_table(net, dev, k->laddr.ip) != RTN_LOCAL)
			return false;
#ifdef WGT_HAVE_LOOKUP4
		sk = udp4_lib_lookup(net, k->raddr.ip, k->rport, k->laddr.ip, k->lport, dev->ifindex);
#endif
	} else {
		if (!ipv6_chk_addr(net, &k->laddr.in6, NULL, 0))
			return false;
#ifdef WGT_HAVE_LOOKUP6
		sk = udp6_lib_lookup(net, &k->raddr.in6, k->rport, &k->laddr.in6, k->lport, dev->ifindex);
#endif
	}
	if (sk) {
		*wg = wgt_sock_wg(sk);
		sock_put(sk);
	}
	if (!*wg && !wgt_port_listed(k->lport))
		return false;
	if (!wgt_port_known(wgt_pernet(net), k->lport)) {
		struct wgt_net *wn = wgt_pernet(net);

		WRITE_ONCE(wn->port[wn->nport++ % ARRAY_SIZE(wn->port)], k->lport);
	}
	return true;
}

/* Process context. The interface may live in another namespace than its socket. */
void wgt_clamp_mtu(void *wg, u16 mss)
{
	int mtu = mss - (WGT_HLEN - WGT_TYPELEN) - 32;
	struct wgt_dev *d;

	if (!wg || mtu < 576)
		return;
	rtnl_lock();
	list_for_each_entry(d, &wgt_devs, list) {
		if (netdev_priv(d->dev) != wg || d->dev->mtu <= mtu)
			continue;
		netdev_info(d->dev, "wg_tcp: lowering MTU %u -> %d to fit the path\n", d->dev->mtu, mtu);
		dev_set_mtu(d->dev, mtu);
	}
	rtnl_unlock();
}

/* ---- hooks ---------------------------------------------------------------- */

/*
 * A plaintext packet is about to enter a WireGuard interface. After encryption
 * nobody can tell a video call from a download, but WireGuard carries the flow
 * hash over; its lowest bit takes the answer to the only question we have:
 * does this flow mind reordering?
 */
static void wgt_classify(struct sk_buff *skb, u8 pf)
{
	int off = pf == NFPROTO_IPV4 ? ip_hdrlen(skb) : sizeof(struct ipv6hdr);
	u8 proto = pf == NFPROTO_IPV4 ? ip_hdr(skb)->protocol : ipv6_hdr(skb)->nexthdr;
	bool unordered = proto == IPPROTO_UDP || proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6;

	if (proto == IPPROTO_UDP) {
		__be16 _p[2], *p = skb_header_pointer(skb, off, sizeof(_p), _p);

		if (p && (p[0] == htons(443) || p[1] == htons(443)))
			unordered = false;	/* QUIC reacts to reordering like TCP does */
	}
	__skb_set_sw_hash(skb, (skb_get_hash(skb) & ~1u) | unordered, true);
}

/* Returns the message type or 0. */
static u8 wgt_msg_type(u32 word, unsigned int len)
{
	switch (word) {
	case 1:
		return len == 148 ? 1 : 0;
	case 2:
		return len == 92 ? 2 : 0;
	case 3:
		return len == 64 ? 3 : 0;
	case 4:
		return len >= 32 ? 4 : 0;
	}
	return 0;
}

static unsigned int wgt_out(struct sk_buff *skb, const struct nf_hook_state *state, int ihl)
{
	struct net *net = state->net;
	struct wgt_key k = { .family = state->pf };
	struct sk_buff_head out;
	struct wgt_flow *f;
	struct {
		struct udphdr uh;
		__le32 word;
	} __packed _h, *h;
	unsigned int len;
	void *wg;
	u8 type;

	h = skb_header_pointer(skb, ihl, sizeof(_h), &_h);
	if (!h)
		return NF_ACCEPT;
	wg = wgt_sock_wg(state->sk);
	if (!wg && !wgt_port_listed(h->uh.source) && !wgt_port_listed(h->uh.dest))
		return NF_ACCEPT;
	if (!READ_ONCE(wgt_pernet(net)->enabled))
		return NF_ACCEPT;

	if (skb_is_gso(skb)) {	/* only userspace WireGuard hands us these */
		struct sk_buff *segs = skb_gso_segment(skb, 0), *next;

		if (IS_ERR_OR_NULL(segs))
			return NF_ACCEPT;
		consume_skb(skb);
		__skb_queue_head_init(&out);
		skb_list_walk_safe(segs, segs, next) {
			skb_mark_not_on_list(segs);
			if (wgt_out(segs, state, ihl) == NF_ACCEPT)
				__skb_queue_tail(&out, segs);
		}
		wgt_xmit_list(net, &out);
		return NF_STOLEN;
	}

	len = skb->len - ihl - sizeof(struct udphdr);
	type = wgt_msg_type(le32_to_cpu(h->word), len);
	if (!type)
		return NF_ACCEPT;

	if (state->pf == NFPROTO_IPV4) {
		k.laddr.ip = ip_hdr(skb)->saddr;
		k.raddr.ip = ip_hdr(skb)->daddr;
	} else {
		k.laddr.in6 = ipv6_hdr(skb)->saddr;
		k.raddr.in6 = ipv6_hdr(skb)->daddr;
	}
	k.lport = h->uh.source;
	k.rport = h->uh.dest;

	f = wgt_flow_find(net, &k);
	if (!f) {
		bool pass = false;
		u8 st = WGT_SYN;

		if (type == 2 || type == 3)
			/* answering someone who reached us over plain UDP */
			st = WGT_UDP;
		else if (type == 4 && !wgt_flow_sibling(net, &k))
			/* live session older than this module: upgrade without a gap */
			pass = true;
		f = wgt_flow_new(net, &k, st, pass);
		if (!f)
			return NF_DROP;
	}
	if (READ_ONCE(f->wg) != wg) {
		WRITE_ONCE(f->wg, wg);
		if (READ_ONCE(f->state) == WGT_ESTAB) {
			set_bit(WGT_FL_MTU, &f->flags);
			queue_work(wgt_wq, &f->work);
		}
	}
	return wgt_tx(f, skb, type);
}

static unsigned int wgt_out4(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	const struct iphdr *iph = ip_hdr(skb);

	if (wgt_dev_is_wg(state->out) && READ_ONCE(wgt_p_classify)) {
		wgt_classify(skb, NFPROTO_IPV4);
		return NF_ACCEPT;
	}
	if (iph->protocol != IPPROTO_UDP || iph->ihl != 5)
		return NF_ACCEPT;
	return wgt_out(skb, state, sizeof(*iph));
}

static unsigned int wgt_out6(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	if (wgt_dev_is_wg(state->out) && READ_ONCE(wgt_p_classify)) {
		wgt_classify(skb, NFPROTO_IPV6);
		return NF_ACCEPT;
	}
	if (ipv6_hdr(skb)->nexthdr != IPPROTO_UDP)
		return NF_ACCEPT;
	return wgt_out(skb, state, sizeof(struct ipv6hdr));
}

static bool wgt_csum_ok(struct sk_buff *skb, const struct nf_hook_state *state, int ihl)
{
	return skb_csum_unnecessary(skb) || skb->ip_summed == CHECKSUM_PARTIAL ||
	       !nf_checksum(skb, state->hook, ihl, IPPROTO_TCP, state->pf);
}

static bool wgt_looks_ours(const struct sk_buff *skb, int off)
{
	u8 _kt, *kt = skb_header_pointer(skb, off, 1, &_kt);

	return kt && (WGT_IS_DATA(*kt) || *kt == WGT_K_PARITY || *kt == WGT_K_ACK ||
		      *kt == WGT_K_HELLO || *kt == WGT_K_FWD);
}

static unsigned int wgt_in(struct sk_buff *skb, const struct nf_hook_state *state, int ihl)
{
	struct net *net = state->net;
	struct wgt_key k = { .family = state->pf };
	struct tcphdr _th, *th;
	struct sk_buff *segs, *next;
	struct wgt_flow *f;
	unsigned int plen;
	void *wg;

	if (skb->pkt_type != PACKET_HOST)
		return NF_ACCEPT;
	th = skb_header_pointer(skb, ihl, sizeof(_th), &_th);
	if (!th || th->doff < 5 || skb->len < ihl + th->doff * 4)
		return NF_ACCEPT;
	if (state->pf == NFPROTO_IPV4) {
		k.laddr.ip = ip_hdr(skb)->daddr;
		k.raddr.ip = ip_hdr(skb)->saddr;
	} else {
		k.laddr.in6 = ipv6_hdr(skb)->daddr;
		k.raddr.in6 = ipv6_hdr(skb)->saddr;
	}
	k.lport = th->dest;
	k.rport = th->source;
	plen = skb->len - ihl - th->doff * 4;

	f = wgt_flow_find(net, &k);
	if (!f || READ_ONCE(f->state) == WGT_UDP) {
		/* keep this cheap: every other TCP packet of the host comes by here */
		if ((list_empty(&wgt_devs) && !wgt_nports) || !READ_ONCE(wgt_pernet(net)->enabled))
			return NF_ACCEPT;
		if (th->syn) {
			if (th->ack || !wgt_port_is_wg(net, &k, state->in, &wg))
				return NF_ACCEPT;
		} else {
			static DEFINE_RATELIMIT_STATE(rs, HZ, 100);

			if (!th->ack || th->rst || (plen && !wgt_looks_ours(skb, ihl + th->doff * 4)))
				return NF_ACCEPT;
			if (wgt_port_known(wgt_pernet(net), k.lport)) {
				/* the peer completes a handshake, or we have lost state */
				if (!wgt_cookie_ok(net, &k, ntohl(th->ack_seq) - 1) &&
				    (!plen || !wgt_port_is_wg(net, &k, state->in, &wg)))
					return NF_ACCEPT;
			} else if (!plen || !__ratelimit(&rs) || !wgt_port_is_wg(net, &k, state->in, &wg)) {
				return NF_ACCEPT;	/* forwarded or foreign traffic */
			}
		}
	}
	if (!wgt_csum_ok(skb, state, ihl))
		return NF_DROP;
	if (skb->ip_summed != CHECKSUM_PARTIAL)
		skb->ip_summed = CHECKSUM_UNNECESSARY;
	wgt_learn_okfn(skb, state);
	WGT_CB(skb)->ifindex = state->in->ifindex;

	if (!f || READ_ONCE(f->state) != WGT_ESTAB || th->syn || th->rst || th->fin ||
	    abs((s32)(ntohl(th->seq) - READ_ONCE(f->rx.rcv_nxt))) > (1 << 26)) {
		f = wgt_handshake_in(net, f, &k, skb, th, plen);
		if (!f)
			return NF_DROP;
		/* the segment completed the handshake and may carry data */
	}
	if (!plen) {
		WRITE_ONCE(f->last_rx, jiffies);
		return NF_DROP;
	}
	if (!skb_is_gso(skb))
		return wgt_rx(f, skb, ihl, true);

	/* GRO merged consecutive segments; every one carries its own shim */
	segs = skb_gso_segment(skb, 0);
	if (IS_ERR_OR_NULL(segs))
		return NF_DROP;
	consume_skb(skb);
	skb_list_walk_safe(segs, segs, next) {
		f->st.rx_gro++;
		skb_mark_not_on_list(segs);
		segs->ip_summed = CHECKSUM_UNNECESSARY;
		WGT_CB(segs)->ifindex = state->in->ifindex;
		if (wgt_rx(f, segs, ihl, false) != NF_STOLEN)
			kfree_skb(segs);
	}
	return NF_STOLEN;
}

static unsigned int wgt_in4(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	const struct iphdr *iph = ip_hdr(skb);

	if (iph->protocol != IPPROTO_TCP)
		return NF_ACCEPT;
	if (unlikely(ip_is_fragment(iph))) {
		/* some hop fragmented us; the local stack would reassemble next anyway */
		if (skb->pkt_type != PACKET_HOST || !atomic_read(&wgt_nflows) ||
		    inet_addr_type_dev_table(state->net, state->in, iph->daddr) != RTN_LOCAL)
			return NF_ACCEPT;
		if (ip_defrag(state->net, skb, IP_DEFRAG_LOCAL_DELIVER))
			return NF_STOLEN;
		iph = ip_hdr(skb);
	}
	return wgt_in(skb, state, iph->ihl * 4);
}

static unsigned int wgt_in6(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	if (ipv6_hdr(skb)->nexthdr != IPPROTO_TCP)
		return NF_ACCEPT;
	return wgt_in(skb, state, sizeof(struct ipv6hdr));
}

static const struct nf_hook_ops wgt_hooks[] = {
	{
		.hook = wgt_out4,
		.pf = NFPROTO_IPV4,
		.hooknum = NF_INET_POST_ROUTING,
		.priority = NF_IP_PRI_LAST,
	}, {
		.hook = wgt_in4,
		.pf = NFPROTO_IPV4,
		.hooknum = NF_INET_PRE_ROUTING,
		.priority = NF_IP_PRI_FIRST,
	}, {
		.hook = wgt_out6,
		.pf = NFPROTO_IPV6,
		.hooknum = NF_INET_POST_ROUTING,
		.priority = NF_IP6_PRI_LAST,
	}, {
		.hook = wgt_in6,
		.pf = NFPROTO_IPV6,
		.hooknum = NF_INET_PRE_ROUTING,
		.priority = NF_IP6_PRI_FIRST,
	},
};

/* ---- namespaces and init ---------------------------------------------------- */

static int wgt_sysctl_enabled(
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
			      const struct ctl_table *t,
#else
			      struct ctl_table *t,
#endif
			      int write, void *buf, size_t *len, loff_t *pos)
{
	int ret = proc_dointvec(t, write, buf, len, pos);

	if (!ret && write && !*(int *)t->data)
		wgt_flow_kill_all(t->extra1);
	return ret;
}

static int __net_init wgt_net_init(struct net *net)
{
	struct wgt_net *wn = wgt_pernet(net);
	struct ctl_table *t;
	int err;

	wn->enabled = wgt_p_enabled;
	t = kcalloc(2, sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	t[0] = (struct ctl_table) {
		.procname = "enabled",
		.data = &wn->enabled,
		.maxlen = sizeof(int),
		.mode = 0644,
		.proc_handler = wgt_sysctl_enabled,
		.extra1 = net,
	};
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	wn->ctl = register_net_sysctl_sz(net, "net/wg_tcp", t, 1);
#else
	wn->ctl = register_net_sysctl(net, "net/wg_tcp", t);
#endif
	if (!wn->ctl) {
		kfree(t);
		return -ENOMEM;
	}
	err = wgt_proc_init(net);
	if (err)
		goto err_ctl;
	err = nf_register_net_hooks(net, wgt_hooks, ARRAY_SIZE(wgt_hooks));
	if (err)
		goto err_proc;
	return 0;
err_proc:
	wgt_proc_exit(net);
err_ctl:
	unregister_net_sysctl_table(wn->ctl);
	kfree(t);
	return err;
}

static void __net_exit wgt_net_exit(struct net *net)
{
	struct wgt_net *wn = wgt_pernet(net);
	const struct ctl_table *t = wn->ctl->ctl_table_arg;

	nf_unregister_net_hooks(net, wgt_hooks, ARRAY_SIZE(wgt_hooks));
	unregister_net_sysctl_table(wn->ctl);
	kfree(t);
	wgt_proc_exit(net);
	synchronize_net();
	wgt_flow_kill_all(net);
	flush_workqueue(wgt_wq);
}

static struct pernet_operations wgt_net_ops = {
	.init = wgt_net_init,
	.exit = wgt_net_exit,
	.id = &wgt_net_id,
	.size = sizeof(struct wgt_net),
};

static int __init wgt_init(void)
{
	int err;

	wgt_p_window = roundup_pow_of_two(clamp(wgt_p_window, 1024, 32768));
	wgt_mem_max = wgt_p_mem_mb > 0 ? (long)wgt_p_mem_mb << 20 :
		      max_t(long, totalram_pages() / 16 * PAGE_SIZE, 16l << 20);
	wgt_gf_init();
	err = wgt_gf_selftest();
	if (err) {
		pr_err("FEC self test failed\n");
		return err;
	}
	wgt_flow_init();
	wgt_wq = alloc_workqueue("wg_tcp", WQ_UNBOUND, 0);
	if (!wgt_wq)
		return -ENOMEM;
	err = register_netdevice_notifier(&wgt_netdev_nb);
	if (err)
		goto err_wq;
	err = register_pernet_subsys(&wgt_net_ops);
	if (err)
		goto err_nb;
	pr_info("version " WGT_VERSION " loaded\n");
	return 0;
err_nb:
	unregister_netdevice_notifier(&wgt_netdev_nb);
err_wq:
	destroy_workqueue(wgt_wq);
	return err;
}

static void __exit wgt_exit(void)
{
	unregister_pernet_subsys(&wgt_net_ops);
	unregister_netdevice_notifier(&wgt_netdev_nb);
	destroy_workqueue(wgt_wq);
	rcu_barrier();
}

module_init(wgt_init);
module_exit(wgt_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("WireGuard over a TCP-shaped transport with loss repair");
MODULE_VERSION(WGT_VERSION);
MODULE_SOFTDEP("pre: udp_tunnel");
