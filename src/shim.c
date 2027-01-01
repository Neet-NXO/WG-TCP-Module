// SPDX-License-Identifier: GPL-2.0
/*
 * What Rust cannot do by itself: kernel macros and inline functions, and the
 * registration of hooks, parameters, sysctl and proc files. No protocol logic
 * in here; that lives in core/src. The functions called k_*() are declared on
 * the other side in core/src/sys.rs, those called wgt_rs_*() in entry.rs.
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
#include <linux/module.h>
#include <linux/netfilter_bridge.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/proc_fs.h>
#include <linux/random.h>
#include <linux/ratelimit.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/seq_file_net.h>
#include <linux/siphash.h>
#include <net/addrconf.h>
#include <net/ip6_checksum.h>
#include <net/ip6_route.h>
#include <net/netns/generic.h>
#include <net/route.h>
#include <net/rtnetlink.h>
#include <net/tcp.h>
#include <net/udp.h>
#include "shim.h"

#if defined(CONFIG_X86) && !defined(CONFIG_UML)
#include <asm/fpu/api.h>
#define WGT_X86_SIMD 1
#endif

/* ---- parameters ------------------------------------------------------------- */

static bool wgt_p_enabled = true;
module_param_named(enabled, wgt_p_enabled, bool, 0444);
MODULE_PARM_DESC(enabled, "Initial value of the per-netns sysctl net.wg_tcp.enabled");

struct wgt_params wgt_params = {
	.arq = 1,
	.ordered = 1,
	.fec = 1,
	.pace = 1,
	.classify = 1,
	.hold_ms = 600,
	.fastpass = 512,
	.auto_mtu = 1,
	.idle = 900,
	.window = 131072,
	.gso = 1,
	.aggressive = 1,
};
#define WGT_PARAM(name, mode, desc) \
	module_param_named(name, wgt_params.name, uint, mode); \
	MODULE_PARM_DESC(name, desc)
WGT_PARAM(arq, 0644, "Repair losses by retransmission");
WGT_PARAM(ordered, 0644, "Keep the order within each inner flow while a hole is being repaired");
WGT_PARAM(fec, 0644, "Forward error correction: 0 off, 1 adaptive, N>1 fixed N parity packets per group");
WGT_PARAM(pace, 0644, "Congestion control, pacing and fair queueing in front of the bottleneck");
WGT_PARAM(classify, 0644, "Look at packets entering the tunnel: only TCP and QUIC need in-order delivery");
WGT_PARAM(hold_ms, 0644, "Upper bound for holding packets behind a hole");
WGT_PARAM(fastpass, 0644, "Packets up to this size never wait for others");
WGT_PARAM(auto_mtu, 0644, "Lower the WireGuard interface MTU when the path needs it");
WGT_PARAM(idle, 0644, "Forget a flow after this many idle seconds");
WGT_PARAM(window, 0444, "Maximum packets kept for repair per flow and direction");
WGT_PARAM(aggressive, 0644, "Push competing traffic on the same link aside (0: share with it)");
WGT_PARAM(gso, 0644, "Pass bursts to the network card as one large packet");

static int wgt_p_mem_mb;
module_param_named(mem_mb, wgt_p_mem_mb, int, 0444);
MODULE_PARM_DESC(mem_mb, "Limit for packets kept for repair, all flows together (default: 1/16 of RAM)");
static ushort wgt_ports[16];
static int wgt_nports;
module_param_array_named(ports, wgt_ports, ushort, &wgt_nports, 0444);
MODULE_PARM_DESC(ports, "Extra UDP ports to treat as WireGuard (userspace implementations)");

s64 wgt_mem_max;

static struct workqueue_struct *wgt_wq;
static siphash_key_t wgt_sipkey;

struct wgt_net {
	int enabled;
	struct ctl_table_header *ctl;
	__be16 port[8];		/* WireGuard ports seen here */
	unsigned int nport;
};

static unsigned int wgt_net_id;

static struct wgt_net *wgt_pernet(struct net *net)
{
	return net_generic(net, wgt_net_id);
}

/* ---- registry of WireGuard interfaces --------------------------------------- */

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
		dev->needed_headroom += WGT_EXTRA;
		list_add_rcu(&d->list, &wgt_devs);
		break;
	case NETDEV_UNREGISTER:
		list_for_each_entry(d, &wgt_devs, list) {
			if (d->dev != dev)
				continue;
			dev->needed_headroom -= WGT_EXTRA;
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
static void *wgt_sock_wg(const struct sock *sk)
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

int k_any_wg(void)
{
	return !list_empty(&wgt_devs) || wgt_nports;
}

int k_port_known(struct net *net, __be16 port)
{
	const struct wgt_net *wn = wgt_pernet(net);
	int i;

	for (i = 0; i < ARRAY_SIZE(wn->port); i++)
		if (READ_ONCE(wn->port[i]) == port)
			return 1;
	return wgt_nports && wgt_port_listed(port);
}

int k_port_is_wg(struct net *net, const struct wgt_key *k, int ifindex)
{
	struct net_device *dev = dev_get_by_index_rcu(net, ifindex);
	struct wgt_net *wn = wgt_pernet(net);
	struct sock *sk = NULL;
	bool wg = false;

	if (!dev)
		return 0;
	if (k->family == 4) {
		if (inet_addr_type_dev_table(net, dev, k->laddr.ip) != RTN_LOCAL)
			return 0;
#ifdef WGT_HAVE_LOOKUP4
		sk = udp4_lib_lookup(net, k->raddr.ip, k->rport, k->laddr.ip, k->lport, ifindex);
#endif
	} else {
		if (!ipv6_chk_addr(net, &k->laddr.in6, NULL, 0))
			return 0;
#ifdef WGT_HAVE_LOOKUP6
		sk = udp6_lib_lookup(net, &k->raddr.in6, k->rport, &k->laddr.in6, k->lport, ifindex);
#endif
	}
	if (sk) {
		wg = wgt_sock_wg(sk);
		sock_put(sk);
	}
	if (!wg && !wgt_port_listed(k->lport))
		return 0;
	if (!k_port_known(net, k->lport))
		WRITE_ONCE(wn->port[wn->nport++ % ARRAY_SIZE(wn->port)], k->lport);
	return 1;
}

/* Process context. The interface may live in another namespace than its socket. */
void k_clamp_mtu(void *wg, u32 mss)
{
	int mtu = (int)mss - (WGT_EXTRA - (int)sizeof(struct tcphdr) - 4) - 32;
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

/* ---- odds and ends ------------------------------------------------------------- */

const struct wgt_layout wgt_layout = {
	.next = offsetof(struct sk_buff, next),
	.len = offsetof(struct sk_buff, len),
	.data_len = offsetof(struct sk_buff, data_len),
	.data = offsetof(struct sk_buff, data),
	.head = offsetof(struct sk_buff, head),
	.cb = offsetof(struct sk_buff, cb),
	.hash = offsetof(struct sk_buff, hash),
	.truesize = offsetof(struct sk_buff, truesize),
	.mark = offsetof(struct sk_buff, mark),
	.priority = offsetof(struct sk_buff, priority),
	.dst = offsetof(struct sk_buff, _skb_refdst),
};

void k_panic(u32 line)
{
	pr_emerg("internal error at line %u of the Rust core\n", line);
	BUG();
}

void *k_zalloc(size_t n, int sleep)
{
	return sleep ? kvzalloc(n, GFP_KERNEL) : kzalloc(n, GFP_ATOMIC | __GFP_NOWARN);
}

void *k_alloc(size_t n)
{
	return kmalloc(n, GFP_ATOMIC | __GFP_NOWARN);
}

void k_free(void *p)
{
	kvfree(p);
}

u64 k_ktime(void)
{
	return ktime_get_ns();
}

u32 k_random(void)
{
	return get_random_u32();
}

u64 k_siphash(const void *p, size_t n)
{
	return siphash(p, n, &wgt_sipkey);
}

#ifdef WGT_X86_SIMD
static DEFINE_STATIC_KEY_FALSE(wgt_simd);

int k_fpu_begin(void)
{
	if (!static_branch_likely(&wgt_simd) || !irq_fpu_usable())
		return 0;
	kernel_fpu_begin();
	return 1;
}

void k_fpu_end(void)
{
	kernel_fpu_end();
}

static void wgt_simd_init(void)
{
	if (boot_cpu_has(X86_FEATURE_AVX2) && cpu_has_xfeatures(XFEATURE_MASK_SSE | XFEATURE_MASK_YMM, NULL))
		static_branch_enable(&wgt_simd);
}
#else
int k_fpu_begin(void)
{
	return 0;
}

void k_fpu_end(void)
{
}

static void wgt_simd_init(void)
{
}
#endif

int k_ratelimit(void)
{
	static DEFINE_RATELIMIT_STATE(rs, HZ, 100);

	return __ratelimit(&rs);
}

void k_version_mismatch(u32 theirs)
{
	pr_warn_ratelimited("peer speaks protocol version %u, please use the same module version on both ends\n", theirs);
}

int k_enabled(struct net *net)
{
	return READ_ONCE(wgt_pernet(net)->enabled);
}

u32 k_net_id(struct net *net)
{
	return net->ns.inum;
}

static DEFINE_SPINLOCK(wgt_table_lock);

void k_table_lock(void)
{
	spin_lock_bh(&wgt_table_lock);
}

void k_table_unlock(void)
{
	spin_unlock_bh(&wgt_table_lock);
}

#ifdef CONFIG_UML
/* C code is compiled for a large distance to the kernel here, Rust's calls are not */
void *wgt_memcpy(void *d, const void *s, size_t n)
{
	return memcpy(d, s, n);
}

void *wgt_memmove(void *d, const void *s, size_t n)
{
	return memmove(d, s, n);
}

void *wgt_memset(void *d, int c, size_t n)
{
	return memset(d, c, n);
}

int wgt_memcmp(const void *a, const void *b, size_t n)
{
	return memcmp(a, b, n);
}

int wgt_bcmp(const void *a, const void *b, size_t n)
{
	return memcmp(a, b, n);
}
#endif

/* ---- packets --------------------------------------------------------------------- */

void k_skb_free(struct sk_buff *skb)
{
	consume_skb(skb);
}

void k_skb_drop(struct sk_buff *skb)
{
	kfree_skb(skb);
}

struct sk_buff *k_skb_alloc(u32 head, u32 len)
{
	struct sk_buff *skb = alloc_skb(head + len, GFP_ATOMIC | __GFP_NOWARN);

	if (skb) {
		skb_reserve(skb, head);
		__skb_put(skb, len);
	}
	return skb;
}

void k_skb_trim(struct sk_buff *skb, u32 len)
{
	__pskb_trim(skb, len);
}

/*
 * A second reference that only ever reads the payload, while the original goes
 * on to get headers. (__skb_header_release() must not be used for this, it
 * presets the count and would lose the clone.)
 */
struct sk_buff *k_skb_share(struct sk_buff *skb)
{
	struct sk_buff *c = skb_clone(skb, GFP_ATOMIC | __GFP_NOWARN);

	if (c) {
		skb_dst_drop(c);
		nf_reset_ct(c);
		c->nohdr = 1;
		atomic_add(1 << SKB_DATAREF_SHIFT, &skb_shinfo(c)->dataref);
	}
	return c;
}

void k_skb_retire(struct sk_buff *skb)
{
	skb_orphan(skb);
	skb_dst_drop(skb);
	nf_reset_ct(skb);
}

int k_skb_tx_prepare(struct sk_buff *skb)
{
	int room = WGT_EXTRA;

	if (skb_dst(skb))
		room += LL_RESERVED_SPACE(skb_dst(skb)->dev);
	return skb_linearize(skb) ?: skb_cow_head(skb, room);
}

static void wgt_set_offsets(struct sk_buff *skb, bool v4)
{
	skb_reset_network_header(skb);
	skb_set_transport_header(skb, v4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr));
	skb->protocol = v4 ? htons(ETH_P_IP) : htons(ETH_P_IPV6);
}

void k_skb_tx_finish(struct sk_buff *skb, int v4, struct dst_entry *dst, u32 mark, u32 prio)
{
	wgt_set_offsets(skb, v4);
	skb->ip_summed = CHECKSUM_PARTIAL;
	skb->csum_start = skb_transport_header(skb) - skb->head;
	skb->csum_offset = offsetof(struct tcphdr, check);
	skb->encapsulation = 0;
	if (!skb_dst(skb) && dst) {
		skb_dst_set(skb, dst_clone(dst));
		skb->mark = mark;
		skb->priority = prio;
	}
}

struct sk_buff *k_gso_build(struct sk_buff *list, u32 n, u32 mss, const void *hdr, u32 hlen, int v4,
			    struct dst_entry *dst, u32 mark, u32 prio)
{
	u32 room = LL_RESERVED_SPACE(dst->dev), total = 0, off = 0;
	struct sk_buff *s, *skb;
	int err;

	for (s = list; s; s = s->next)
		total += s->len;
	if (total + hlen > min_t(u32, READ_ONCE(dst->dev->gso_max_size), 65535) ||
	    n > READ_ONCE(dst->dev->gso_max_segs))
		return NULL;
	skb = alloc_skb_with_frags(room + hlen, total, PAGE_ALLOC_COSTLY_ORDER, &err, GFP_ATOMIC | __GFP_NOWARN);
	if (!skb)
		return NULL;
	skb_reserve(skb, room);
	skb_put_data(skb, hdr, hlen);
	skb->data_len = total;
	skb->len += total;
	for (s = list; s; s = s->next) {
		if (skb_store_bits(skb, hlen + off, s->data, s->len)) {
			kfree_skb(skb);
			return NULL;
		}
		off += s->len;
	}
	skb_shinfo(skb)->gso_size = mss;
	skb_shinfo(skb)->gso_segs = n;
	skb_shinfo(skb)->gso_type = v4 ? SKB_GSO_TCPV4 : SKB_GSO_TCPV6;
	k_skb_tx_finish(skb, v4, dst, mark, prio);
	return skb;
}

static void wgt_clear_cb(struct sk_buff *skb)
{
	if (skb->protocol == htons(ETH_P_IP)) {
		memset(IPCB(skb), 0, sizeof(*IPCB(skb)));
		IPCB(skb)->flags = IPSKB_REROUTED;
	} else {
		memset(IP6CB(skb), 0, sizeof(*IP6CB(skb)));
		IP6CB(skb)->flags = IP6SKB_REROUTED;
	}
}

void k_xmit(struct net *net, struct sk_buff *skb)
{
	/* local origin, TCP already: no reason to pass the hooks (again) */
	nf_reset_ct(skb);
	skb->ignore_df = 1;
	wgt_clear_cb(skb);
	local_bh_disable();
	dst_output(net, NULL, skb);
	local_bh_enable();
}

int k_skb_writable(struct sk_buff *skb, u32 n)
{
	return skb_ensure_writable(skb, n);
}

int k_skb_linearize(struct sk_buff *skb)
{
	return skb_linearize(skb);
}

int k_skb_copy(const struct sk_buff *skb, u32 off, void *to, u32 n)
{
	return skb_copy_bits(skb, off, to, n);
}

void k_skb_rx_finish(struct sk_buff *skb, int v4, int built)
{
	wgt_set_offsets(skb, v4);
	if (built) {
		skb_reset_mac_header(skb);
		skb->pkt_type = PACKET_HOST;
	}
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	skb->csum_level = 0;
}

int k_csum_ok(struct sk_buff *skb, int v4, u32 ihl)
{
	if (!skb_csum_unnecessary(skb) && skb->ip_summed != CHECKSUM_PARTIAL &&
	    nf_checksum(skb, NF_INET_PRE_ROUTING, ihl, IPPROTO_TCP, v4 ? AF_INET : AF_INET6))
		return 0;
	if (skb->ip_summed != CHECKSUM_PARTIAL)
		skb->ip_summed = CHECKSUM_UNNECESSARY;
	return 1;
}

/*
 * Packets we have stolen re-enter at the PRE_ROUTING hook they were taken from,
 * so that conntrack and filters see them like any other. The continuation is
 * not exported; remember it when passing by (but not from a bridge's fake
 * traversal, which has its own).
 */
typedef int (*wgt_okfn_t)(struct net *, struct sock *, struct sk_buff *);
static wgt_okfn_t wgt_okfn4, wgt_okfn6;

static void wgt_learn_okfn(const struct nf_hook_state *state)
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
void k_reinject(struct net *net, struct sk_buff *skb, int ifindex)
{
	struct net_device *dev = dev_get_by_index_rcu(net, ifindex);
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

/* ---- routes ---------------------------------------------------------------------------- */

struct dst_entry *k_route(struct net *net, const struct wgt_key *k, u32 mark, int iif)
{
	int pass;

	/*
	 * A full-tunnel peer routes everything unmarked into the tunnel itself;
	 * answer through the interface the peer came in on in that case.
	 */
	for (pass = 0; pass < 2; pass++) {
		int oif = pass ? iif : 0;
		struct dst_entry *dst;

		if (k->family == 4) {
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
		if (wgt_dev_is_wg(dst->dev) && !pass) {
			dst_release(dst);
			continue;
		}
		return dst;
	}
	return NULL;
}

struct dst_entry *k_dst_learn(struct sk_buff *skb, u32 *cookie)
{
	struct dst_entry *dst = skb_dst(skb);

	if (!dst || !dst_hold_safe(dst))
		return NULL;
	if (skb->protocol == htons(ETH_P_IPV6))
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
		*cookie = rt6_get_cookie(dst_rt6_info(dst));
#else
		*cookie = rt6_get_cookie((struct rt6_info *)dst);
#endif
	return dst;
}

int k_dst_valid(struct dst_entry *dst, u32 cookie)
{
	return !dst->obsolete || dst_check(dst, cookie);
}

void k_dst_release(struct dst_entry *dst)
{
	dst_release(dst);
}

void k_dst_info(struct dst_entry *dst, u32 *mtu, u32 *room)
{
	*mtu = dst_mtu(dst);
	*room = LL_RESERVED_SPACE(dst->dev);
}

/* ---- the C half of a flow ------------------------------------------------------------------ */

struct wgt_kflow {
	void *rs;
	spinlock_t lock[2];
	struct hrtimer timer[2];
	struct timer_list maint;
	struct work_struct work, kill;
};

static enum hrtimer_restart wgt_tx_timer(struct hrtimer *t)
{
	struct wgt_kflow *f = container_of(t, struct wgt_kflow, timer[0]);

	rcu_read_lock();
	wgt_rs_tx_timer(f->rs);
	rcu_read_unlock();
	return HRTIMER_NORESTART;
}

static enum hrtimer_restart wgt_rx_timer(struct hrtimer *t)
{
	struct wgt_kflow *f = container_of(t, struct wgt_kflow, timer[1]);

	rcu_read_lock();
	wgt_rs_rx_timer(f->rs);
	rcu_read_unlock();
	return HRTIMER_NORESTART;
}

static void wgt_maint(struct timer_list *t)
{
	struct wgt_kflow *f = timer_container_of(f, t, maint);

	rcu_read_lock();
	wgt_rs_maint(f->rs);
	rcu_read_unlock();
}

static void wgt_work(struct work_struct *w)
{
	wgt_rs_work(container_of(w, struct wgt_kflow, work)->rs);
}

static void wgt_kill(struct work_struct *w)
{
	struct wgt_kflow *f = container_of(w, struct wgt_kflow, kill);

	synchronize_rcu();	/* the hooks look at flows without a reference */
	cancel_work_sync(&f->work);
	timer_delete_sync(&f->maint);
	hrtimer_cancel(&f->timer[0]);
	hrtimer_cancel(&f->timer[1]);
	wgt_rs_free(f->rs);	/* and f with it */
}

struct wgt_kflow *k_flow_new(void *rs)
{
	struct wgt_kflow *f = kzalloc(sizeof(*f), GFP_ATOMIC | __GFP_NOWARN);

	if (!f)
		return NULL;
	f->rs = rs;
	spin_lock_init(&f->lock[0]);	/* one call each: lockdep tells them apart by that */
	spin_lock_init(&f->lock[1]);
	wgt_hrtimer_setup(&f->timer[0], wgt_tx_timer, CLOCK_MONOTONIC, HRTIMER_MODE_ABS_SOFT);
	wgt_hrtimer_setup(&f->timer[1], wgt_rx_timer, CLOCK_MONOTONIC, HRTIMER_MODE_ABS_SOFT);
	timer_setup(&f->maint, wgt_maint, 0);
	INIT_WORK(&f->work, wgt_work);
	INIT_WORK(&f->kill, wgt_kill);
	return f;
}

void k_flow_free(struct wgt_kflow *f)
{
	kfree(f);
}

void k_lock(struct wgt_kflow *f, u32 which)
{
	spin_lock_bh(&f->lock[which & 1]);
}

void k_unlock(struct wgt_kflow *f, u32 which)
{
	spin_unlock_bh(&f->lock[which & 1]);
}

void k_arm(struct wgt_kflow *f, u32 which, u64 at)
{
	hrtimer_start(&f->timer[which & 1], ns_to_ktime(at), HRTIMER_MODE_ABS_SOFT);
}

void k_maint(struct wgt_kflow *f, u32 ms)
{
	mod_timer(&f->maint, jiffies + msecs_to_jiffies(ms) + 1);
}

void k_work(struct wgt_kflow *f)
{
	queue_work(wgt_wq, &f->work);
}

void k_kill(struct wgt_kflow *f)
{
	queue_work(wgt_wq, &f->kill);
}

/* ---- hooks --------------------------------------------------------------------------------------- */

#define WGT_CONTINUE	3	/* like NF_ACCEPT, but the packet is ours now */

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

static unsigned int wgt_out(struct sk_buff *skb, const struct nf_hook_state *state, int ihl)
{
	bool v4 = state->pf == NFPROTO_IPV4;
	struct net *net = state->net;
	struct udphdr _uh, *uh;
	int v;
	void *wg;

	uh = skb_header_pointer(skb, ihl, sizeof(_uh), &_uh);
	if (!uh)
		return NF_ACCEPT;
	wg = wgt_sock_wg(state->sk);
	if (!wg && !wgt_port_listed(uh->source) && !wgt_port_listed(uh->dest))
		return NF_ACCEPT;
	if (!k_enabled(net))
		return NF_ACCEPT;

	if (skb_is_gso(skb)) {	/* only userspace WireGuard hands us these */
		struct sk_buff *segs = skb_gso_segment(skb, 0), *next;

		if (IS_ERR_OR_NULL(segs))
			return NF_ACCEPT;
		consume_skb(skb);
		skb_list_walk_safe(segs, segs, next) {
			skb_mark_not_on_list(segs);
			v = wgt_out(segs, state, ihl);
			if (v == NF_ACCEPT)
				k_xmit(net, segs);
			else if (v == NF_DROP)
				kfree_skb(segs);
		}
		return NF_STOLEN;
	}
	v = wgt_rs_out(net, skb, wg, v4);
	if (v != WGT_CONTINUE)
		return v;
	nf_reset_ct(skb);
	wgt_clear_cb(skb);
	return NF_ACCEPT;
}

static unsigned int wgt_out4(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	const struct iphdr *iph = ip_hdr(skb);

	if (wgt_dev_is_wg(state->out) && READ_ONCE(wgt_params.classify)) {
		wgt_classify(skb, NFPROTO_IPV4);
		return NF_ACCEPT;
	}
	if (iph->protocol != IPPROTO_UDP || iph->ihl != 5)
		return NF_ACCEPT;
	return wgt_out(skb, state, sizeof(*iph));
}

static unsigned int wgt_out6(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	if (wgt_dev_is_wg(state->out) && READ_ONCE(wgt_params.classify)) {
		wgt_classify(skb, NFPROTO_IPV6);
		return NF_ACCEPT;
	}
	if (ipv6_hdr(skb)->nexthdr != IPPROTO_UDP)
		return NF_ACCEPT;
	return wgt_out(skb, state, sizeof(struct ipv6hdr));
}

static unsigned int wgt_in(struct sk_buff *skb, const struct nf_hook_state *state, int ihl)
{
	int v;

	if (skb->pkt_type != PACKET_HOST)
		return NF_ACCEPT;
	wgt_learn_okfn(state);
	v = wgt_rs_in(state->net, skb, state->pf == NFPROTO_IPV4, ihl, state->in->ifindex,
		      skb_is_gso(skb) ? skb_shinfo(skb)->gso_size : 0);
	if (v != WGT_CONTINUE)
		return v;
	wgt_restore_cb(skb);
	return NF_ACCEPT;
}

static unsigned int wgt_in4(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	const struct iphdr *iph = ip_hdr(skb);

	if (iph->protocol != IPPROTO_TCP)
		return NF_ACCEPT;
	if (unlikely(ip_is_fragment(iph))) {
		/* some hop fragmented us; the local stack would reassemble next anyway */
		if (skb->pkt_type != PACKET_HOST || !wgt_rs_flows() ||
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

/* ---- /proc/net/wg_tcp: one block per flow ------------------------------------------------------------ */

void k_report(void *seq, const struct wgt_report *r)
{
	static const char * const st[] = { "?", "connecting", "established", "udp", "dead" };
	static const char * const md[] = { "open", "drain", "up", "down", "cruise", "compete" };
	const struct wgt_tx_stats *t = &r->tx;
	const struct wgt_rx_stats *x = &r->rx;
	struct seq_file *m = seq;

	if (r->key.family == 4)
		seq_printf(m, "%pI4:%u -> %pI4:%u", &r->key.laddr.ip, ntohs(r->key.lport),
			   &r->key.raddr.ip, ntohs(r->key.rport));
	else
		seq_printf(m, "[%pI6c]:%u -> [%pI6c]:%u", &r->key.laddr.in6, ntohs(r->key.lport),
			   &r->key.raddr.in6, ntohs(r->key.rport));
	seq_printf(m, " %s%s mss %u connects %llu resets %llu\n", st[min_t(u32, r->state, ARRAY_SIZE(st) - 1)],
		   r->passive ? " passive" : "", r->mss, t->connects, t->resets);
	if (r->state == 3)
		return;
	seq_printf(m, "  path: rtt %u/%u/%u us (min/smoothed/var) qdelay %u jitter %u loss %u.%02u%% link %u.%02u%% bw %u KB/s pace %llu KB/s cwnd %u inflight %u %s%s\n",
		   r->min_rtt, r->srtt, r->rttvar, r->qdelay, r->jitter, r->loss * 100 / 65536,
		   r->loss * 10000 / 65536 % 100, r->link_loss * 100 / 65536, r->link_loss * 10000 / 65536 % 100,
		   r->bw, div_u64(r->rate, 1000), r->cwnd, r->inflight,
		   md[min_t(u32, r->mode, ARRAY_SIZE(md) - 1)], r->capped ? " capped" : "");
	seq_printf(m, "  tx: data %llu parity %llu retx %llu acks %llu bytes %llu qdrop %llu tlp %llu queue %u window %u/%u merged %llu\n",
		   t->data, t->parity, t->retx, t->acks, t->bytes, t->dropped, t->probes, r->queue, r->tx_window,
		   r->tx_cap, t->batched);
	seq_printf(m, "  rx: data %llu parity %llu retx %llu acks %llu bytes %llu fixed %llu lost %llu dup %llu late %llu held %llu holding %u missing %u reorder %u us window %u gro %llu\n",
		   x->data, x->parity, x->retx, x->acks, x->bytes, x->fixed, x->lost, x->dup, x->late, x->held,
		   r->held, r->missing, r->reorder, r->rx_cap, x->merged);
}

static int wgt_proc_show(struct seq_file *m, void *v)
{
	struct net *net = seq_file_single_net(m);

	seq_printf(m, "wg_tcp " WGT_VERSION " enabled %d kept %llu/%lld KB\n", wgt_pernet(net)->enabled,
		   wgt_rs_kept(), wgt_mem_max >> 10);
	rcu_read_lock();
	wgt_rs_show(m, net);
	rcu_read_unlock();
	return 0;
}

/* ---- namespaces and init ------------------------------------------------------------------------------- */

static void wgt_kill_all(struct net *net)
{
	rcu_read_lock();
	wgt_rs_kill_all(net);
	rcu_read_unlock();
}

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
		wgt_kill_all(t->extra1);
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
	err = -ENOMEM;
	if (!wn->ctl)
		goto err_table;
	if (!proc_create_net_single("wg_tcp", 0444, net->proc_net, wgt_proc_show, NULL))
		goto err_ctl;
	err = nf_register_net_hooks(net, wgt_hooks, ARRAY_SIZE(wgt_hooks));
	if (err)
		goto err_proc;
	return 0;
err_proc:
	remove_proc_entry("wg_tcp", net->proc_net);
err_ctl:
	unregister_net_sysctl_table(wn->ctl);
err_table:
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
	remove_proc_entry("wg_tcp", net->proc_net);
	synchronize_net();
	wgt_kill_all(net);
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

	BUILD_BUG_ON(sizeof_field(struct sk_buff, cb) < 48);
	wgt_params.window = roundup_pow_of_two(clamp(wgt_params.window, 1024u, 262144u));
	wgt_mem_max = wgt_p_mem_mb > 0 ? (s64)wgt_p_mem_mb << 20 :
		      max_t(s64, totalram_pages() / 16 * PAGE_SIZE, 16ll << 20);
	get_random_bytes(&wgt_sipkey, sizeof(wgt_sipkey));
	wgt_simd_init();
	wgt_rs_init();
	wgt_wq = alloc_workqueue("wg_tcp", WQ_UNBOUND, 0);
	if (!wgt_wq)
		return -ENOMEM;
	err = register_netdevice_notifier(&wgt_netdev_nb);
	if (err)
		goto err_wq;
	/*
	 * "device", not "subsys": our exit has to run before the interfaces of a
	 * dying namespace are unregistered. Flows hold routes, and up to 5.17 an
	 * IPv6 route holds on to the loopback device, which would wait for ever.
	 */
	err = register_pernet_device(&wgt_net_ops);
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
	unregister_pernet_device(&wgt_net_ops);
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
